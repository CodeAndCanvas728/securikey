import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from securikey import cli, runfilter
from securikey.redact import known_forms
from securikey.store import MemoryStore, VaultError

SECRET = "s3cr3t-Deploy-Value-42"
GH = "ghp_" + "a1B2c3D4e5" * 4  # assembled: the CI secret scan flags a whole token
PEM_HEAD = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_END = "-----END " + "RSA PRIVATE KEY-----"
KNOWN = known_forms({"deploy_key": SECRET})


def filtered(chunks, known=KNOWN, pause_after=()):
    """Everything the filter writes for these chunks (bytes), with a quiet() after the listed indexes."""
    out = []
    flt = runfilter.StreamFilter(known, out.append)
    for index, chunk in enumerate(chunks):
        flt.feed(chunk)
        if index in pause_after:
            flt.quiet()
    flt.finish()
    return "".join(out)


def split(data, size):
    return [data[i:i + size] for i in range(0, len(data), size)]


class StreamFilterTest(unittest.TestCase):
    def test_an_unstored_connection_password_is_masked_whatever_the_read_size(self):
        data = b"connecting to postgres://app:hunter2-Xq9@db.internal/main now\nexport DB_PASSWORD=hunter2-Xq9\nok\n"
        for size in (1, 3, 7, 64, len(data)):
            text = filtered(split(data, size), known=known_forms({}))
            self.assertNotIn("hunter2", text, size)
            self.assertIn("postgres://app:[redacted:url_password]@db.internal/main now\n", text, size)
            self.assertIn("export DB_PASSWORD=[redacted:password_assignment]\nok\n", text, size)

    def test_a_value_split_across_reads_is_still_redacted(self):
        data = ("line one\nAuthorization: Bearer %s\nline three %s\n" % (SECRET, GH)).encode()
        for size in (1, 2, 3, 5, 7, 11, 64, len(data)):
            text = filtered(split(data, size))
            self.assertNotIn(SECRET, text, size)
            self.assertNotIn(GH, text, size)
            self.assertIn("[securikey:deploy_key]", text, size)
            self.assertIn("[redacted:github]", text, size)
            self.assertTrue(text.startswith("line one\n"), size)

    def test_an_ordinary_stream_comes_out_unchanged(self):
        data = ("plain output\n" * 2000).encode()
        for size in (97, 4096, 70000):
            self.assertEqual(filtered(split(data, size)), data.decode(), size)

    def test_a_private_key_split_across_reads_is_dropped_whole(self):
        body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n"
        data = ("before\n%s\n%s%s\nafter\n" % (PEM_HEAD, body, PEM_END)).encode()
        for size in (1, 3, 10, 41, len(data)):
            text = filtered(split(data, size))
            self.assertNotIn("MIIEvQ", text, size)
            self.assertNotIn("KcwggS", text, size)
            self.assertIn("[redacted:private_key]", text, size)
            self.assertTrue(text.startswith("before\n"), size)
            self.assertTrue(text.endswith("after\n"), size)

    def test_a_key_that_never_ends_is_dropped_to_the_end_of_the_stream(self):
        data = ("%s\nMIIEvQIBADANBgkqhkiG9w0B\nstill key\n" % PEM_HEAD).encode()
        text = filtered(split(data, 5))
        self.assertEqual(text, "[redacted:private_key]")

    def test_other_private_key_headers_are_dropped_too(self):
        for head, end in (("-----BEGIN " + "PGP PRIVATE KEY BLOCK-----", "-----END " + "PGP PRIVATE KEY BLOCK-----"),
                          ("-----BEGIN " + "SSH2 ENCRYPTED PRIVATE KEY-----",
                           "-----END " + "SSH2 ENCRYPTED PRIVATE KEY-----"),
                          ("-----BEGIN " + "ENCRYPTED PRIVATE KEY-----", "-----END " + "ENCRYPTED PRIVATE KEY-----")):
            data = ("a\n%s\nQUJDREVGR0hJSktMTU5PUA\n%s\nb\n" % (head, end)).encode()
            for size in (1, 7, len(data)):
                text = filtered(split(data, size))
                self.assertNotIn("QUJDREVG", text, (head, size))
                self.assertEqual((text[:2], text[-2:]), ("a\n", "b\n"), (head, size))

    def test_a_private_key_with_extra_spaces_in_its_header_is_dropped_across_reads(self):
        head, end = "-----BEGIN " + " RSA  PRIVATE   KEY -----", "-----END " + "RSA  PRIVATE KEY  -----"
        data = ("a\n%s\nQUJDREVGR0hJSktMTU5PUA\n%s\nb\n" % (head, end)).encode()
        for size in (1, 5, len(data)):
            text = filtered(split(data, size))
            self.assertNotIn("QUJDREVG", text, size)
            self.assertEqual((text[:2], text[-2:]), ("a\n", "b\n"), size)

    def test_bytes_that_are_not_utf8_come_out_unchanged(self):
        # A binary download on stdout (curl -o -, git archive): the filter must not damage it.
        data = bytes(range(256)) * 40 + b"\xff\xfe\x80 tail"
        out = []
        flt = runfilter.StreamFilter(KNOWN, lambda text: out.append(text.encode("utf-8", "surrogateescape")))
        for chunk in split(data, 333):
            flt.feed(chunk)
        flt.finish()
        self.assertEqual(b"".join(out), data)

    def test_a_secret_inside_otherwise_binary_output_is_still_redacted(self):
        data = b"\xff\xfe\x00" * 50 + SECRET.encode() + b"\x80\x81" * 50
        out = []
        flt = runfilter.StreamFilter(KNOWN, lambda text: out.append(text.encode("utf-8", "surrogateescape")))
        for chunk in split(data, 17):
            flt.feed(chunk)
        flt.finish()
        joined = b"".join(out)
        self.assertNotIn(SECRET.encode(), joined)
        self.assertIn(b"[securikey:deploy_key]", joined)
        self.assertTrue(joined.startswith(b"\xff\xfe\x00" * 50) and joined.endswith(b"\x80\x81" * 50))

    def test_a_multiline_value_split_by_a_pause_is_still_redacted(self):
        value = "line-one-Of-Secret-1\nline-two-Of-Secret-2"
        known = known_forms({"cert": value})
        out = []
        flt = runfilter.StreamFilter(known, out.append)
        flt.feed(b"before\nline-one-Of-Secret-1\n")
        flt.quiet()  # a pause between the two lines of the value must not release the first
        flt.feed(b"line-two-Of-Secret-2\nafter\n")
        flt.finish()
        text = "".join(out)
        self.assertNotIn("Of-Secret", text)
        self.assertEqual(text, "before\n[securikey:cert]\nafter\n")

    def test_a_pause_with_a_multiline_value_never_cuts_inside_a_token(self):
        # With a stored multi-line value a pause releases only what is older than the hold-back. That
        # point must still be a line break: cutting inside a complete line splits a long token, the
        # pattern then redacts the first piece and the rest is released as plain text.
        known = known_forms({"cert": "line-one-Of-Secret-1\nline-two-Of-Secret-2"})
        jwt = "eyJ" + "a" * 20 + ".eyJ" + "b" * 20 + "." + "c" * 3000
        data = (jwt + "\n" + "x" * 2000 + "\n").encode()
        out = []
        flt = runfilter.StreamFilter(known, out.append)
        flt.feed(data)
        flt.quiet()
        flt.finish()
        text = "".join(out)
        self.assertNotIn("c" * 50, text)
        self.assertNotIn("eyJ", text)
        self.assertIn("[redacted:jwt]", text)

    def test_a_multibyte_character_split_across_reads_survives(self):
        data = ("café ✓ ok %s\n" % SECRET).encode()
        text = filtered(split(data, 1))
        self.assertTrue(text.startswith("café ✓ ok "))
        self.assertNotIn(SECRET, text)

    def test_a_pause_releases_complete_lines_only(self):
        out = []
        flt = runfilter.StreamFilter(KNOWN, out.append)
        flt.feed(b"first line\nsecond line\nhalf a li")
        self.assertEqual(out, [])  # held back: a value could still be completing
        flt.quiet()
        self.assertEqual("".join(out), "first line\nsecond line\n")
        flt.feed(b"ne\n")
        flt.finish()
        self.assertEqual("".join(out), "first line\nsecond line\nhalf a line\n")

    def test_a_long_line_with_a_secret_in_the_middle_is_redacted(self):
        data = ("x" * 20000 + SECRET + "y" * 20000).encode()
        text = filtered(split(data, 4096))
        self.assertEqual(text, "x" * 20000 + "[securikey:deploy_key]" + "y" * 20000)


    def test_a_token_longer_than_the_hold_back_is_not_written_out_in_pieces(self):
        jwt = "eyJ" + "a" * 6000 + ".eyJ" + "b" * 6000 + "." + "c" * 6000
        for size in (5000, 8000, 13000):
            with self.subTest(size=size):
                text = filtered(split(("id_token=%s\nafter\n" % jwt).encode(), size))
                self.assertEqual(text, "id_token=[redacted:jwt]\nafter\n")


    def test_a_line_over_the_cap_is_withheld_whole_not_released_in_pieces(self):
        notice = runfilter.LONG_LINE_NOTICE
        size = runfilter.MAX_HELD + (1 << 19)  # 1.5 MiB
        third = size // 3
        jwt = "eyJ" + "a" * third + ".eyJ" + "b" * third + "." + "c" * third
        text = filtered(split(("before\n" + jwt + "\nafter\n").encode(), 65536))
        self.assertEqual(text, "before\n" + notice + "\nafter\n")
        self.assertNotIn("eyJ", text)

    def test_the_rest_of_a_withheld_line_is_dropped_however_it_arrives(self):
        notice = runfilter.LONG_LINE_NOTICE
        big = "x" * (runfilter.MAX_HELD + 10)
        # the line break comes in the same read as the cap is passed, in a later one, and never
        for tail, expected in (("\nnext\n", notice + "\nnext\n"), ("", notice)):
            for chunk in (1 << 20, 100000):
                with self.subTest(tail=tail, chunk=chunk):
                    self.assertEqual(filtered(split((big + "y" * 5000 + tail).encode(), chunk)), expected)
        # lines that follow are kept; the next long line is withheld on its own
        out = []
        flt = runfilter.StreamFilter(KNOWN, out.append)
        for chunk in split(big.encode(), 65536) + [b"\none\n"] + split(big.encode(), 65536) + [b"\ntwo\n"]:
            flt.feed(chunk)
        flt.finish()
        self.assertEqual("".join(out), notice + "\none\n" + notice + "\ntwo\n")

    def test_a_long_line_that_is_already_complete_when_the_cap_is_passed_is_released_whole_and_redacted(self):
        # The break arrived in the same read, so nothing is cut: the patterns see the whole line.
        jwt = "eyJ" + "a" * 400000 + ".eyJ" + "b" * 400000 + "." + "c" * 400000
        text = filtered([("id=%s\n%s\n" % (jwt, "z" * 20000)).encode()])
        self.assertEqual(text, "id=[redacted:jwt]\n" + "z" * 20000 + "\n")

    def test_a_long_line_ends_the_notice_even_when_the_stream_ends_inside_it(self):
        out = []
        flt = runfilter.StreamFilter(KNOWN, out.append)
        flt.feed(b"x" * (runfilter.MAX_HELD + 10))
        flt.feed(b"more of the same line")
        flt.quiet()
        flt.finish()
        self.assertEqual("".join(out), runfilter.LONG_LINE_NOTICE)


class PumpTest(unittest.TestCase):
    def test_a_filter_that_raises_prints_nothing_more_and_still_drains_the_pipe(self):
        r, w = os.pipe()
        os.write(w, b"first chunk")
        os.write(w, b"second chunk")
        os.close(w)

        class Broken:
            def feed(self, data):
                raise RuntimeError("boom")

            def quiet(self):
                pass

            def finish(self):
                raise RuntimeError("boom")

        with os.fdopen(r, "rb") as pipe:
            runfilter._pump(pipe, Broken())  # returns instead of raising or leaving the pipe full
            self.assertEqual(os.read(pipe.fileno(), 10), b"")


    def test_a_failure_anywhere_in_the_reader_still_drains_the_pipe(self):
        for target, name in ((runfilter.select, "select"), (os, "read")):
            with self.subTest(failing=name):
                r, w = os.pipe()
                os.write(w, b"data")
                os.close(w)
                real_read = os.read
                calls = []

                def read(fd, n):
                    calls.append(fd)
                    if name == "read" and len(calls) == 1:
                        raise OSError("boom")  # the first read inside the loop fails, the drain's succeeds
                    return real_read(fd, n)

                patch = (mock.patch.object(runfilter.select, "select", side_effect=OSError("boom"))
                         if name == "select" else mock.patch.object(runfilter.os, "read", read))
                with os.fdopen(r, "rb") as pipe, patch:
                    runfilter._pump(pipe, runfilter.StreamFilter(KNOWN, lambda text: self.fail("wrote " + text)))
                    self.assertEqual(real_read(pipe.fileno(), 10), b"")

    def test_a_reader_that_cannot_drain_closes_the_pipe_so_the_child_is_not_left_blocked(self):
        r, w = os.pipe()
        os.close(w)
        pipe = os.fdopen(r, "rb")
        with mock.patch.object(runfilter.select, "select", side_effect=OSError("boom")), \
                mock.patch.object(runfilter.os, "read", side_effect=OSError("boom")):
            runfilter._pump(pipe, runfilter.StreamFilter(KNOWN, lambda text: None))
        self.assertTrue(pipe.closed)

    def test_a_child_that_fills_the_pipe_is_not_hung_by_a_dead_reader(self):
        out, err = io.BytesIO(), io.BytesIO()
        with mock.patch.object(runfilter.StreamFilter, "quiet", side_effect=RuntimeError("boom")), \
                mock.patch.object(runfilter, "QUIET", 0.01):
            code = "import sys, time; time.sleep(0.2); sys.stdout.write('x' * 300000)"
            status = runfilter.run([sys.executable, "-c", code], dict(os.environ), KNOWN, out, err)
        self.assertEqual(status, 0)  # returned instead of hanging on a full pipe


class RunTest(unittest.TestCase):
    def run_child(self, code, known=KNOWN):
        out, err = io.BytesIO(), io.BytesIO()
        status = runfilter.run([sys.executable, "-c", code], dict(os.environ), known, out, err)
        return status, out.getvalue().decode(), err.getvalue().decode()

    def test_a_failing_command_exits_with_its_code_and_prints_no_secret(self):
        code = "import sys; print(%r); print(%r, file=sys.stderr); sys.exit(3)" % (SECRET, "token " + GH)
        status, out, err = self.run_child(code)
        self.assertEqual(status, 3)
        self.assertEqual(out, "[securikey:deploy_key]\n")
        self.assertEqual(err, "token [redacted:github]\n")

    def test_success_and_signal_statuses(self):
        self.assertEqual(self.run_child("print('ok')")[0:2], (0, "ok\n"))
        self.assertEqual(self.run_child("import os, signal; os.kill(os.getpid(), signal.SIGTERM)")[0], 128 + 15)

    def test_a_missing_or_unrunnable_command_gets_the_shell_statuses(self):
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(runfilter.run(["/no/such/program-xyz"], dict(os.environ), KNOWN, io.BytesIO(), io.BytesIO()), 127)
            self.assertEqual(runfilter.run([__file__], dict(os.environ), KNOWN, io.BytesIO(), io.BytesIO()), 126)

    def test_output_that_ends_without_a_newline_is_flushed(self):
        status, out, _ = self.run_child("import sys; sys.stdout.write('no newline ' + %r)" % SECRET)
        self.assertEqual((status, out), (0, "no newline [securikey:deploy_key]"))


class WhenItFiltersTest(unittest.TestCase):
    def test_only_when_stdout_is_piped_and_not_opted_out(self):
        with mock.patch.dict(os.environ, {"SECURIKEY_RUN_FILTER": "1"}):
            with mock.patch("sys.stdout.isatty", return_value=False, create=True):
                self.assertTrue(cli._filter_output())
            with mock.patch("sys.stdout.isatty", return_value=True, create=True):
                self.assertFalse(cli._filter_output())
        with mock.patch.dict(os.environ, {"SECURIKEY_RUN_FILTER": "0"}):
            with mock.patch("sys.stdout.isatty", return_value=False, create=True):
                self.assertFalse(cli._filter_output())

    def test_the_redaction_set_holds_stored_and_watched_values(self):
        store = MemoryStore({"deploy_key": SECRET})
        store.add_watch("retired:old", "an-old-Value-0001", 60)
        self.assertEqual(set(cli._redaction_set(store, store.load())), {"deploy_key", "retired:old"})

    def test_the_redaction_set_holds_what_the_hooks_add_a_watched_variable_and_a_dotenv_value(self):
        store = MemoryStore({"deploy_key": SECRET})
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".env").write_text("DB_PASSWORD=Dotenv-Value-From-File-9\n")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.dict(os.environ, {"SECURIKEY_WATCH_ENV": "PC_TOKEN",
                                                  "PC_TOKEN": "Injected-By-Paperclip-55"}):
                    found = cli._redaction_set(store, store.load())
            finally:
                os.chdir(cwd)
        self.assertEqual(found["env:PC_TOKEN"], "Injected-By-Paperclip-55")
        self.assertEqual(found["dotenv:DB_PASSWORD"], "Dotenv-Value-From-File-9")
        self.assertEqual(found["deploy_key"], SECRET)

    def test_a_failing_run_does_not_print_a_watched_variable(self):
        store = MemoryStore({})
        args = cli.parser().parse_args(["run", "--", sys.executable, "-c",
                                        "import os, sys; print(os.environ['PC_TOKEN']); sys.exit(4)"])
        out = io.BytesIO()
        real = runfilter.run
        with mock.patch.dict(os.environ, {"SECURIKEY_WATCH_ENV": "PC_TOKEN", "PC_TOKEN": "Injected-By-Paperclip-55"}), \
                mock.patch("sys.stdout.isatty", return_value=False, create=True), \
                mock.patch("securikey.cli.runfilter.run", lambda c, e, k: real(c, e, k, out, io.BytesIO())):
            self.assertEqual(cli.cmd_run(args, store), 4)
        self.assertNotIn(b"Injected-By-Paperclip-55", out.getvalue())
        self.assertIn(b"[securikey:", out.getvalue())

    def test_an_unreadable_watch_list_warns_and_keeps_the_stored_secrets(self):
        store = MemoryStore({"deploy_key": SECRET})
        err = io.StringIO()
        with mock.patch.object(store, "load_watch", side_effect=VaultError("locked")), \
                mock.patch("sys.stderr", err), mock.patch.dict(os.environ, {"SECURIKEY_HEADLESS": ""}):
            self.assertEqual(cli._redaction_set(store, store.load()), {"deploy_key": SECRET})
        self.assertIn("watch list could not be read", err.getvalue())
        self.assertNotIn(SECRET, err.getvalue())

    def test_a_value_fetched_from_paperclip_is_redacted_even_if_the_watch_list_cannot_be_read(self):
        store = MemoryStore({"deploy_key": SECRET})
        fetched = {"paperclip:api": "Fetched-From-Paperclip-77"}
        with mock.patch.object(store, "load_watch", side_effect=VaultError("locked")), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch.dict(os.environ, {"SECURIKEY_HEADLESS": ""}):
            names = cli._redaction_set(store, store.load(), fetched)
        self.assertEqual(names, {"paperclip:api": "Fetched-From-Paperclip-77", "deploy_key": SECRET})

    def test_an_unreadable_watch_list_fails_closed_when_headless(self):
        store = MemoryStore({"deploy_key": SECRET})
        with mock.patch.object(store, "load_watch", side_effect=VaultError("locked")), \
                mock.patch.dict(os.environ, {"SECURIKEY_HEADLESS": "1"}):
            with self.assertRaises(VaultError):
                cli._redaction_set(store, store.load())

    def test_cmd_run_returns_the_childs_status_through_the_filter(self):
        store = MemoryStore({"deploy_key": SECRET})
        args = cli.parser().parse_args(["run", "--env", "T=deploy_key", "--", "x"])
        with mock.patch("sys.stdout.isatty", return_value=False, create=True), \
                mock.patch("securikey.cli.runfilter.run", return_value=7) as run:
            self.assertEqual(cli.cmd_run(args, store), 7)
        command, env, known = run.call_args[0]
        self.assertEqual((command, env["T"]), (["x"], SECRET))
        self.assertEqual([name for _, name in known], ["deploy_key"] * len(known))


if __name__ == "__main__":
    unittest.main()
