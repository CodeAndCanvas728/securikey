"""`skey copy`: a stored value goes to the clipboard, never to the terminal. No test touches the real clipboard."""
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from securikey import audit, cli, clipboard
from securikey.store import MemoryStore, VaultError

VALUE = "s3cr3t-Välue-42\n"  # non-ASCII and a trailing newline: both must survive the copy
SHOWN = VALUE.strip()


def run_cli(argv, store, terminal=True):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err), mock.patch.object(cli, "_at_terminal", return_value=terminal):
        code = cli.main(argv, store)
    return code, out.getvalue(), err.getvalue()


class ClipboardTest(unittest.TestCase):
    def copy(self, **run):
        with mock.patch.object(clipboard.subprocess, "run", **run) as called:
            return clipboard.copy(VALUE), called

    def test_the_value_goes_in_on_stdin_only_and_exactly(self):
        done = subprocess.CompletedProcess([], 0, stdout=b"7\n", stderr=b"")
        count, called = self.copy(return_value=done)
        self.assertEqual(count, 7)
        argv, options = called.call_args.args[0], called.call_args.kwargs
        self.assertEqual(argv[:4], ["/usr/bin/osascript", "-l", "JavaScript", "-e"])
        self.assertFalse([word for word in argv if SHOWN in word])
        self.assertEqual(options["input"], VALUE.encode())
        self.assertNotIn("env", options)

    def test_a_failure_is_reported_without_the_helper_output(self):
        for run in ({"return_value": subprocess.CompletedProcess([], 1, stdout=b"", stderr=VALUE.encode())},
                    {"return_value": subprocess.CompletedProcess([], 0, stdout=VALUE.encode(), stderr=b"")},
                    {"side_effect": OSError(VALUE)},
                    {"side_effect": subprocess.TimeoutExpired("osascript", 10, output=VALUE.encode())}):
            with self.subTest(run=list(run)), self.assertRaises(VaultError) as raised:
                self.copy(**run)
            self.assertNotIn(SHOWN, str(raised.exception))
            self.assertIn("may still hold the value", str(raised.exception))

    def test_the_clear_helper_outlives_the_terminal_and_holds_no_value(self):
        with mock.patch.object(clipboard.subprocess, "Popen") as called:
            clipboard.clear_later(7, 45)
        argv, options = called.call_args.args[0], called.call_args.kwargs
        self.assertEqual(argv[-2:], ["7", "45"])
        self.assertTrue(options["start_new_session"])
        self.assertEqual({options[s] for s in ("stdin", "stdout", "stderr")}, {subprocess.DEVNULL})


@unittest.skipUnless(sys.platform == "darwin", "needs the macOS pasteboard")
class PasteboardScriptTest(unittest.TestCase):
    """The two scripts as shipped, run against a private pasteboard instead of the clipboard."""

    GENERAL = "$.NSPasteboard.generalPasteboard"

    def setUp(self):
        self.board = "$.NSPasteboard.pasteboardWithName('securikey-test-%s')" % uuid.uuid4().hex
        self.addCleanup(self.osa, "ObjC.import('AppKit'); function run() { %s.releaseGlobally }" % self.board)

    def osa(self, script, *args, value=""):
        done = subprocess.run(clipboard.OSASCRIPT + [script, *args], input=value.encode(), capture_output=True,
                              timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.decode().removesuffix("\n")

    def private(self, script):
        self.assertEqual(script.count(self.GENERAL), 1)  # so the real clipboard is never reached
        return script.replace(self.GENERAL, self.board)

    def copy(self):
        return self.osa(self.private(clipboard.COPY_SCRIPT), value=VALUE)

    def clear(self, count):
        self.osa(self.private(clipboard.CLEAR_SCRIPT), count, "0")

    def contents(self):
        return json.loads(self.osa("""ObjC.import('AppKit')
            function run() {
              const text = %s.stringForType('public.utf8-plain-text')
              return JSON.stringify({text: text.isNil() ? null : text.js, types: ObjC.deepUnwrap(%s.types) || []})
            }""" % (self.board, self.board)))

    def test_the_copy_is_exact_and_marked_concealed(self):
        self.copy()
        held = self.contents()
        self.assertEqual(held["text"], VALUE)
        self.assertIn("org.nspasteboard.ConcealedType", held["types"])

    def test_it_stays_on_this_mac(self):
        self.assertIn("board.prepareForNewContentsWithOptions(1)", clipboard.COPY_SCRIPT)

    def test_the_clear_empties_an_unchanged_clipboard_only(self):
        first, second = self.copy(), self.copy()
        self.assertNotEqual(first, second)
        self.clear(first)
        self.assertEqual(self.contents()["text"], VALUE)
        self.clear(second)
        self.assertIsNone(self.contents()["text"])


class CopyCommandTest(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.store = MemoryStore({"api_key": VALUE})
        self.available, self.copy, self.clear_later = (
            self.patch(mock.patch.object(clipboard, name, **kw)) for name, kw in
            (("available", {"return_value": True}), ("copy", {"return_value": 7}), ("clear_later", {})))
        self.patch(mock.patch.dict(os.environ, {"XDG_CACHE_HOME": cache.name}))
        os.environ.pop("SECURIKEY_HEADLESS", None)

    def patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def log(self):
        path = audit.log_path(self.store.service)
        return path.read_text() if path.exists() else ""

    def test_it_copies_the_value_and_prints_only_the_name(self):
        code, out, err = run_cli(["copy", "api_key"], self.store)
        self.assertEqual((code, out, err), (0, "copied api_key; clears in 45 s\n", ""))
        self.copy.assert_called_once_with(VALUE)
        self.clear_later.assert_called_once_with(7, 45)
        entry = json.loads(self.log().splitlines()[-1])
        self.assertEqual((entry["cmd"], entry["names"]), ("copy", ["api_key"]))
        self.assertNotIn(SHOWN, json.dumps(entry, ensure_ascii=False))

    def test_the_clear_is_scheduled_before_the_audit_record(self):
        with mock.patch.object(cli.audit, "record", side_effect=KeyboardInterrupt):
            run_cli(["copy", "api_key"], self.store)
        self.clear_later.assert_called_once_with(7, 45)

    def test_a_signal_during_the_copy_still_schedules_the_clear(self):
        # Ctrl-C, a closed tab or a kill once the value is written: it must still be cleared, and said.
        def stop(*_):
            raise KeyboardInterrupt

        for number in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            for step in ("copy", "record"):
                with self.subTest(signal=number.name, step=step):
                    self.clear_later.reset_mock()
                    self.addCleanup(signal.signal, number, signal.signal(number, stop))

                    def interrupted(*_, number=number):
                        os.kill(os.getpid(), number)
                        return 7

                    self.copy.side_effect = interrupted if step == "copy" else None
                    record = mock.patch.object(cli.audit, "record", side_effect=interrupted if step == "record" else None)
                    with record as recorded:
                        code, out, err = run_cli(["copy", "api_key"], self.store)
                    self.assertEqual((code, out, err), (0, "copied api_key; clears in 45 s\n", ""))
                    self.clear_later.assert_called_once_with(7, 45)
                    recorded.assert_called_once()
                    self.assertIs(signal.getsignal(number), stop)  # put back afterwards

    def test_the_copy_helper_ignores_the_signals_too(self):
        # Ctrl-C reaches every process of the terminal: a helper killed after its write would report no counter.
        with clipboard.uninterrupted():
            seen = subprocess.run([sys.executable, "-c", "import signal; print(all(signal.getsignal(s) == signal.SIG_IGN "
                                   "for s in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)))"],
                                  capture_output=True, text=True, timeout=30)
        self.assertEqual(seen.stdout.strip(), "True")

    def test_it_refuses_without_a_terminal_and_in_a_headless_run(self):
        for terminal, env in ((False, {}), (True, {"SECURIKEY_HEADLESS": "1"})):
            with self.subTest(terminal=terminal), mock.patch.dict(os.environ, env):
                code, _, err = run_cli(["copy", "api_key"], self.store, terminal=terminal)
            self.assertEqual(code, 1)
            self.assertIn("your own terminal", err)
        self.copy.assert_not_called()

    def test_an_unknown_name_copies_nothing(self):
        code, _, err = run_cli(["copy", "other_key"], self.store)
        self.assertEqual(code, 1)
        self.assertIn("no secret named other_key", err)
        self.copy.assert_not_called()

    def test_another_system_is_refused_before_the_keychain_is_read(self):
        self.available.return_value = False
        with mock.patch.object(self.store, "load") as load:
            code, _, err = run_cli(["copy", "api_key"], self.store)
        self.assertEqual(code, 1)
        self.assertIn("macOS only", err)
        load.assert_not_called()

    def test_a_failed_copy_schedules_and_records_nothing(self):
        self.copy.side_effect = VaultError("the clipboard could not be written")
        code, out, err = run_cli(["copy", "api_key"], self.store)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("could not be written", err)
        self.clear_later.assert_not_called()
        self.assertEqual(self.log(), "")

    def test_a_clear_that_cannot_start_is_said(self):
        self.clear_later.side_effect = OSError("no more processes")
        code, out, err = run_cli(["copy", "api_key"], self.store)
        self.assertEqual((code, out), (0, "copied api_key\n"))
        self.assertIn("will not clear by itself", err)
        self.assertIn('"copy"', self.log())


if __name__ == "__main__":
    unittest.main()
