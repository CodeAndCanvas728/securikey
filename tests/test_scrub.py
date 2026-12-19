"""`skey scrub`: mask the secrets the harnesses wrote into their own history.

Every store is built in a temporary home; nothing here can reach the real ones (the CLI tests clear the
environment). Fake values are assembled so no file holds a string the CI secret scan would flag."""
import io
import json
import os
import sqlite3
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from securikey import redact, cli, scrub
from securikey.store import MemoryStore, VaultError

TOKEN = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cF1hJ3lN5"
STORED = "wK3n9Q" + "zT7vLp2XcR8bYh4DfA"
KEY = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEAxx\n-----END RSA PRIVATE " + "KEY-----"
OLD = time.time() - 3600  # a file last written an hour ago is not a live session's


class ScrubBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.env = {"HOME": str(self.home)}

    def put(self, rel, text, old=True, mode=None):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode() if isinstance(text, str) else text)
        if mode is not None:
            os.chmod(path, mode)
        if old:
            os.utime(path, (OLD, OLD))
        return path

    def run_scrub(self, harnesses=None, apply=True, secrets=None, **kwargs):
        return {r.label: r for r in scrub.scrub(secrets, environ=self.env, harnesses=harnesses, apply=apply, **kwargs)}

    def leftovers(self):
        return [p.name for p in self.home.rglob(".scrub-*")]

    def db(self, rows):
        path = self.home / ".local" / "share" / "opencode" / "opencode.db"
        path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(path)
        con.execute("pragma journal_mode = wal")
        for table in ("part", "message", "session_message", "session_part", "todo"):
            con.execute("create table %s (session_id text, data text)" % table)
        for table, data in rows:
            con.execute("insert into %s values ('s', ?)" % table, (data,))
        con.commit()
        con.close()
        return path


def line(**fields):
    return json.dumps(fields, separators=(",", ":"), ensure_ascii=False)


class FileRewriteTest(ScrubBase):
    TRANSCRIPT = ".claude/projects/p/s.jsonl"

    def test_a_dry_run_changes_nothing_and_counts(self):
        path = self.put(self.TRANSCRIPT, line(type="user", text="has " + TOKEN) + "\n")
        before = (path.read_bytes(), path.stat().st_mtime_ns)
        report = self.run_scrub(["claude"], apply=False)["Claude Code transcripts"]
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)
        self.assertEqual((report.items, report.changed, report.strings), (1, 1, 1))

    def test_apply_masks_every_copy_and_keeps_the_rest_byte_for_byte(self):
        keep = line(type="assistant", note="untouched", n=1.50)  # 1.50 would not survive a re-dump
        raw = "\n".join([
            keep,
            line(type="assistant", message={"content": [{"type": "tool_use", "input": {"command": "echo " + TOKEN}}]},
                 wireToolInputs={"toolu_1": {"command": "echo " + TOKEN}}),
            line(type="user", toolUseResult={"stdout": TOKEN}, message={"content": [{"content": "out " + TOKEN}]}),
            keep,
        ]) + "\n"
        path = self.put(self.TRANSCRIPT, raw)
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        text = path.read_text()
        self.assertNotIn(TOKEN, text)
        self.assertEqual(text.count("[redacted:github]"), 4)
        lines = text.split("\n")
        self.assertEqual((lines[0], lines[3]), (keep, keep))
        for each in lines[:-1]:
            json.loads(each)
        self.assertTrue(text.endswith("\n"))
        self.assertEqual((report.changed, report.strings), (1, 4))

    def test_a_stored_value_becomes_its_name(self):
        path = self.put(self.TRANSCRIPT, line(type="user", text="x " + STORED) + "\n")
        report = self.run_scrub(["claude"], secrets={"my_key": STORED})["Claude Code transcripts"]
        self.assertIn("[securikey:my_key]", path.read_text())
        self.assertNotIn(STORED, path.read_text())
        self.assertEqual(report.names, {"my_key"})

    def test_a_json_line_keeps_the_style_it_was_written_in(self):
        spaced = json.dumps({"a": "x " + TOKEN, "b": [1, 2]})  # ", " and ": " separators
        path = self.put(self.TRANSCRIPT, spaced + "\n")
        self.run_scrub(["claude"])
        self.assertEqual(path.read_text(), json.dumps({"a": "x [redacted:github]", "b": [1, 2]}) + "\n")

    def test_a_pretty_printed_json_file_keeps_its_indent_and_final_newline(self):
        for indent in (2, 4, "\t"):
            text = json.dumps({"a": {"b": TOKEN, "c": [1, 2]}}, indent=indent) + "\n"
            path = self.put(".vibe/logs/session/s1/meta.json", text)
            self.run_scrub(["vibe"])
            self.assertEqual(path.read_text(), json.dumps({"a": {"b": "[redacted:github]", "c": [1, 2]}},
                                                          indent=indent) + "\n", repr(indent))

    def test_no_trailing_newline_and_crlf_are_kept(self):
        a = self.put(".claude/projects/p/a.jsonl", line(t=TOKEN))
        b = self.put(".claude/projects/p/b.jsonl", line(t=TOKEN) + "\r\n" + line(t="ok") + "\r\n")
        self.run_scrub(["claude"])
        self.assertEqual(a.read_text(), line(t="[redacted:github]"))
        self.assertEqual(b.read_bytes(), (line(t="[redacted:github]") + "\r\n" + line(t="ok") + "\r\n").encode())

    def test_thinking_blocks_and_signatures_are_never_edited(self):
        think = line(type="assistant", message={"content": [
            {"type": "thinking", "thinking": "the key is " + TOKEN, "signature": "sig" + TOKEN},
            {"type": "text", "text": "plain " + TOKEN}]})
        path = self.put(self.TRANSCRIPT, think + "\n")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        got = json.loads(path.read_text())["message"]["content"]
        self.assertEqual(got[0], {"type": "thinking", "thinking": "the key is " + TOKEN, "signature": "sig" + TOKEN})
        self.assertEqual(got[1]["text"], "plain [redacted:github]")
        self.assertEqual(report.thinking, 1)

    def test_a_redacted_thinking_block_is_left_but_a_signature_key_elsewhere_is_masked(self):
        row = line(type="x", a={"type": "redacted_thinking", "data": TOKEN}, signature=TOKEN, ok="fine")
        path = self.put(self.TRANSCRIPT, row + "\n")
        self.run_scrub(["claude"])
        got = json.loads(path.read_text())
        self.assertEqual(got["a"], {"type": "redacted_thinking", "data": TOKEN})
        self.assertEqual(got["signature"], "[redacted:github]")

    def test_an_object_that_only_says_thinking_is_masked_but_a_signed_block_is_not(self):
        row = line(type="x", quoted={"type": "thinking", "thinking": "k " + TOKEN},
                   other={"type": "redacted_thinking", "note": TOKEN},
                   signed={"type": "thinking", "thinking": "k " + TOKEN, "signature": "s"},
                   odd={"type": ["thinking"], "v": TOKEN})  # an unhashable type must not raise
        path = self.put(self.TRANSCRIPT, row + "\n")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        got = json.loads(path.read_text())
        self.assertEqual(got["quoted"]["thinking"], "k [redacted:github]")
        self.assertEqual(got["other"]["note"], "[redacted:github]")
        self.assertEqual(got["odd"]["v"], "[redacted:github]")
        self.assertEqual(got["signed"], {"type": "thinking", "thinking": "k " + TOKEN, "signature": "s"})
        self.assertEqual(report.thinking, 1)

    def test_a_stored_secret_written_as_a_bare_number_is_masked(self):
        pin = 4827193056
        row = line(type="x", pin=pin, nested=[{"n": pin}], other=1234567, flag=True, ratio=0.5)
        path = self.put(self.TRANSCRIPT, row + "\n")
        report = self.run_scrub(["claude"], secrets={"bank_pin": str(pin)})["Claude Code transcripts"]
        got = json.loads(path.read_text())
        self.assertEqual(got["pin"], "[securikey:bank_pin]")
        self.assertEqual(got["nested"], [{"n": "[securikey:bank_pin]"}])
        self.assertEqual((got["other"], got["flag"], got["ratio"]), (1234567, True, 0.5))
        self.assertEqual((report.strings, report.names), (2, {"bank_pin"}))

    def test_a_number_is_masked_only_when_the_whole_number_is_a_stored_value(self):
        row = line(type="x", ts=1748271930123, frac=48271930.5, pin=48271930)  # the first two merely contain it
        path = self.put(self.TRANSCRIPT, row + "\n")
        report = self.run_scrub(["claude"], secrets={"acct": "48271930"})["Claude Code transcripts"]
        got = json.loads(path.read_text())
        self.assertEqual((got["ts"], got["frac"], got["pin"]), (1748271930123, 48271930.5, "[securikey:acct]"))
        self.assertEqual(report.strings, 1)

    def test_a_number_written_non_canonically_is_found_but_its_line_is_left_alone_and_counted(self):
        # 1234567890.50 reads back as 1234567890.5, so no JSON style reproduces the line and a rewrite would
        # change text that is not secret: it is detected by the token as written, and reported, not rewritten
        text = '{"a":1234567890.50,"d":3}\n'
        path = self.put(self.TRANSCRIPT, text)
        report = self.run_scrub(["claude"], secrets={"dec": "1234567890.50"})["Claude Code transcripts"]
        self.assertEqual(path.read_text(), text)
        self.assertEqual((report.skipped_lines, report.strings, report.changed), (1, 0, 0))
        self.assertEqual(scrub.line(report, apply=True)[0], "warn")

    def test_a_number_as_written_matches_a_stored_value(self):
        raw = scrub._raw_float("12345678e5")
        self.assertEqual(scrub._number_name(raw, redact.known_forms({"exp": "12345678e5"})), "exp")
        self.assertIsNone(scrub._number_name(1234567800000.0, redact.known_forms({"exp": "12345678e5"})))

    def test_a_number_is_compared_with_stored_values_only(self):
        row = line(type="x", n=4827193056)  # no stored value: not touched, whatever its shape
        path = self.put(self.TRANSCRIPT, row + "\n")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_text(), row + "\n")
        self.assertEqual(report.changed, 0)

    def test_a_line_no_style_reproduces_is_masked_as_raw_text_when_it_stays_strict_json(self):
        odd = '{"t":"%s","n":1e400}' % TOKEN  # 1e400 reads as infinity: no style writes it back
        path = self.put(self.TRANSCRIPT, "\n".join([line(t=TOKEN), odd, line(t="ok")]) + "\n")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_text().split("\n"),
                         [line(t="[redacted:github]"), '{"t":"[redacted:github]","n":1e400}', line(t="ok"), ""])
        self.assertEqual((report.strings, report.skipped_lines, report.skipped_other), (2, 0, 0))

    def test_a_nan_line_is_left_alone_and_counted_without_stopping_the_file(self):
        nan = '{"t":"%s","n":NaN}' % TOKEN  # not strict JSON, and raw masking cannot make it so
        path = self.put(self.TRANSCRIPT, "\n".join([line(t=TOKEN), nan, line(t=TOKEN)]) + "\n")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        lines = path.read_text().split("\n")
        self.assertEqual((lines[0], lines[1], lines[2]), (line(t="[redacted:github]"), nan, line(t="[redacted:github]")))
        self.assertEqual((report.strings, report.skipped_lines, report.skipped_other, report.changed), (2, 1, 0, 1))
        text = scrub.line(report, apply=True)[1]
        self.assertIn("1 line(s) in a JSON style scrub cannot reproduce exactly left alone", text)

    def test_a_file_whose_only_hit_is_a_nan_line_is_counted_not_rewritten(self):
        nan = '{"t":"%s","n":NaN}\n' % TOKEN
        path = self.put(self.TRANSCRIPT, nan)
        ino = path.stat().st_ino
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_text(), nan)
        self.assertEqual((path.stat().st_ino, report.changed, report.skipped_lines), (ino, 0, 1))
        self.assertEqual(scrub.line(report, apply=True)[0], "warn")

    def test_a_json_looking_line_in_a_text_file_does_not_stop_the_rest_of_it(self):
        odd = '{"t":"%s","n":1e400}' % TOKEN
        path = self.put(".vibe/logs/session/s1/out.log", "first " + TOKEN + "\n" + odd + "\n")
        report = self.run_scrub(["vibe"])["Vibe session journal"]
        self.assertNotIn(TOKEN, path.read_text())
        self.assertEqual((report.changed, report.skipped_other), (1, 0))

    def test_a_text_file_masks_a_stored_value_json_wrote_escaped_on_an_unreproducible_line(self):
        value = "p\u00e4ss/w\u00f6rd-123456"
        escaped = json.dumps(value)[1:-1]  # the \\u form: the plain character is the plain-text pass's job
        for tail in (',"n":1e400}', ', "n":1}'):  # 1e400 reads as infinity; mixed spacing: no style writes either back
            odd = '{"k":"%s","t":"%s"%s\n' % (escaped, TOKEN, tail)
            path = self.put(".vibe/logs/session/s1/out.log", "first\n" + odd)
            report = self.run_scrub(["vibe"], secrets={"pw": value})["Vibe session journal"]
            self.assertEqual(path.read_text(), "first\n" + odd.replace(escaped, "[securikey:pw]").replace(TOKEN, "[redacted:github]"))
            self.assertEqual((report.skipped_lines, report.changed, report.names), (0, 1, {"pw"}))

    def test_a_text_line_whose_escape_masking_would_break_its_json_is_left_and_counted_once(self):
        value = "\u00e4bcdefgh1"
        odd = 'first\n{"a":"%s","b":"\\\\u00e4bcdefgh1", "n":1}\n' % value  # a literal escape spelling in a second string
        path = self.put(".vibe/logs/session/s1/out.log", odd)
        report = self.run_scrub(["vibe"], secrets={"pw": value})["Vibe session journal"]
        got = path.read_text()
        json.loads(got.split("\n")[1])  # the line still parses: no "\\[securikey:pw]" from replacing inside an escape
        self.assertNotIn("\\[securikey", got)
        self.assertEqual(report.skipped_lines, 1)  # the escaped spelling is still there: counted once

    def test_a_text_file_counts_an_escaped_value_it_cannot_mask(self):
        value = "p" + chr(0xC4) + "ss-secret-123"
        odd = 'first\n{"k":"p\\u00C4ss-secret-123","n": 1,"m":2}\n'  # upper-case hex: not an escape we write
        path = self.put(".vibe/logs/session/s1/out.log", odd)
        report = self.run_scrub(["vibe"], secrets={"pw": value})["Vibe session journal"]
        self.assertEqual(path.read_text(), odd)
        self.assertEqual((report.skipped_lines, report.changed), (1, 0))
        self.assertEqual(scrub.line(report, apply=True)[0], "warn")

    def test_a_text_file_never_edits_a_signed_block_to_mask_an_escaped_value(self):
        value = "p\u00e4ss/w\u00f6rd-123456"
        signed = '{"type":"thinking","thinking":"k %s","signature":"sig"}' % json.dumps(value)[1:-1]
        odd = '{"m":[%s,{"type":"text","text":"plain %s"}], "n":1}' % (signed, TOKEN)  # a hit outside it too
        path = self.put(".vibe/logs/session/s1/out.log", "first " + TOKEN + "\n" + odd + "\n")
        report = self.run_scrub(["vibe"], secrets={"pw": value})["Vibe session journal"]
        got = path.read_text()
        self.assertIn(signed, got)  # the signed block is byte for byte as it was
        self.assertNotIn(TOKEN, got)  # the rest of the file, and the rest of that line, is still masked
        self.assertEqual((report.changed, report.skipped_other, report.thinking, report.skipped_lines), (1, 0, 1, 1))
        self.assertIn("signed thinking blocks left alone", scrub.line(report, apply=True)[1])

    def test_a_line_that_is_both_broken_and_signed_is_counted_as_a_line_not_a_refused_file(self):
        value = "\u00e4bcdefgh1"
        signed = '{"type":"thinking","thinking":"k %s","signature":"sig"}' % json.dumps(value)[1:-1]
        odd = '{"m":[%s],"b":"\\\\u00e4bcdefgh1","t":"%s", "n":1}' % (signed, TOKEN)  # a literal escape spelling too
        path = self.put(".vibe/logs/session/s1/out.log", "first " + TOKEN + "\n" + odd + "\n")
        report = self.run_scrub(["vibe"], secrets={"pw": value})["Vibe session journal"]
        self.assertNotIn(TOKEN, path.read_text())
        self.assertEqual((report.changed, report.skipped_other, report.skipped_lines), (1, 0, 1))

    def test_an_escaped_stored_value_on_a_line_that_cannot_be_rewritten_is_counted(self):
        value = "p\u00e4ss/w\u00f6rd-123456"  # JSON writes the umlauts as \\u escapes in this line
        bad = '{"k":"%s","n":NaN}\n' % json.dumps(value)[1:-1]
        path = self.put(self.TRANSCRIPT, bad)
        report = self.run_scrub(["claude"], secrets={"pw": value})["Claude Code transcripts"]
        self.assertEqual(path.read_text(), bad)
        self.assertEqual((report.skipped_lines, report.changed), (1, 0))

    def test_the_raw_pass_masks_a_stored_value_that_json_wrote_escaped(self):
        value = "p\u00e4ss/w\u00f6rd-123456"
        for escaped in (json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]):
            odd = '{"k":"%s","t":"%s","n":1e400}\n' % (escaped, TOKEN)  # unreproducible: raw pass
            path = self.put(self.TRANSCRIPT, odd)
            report = self.run_scrub(["claude"], secrets={"pw": value})["Claude Code transcripts"]
            got = path.read_text()
            self.assertEqual(got, '{"k":"[securikey:pw]","t":"[redacted:github]","n":1e400}\n')
            self.assertEqual((report.skipped_lines, report.changed, report.names), (0, 1, {"pw"}))

    def test_a_raw_masked_line_that_still_holds_a_stored_value_is_left_and_counted(self):
        value = "p" + chr(0xC4) + "ss-secret-123"
        odd = '{"k":"p\\u00C4ss-secret-123","t":"%s","n":1e400}\n' % TOKEN  # upper-case hex: not an escape we write
        path = self.put(self.TRANSCRIPT, odd)
        report = self.run_scrub(["claude"], secrets={"pw": value})["Claude Code transcripts"]
        self.assertEqual(path.read_text(), odd)  # not half-masked and reported as done
        self.assertEqual((report.skipped_lines, report.strings, report.changed), (1, 0, 0))

    def test_the_raw_pass_never_edits_a_signed_block_on_a_line_no_style_reproduces(self):
        signed = '{"type":"thinking","thinking":"k %s","signature":"sig"}' % TOKEN
        odd = '{"m":[%s,{"type":"text","text":"plain %s"}],"n":1e400}\n' % (signed, TOKEN)  # unreproducible
        path = self.put(self.TRANSCRIPT, odd)
        ino = path.stat().st_ino
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_text(), odd)  # byte-identical: a raw edit would fail the resume
        self.assertEqual((path.stat().st_ino, report.changed, report.strings, report.skipped_lines), (ino, 0, 0, 1))
        self.assertEqual(report.thinking, 1)  # counted once, not again for the failed JSON attempt
        self.assertIn("1 hit(s) inside signed thinking blocks left alone", scrub.line(report, apply=True)[1])

    def test_a_line_no_style_reproduces_is_still_masked_when_its_signed_block_is_clean(self):
        signed = '{"type":"thinking","thinking":"all clear","signature":"sig"}'
        odd = '{"m":[%s,{"type":"text","text":"plain %s"}],"n":1e400}\n' % (signed, TOKEN)
        path = self.put(self.TRANSCRIPT, odd)
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_text(), odd.replace(TOKEN, "[redacted:github]"))
        self.assertEqual((report.thinking, report.skipped_lines, report.changed), (0, 0, 1))

    def test_the_text_file_pass_never_edits_a_signed_block(self):
        signed = '{"type":"thinking","thinking":"k %s","signature":"sig"}' % TOKEN
        odd = '{"m":[%s],"n":1e400}\n' % signed
        text = "first " + TOKEN + "\n" + odd
        path = self.put(".vibe/logs/session/s1/out.log", text)
        report = self.run_scrub(["vibe"])["Vibe session journal"]
        self.assertEqual(path.read_text(), text)  # the whole file is left: counted, not half-edited
        self.assertEqual((report.changed, report.skipped_other), (0, 1))

    def test_an_empty_or_null_signature_is_not_a_signed_block(self):
        row = line(type="x", a={"type": "thinking", "thinking": "k " + TOKEN, "signature": ""},
                   b={"type": "thinking", "thinking": "k " + TOKEN, "signature": None},
                   c={"type": "redacted_thinking", "data": ""})
        path = self.put(self.TRANSCRIPT, row + "\n")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        got = json.loads(path.read_text())
        self.assertEqual((got["a"]["thinking"], got["b"]["thinking"]), ("k [redacted:github]",) * 2)
        self.assertEqual(report.thinking, 0)

    def test_a_number_secret_inside_a_signed_block_is_counted_and_left(self):
        row = line(type="x", a={"type": "thinking", "thinking": "pin", "signature": "s", "n": 4827193056})
        path = self.put(self.TRANSCRIPT, row + "\n")
        report = self.run_scrub(["claude"], secrets={"bank_pin": "4827193056"})["Claude Code transcripts"]
        self.assertEqual(json.loads(path.read_text())["a"]["n"], 4827193056)
        self.assertEqual(report.thinking, 1)

    def test_a_recently_written_file_is_left_alone(self):
        path = self.put(self.TRANSCRIPT, line(t=TOKEN) + "\n", old=False)
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertIn(TOKEN, path.read_text())
        self.assertEqual((report.skipped_active, report.changed), (1, 0))

    def test_a_file_that_changes_while_it_is_rewritten_is_left_alone(self):
        path = self.put(self.TRANSCRIPT, line(t=TOKEN) + "\n")
        real = os.fsync

        def late_write(fd):
            with open(path, "ab") as handle:
                handle.write(b'{"late":1}\n')
            real(fd)

        with mock.patch.object(scrub.os, "fsync", late_write):
            report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertIn(b'{"late":1}', path.read_bytes())
        self.assertIn(TOKEN, path.read_text())
        self.assertEqual((report.skipped_active, report.changed), (1, 0))
        self.assertEqual(self.leftovers(), [])

    def test_a_rewrite_that_fails_its_check_leaves_the_original(self):
        path = self.put(self.TRANSCRIPT, line(t=TOKEN) + "\n")
        before = path.read_bytes()
        with mock.patch.object(scrub, "_check_jsonl", side_effect=ValueError("bad")):
            report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual((report.skipped_other, report.changed, report.strings), (1, 0, 0))
        self.assertEqual(self.leftovers(), [])

    def test_the_check_catches_a_lost_line(self):
        with self.assertRaises(ValueError):  # valid JSON, wrong line count: only the count check can catch it
            scrub._check_jsonl(b'{"a":1}\n', {0: ("x", True)}, 2)
        with self.assertRaises(ValueError):  # right count, a rewritten line that is not JSON
            scrub._check_jsonl(b"{bad\n", {0: ("x", True)}, 1)
        scrub._check_jsonl(b'{"a":1}\nnot json\n', {0: ("x", True), 1: ("y", False)}, 2)

    def test_a_failed_write_leaves_no_temp_file_and_the_original(self):
        path = self.put(self.TRANSCRIPT, line(t=TOKEN) + "\n")
        before = path.read_bytes()
        with mock.patch.object(scrub.os, "replace", side_effect=PermissionError(13, "no")):
            report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(report.skipped_other, 1)
        self.assertEqual(self.leftovers(), [])

    def test_mode_and_times_are_kept(self):
        path = self.put(self.TRANSCRIPT, line(t=TOKEN) + "\n", mode=0o644)  # not what a temp file starts as
        before = path.stat()
        self.run_scrub(["claude"])
        after = path.stat()
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o644)
        self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)

    def test_links_are_not_followed_and_a_hard_link_is_not_broken(self):
        outside = self.put("outside/secret.jsonl", line(t=TOKEN) + "\n")
        store = self.home / ".claude" / "projects"
        store.mkdir(parents=True)
        os.symlink(outside, store / "link.jsonl")
        os.symlink(outside.parent, store / "linkdir")
        twin = self.put(".claude/projects/own.jsonl", line(t=TOKEN) + "\n")
        os.link(twin, store / "twin.jsonl")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertIn(TOKEN, outside.read_text())
        self.assertIn(TOKEN, twin.read_text())
        self.assertEqual((report.changed, report.skipped_other), (0, 2))

    def test_a_hard_linked_file_with_nothing_to_mask_is_just_looked_at(self):
        clean = self.put(".claude/projects/a.jsonl", line(t="fine") + "\n")
        os.link(clean, self.home / ".claude" / "projects" / "b.jsonl")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual((report.items, report.changed, report.skipped_other), (2, 0, 0))

    def test_a_store_that_is_a_link_is_not_touched(self):
        target = self.put("elsewhere/a.jsonl", line(t=TOKEN) + "\n")
        (self.home / ".claude").mkdir()
        os.symlink(target.parent, self.home / ".claude" / "projects")
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertTrue(report.link)
        self.assertIn(TOKEN, target.read_text())

    def test_a_json_file_a_text_file_and_a_non_json_line_are_masked(self):
        j = self.put(".vibe/logs/session/s1/meta.json", json.dumps({"a": {"b": TOKEN}}, indent=2))
        t = self.put(".vibe/logs/session/s1/out.log", "key follows\n" + KEY + "\nend\n")
        mixed = self.put(".vibe/logs/session/s1/m.jsonl", "plain " + TOKEN + "\n" + line(t=TOKEN) + "\n")
        report = self.run_scrub(["vibe"])["Vibe session journal"]
        self.assertEqual(json.loads(j.read_text()), {"a": {"b": "[redacted:github]"}})
        self.assertIn("\n  ", j.read_text())  # the indent it had is kept
        self.assertNotIn("MIIEowIBAAKCAQEAxx", t.read_text())
        self.assertIn("[redacted:private_key]", t.read_text())
        self.assertNotIn(TOKEN, mixed.read_text())
        self.assertEqual(report.changed, 3)

    def test_a_key_that_holds_a_secret_is_masked_and_does_not_collide(self):
        path = self.put(self.TRANSCRIPT, line(**{TOKEN: 1, "[redacted:github]": 2}) + "\n")
        self.run_scrub(["claude"])
        data = json.loads(path.read_text())
        self.assertEqual(sorted(data.values()), [1, 2])
        self.assertNotIn(TOKEN, path.read_text())

    def test_a_clean_store_changes_nothing(self):
        path = self.put(self.TRANSCRIPT, line(t="nothing") + "\n")
        before = (path.read_bytes(), path.stat().st_mtime_ns)
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)
        self.assertEqual((report.items, report.changed), (1, 0))

    def test_only_the_chosen_harness_is_touched(self):
        claude = self.put(self.TRANSCRIPT, line(t=TOKEN) + "\n")
        vibe = self.put(".vibe/logs/session/s/m.jsonl", line(t=TOKEN) + "\n")
        self.run_scrub(["vibe"])
        self.assertIn(TOKEN, claude.read_text())
        self.assertNotIn(TOKEN, vibe.read_text())


class DatabaseTest(ScrubBase):
    def rows(self, table):
        con = sqlite3.connect(self.home / ".local" / "share" / "opencode" / "opencode.db")
        try:
            return [d for (d,) in con.execute("select data from %s order by rowid" % table)]
        finally:
            con.close()

    def test_apply_masks_the_history_tables_only(self):
        keep = json.dumps({"k": "keep", "n": 1.50})
        self.db([("part", json.dumps({"o": TOKEN})), ("part", keep), ("session_message", json.dumps({"x": [KEY]})),
                 ("todo", TOKEN)])
        report = self.run_scrub(["opencode"], running=lambda: False)["OpenCode history database"]
        self.assertEqual(self.rows("part"), [json.dumps({"o": "[redacted:github]"}), keep])
        self.assertNotIn("MIIEowIBAAKCAQEAxx", self.rows("session_message")[0])
        self.assertEqual(self.rows("todo"), [TOKEN])
        self.assertEqual((report.items, report.changed), (3, 2))

    def test_a_dry_run_changes_nothing(self):
        path = self.db([("part", json.dumps({"o": TOKEN}))])
        before = path.read_bytes()
        report = self.run_scrub(["opencode"], apply=False)["OpenCode history database"]
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(report.changed, 1)

    def test_a_dry_run_does_not_need_opencode_to_be_stopped(self):
        self.db([("part", json.dumps({"o": TOKEN}))])
        report = self.run_scrub(["opencode"], apply=False, running=lambda: True)["OpenCode history database"]
        self.assertEqual((report.refused, report.changed), ("", 1))

    def test_apply_is_refused_while_opencode_runs(self):
        path = self.db([("part", json.dumps({"o": TOKEN}))])
        before = path.read_bytes()
        report = self.run_scrub(["opencode"], running=lambda: True)["OpenCode history database"]
        self.assertIn("OpenCode is running", report.refused)
        self.assertEqual(path.read_bytes(), before)

    def test_the_old_value_is_gone_from_the_file_and_its_log(self):
        path = self.db([("part", json.dumps({"o": TOKEN}))])
        self.run_scrub(["opencode"], running=lambda: False)
        for name in ("opencode.db", "opencode.db-wal"):
            candidate = path.parent / name
            if candidate.exists():
                self.assertNotIn(TOKEN.encode(), candidate.read_bytes(), name)

    def test_a_row_that_changes_between_read_and_write_rolls_the_whole_run_back(self):
        path = self.db([("part", json.dumps({"o": TOKEN})), ("part", json.dumps({"o": TOKEN}))])
        real_mask = scrub._mask_json_text
        state = {"n": 0}

        def mask_then_tamper(text, known, report):
            out = real_mask(text, known, report)
            state["n"] += 1
            if state["n"] == 2:  # after both rows were read, before any update
                other = sqlite3.connect(path)
                other.execute("update part set data = 'tampered' where rowid = 2")
                other.commit()
                other.close()
            return out

        with mock.patch.object(scrub, "_mask_json_text", mask_then_tamper):
            report = self.run_scrub(["opencode"], running=lambda: False)["OpenCode history database"]
        self.assertEqual(report.error, "IntegrityError")
        self.assertEqual(self.rows("part"), [json.dumps({"o": TOKEN}), "tampered"])  # the first update rolled back

    def traced(self, **kwargs):
        statements = []
        real = sqlite3.connect

        def connect(*args, **kw):
            con = real(*args, **kw)
            con.set_trace_callback(statements.append)
            return con

        with mock.patch.object(scrub.sqlite3, "connect", connect):
            self.run_scrub(["opencode"], running=lambda: False, **kwargs)
        return [s.lower() for s in statements]

    def test_old_values_are_overwritten_and_the_log_truncated_in_order(self):
        self.db([("part", json.dumps({"o": TOKEN}))])
        seen = self.traced()
        for needed in ("pragma secure_delete = on", "begin immediate", "commit", "pragma wal_checkpoint(truncate)"):
            self.assertIn(needed, seen)
        self.assertLess(seen.index("pragma secure_delete = on"), seen.index("begin immediate"))
        self.assertLess(seen.index("commit"), seen.index("pragma wal_checkpoint(truncate)"))
        self.assertNotIn("vacuum", seen)

    def test_vacuum_runs_only_when_asked_and_after_the_commit(self):
        self.db([("part", json.dumps({"o": TOKEN}))])
        seen = self.traced(vacuum=True)
        self.assertLess(seen.index("commit"), seen.index("vacuum"))

    def test_a_file_that_is_not_a_database_is_an_error_not_a_crash(self):
        path = self.home / ".local" / "share" / "opencode" / "opencode.db"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"junk" * 100)
        report = self.run_scrub(["opencode"], running=lambda: False)["OpenCode history database"]
        self.assertEqual(report.error, "DatabaseError")


class RunningTest(unittest.TestCase):
    def ps(self, text, code=0):
        return lambda *a, **k: mock.Mock(stdout=text, returncode=code)

    def test_a_process_named_opencode_means_running(self):
        self.assertTrue(scrub.opencode_running(self.ps("  1 /sbin/launchd\n 99 /opt/homebrew/bin/opencode\n")))

    def test_other_processes_do_not(self):
        self.assertFalse(scrub.opencode_running(self.ps("  1 /sbin/launchd\n 99 /usr/bin/python3\n 7 /x/opencode-pty\n")))

    def test_our_own_process_is_ignored(self):
        self.assertFalse(scrub.opencode_running(self.ps(" %d /usr/local/bin/opencode\n" % os.getpid())))

    def test_a_live_log_file_means_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "opencode.db"
            (Path(tmp) / "opencode.db-wal").write_bytes(b"x" * 10)
            self.assertTrue(scrub.opencode_running(self.ps(""), db=db))
            (Path(tmp) / "opencode.db-wal").write_bytes(b"")
            self.assertFalse(scrub.opencode_running(self.ps(""), db=db))

    def test_when_it_cannot_tell_it_says_running(self):
        def boom(*a, **k):
            raise OSError("no ps")

        self.assertTrue(scrub.opencode_running(boom))


class CliTest(ScrubBase):
    def run_cli(self, argv, tty=True, store=None):
        out, err = io.StringIO(), io.StringIO()
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(cli, "_at_terminal", lambda: tty), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv, store or MemoryStore({"my_key": STORED}), MemoryStore(service="legacy"))
        return code, out.getvalue(), err.getvalue()

    def test_a_dry_run_prints_counts_and_changes_nothing(self):
        path = self.put(FileRewriteTest.TRANSCRIPT, line(a=TOKEN, b=STORED) + "\n")
        before = path.read_bytes()
        code, out, _ = self.run_cli(["scrub", "claude"], tty=False)
        self.assertEqual(code, 0)
        self.assertEqual(path.read_bytes(), before)
        self.assertIn("would mask 2 strings in 1 of 1 file", out)
        self.assertIn("run it again with --apply", out)
        for value in (TOKEN, STORED, str(self.home)):
            self.assertNotIn(value, out)

    def test_apply_needs_a_terminal(self):
        path = self.put(FileRewriteTest.TRANSCRIPT, line(t=TOKEN) + "\n")
        before = path.read_bytes()
        code, out, err = self.run_cli(["scrub", "--apply"], tty=False)
        self.assertEqual(code, 1)
        self.assertIn("only from your own terminal", out + err)
        self.assertEqual(path.read_bytes(), before)

    def test_apply_is_refused_in_an_unattended_run(self):
        self.put(FileRewriteTest.TRANSCRIPT, line(t=TOKEN) + "\n")
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", ""), "SECURIKEY_HEADLESS": "1"}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(cli, "_at_terminal", lambda: True), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["scrub", "--apply"], MemoryStore(), MemoryStore(service="legacy"))
        self.assertEqual(code, 1)

    def test_apply_at_a_terminal_masks_and_records_the_names(self):
        path = self.put(FileRewriteTest.TRANSCRIPT, line(t=TOKEN + " " + STORED) + "\n")
        with mock.patch.object(cli.audit, "record") as record:
            code, out, _ = self.run_cli(["scrub", "claude", "--apply"])
        self.assertEqual(code, 0)
        self.assertNotIn(TOKEN, path.read_text())
        self.assertNotIn(STORED, path.read_text())
        self.assertIn("masked", out)
        self.assertEqual(record.call_args.args[1:3], ("scrub", ["my_key"]))

    def test_vacuum_goes_with_apply(self):
        code, out, err = self.run_cli(["scrub", "--vacuum"])
        self.assertEqual(code, 1)
        self.assertIn("--vacuum goes with --apply", out + err)

    def test_apply_refuses_when_the_keychain_cannot_be_read(self):
        class Locked(MemoryStore):
            def load(self):
                raise VaultError("keychain is locked")

        path = self.put(FileRewriteTest.TRANSCRIPT, line(t=TOKEN) + "\n")
        code, out, err = self.run_cli(["scrub", "--apply"], store=Locked())
        self.assertEqual(code, 1)
        self.assertIn(TOKEN, path.read_text())
        self.assertIn("not scrubbing without the stored values", out + err)

    def test_a_dry_run_falls_back_to_patterns_when_the_keychain_is_locked(self):
        class Locked(MemoryStore):
            def load(self):
                raise VaultError("keychain is locked")

        self.put(FileRewriteTest.TRANSCRIPT, line(t=TOKEN) + "\n")
        code, out, _ = self.run_cli(["scrub", "claude"], store=Locked(), tty=False)
        self.assertEqual(code, 0)
        self.assertIn("token patterns only", out)
        self.assertIn("would mask", out)

    def test_apply_exits_nonzero_when_opencode_is_running(self):
        self.db([("part", json.dumps({"o": TOKEN}))])
        with mock.patch.object(scrub, "opencode_running", return_value=True):
            code, out, _ = self.run_cli(["scrub", "opencode", "--apply"])
        self.assertEqual(code, 1)
        self.assertIn("OpenCode is running", out)

    def test_an_unknown_harness_is_refused_without_echoing_it(self):
        code, out, err = self.run_cli(["scrub", "emacs-" + TOKEN])
        self.assertEqual(code, 1)
        self.assertIn("unknown harness (choose from claude, opencode, vibe, pi)", out + err)
        self.assertNotIn(TOKEN, out + err)

    def test_the_harness_argument_has_no_choices_so_python_3_11_accepts_no_argument(self):
        # Python 3.11's argparse tests the empty default of a nargs="*" positional against `choices` and
        # fails with "invalid choice: []"; newer versions do not, so only this structure check catches it there.
        subparsers = next(a for a in cli.parser()._actions if getattr(a, "choices", None) and "scrub" in a.choices)
        action = next(a for a in subparsers.choices["scrub"]._actions if a.dest == "harness")
        self.assertIsNone(action.choices)
        self.assertEqual(action.nargs, "*")


class LineTest(unittest.TestCase):
    def test_lines_never_hold_a_value_or_path(self):
        report = scrub.Report("Claude Code transcripts", "files")
        report.present, report.items, report.changed, report.strings = True, 5, 2, 7
        report.skipped_active, report.thinking = 1, 1
        status, text = scrub.line(report, apply=False)
        self.assertEqual(status, "warn")
        self.assertIn("would mask 7 strings in 2 of 5 files", text)
        self.assertIn("1 file changed in the last 10 minutes", text)
        self.assertIn("1 hit(s) inside signed thinking blocks left alone", text)
        status, text = scrub.line(report, apply=True)
        self.assertIn("masked 7 strings", text)

    def test_a_clean_store_is_ok(self):
        report = scrub.Report("Pi sessions", "files")
        report.present, report.items = True, 3
        self.assertEqual(scrub.line(report, apply=True), ("ok", "Pi sessions: nothing to mask in 3 files"))


PEM_OPEN = "-----BEGIN RSA PRIVATE " + "KEY-----"


class RobustnessTest(ScrubBase):
    """What the review found could lose data or write something a reader rejects."""
    TRANSCRIPT = FileRewriteTest.TRANSCRIPT

    def test_a_key_header_with_no_end_line_does_not_swallow_the_rest_of_a_log(self):
        rest = ["ordinary line %d" % n for n in range(20)]
        path = self.put(".local/share/opencode/log/a.log", "\n".join(["start", PEM_OPEN] + rest) + "\n")
        self.run_scrub(["opencode"], running=lambda: False)
        out = path.read_text().split("\n")
        self.assertEqual(out[0], "start")
        self.assertEqual(out[2:22], rest)  # every line after the header survived
        self.assertEqual(len(out), 23)

    def test_a_key_header_with_no_end_line_does_not_swallow_the_rest_of_a_json_string(self):
        text = "before\n" + PEM_OPEN + "\nMIIEowIBAAKCAQEAxx\n" + "\n".join("tail %d" % n for n in range(10))
        path = self.put(self.TRANSCRIPT, line(t=text) + "\n")
        self.run_scrub(["claude"])
        got = json.loads(path.read_text())["t"].split("\n")
        self.assertEqual(got[-10:], ["tail %d" % n for n in range(10)])
        self.assertEqual(got[0], "before")
        self.assertIn("[redacted:private_key]", got[1])  # the header line itself is masked

    def test_a_key_with_its_end_line_is_masked_as_one_block_in_a_text_file(self):
        path = self.put(".pi/agent/sessions/k.log", "a\n" + KEY + "\nb\n")
        self.run_scrub(["pi"])
        self.assertEqual(path.read_text(), "a\n[redacted:private_key]\nb\n")

    def test_many_headers_with_no_end_are_masked_in_linear_time(self):
        started = time.time()
        text, count = scrub._mask_pem_blocks((PEM_OPEN + "\nabc\n") * 20000)
        self.assertEqual(count, 0)
        self.assertLess(time.time() - started, 2)

    def test_a_json_file_without_a_json_name_is_masked_as_json(self):
        escaped = line(k="-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEAxx\n-----END RSA PRIVATE " + "KEY-----", t=TOKEN)
        a = self.put(".vibe/logs/session/s/state", escaped + "\n" + "plain text line\n")
        b = self.put(".vibe/logs/session/s/doc", json.dumps({"t": [TOKEN]}, indent=2))
        self.run_scrub(["vibe"])
        self.assertNotIn("MIIEowIBAAKCAQEAxx", a.read_text())
        self.assertNotIn(TOKEN, a.read_text())
        self.assertIn("plain text line", a.read_text())
        self.assertEqual(json.loads(b.read_text()), {"t": ["[redacted:github]"]})
        self.assertIn("\n  ", b.read_text())

    def test_a_stored_value_that_json_writes_escaped_is_found_in_a_file_with_no_json_name(self):
        value = 'pa"ss' + "Zx81Lm20Qa-" + "\u00e9" + "x"  # a quote and a non-ASCII letter: JSON writes both escaped
        self.assertNotIn(value, json.dumps({"k": value}))
        lines = self.put(".vibe/logs/session/s/state", json.dumps({"k": value}) + "\nplain line\n")
        doc = self.put(".vibe/logs/session/s/doc", json.dumps({"v": [value]}, indent=2))
        self.run_scrub(["vibe"], secrets={"jq": value})
        self.assertEqual(json.loads(lines.read_text().split("\n")[0]), {"k": "[securikey:jq]"})
        self.assertIn("plain line", lines.read_text())
        self.assertEqual(json.loads(doc.read_text()), {"v": ["[securikey:jq]"]})

    def test_a_json_line_no_style_reproduces_is_masked_as_raw_text(self):
        mixed = '{"t":"' + TOKEN + '","s":"\\udc80","u":"caf\u00e9"}'  # a lone surrogate escape next to raw non-ASCII
        big = '{"t":"' + TOKEN + '","n":1e400}'  # would come back as Infinity
        a = self.put(".claude/projects/p/a.jsonl", mixed + "\n")
        b = self.put(".claude/projects/p/b.jsonl", big + "\n")
        before = (a.read_bytes(), b.read_bytes())
        report = self.run_scrub(["claude"])["Claude Code transcripts"]
        self.assertEqual((report.skipped_lines, report.skipped_other, report.changed), (0, 0, 2))
        for path in (a, b):  # no style reproduces them, but their raw text masks into strict JSON
            self.assertNotIn(TOKEN, path.read_text())
            json.loads(path.read_text())
        self.assertNotEqual((a.read_bytes(), b.read_bytes()), before)

    def test_the_check_rejects_invalid_utf8_and_non_standard_numbers(self):
        with self.assertRaises(ValueError):
            scrub._check_jsonl(b'{"a":"\x80"}\n', {0: ("x", True)}, 1)
        with self.assertRaises(ValueError):
            scrub._check_jsonl(b'{"a":Infinity}\n', {0: ("x", True)}, 1)
        with self.assertRaises(ValueError):
            scrub._check_jsonl(b'{"a":NaN}\n', {0: ("x", True)}, 1)

    def test_a_text_file_that_is_not_utf8_is_left_alone(self):
        path = self.put(".vibe/logs/session/s/blob.bin", b"\xff\xfe " + TOKEN.encode() + b" \x80")
        before = path.read_bytes()
        report = self.run_scrub(["vibe"])["Vibe session journal"]
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(report.skipped_other, 1)

    def test_a_database_row_no_style_reproduces_is_left_alone_and_counted(self):
        db = DatabaseTest.db
        path = db(self, [("part", '{"t":"' + TOKEN + '","n":1e400}'), ("part", json.dumps({"o": TOKEN}))])
        report = self.run_scrub(["opencode"], running=lambda: False)["OpenCode history database"]
        con = sqlite3.connect(path)
        rows = [d for (d,) in con.execute("select data from part order by rowid")]
        con.close()
        self.assertEqual(rows[0], '{"t":"' + TOKEN + '","n":1e400}')
        self.assertEqual(rows[1], json.dumps({"o": "[redacted:github]"}))
        self.assertEqual((report.changed, report.skipped_other), (1, 1))

    def test_a_blob_row_is_never_rewritten(self):
        path = self.db([])
        con = sqlite3.connect(path)
        con.execute("insert into part values ('s', ?)", (TOKEN.encode(),))
        con.commit()
        con.close()
        report = self.run_scrub(["opencode"], running=lambda: False)["OpenCode history database"]
        con = sqlite3.connect(path)
        kind = con.execute("select typeof(data) from part").fetchone()[0]
        con.close()
        self.assertEqual(kind, "blob")
        self.assertEqual((report.changed, report.skipped_other, report.error), (0, 1, ""))

    def test_one_store_failing_does_not_stop_the_rest(self):
        self.db([("part", json.dumps({"o": TOKEN}))])
        self.put(".vibe/logs/session/s/m.jsonl", line(t=TOKEN) + "\n")
        with mock.patch.object(scrub, "_scrub_db", side_effect=UnicodeEncodeError("utf-8", "x", 0, 1, "bad")):
            reports = self.run_scrub(running=lambda: False)
        self.assertEqual(reports["OpenCode history database"].error, "UnicodeEncodeError")
        self.assertEqual(reports["Vibe session journal"].changed, 1)

    def test_a_dry_run_opens_the_database_read_only_and_apply_read_write(self):
        self.db([("part", json.dumps({"o": TOKEN}))])
        real, uris = sqlite3.connect, []

        def spy(target, *args, **kwargs):
            uris.append(target)
            return real(target, *args, **kwargs)

        with mock.patch.object(scrub.sqlite3, "connect", spy):
            report = self.run_scrub(["opencode"], apply=False)["OpenCode history database"]
            self.run_scrub(["opencode"], running=lambda: False)
        self.assertEqual(report.error, "")
        self.assertTrue(uris[0].endswith("?mode=ro"), uris)
        self.assertTrue(uris[1].endswith("?mode=rw"), uris)

    def test_the_thinking_note_says_how_to_remove_the_hits(self):
        report = scrub.Report("Claude Code transcripts", "files")
        report.present, report.items, report.thinking = True, 1, 2
        self.assertIn("deleting the session removes them", scrub.line(report, apply=True)[1])


class RedactionSetTest(ScrubBase):
    """`skey scrub` masks what the output filter masks: it takes the set from the same function."""
    TRANSCRIPT = FileRewriteTest.TRANSCRIPT

    def run_cli(self, argv, store, cwd=None):
        out, err = io.StringIO(), io.StringIO()
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "")}
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(cwd or self.home)
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(cli, "_at_terminal", lambda: True), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv, store, MemoryStore(service="legacy"))
        return code, out.getvalue()

    def test_a_value_rotated_out_is_masked_by_the_name_it_was_watched_under(self):
        store = MemoryStore({"live": STORED})
        retired = "old-Value-" + "Aq83hd72Lk"
        store.add_watch("old_key", retired, 86400)
        path = self.put(self.TRANSCRIPT, line(t=retired) + "\n")
        code, _ = self.run_cli(["scrub", "claude", "--apply"], store)
        self.assertEqual(code, 0)
        self.assertIn("[securikey:old_key]", path.read_text())
        self.assertNotIn(retired, path.read_text())

    def test_an_entry_marked_as_configuration_is_not_masked(self):
        from securikey.store import value_mark
        store = MemoryStore({"local_url": "http://127.0.0.1:8123/" + "abcdef", "live": STORED})
        store.config = {"local_url": value_mark(store.secrets["local_url"])}
        path = self.put(self.TRANSCRIPT, line(a="http://127.0.0.1:8123/" + "abcdef", b=STORED) + "\n")
        self.run_cli(["scrub", "claude", "--apply"], store)
        got = json.loads(path.read_text())
        self.assertEqual(got["a"], "http://127.0.0.1:8123/" + "abcdef")
        self.assertEqual(got["b"], "[securikey:live]")

    def test_a_value_in_a_dotenv_file_under_the_folder_is_masked(self):
        project = self.home / "project"
        project.mkdir()
        value = "dotenv-Value-" + "Tq64mz90Xe"
        (project / (".en" + "v")).write_text("SERVICE_PASSWORD=" + value + "\n")
        path = self.put(self.TRANSCRIPT, line(t="the password is " + value) + "\n")
        self.run_cli(["scrub", "claude", "--apply"], MemoryStore({"live": STORED}), cwd=project)
        self.assertNotIn(value, path.read_text())


class LsofTest(unittest.TestCase):
    def runner(self, ps_out="", lsof_out="", lsof_error=None):
        def run(cmd, **kwargs):
            if cmd[0] == "lsof":
                if lsof_error:
                    raise lsof_error
                return mock.Mock(stdout=lsof_out, returncode=0 if lsof_out else 1)
            return mock.Mock(stdout=ps_out, returncode=0)
        return run

    def test_a_process_holding_the_database_means_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(scrub.opencode_running(self.runner(lsof_out="4242\n"), db=Path(tmp) / "x.db"))

    def test_only_our_own_pid_holding_it_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(scrub.opencode_running(self.runner(lsof_out="%d\n" % os.getpid()), db=Path(tmp) / "x.db"))

    def test_a_missing_lsof_leaves_the_other_signals(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "x.db"
            self.assertFalse(scrub.opencode_running(self.runner(lsof_error=FileNotFoundError("lsof")), db=db))
            (Path(tmp) / "x.db-wal").write_bytes(b"live")
            self.assertTrue(scrub.opencode_running(self.runner(lsof_error=FileNotFoundError("lsof")), db=db))

    def test_an_lsof_that_times_out_means_running(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            err = subprocess.TimeoutExpired("lsof", 20)
            self.assertTrue(scrub.opencode_running(self.runner(lsof_error=err), db=Path(tmp) / "x.db"))


if __name__ == "__main__":
    unittest.main()
