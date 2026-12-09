"""`skey doctor --history`: a read-only count of secrets in the history the harnesses write.

The stores are built in a temporary home. Fake values are assembled so no file holds a string the CI
secret scan would flag."""
import io
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from securikey import cli, doctor, history
from securikey.store import MemoryStore, VaultError

TOKEN = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cF1hJ3lN5"
KEY = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEAxx\n-----END RSA PRIVATE " + "KEY-----"
STORED = "wK3n9Q" + "zT7vLp2XcR8bYh4DfA"


class HistoryBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.env = {"HOME": str(self.home)}

    def put(self, rel, text, mode="w"):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, mode) as handle:
            handle.write(text)
        return path

    def db(self, rows):
        path = self.home / ".local" / "share" / "opencode" / "opencode.db"
        path.parent.mkdir(parents=True)
        con = sqlite3.connect(path)
        for table in ("part", "message", "session_message", "session_part", "todo"):
            con.execute("create table %s (session_id text, data text)" % table)
        for table, data in rows:
            con.execute("insert into %s values ('s', ?)" % table, (data,))
        con.commit()
        con.close()
        return path

    def by_label(self, results):
        return {found.label: found for found in results}


class LocationsTest(HistoryBase):
    def test_each_harness_has_a_store_under_its_own_home(self):
        places = {label: path for label, _unit, path in history.locations(self.env)}
        self.assertEqual(places["Vibe session journal"], self.home / ".vibe" / "logs" / "session")
        self.assertEqual(places["Pi sessions"], self.home / ".pi" / "agent" / "sessions")
        self.assertEqual(places["Claude Code transcripts"], self.home / ".claude" / "projects")
        self.assertEqual(places["OpenCode history database"], self.home / ".local" / "share" / "opencode" / "opencode.db")

    def test_the_harness_variables_move_the_stores(self):
        env = dict(self.env, VIBE_HOME="/v", PI_CODING_AGENT_DIR="/p", CLAUDE_CONFIG_DIR="/c", XDG_DATA_HOME="/d")
        places = {label: path for label, _unit, path in history.locations(env)}
        self.assertEqual(places["Vibe session journal"], Path("/v/logs/session"))
        self.assertEqual(places["Pi sessions"], Path("/p/sessions"))
        self.assertEqual(places["Claude Code transcripts"], Path("/c/projects"))
        self.assertEqual(places["OpenCode history database"], Path("/d/opencode/opencode.db"))


class ScanFilesTest(HistoryBase):
    def test_counts_files_that_hold_a_secret_shape_and_names_the_kind(self):
        self.put(".claude/projects/a/one.jsonl", '{"out": "%s"}' % TOKEN)
        self.put(".claude/projects/a/two.jsonl", '{"out": "nothing here"}')
        self.put(".claude/projects/b/deep/three.txt", KEY)
        found = self.by_label(history.scan(environ=self.env))["Claude Code transcripts"]
        self.assertTrue(found.present)
        self.assertEqual((found.items, found.hits), (3, 2))
        self.assertEqual(dict(found.kinds), {"github": 1, "private_key": 1})

    def test_a_stored_secret_is_found_by_its_name(self):
        self.put(".vibe/logs/session/s1/messages.jsonl", '{"tool": "echo %s"}' % STORED)
        found = self.by_label(history.scan({"my_key": STORED}, environ=self.env))["Vibe session journal"]
        self.assertEqual(dict(found.kinds), {"my_key": 1})
        self.assertNotIn(STORED, repr(vars(found)))

    def test_a_missing_store_is_absent_not_an_error(self):
        results = history.scan(environ=self.env)
        self.assertTrue(all(not found.present and not found.error for found in results))

    def test_a_token_cut_by_a_window_edge_is_still_found(self):
        with mock.patch.object(history, "CHUNK", 64), mock.patch.object(history, "OVERLAP", 48):
            for pad in range(0, 70):
                self.put(".pi/agent/sessions/x.jsonl", " " * pad + TOKEN + " " * 20)
                found = self.by_label(history.scan(environ=self.env))["Pi sessions"]
                self.assertEqual(found.hits, 1, "pad %d" % pad)

    def test_a_file_larger_than_one_window_is_read_whole(self):
        with mock.patch.object(history, "CHUNK", 1024), mock.patch.object(history, "OVERLAP", 128):
            self.put(".pi/agent/sessions/big.jsonl", " " * 5000 + TOKEN + " " * 3000)
            found = self.by_label(history.scan(environ=self.env))["Pi sessions"]
        self.assertEqual(found.hits, 1)

    def test_a_link_in_the_store_is_not_followed(self):
        outside = self.put("outside/secret.txt", TOKEN)
        store = self.home / ".claude" / "projects"
        store.mkdir(parents=True)
        os.symlink(outside, store / "link.jsonl")
        os.symlink(outside.parent, store / "linkdir")
        found = self.by_label(history.scan(environ=self.env))["Claude Code transcripts"]
        self.assertEqual((found.items, found.hits), (0, 0))

    def test_a_store_that_is_itself_a_link_is_not_followed(self):
        outside = self.home / "elsewhere"
        self.put("elsewhere/a.txt", TOKEN)
        (self.home / ".claude").mkdir()
        os.symlink(outside, self.home / ".claude" / "projects")
        found = self.by_label(history.scan(environ=self.env))["Claude Code transcripts"]
        self.assertFalse(found.present)
        self.assertTrue(found.link)

    def test_an_unreadable_file_is_skipped_and_the_rest_counted(self):
        bad = self.put(".claude/projects/a/bad.jsonl", TOKEN)
        self.put(".claude/projects/a/ok.jsonl", TOKEN)
        real_open = open

        def fake_open(path, *args, **kwargs):
            if str(path) == str(bad):
                raise PermissionError(13, "no")
            return real_open(path, *args, **kwargs)

        with mock.patch("builtins.open", fake_open):
            found = self.by_label(history.scan(environ=self.env))["Claude Code transcripts"]
        self.assertEqual((found.items, found.hits), (1, 1))
        self.assertEqual(found.skipped, 1)

    def test_an_unreadable_folder_is_counted_not_dropped(self):
        self.put(".claude/projects/a/ok.jsonl", TOKEN)
        real_scandir = os.scandir
        locked = str(self.home / ".claude" / "projects" / "a")

        def fake_scandir(path):
            if str(path) == locked:
                raise PermissionError(13, "no")
            return real_scandir(path)

        with mock.patch("os.scandir", fake_scandir):
            found = self.by_label(history.scan(environ=self.env))["Claude Code transcripts"]
        self.assertEqual((found.items, found.skipped), (0, 1))

    def test_nothing_is_written_or_changed(self):
        path = self.put(".claude/projects/a/one.jsonl", TOKEN)
        before = (path.read_bytes(), path.stat().st_mtime_ns)
        history.scan(environ=self.env)
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)


class ScanDatabaseTest(HistoryBase):
    def test_counts_rows_of_the_history_tables_only(self):
        self.db([("part", "clean"), ("part", "tool said " + TOKEN), ("session_message", KEY),
                 ("message", "hi"), ("todo", TOKEN)])
        found = self.by_label(history.scan(environ=self.env))["OpenCode history database"]
        self.assertEqual((found.items, found.hits), (4, 2))
        self.assertEqual(dict(found.kinds), {"github": 1, "private_key": 1})

    def test_a_database_that_is_not_sqlite_is_a_warning_not_a_crash(self):
        path = self.home / ".local" / "share" / "opencode" / "opencode.db"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"this is not a database" * 50)
        found = self.by_label(history.scan(environ=self.env))["OpenCode history database"]
        self.assertEqual(found.error, "DatabaseError")

    def test_the_scanner_opens_the_database_read_only(self):
        path = self.db([("part", TOKEN)])
        before = path.read_bytes()
        real_connect = sqlite3.connect
        opened = []

        def spy(target, *args, **kwargs):
            con = real_connect(target, *args, **kwargs)
            opened.append((target, kwargs.get("uri"), con))
            return con

        with mock.patch.object(history.sqlite3, "connect", spy):
            history.scan(environ=self.env)
        self.assertEqual(len(opened), 1)
        target, uri, con = opened[0]
        self.assertTrue(uri)
        self.assertTrue(target.endswith("?mode=ro"), target)
        self.assertEqual(path.read_bytes(), before)
        # the very connection the scanner used cannot write (it is closed by now, so reopen the same way)
        ro = real_connect(target, uri=True)
        self.addCleanup(ro.close)
        with self.assertRaises(sqlite3.OperationalError):
            ro.execute("insert into part values ('s', 'x')")

    def test_a_relative_data_path_is_a_miss_not_a_crash(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.home)
        Path("rel").mkdir()
        places = [("OpenCode history database", "rows", Path("rel/opencode.db"))]
        con = sqlite3.connect("rel/opencode.db")
        con.execute("create table part (session_id text, data text)")
        con.execute("insert into part values ('s', ?)", (TOKEN,))
        con.commit()
        con.close()
        found = history.scan(places=places)[0]
        self.assertEqual((found.error, found.hits), ("", 1))

    def test_a_row_of_bytes_is_decoded(self):
        path = self.db([])
        con = sqlite3.connect(path)
        con.execute("insert into part values ('s', ?)", (TOKEN.encode(),))
        con.commit()
        con.close()
        found = self.by_label(history.scan(environ=self.env))["OpenCode history database"]
        self.assertEqual(found.hits, 1)


class BudgetTest(HistoryBase):
    def test_a_spent_budget_stops_the_scan_and_says_so(self):
        for n in range(5):
            self.put(".claude/projects/a/%d.jsonl" % n, TOKEN)
        ticks = iter(range(0, 1000))
        results = history.scan(environ=self.env, budget=2, clock=lambda: next(ticks))
        claude = self.by_label(results)["Claude Code transcripts"]
        self.assertTrue(claude.truncated)
        self.assertLess(claude.items, 5)

    def test_a_store_reached_after_the_budget_is_not_scanned(self):
        self.put(".claude/projects/a/1.jsonl", TOKEN)
        results = history.scan(environ=self.env, budget=-1)
        self.assertTrue(all(found.truncated for found in results))
        self.assertTrue(all(found.items == 0 for found in results))


class DoctorLinesTest(HistoryBase):
    def lines(self, store=None, **kwargs):
        return doctor.run_history_checks(store or MemoryStore({"my_key": STORED}), environ=self.env, **kwargs)

    def test_a_clean_machine_is_all_ok(self):
        self.put(".claude/projects/a/one.jsonl", "nothing")
        lines = self.lines()
        self.assertTrue(all(status == "ok" for status, _ in lines), lines)
        self.assertIn("1 file looked at, none holds a secret", " ".join(text for _, text in lines))

    def test_a_hit_is_a_warning_with_counts_and_kinds_and_no_value_or_path(self):
        self.put(".claude/projects/secret-project/one.jsonl", TOKEN + " " + STORED)
        self.db([("part", KEY)])
        lines = self.lines()
        text = "\n".join("%s %s" % line for line in lines)
        self.assertIn("warn Claude Code transcripts: 1 of 1 file hold secret-shaped values", text)
        self.assertIn("github 1", text)
        self.assertIn("my_key 1", text)
        self.assertIn("private_key 1", text)
        for value in (TOKEN, STORED, "MIIEowIBAAKCAQEAxx", "secret-project", str(self.home)):
            self.assertNotIn(value, text)

    def test_a_locked_keychain_still_scans_for_patterns_and_says_so(self):
        class Locked(MemoryStore):
            def load(self):
                raise VaultError("keychain is locked")

        self.put(".claude/projects/a/one.jsonl", TOKEN)
        lines = self.lines(Locked())
        self.assertEqual(lines[0][0], "warn")
        self.assertIn("token patterns only", lines[0][1])
        self.assertTrue(any(status == "warn" and "github 1" in text for status, text in lines))

    def test_a_scan_that_ran_out_of_time_is_a_warning_naming_the_flag(self):
        self.put(".claude/projects/a/one.jsonl", TOKEN)
        lines = self.lines(budget=-1)
        self.assertTrue(any("raise --history-budget" in text for _, text in lines))

    def test_an_unread_entry_is_a_warning_even_when_nothing_else_is_found(self):
        found = history.Found("Claude Code transcripts", "files")
        found.present, found.items, found.skipped = True, 3, 2
        with mock.patch.object(history, "scan", return_value=[found]):
            lines = self.lines()
        self.assertEqual(lines[-1][0], "warn")
        self.assertIn("2 entries could not be read", lines[-1][1])

    def test_an_unread_entry_is_noted_next_to_a_hit(self):
        found = history.Found("Claude Code transcripts", "files")
        found.present, found.items, found.hits, found.skipped = True, 3, 1, 1
        found.kinds.update(["github"])
        with mock.patch.object(history, "scan", return_value=[found]):
            lines = self.lines()
        self.assertIn("1 entry could not be read", lines[-1][1])

    def test_a_store_that_is_a_link_is_a_warning_not_none_found(self):
        outside = self.home / "elsewhere"
        outside.mkdir()
        (self.home / ".claude").mkdir()
        os.symlink(outside, self.home / ".claude" / "projects")
        lines = self.lines()
        self.assertTrue(any(s == "warn" and "is a link, which is not followed" in t for s, t in lines), lines)

    def test_an_unreadable_database_is_a_warning(self):
        path = self.home / ".local" / "share" / "opencode" / "opencode.db"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"junk" * 100)
        lines = self.lines()
        self.assertTrue(any(s == "warn" and "could not be read (DatabaseError)" in t for s, t in lines))


class CliTest(HistoryBase):
    def run_cli(self, argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch.dict(os.environ, env or self.env):
            code = cli.main(argv, MemoryStore({"my_key": STORED}))
        return code, out.getvalue(), err.getvalue()

    def test_doctor_does_not_scan_the_history_without_the_flag(self):
        with mock.patch.object(history, "scan") as scan, mock.patch.object(doctor, "run_checks", return_value=[("ok", "x")]):
            code, out, _ = self.run_cli(["doctor"])
        scan.assert_not_called()
        self.assertEqual(code, 0)
        self.assertNotIn("Claude Code transcripts", out)

    def test_doctor_history_prints_each_store_and_exits_zero_on_a_warning(self):
        self.put(".claude/projects/a/one.jsonl", TOKEN)
        with mock.patch.object(doctor, "run_checks", return_value=[("ok", "x")]):
            code, out, _ = self.run_cli(["doctor", "--history"])
        self.assertEqual(code, 0)
        self.assertIn("warn Claude Code transcripts: 1 of 1 file hold", out)
        self.assertIn("ok   Vibe session journal: none found", out)
        self.assertNotIn(TOKEN, out)

    def test_the_budget_flag_is_passed_on(self):
        with mock.patch.object(doctor, "run_checks", return_value=[("ok", "x")]), \
                mock.patch.object(doctor, "run_history_checks", return_value=[]) as run:
            self.run_cli(["doctor", "--history", "--history-budget", "7"])
        self.assertEqual(run.call_args.kwargs["budget"], 7.0)


if __name__ == "__main__":
    unittest.main()
