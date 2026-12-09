import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from securikey import commitguard, dotenv, hooks


def guarded(name):
    return hooks._is_guarded_name(name)


def imported(data):
    try:
        records, error = dotenv.parse_dotenv(data.decode("utf-8"))
    except UnicodeDecodeError:
        return False
    if error is not None:
        return False
    return all(key is None or not value or dotenv.is_ref(value) for _, _, key, _, value, _ in records)


ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t",
           GIT_COMMITTER_EMAIL="t@example.com")
VALUE = "KEY=realvalue123\n"


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], env=ENV, check=True, capture_output=True)


def denial(command, cwd):
    out = hooks.pre_tool_use({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd}, {})
    return out["hookSpecificOutput"]["permissionDecisionReason"] if out else None


class RepoCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.repo = os.path.realpath(self._tmp.name)
        git(self.repo, "init", "-q")

    def write(self, name, text="A=1\n"):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)

    def commit_all(self, message="base"):
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", message)

    def judge(self, command="git add -A", cwd=None):
        return commitguard.check(command, cwd or self.repo, imported, guarded)


class StateTest(RepoCase):
    """The guard judges what git would pick up, not the command."""

    def assertRefused(self, reason, path=None):
        self.assertIsNotNone(reason)
        self.assertIn("holds values", reason)
        self.assertIn(commitguard.OVERRIDE, reason)
        if path:
            self.assertIn(path, reason)

    def test_an_untracked_dotenv_with_values_refuses_git(self):
        self.write(".env", VALUE)
        for command in ("git add -A", "git add .", "git commit -a -m x", "git push", "git diff"):
            self.assertRefused(self.judge(command), ".env")

    def test_a_dotenv_in_a_subfolder_is_found_from_any_folder_of_the_repo(self):
        self.write("app/.env.local", VALUE)
        self.write("lib/x.py")
        self.assertRefused(self.judge(cwd=os.path.join(self.repo, "lib")), "app/.env.local")

    def test_a_dotenv_that_holds_names_only_passes(self):
        self.write(".env", "KEY=securikey:key\nOTHER=\n")
        self.assertIsNone(self.judge("git add -A"))

    def test_example_files_pass_and_a_backup_of_one_does_not(self):
        self.write(".env.example", VALUE)
        self.write(".env.template", VALUE)
        self.assertIsNone(self.judge("git add -A"))
        self.write(".env.example.old", VALUE)
        self.assertRefused(self.judge("git add -A"), ".env.example.old")

    def test_an_ignored_dotenv_passes(self):
        self.write(".env", VALUE)
        self.write(".gitignore", ".env\n")
        self.assertIsNone(self.judge("git add -A"))
        self.write(".env.local", VALUE)
        with open(os.path.join(self.repo, ".git", "info", "exclude"), "a") as handle:
            handle.write(".env.local\n")
        self.assertIsNone(self.judge("git add -A"))

    def test_a_tracked_dotenv_unchanged_is_history_and_does_not_block(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "oops")
        self.assertIsNone(self.judge("git commit -a -m x"))

    def test_a_tracked_dotenv_changed_refuses_until_it_is_back_or_names_only(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "history")
        self.write(".env", "KEY=changed123\n")
        self.assertRefused(self.judge("git commit -a -m x"), ".env")
        self.write(".env", VALUE)
        self.assertIsNone(self.judge("git commit -a -m x"))
        self.write(".env", "KEY=securikey:key\n")
        self.assertIsNone(self.judge("git commit -a -m x"))

    def test_a_staged_dotenv_refuses_a_plain_commit(self):
        self.write(".env", VALUE)
        self.write(".gitignore", ".env\n")
        git(self.repo, "add", "-f", ".env")
        self.assertRefused(self.judge("git commit -m x"), ".env")

    def test_the_staged_copy_is_judged_not_the_file(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        self.write(".env", "KEY=securikey:key\n")
        self.assertRefused(self.judge("git commit -m x"), ".env")

    def test_a_clean_staged_copy_does_not_hide_a_changed_file_in_the_folder(self):
        self.write(".env", "KEY=securikey:key\n")
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "names only")
        self.write(".env", "KEY=securikey:key\n# edit\n")
        git(self.repo, "add", "-f", ".env")
        self.assertIsNone(self.judge("git commit -a -m x"))
        self.write(".env", VALUE)  # staged copy is clean, the file in the folder now holds a value
        self.assertRefused(self.judge("git commit -a -m x"), ".env")

    def test_a_staged_dotenv_on_an_unborn_branch_refuses(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        self.write(".env", "KEY=securikey:key\n")
        self.assertRefused(self.judge("git commit -m x"), ".env")

    def test_a_commit_that_removes_a_dotenv_from_tracking_passes(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "oops")
        git(self.repo, "rm", "-q", "--cached", ".env")
        os.unlink(os.path.join(self.repo, ".env"))
        self.assertIsNone(self.judge("git commit -m remove"))

    def test_a_dotenv_already_in_history_does_not_block_an_unrelated_commit(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "oops")
        self.write("x.txt")
        git(self.repo, "add", "x.txt")
        self.assertIsNone(self.judge("git commit -m x"))

    def test_a_link_named_like_a_dotenv_is_judged_as_holding_values(self):
        os.symlink("/etc/hosts", os.path.join(self.repo, ".env"))
        self.assertRefused(self.judge(), ".env")

    def test_a_filename_with_a_space_and_a_newline(self):
        self.write("my dir/.env", VALUE)
        self.write("odd\n.env", VALUE)
        reason = self.judge()
        self.assertRefused(reason, "my dir/.env")
        self.assertNotIn("\n", reason.split("holds values")[0])

    def test_no_repository_means_nothing_to_protect(self):
        with tempfile.TemporaryDirectory() as plain:
            self.assertIsNone(commitguard.check("git init", plain, imported, guarded))

    def test_a_call_without_the_word_git_starts_no_git(self):
        self.write(".env", VALUE)
        with mock.patch.object(commitguard, "_call", side_effect=AssertionError("git was run")):
            for command in ("ls -la", "npm test", "echo digit", "cat <<'EOF'\ngitignore\nEOF"):
                self.assertIsNone(self.judge(command), command)

    def test_plain_read_only_git_passes_in_any_state(self):
        self.write(".env", VALUE)
        for command in ("git status", "git status --short --branch", "git log --oneline -5", "git branch -a",
                        "git rev-parse HEAD", "git ls-files", "git remote -v", "git tag", "  git status  ",
                        "git log --format=%h origin/main..HEAD"):
            self.assertIsNone(self.judge(command), command)

    def test_anything_beyond_plain_read_only_git_is_still_judged(self):
        self.write(".env", VALUE)
        for command in ("git diff", "git show HEAD", "git blame x", "git add -A", "git commit -m x", "git stash",
                        "git -c alias.status='add -A' status", "git -C . status", "git status; git add -A",
                        "git status && git add -A", "git status | cat", "git status > out", "git status $(git add -A)",
                        "git status `git add -A`", "git status\ngit add -A", "git status 'x'", "git status *",
                        "git status ~", "FOO=1 git status", "env git status", "git statuss", "git log --output=$X",
                        "git st", "git status\\\n-s"):
            self.assertIn("holds values", self.judge(command) or "", command)

    def test_plain_read_only_git_starts_no_git(self):
        with mock.patch.object(commitguard, "_call", side_effect=AssertionError("git was run")):
            self.assertIsNone(self.judge("git status"))

    def test_a_clean_repository_never_blocks_git(self):
        self.write("x.txt")
        self.commit_all()
        for command in ("git status", "git add -A", "git commit -a -m x", "git push"):
            self.assertIsNone(self.judge(command), command)

    def test_the_word_test_is_linear_in_the_command(self):
        started = time.time()
        self.assertIsNone(self.judge("gitgit " * 250000))
        self.assertLess(time.time() - started, 2)

    def test_a_clean_filter_and_a_hostile_config_run_nothing(self):
        marker = os.path.join(self.repo, "RAN")
        script = os.path.join(self._tmp.name + "-hook.sh")
        with open(script, "w") as handle:
            handle.write("#!/bin/sh\ntouch '%s'\nprintf '\\0'\n" % marker)
        os.chmod(script, 0o755)
        self.addCleanup(os.unlink, script)
        self.write(".gitattributes", "*.txt filter=x\n")
        self.write("x.txt")
        self.commit_all()
        with open(os.path.join(self.repo, ".git", "config"), "a") as handle:
            handle.write('[filter "x"]\n\tclean = touch %s; cat\n' % marker)
            handle.write("[core]\n\tfsmonitor = %s\n\thooksPath = %s\n" % (script, os.path.dirname(script)))
        git(self.repo, "status")
        self.assertTrue(os.path.exists(marker), "control: the config must trigger the script on a plain git call")
        os.unlink(marker)
        self.write("x.txt", "changed\n")
        self.write(".env", VALUE)
        self.assertRefused(self.judge("git commit -a -m x"))
        self.assertFalse(os.path.exists(marker))

    def test_the_tracked_path_runs_nothing_under_a_hostile_config_either(self):
        marker = os.path.join(self.repo, "RAN")
        script = os.path.join(self._tmp.name + "-hook2.sh")
        with open(script, "w") as handle:
            handle.write("#!/bin/sh\ntouch '%s'\nprintf '\\0'\n" % marker)
        os.chmod(script, 0o755)
        self.addCleanup(os.unlink, script)
        self.write(".gitattributes", ".env filter=x\n")
        self.write(".env", "KEY=securikey:key\n")
        git(self.repo, "add", "-f", "-A")
        git(self.repo, "commit", "-q", "-m", "names only")
        with open(os.path.join(self.repo, ".git", "config"), "a") as handle:
            handle.write('[filter "x"]\n\tclean = touch %s; cat\n' % marker)
            handle.write("[core]\n\tfsmonitor = %s\n\thooksPath = %s\n" % (script, os.path.dirname(script)))
        git(self.repo, "status")
        self.assertTrue(os.path.exists(marker), "control: the config must trigger the script on a plain git call")
        os.unlink(marker)
        self.write(".env", VALUE)
        self.assertRefused(self.judge("git commit -a -m x"), ".env")  # tracked and changed: both copies are read
        self.assertFalse(os.path.exists(marker))

    def test_when_git_cannot_be_asked_the_call_is_refused(self):
        self.write("x.txt")
        def slow(*args, **_):
            raise subprocess.TimeoutExpired(args[0], 1)
        reason = commitguard.check("git add -A", self.repo, imported, guarded, run=slow)
        self.assertIn("could not work out", reason)
        self.assertIn(commitguard.OVERRIDE, reason)
        with mock.patch.dict(os.environ, {"PATH": ""}):
            self.assertIn("could not work out", self.judge())
        self.assertIn("could not work out", self.judge(cwd=os.path.join(self.repo, "missing")))

    def test_the_time_budget_is_per_call_and_refuses_when_spent(self):
        self.write("x.txt")
        real = commitguard._call
        def spent(run, directory, args):
            commitguard._BUDGET["left"] = 0
            return real(run, directory, args)
        with mock.patch.object(commitguard, "_call", spent):
            self.assertIn("could not work out", self.judge())
        self.assertIsNone(self.judge())  # the next call starts with a full budget


class SpellingsDoNotMatterTest(RepoCase):
    """Every spelling that had to be patched one by one in earlier rounds, as long as the word git is in the text:
    the state refuses them all, with no parsing. A name built without that word is a gap (KnownGapsTest)."""

    def setUp(self):
        super().setUp()
        self.write(".env", VALUE)

    def test_aliases_wrappers_options_substitutions_and_one_liners(self):
        for command in (
            "git -c alias.a='add -A' a",
            "env git add -A", "nohup git add -A", "timeout 9 git add -A", "sudo git commit -a -m x",
            "git add --cac -A", "git apply --ca* x.patch", "git update-index --add .env",
            "git commit -m \"$(git add -A && echo wip)\"",
            "git commit -m wip >$(git add -A; echo /dev/null)",
            "git commit -m \"$(cat <<'EOF'\nsubject\nEOF\ngit add -A\necho tail\nEOF\n)\"",
            "bash -c 'git add -A'", "bash <<'EOF'\ngit commit -a -m x\nEOF", "eval 'git add -A'",
            "G=git; $G add -A", "export GIT_DIR=x; git add -A", "git commit -m $'a\\nb'", "git \\\nadd -A",
            "python3 -c \"import os; os.system('git add -A')\"", "node -e \"require('child_process').execSync('git add -A')\"",
            "git config alias.s 'add -A'; git s", "git stage .", "GIT add -A", "/usr/bin/Git commit -a -m x", "\\git add -A",
        ):
            reason = denial(command, self.repo)
            self.assertIsNotNone(reason, command)
            self.assertIn("holds values", reason, command)

    def test_the_read_only_allowlist_cannot_be_used_to_chain_a_write(self):
        for command in ("git status;git add -A", "git status&&git add -A", "git status||git add -A", "git status|git add -A",
                        "git status & git add -A", "git status\tgit add -A"):
            self.assertIn("holds values", denial(command, self.repo) or "", command)

    def test_the_fix_the_message_names_lets_git_through(self):
        self.write(".gitignore", ".env\n")
        for command in ("git add -A", "env git commit -a -m x", "bash -c 'git add -A'"):
            self.assertIsNone(denial(command, self.repo), command)


class KnownGapsTest(RepoCase):
    """What the guard does not see, pinned so docs/limits.md stays true. A new spelling of one of these goes here and
    in the docs, not into a new rule."""

    def test_another_folder_is_not_looked_at(self):
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        other_repo = os.path.realpath(other.name)
        git(other_repo, "init", "-q")
        with open(os.path.join(other_repo, ".env"), "w") as handle:
            handle.write(VALUE)
        self.assertIsNone(denial("git -C %s add -A" % other_repo, self.repo))
        self.assertIsNone(denial("cd %s && git add -A" % other_repo, self.repo))

    def test_an_ignored_dotenv_added_by_force_is_not_judged(self):
        self.write(".env", VALUE)
        self.write(".gitignore", ".env\n")
        self.assertIsNone(denial("git add -f -A", self.repo))

    def test_a_program_name_built_by_quoting_is_not_judged(self):
        self.write(".env", VALUE)
        for command in ("g''it add -A", "\"g\"it add -A", "$'\\x67it' add -A"):
            self.assertIsNone(denial(command, self.repo), command)

    def test_a_file_made_or_unprotected_by_the_same_call_is_not_seen(self):
        self.write(".env", VALUE)
        self.write(".gitignore", ".env\n")
        self.assertIsNone(denial("rm .gitignore && git add -A", self.repo))  # the state is judged before the call runs
        self.write("setup.sh", "printf 'KEY=value12345\\n' > made.env\n")
        self.assertIsNone(denial("sh setup.sh", self.repo))

    def test_a_variable_set_on_the_command_that_moves_a_global_ignore_file_is_not_seen(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        ignore = os.path.join(home.name, "ignore")
        with open(ignore, "w") as handle:
            handle.write(".env\n")
        with open(os.path.join(home.name, ".gitconfig"), "w") as handle:
            handle.write("[core]\n\texcludesFile = %s\n" % ignore)
        self.write(".env", VALUE)
        with mock.patch.dict(os.environ, {"HOME": home.name}):
            os.environ.pop("XDG_CONFIG_HOME", None)
            self.assertIsNone(denial("git add -A", self.repo))  # ignored by the global file: nothing to protect
            self.assertIsNone(denial("HOME=/nonexistent git add -A", self.repo))  # the command's own git would stage it

    def test_a_script_written_in_one_call_and_run_in_another_is_not_judged(self):
        self.write(".env", VALUE)
        self.assertIsNone(denial("sh ./commit-everything.sh", self.repo))


class PostCheckTest(RepoCase):
    """After a call: a state the call made and used is reported, since the pre-hook judged the state before it ran."""

    def left(self, command="git add -A", now=None, cwd=None, run=subprocess.run):
        return commitguard.left_behind(command, cwd or self.repo, imported, guarded, run=run, now=now)

    def test_a_file_the_call_left_where_git_would_pick_it_up_is_reported(self):
        self.write(".env", VALUE)  # as a script in the same call would have made it
        reason = self.left("git add -A")
        self.assertIn(".env", reason)
        self.assertIn("would pick it up", reason)
        self.assertIn("Do not push", reason)

    def test_a_commit_the_call_just_made_is_reported(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "oops")
        reason = self.left("git add -A && git commit -m oops")
        self.assertIn("last five minutes", reason)
        self.assertIn("git reset --soft HEAD~1", reason)

    def test_older_history_is_not_reported(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "oops")
        self.assertIsNone(self.left("git commit --allow-empty -m x", now=time.time() + 3600))

    def test_a_commit_of_a_file_that_holds_names_only_or_removes_one_is_silent(self):
        self.write(".env", "KEY=securikey:key\n")
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "names only")
        self.assertIsNone(self.left("git commit -m x"))
        git(self.repo, "rm", "-q", ".env")  # removing a names-only file leaks nothing
        git(self.repo, "commit", "-q", "-m", "remove")
        self.assertIsNone(self.left("git commit -m remove"))

    def test_a_clean_repository_and_an_ignored_file_are_silent(self):
        self.write("x.txt")
        self.commit_all()
        self.assertIsNone(self.left("git add -A && git commit -m x"))
        self.write(".env", VALUE)
        self.write(".gitignore", ".env\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "ignore it")
        self.assertIsNone(self.left("git add -A && git commit -m x"))

    def test_a_call_without_git_or_with_plain_read_only_git_starts_no_git(self):
        self.write(".env", VALUE)
        with mock.patch.object(commitguard, "_call", side_effect=AssertionError("git was run")):
            for command in ("ls", "npm test", "git status", "git log --oneline"):
                self.assertIsNone(self.left(command), command)

    def test_no_repository_is_silent_and_a_git_that_cannot_be_asked_is_said(self):
        with tempfile.TemporaryDirectory() as plain:
            self.assertIsNone(self.left("git init", cwd=plain))
        def slow(*args, **_):
            raise subprocess.TimeoutExpired(args[0], 1)
        self.assertIn("could not check", self.left("git add -A", run=slow))

    def test_the_check_after_a_call_has_its_own_small_budget_and_work_caps(self):
        self.write("x.txt")
        seen = []
        real = subprocess.run
        def spy(cmd, **kw):
            seen.append(kw["timeout"])
            return real(cmd, **kw)
        self.left("git add -A", run=spy)
        self.assertTrue(seen and max(seen) <= commitguard.POST_TOTAL_S)
        for n in range(250):  # names-only files are not refused for being many
            self.write(".env.%d" % n, "A=\n")
        self.assertIsNone(self.left("git add -A"))
        self.assertIsNone(self.judge("git add -A"))

    def test_a_leak_in_an_earlier_commit_of_the_same_window_is_reported(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "a")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "b")  # HEAD itself holds no dotenv change
        self.assertIn("last five minutes", self.left("git commit -m a && git commit --allow-empty -m b"))

    def test_a_leak_that_a_later_commit_removed_is_still_reported(self):
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "a")
        git(self.repo, "rm", "-q", ".env")
        git(self.repo, "commit", "-q", "-m", "remove")
        self.assertIn(".env", self.left("git commit -m remove"))  # the history still holds it

    def test_a_merge_is_judged_by_what_it_brought_in(self):
        self.write("x.txt")
        self.commit_all()
        git(self.repo, "checkout", "-q", "-b", "feature")
        self.write(".env", VALUE)
        git(self.repo, "add", "-f", ".env")
        git(self.repo, "commit", "-q", "-m", "feature")
        git(self.repo, "checkout", "-q", "-")
        self.write("y.txt")
        git(self.repo, "add", "y.txt")
        git(self.repo, "commit", "-q", "-m", "mainline")
        git(self.repo, "merge", "-q", "--no-ff", "-m", "merge", "feature")
        self.assertIn(".env", self.left("git merge --no-ff feature"))

    def test_an_exception_in_the_check_after_a_call_is_a_note_not_a_stop(self):
        self.write(".env", VALUE)
        event = {"tool_name": "Bash", "tool_input": {"command": "git add -A"}, "cwd": self.repo,
                 "tool_response": {"stdout": "done"}}
        with mock.patch.object(commitguard, "left_behind", side_effect=RuntimeError("boom")):
            out = hooks.post_tool_use(event, {})
            self.assertIn("could not check", out["systemMessage"])
            failed = hooks.post_tool_use_failure({**event, "error": "exit 1"}, {})
            self.assertIn("could not check", failed["systemMessage"])
            self.assertNotIn("continue", failed)

    def test_too_many_dotenv_bytes_in_one_call_are_refused_not_parsed(self):
        self.write(".env", "A=1\n" * 10)
        with mock.patch.object(commitguard, "MAX_TOTAL_BYTES", 8):
            self.assertIn("could not check", self.left("git add -A"))
            self.assertIn("too much dotenv text", self.judge("git add -A"))

    def test_the_hooks_add_the_warning_to_a_successful_and_a_failed_call(self):
        self.write(".env", VALUE)
        event = {"tool_name": "Bash", "tool_input": {"command": "git add -A"}, "cwd": self.repo,
                 "tool_response": {"stdout": "done"}}
        out = hooks.post_tool_use(event, {})
        self.assertIn("would pick it up", out["systemMessage"])
        self.assertIn("would pick it up", out["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("updatedToolOutput", out["hookSpecificOutput"])  # the output is not touched
        failed = hooks.post_tool_use_failure({**event, "error": "exit 1"}, {})
        self.assertIn("would pick it up", failed["systemMessage"])
        other = hooks.post_tool_use({**event, "tool_name": "Read"}, {})
        self.assertIsNone(other)

    def test_the_warning_joins_a_redaction_in_the_same_output(self):
        self.write(".env", VALUE)
        store = {"deploy_key": "s3cr3t-Deploy-Value-42"}
        event = {"tool_name": "Bash", "tool_input": {"command": "git add -A"}, "cwd": self.repo,
                 "tool_response": {"stdout": "token s3cr3t-Deploy-Value-42"}}
        out = hooks.post_tool_use(event, store)
        self.assertIn("redacted", out["hookSpecificOutput"]["additionalContext"])
        self.assertIn("would pick it up", out["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("s3cr3t-Deploy-Value-42", str(out["hookSpecificOutput"]["updatedToolOutput"]))


class HookTest(RepoCase):
    def test_the_denial_names_the_fix_and_the_override(self):
        self.write(".env", VALUE)
        reason = denial("git add -A", self.repo)
        self.assertIn("skey import", reason)
        self.assertIn(".gitignore", reason)
        self.assertIn("typing ! before it", reason)

    def test_other_tools_and_clean_repos_pass(self):
        self.write(".env", VALUE)
        out = hooks.pre_tool_use({"tool_name": "Read", "tool_input": {"command": "git add -A"}, "cwd": self.repo}, {})
        self.assertIsNone(out)
        self.write(".gitignore", ".env\n")
        self.assertIsNone(denial("git add -A", self.repo))

    def test_a_commit_message_that_names_a_dotenv_file_keeps_its_old_result(self):
        self.write("x.txt")
        self.assertIsNone(denial("git commit -m 'document the .env.example file'", self.repo))

    def test_rm_cached_is_unchanged(self):
        self.write("x.txt")
        self.assertIsNone(denial("git rm --cached x.txt", self.repo))


if __name__ == "__main__":
    unittest.main()
