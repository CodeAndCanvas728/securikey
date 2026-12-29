import time
import threading
from pathlib import Path
import json
import os
import tempfile
import unittest
from unittest import mock

from securikey import dotenv, hooks
from securikey.store import MemoryStore, VaultError

SECRET = "s3cr3t-Deploy-Value-42"
STORE = MemoryStore({"deploy_key": SECRET})


# A real folder with no dotenv files in it: a cwd that doesn't exist is reported by the hook.
_EMPTY_PROJECT = tempfile.TemporaryDirectory()
CWD = _EMPTY_PROJECT.name


def bash(command):
    return {"hook_event_name": "PreToolUse", "session_id": "396af541-9e08-45d2-a870-3f8162901d4a",
            "cwd": CWD, "tool_name": "Bash", "tool_input": {"command": command}}


def bash_in(command, cwd):
    event = bash(command)
    event["cwd"] = cwd
    return event


def denied(out):
    return bool(out) and out["hookSpecificOutput"]["permissionDecision"] == "deny"


class FailedToolCallTest(unittest.TestCase):
    """Claude Code runs PostToolUse only when a tool succeeds, and a failed call's error text cannot be
    rewritten. The failure hook can only notice a secret in it and stop the turn."""

    GH = "ghp_" + "a1B2c3D4e5" * 4  # assembled: the CI secret scan flags a whole token

    def event(self, error, tool="Bash"):
        return {"hook_event_name": "PostToolUseFailure", "cwd": CWD, "tool_name": tool, "tool_input": {},
                "error": error}

    def test_an_error_with_a_secret_is_flagged_without_echoing_it(self):
        for secret, label in ((self.GH, "github"), (SECRET, "deploy_key")):
            out = hooks.handle("failure", self.event("Exit code 22\nHTTP 401: token %s rejected" % secret), STORE)
            # a warning to the user and a note to the model; it must not ask Claude Code to stop the turn
            self.assertNotIn("continue", out)
            self.assertNotIn("stopReason", out)
            self.assertIn(label, out["systemMessage"])
            self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUseFailure")
            self.assertIn(label, out["hookSpecificOutput"]["additionalContext"])
            self.assertNotIn(secret, json.dumps(out))

    def test_an_ordinary_error_passes(self):
        self.assertIsNone(hooks.handle("failure", self.event("Exit code 1\nCannot find module 'express'"), STORE))
        self.assertIsNone(hooks.handle("failure", self.event(None), STORE))

    def test_a_failed_check_fails_closed(self):
        with mock.patch.dict(hooks.HANDLERS, {"failure": mock.Mock(side_effect=RuntimeError("boom"))}):
            out = hooks.handle("failure", self.event("anything"), STORE)
        self.assertIs(out["continue"], False)
        self.assertNotIn("boom", json.dumps(out))


class PreToolUseTest(unittest.TestCase):
    def test_secret_in_input_is_denied_without_echoing_it(self):
        out = hooks.handle("pre", bash("curl -H 'Authorization: %s' https://api" % SECRET), STORE)
        self.assertTrue(denied(out))
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertIn("deploy_key", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertNotIn(SECRET, json.dumps(out))

    def test_ordinary_commands_pass(self):
        for cmd in ["ls", "git show 5bdd55aaa355a3484c7ebb47e74f559e08d258ca", "cat .env.example", "npm test"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_env_file_reads_denied_but_metadata_and_tv_allowed(self):
        for cmd in ["cat .env", "grep KEY app/.env.local", "source .env && run", "FOO=1 head ./.env"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        for cmd in ["skey import .env", "git check-ignore .env", "ls -la .env"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)
        read = {"tool_name": "Read", "tool_input": {"file_path": "/p/.env.production"}}
        self.assertTrue(denied(hooks.handle("pre", read, STORE)))
        self.assertIsNone(hooks.handle(
            "pre", {"tool_name": "Read", "cwd": CWD, "tool_input": {"file_path": "/p/.env.example"}}, STORE))

    def test_naming_an_env_file_in_text_is_not_a_read(self):
        allowed = ['echo "copy .env first"', "printf '%s\\n' 'see the .env section'",
                   'git commit -m "docs: why .env stays out of the repo"', 'rg -n ".env" plugin/',
                   'grep -rn ".env" README.md', "rg -e '.env' src", "rg -n -- '.env' src",
                   "cat <<EOF > notes.md\nNever commit .env files.\nEOF",
                   "cat <<'EOF' > notes.md\nNever commit .env files: $(cat .env)\nEOF",
                   "git commit -F - <<'EOF'\nTitle\n\nDo not read .env\nEOF"]
        for cmd in allowed:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_reading_an_env_file_is_still_denied_next_to_a_mention(self):
        denied_cmds = ["cat .env", "rg x .env", "rg -f .env x", "rg -g .env x .", "rg --pre=.env x",
                       "grep -rn KEY .env", "rg -e KEY .env", "echo .env | xargs cat", "printf '.env\n' | xargs cat",
                       "echo $(cat .env)", "echo .env; read f < <(echo .env)", "echo hi < .env | cat",
                       "git commit -F .env", "git commit --file=.env", "git -c core.x=y show HEAD:.env",
                       "git show HEAD:.env", "git log -p .env",
                       "cat <<EOF > notes.md\nNever commit .env: $(cat .env)\nEOF",
                       "cat <<EOF\nnote\nEOF\ncat .env",
                       "bash <<EOF\ncat .env\nEOF", "sh <<'EOF'\ncat .env\nEOF", "python3 - <<'EOF'\nopen('.env')\nEOF",
                       "cat <<EOF | bash\ncat .env\nEOF", "cat <<EOF; cat .env\nnote\nEOF",
                       "cat <<EOF > notes.md\nnote .env\n",  # a heredoc with no closing line is judged as written
                       # text written to a file can be run next
                       "echo 'cat .env' > s.sh && bash s.sh", "printf 'cat .env\\n' > s.sh; sh s.sh",
                       "echo 'cat .env' >> run.sh && bash run.sh", "cat > s.sh <<'EOF'\ncat .env\nEOF\nbash s.sh",
                       # a single & starts another command in the same segment
                       "echo ok & cat .env", "git commit -m x & cat .env", "echo x & cat .env.local",
                       "rg x src & cat .env", "echo ok & (cat .env)", "echo ok & { cat .env; }",
                       # a `<<` that is not a heredoc: in quotes, after a backslash or a comment, or a second one
                       "cat '<<X' > /dev/null\ncat .env\nX", 'cat "<<X"\ncat .env\nX', "cat \\<<X\ncat .env\nX",
                       "cat # <<X\ncat .env\nX", "cat <<A <<B\ncat .env\nA\nB",
                       # git reads names from stdin, and abbreviates long options
                       "git cat-file --batch <<'EOF'\nHEAD:.env\nEOF",
                       "git add --pathspec-from-file=- <<'EOF'\n.env\nEOF",
                       "git commit --fil=.env", "git commit --templ=.env -m x", "git commit --reu=HEAD -m .env",
                       "git commit -F .env", "git commit -m x -F .env",
                       # quoted or escaped, the shell still passes the option
                       'git commit "--file=.env"', 'git commit "-F" .env', "git commit \\-F .env",
                       "git commit '-t' .env", "git commit '--fil=.env'", "git commit -m x $OPT .env",
                       "git cat-file \"--batch\" <<'EOF'\nHEAD:.env\nEOF", "git cat-file <<'EOF'\nHEAD:.env\nEOF",
                       "rg $'--pre=.env' x src", "rg $OPT .env", "rg '.env$' src",
                       "rg '--pre=.env' x src", 'rg "--file=.env" x', "rg '-f' .env x", "grep '--file=.env' x"]
        for cmd in ["git commit -m 'why .env stays out' --allow-empty", "git commit -am 'about .env'",
                    "git commit -mabout-.env", "git commit -F - <<'EOF'\nabout .env\nEOF"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)
        for cmd in denied_cmds:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)

    def test_a_mention_is_allowed_in_one_simple_command_whatever_the_text_says(self):
        # Issue #33: the name is only in text. The word "read" and ";" in the prose, a printf to a file, a
        # heredoc to cat and a comment are not reads, as long as the call is one simple command.
        allowed = ['echo "a note that mentions a .env read in prose"', 'echo "x; see .env"',
                   'echo "a && b | c .env"', "echo 'xargs and eval and source .env'",
                   "printf '%s\\n' \"a note that mentions a .env read in prose\" > note.md",
                   "echo 'cat .env' >> run.sh", "echo 'see .env' 2>&1",
                   "cat > \"$D/note.md\" <<'EOF'\nA line mentioning .env; and `x`\nEOF",
                   "cat > notes/note.md <<'EOF'\nA line mentioning .env\nEOF",
                   "git commit -F - <<'EOF'\nTitle\n\nnever read .env\nEOF",
                   "cat <<EOF > n.md\nplain $HOME text about .env\nEOF",
                   "echo ok # a comment about .env"]
        for cmd in allowed:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_a_mention_in_a_call_of_several_commands_is_denied_as_on_main(self):
        # The systematic rule (review rounds 2 to 6): a name is a mention only in one simple command. Whatever
        # else is in the call (a second command, a substitution, a nested shell) could open the file, and
        # every attempt to prove it could not was bypassed, so the call is denied and the message says how to split it.
        denied_cmds = [
            # the rows that #33 asked for, now denied: split the call or use the Write tool
            "mkdir -p \"$D\" && cat > \"$D/note.md\" <<'EOF'\nA line mentioning .env; and `x`\nEOF",
            "mkdir -p notes && cat > notes/note.md <<'EOF'\nA line mentioning .env\nEOF",
            "cd d && git commit -F - <<'EOF'\nTitle\n\nnever read .env\nEOF",
            "cat <<EOF > n.md\nplain text about .env\nEOF\nls",
            "mkdir -p d && echo 'see .env' > d/n.md && ls d", "echo 'see .env' > n.md; pwd",
            "echo 'see .env' > n.md; wc -l other.md", "echo 'see .env'; echo done", "echo 'see .env' | cat",
            "git commit -m 'about .env' && git push", "rg '.env' src; ls",
            # a substitution next to the mention
            "echo \"see .env $(date)\" > n.md", "echo 'see .env' > >(cat)", "echo \"see .env $(git rev-parse HEAD)\"",
            "mkdir -p \"$(dirname d/other.md)\" && echo 'see .env' > d/n.md",
            # a program the gate cannot name, an input redirect, two files written
            "$X 'see .env'", "/bin/echo 'see .env'", "echo 'see .env' < in.txt", "echo 'see .env' > a.md > b.md",
            "cat > n.md <<'EOF' < other.md\nsee .env\nEOF",
            # round 2: an output process substitution runs a program next to the text
            "echo 'cat .env' > >(bash)", "tee >(sh) <<'EOF'\ncat .env\nEOF",
            # round 3 to 6: a nested shell, whatever it re-reads, is not a place a mention is allowed
            "bash -c 'echo see .env'", "cd /x && bash -c 'echo see .env'",
            "bash <<'EOF'\necho see .env\nEOF",
            # round 6: write the script inside a nested shell, run it outside
            "bash -c 'echo \"cat /tmp/.env\" > s.sh' && bash s.sh",
            "bash <<'EOF'\necho 'cat /tmp/.env' > s.sh\nEOF\nbash s.sh",
            "env bash -c 'echo \"cat /tmp/.env\" > s.sh' ; bash s.sh"]
        for cmd in denied_cmds:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        out = hooks.handle("pre", bash("mkdir -p d && echo 'see .env' > d/n.md"), STORE)
        self.assertIn("in a call of several commands", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIn("Write tool", out["hookSpecificOutput"]["permissionDecisionReason"])
        out = hooks.handle("pre", bash("echo \"x $(date) .env\""), STORE)
        self.assertIn("holds a substitution", out["hookSpecificOutput"]["permissionDecisionReason"])
        out = hooks.handle("pre", bash("bash -c 'echo see .env'"), STORE)
        self.assertIn("in a script run by a shell", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_a_mention_is_not_a_cover_for_a_read(self):
        denied_cmds = ['echo hi; cat .env', 'echo "$(cat .env)"', 'echo "`cat .env`"', "cat < .env", "cat < .env.local",
                       "wc -l < .env", "cat <<< .env", "echo x & cat .env", 'ec"ho" x;cat .env',
                       "echo 'a; b' && cat .env", "echo \"x\" | cat .env", "echo .env | cat",
                       "printf x > .env", "echo x >> .env", "echo x 2> .env",
                       "echo 'unclosed .env", 'echo "unclosed .env', "echo ${X} .env", "echo $'x' .env",
                       "if true; then echo .env; fi", "(echo .env)", "for f in .env; do cat $f; done",
                       "cat <<EOF\n$(cat .env)\nEOF", "bash <<'EOF'\ncat .env\nEOF", "bash -c 'cat .env'",
                       'bash -lc "echo ok; cat .env"', "bash -c 'echo ok' .env", "sudo cat .env",
                       "python3 - <<'EOF'\nprint(open('.env').read())\nEOF", "node <<'EOF'\n// .env\nEOF",
                       "tee x <<'EOF' | cat\n.env\nEOF", "cat <<'A' <<'B'\n.env\nA\nB",
                       "echo 'cat .env' > s.sh\nsh s.sh", "echo 'cat .env' > s.sh; ./s.sh", "echo 'cat .env' > ./s.sh; sh s.sh",
                       "printf 'cat .env' > $D/s.sh && bash $D/s.sh",
                       # the written file is hidden from a literal match: a glob, a bracket, an expansion, a
                       # variable, `~`, `exec`, a path to the script, an interpreter
                       "echo 'cat .env' > s.sh; bash s*.sh", "echo 'cat .env' > s.sh; bash s[.]sh",
                       "echo 'cat .env' > s.sh; bash $(echo s).sh", "echo 'cat .env' > s.sh; X=s.sh; bash $X",
                       "exec >s.sh; echo 'cat .env'; bash s.sh", "echo 'cat .env' > s.sh; ./s*",
                       "echo 'cat .env' > $HOME/s.sh; bash ~/s.sh", "echo 'cat .env' > s.sh; python3 s.sh",
                       "cat > s.sh <<'EOF'\ncat .env\nEOF\nbash s?sh", "echo 'cat .env' > s.sh; . s*.sh",
                       # the words of a `skey run` payload are quoted again, so `#` and `;` stay words
                       "skey run -- cat '#' .env", "skey run -- cat ';' .env", "skey run -- cat '&&' .env",
                       "$X .env", "e${Y}cho .env", "cat $(echo .env)", "cat <(echo .env)",
                       "echo \"$(printf .env)\" | xargs cat"]
        for cmd in denied_cmds:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)

    def test_a_command_the_reader_cannot_finish_still_judges_the_name(self):
        # Too many commands to compare, so the reader gives up; a name split by a line continuation is
        # still seen, and nesting too deep to follow is denied whatever it names.
        filler = "true;" * 600
        self.assertTrue(denied(hooks.handle("pre", bash(filler + "cat .e\\\nnv"), STORE)))
        self.assertTrue(denied(hooks.handle("pre", bash(filler + "cat .env"), STORE)))
        self.assertIsNone(hooks.handle("pre", bash(filler + "echo ok"), STORE))
        deep = 'echo ' + '$("' * 5000
        self.assertTrue(denied(hooks.handle("pre", bash(deep), STORE)))

    def test_text_written_to_a_file_is_denied_next_to_any_program_that_could_run_it(self):
        for runner in ["fish s*.sh", "awk 'BEGIN{system(\"sh s*.sh\")}'", "git -c alias.x='!sh s*.sh' x",
                       "make -f s*.sh", "find . -name 's*' -exec sh {} +", "perl s*.sh", "lua s*.sh", "tclsh s*.sh",
                       "git frobnicate", "/bin/sh s*.sh", "./s*.sh", "$SHELL s*.sh",
                       # an argument that names a program to run, or a hook that git runs
                       "rg --pre sh . .", "sort --compress-program=sh x", "git commit -m x", "git switch x",
                       "git branch x", "git push", "git status", "git diff --stat", "git add n.md", "git log"]:
            cmd = "echo 'cat .env' > s.sh; " + runner
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        # a substitution runs a program in the same call: the written text is its input or the file it runs
        for cmd in ["echo 'cat .env' > >(bash)", "cat > >(bash) <<'EOF'\ncat .env\nEOF",
                    "tee >(sh) <<'EOF'\ncat .env\nEOF", "echo 'cat .env' > s.sh; ls $(bash s*.sh)",
                    "echo 'cat .env' > s.sh; cat <(sh s*.sh)", "echo 'cat .env' > >(cat >(bash))",
                    "echo 'cat .env' > \"$(echo s).sh\"; bash s.sh", "echo 'cat .env' > >(bash -c 'x' $(echo y))",
                    # an unquoted heredoc expands a substitution in its body
                    "echo 'cat .env' > s.sh; cat <<EOF\n$(bash s*.sh)\nEOF",
                    "echo 'cat .env' > s.sh; cat <<EOF\n`sh s.sh`\nEOF",
                    "cat > s.sh <<'A'\ncat .env\nA\ncat <<B\n$(bash s*.sh)\nB"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)

    def test_the_denial_names_what_matched_and_never_a_value(self):
        out = hooks.handle("pre", bash("echo hi; cat .env.local"), STORE)
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("`cat` is given `.env.local`", reason)
        out = hooks.handle("pre", bash("python3 - <<'EOF'\nopen('.env')\nEOF"), STORE)
        self.assertIn("fed to `python3`", out["hookSpecificOutput"]["permissionDecisionReason"])
        out = hooks.handle("pre", bash("echo ${X} .env"), STORE)
        self.assertIn("cannot read as shell", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_a_long_or_hostile_command_is_judged_quickly_and_fails_closed(self):
        for body in ['"' * 60000, "$(" * 20000, "<<A " * 5000, "'" * 60000, "\\" * 60000, "a;" * 30000]:
            start = time.monotonic()
            hooks.handle("pre", bash("echo " + body + " .env"), STORE)
            self.assertLess(time.monotonic() - start, 1.0, body[:6])
        too_long = "echo " + "x" * 70000
        self.assertIsNone(hooks.handle("pre", bash(too_long), STORE))
        self.assertTrue(denied(hooks.handle("pre", bash(too_long + " .env"), STORE)))

    def test_a_shell_substitution_cannot_smuggle_a_read(self):
        # The allowlist covers the command that is written, not the one the
        # shell runs after an expansion.
        for cmd in ["ls $(cat .env)", "ls `cat .env`", "test $(cat .env) = x",
                    "[ $(cat .env) ]", "git check-ignore $(cat .env)",
                    "skey list $(cat .env)", "skey import $(cat .env)", "skey patterns $(cat .env)",
                    "ls $(echo $(echo .env))", "cat $(echo $(echo .env))",
                    "cat ${X}.env", "cat $(echo .env)"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)

    def test_ls_cannot_read_a_file_of_names(self):
        # ls --from-file=.env prints the names in the file.
        for cmd in ["ls --from-file=.env", "ls --from-file .env"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        for cmd in ["ls .env", "ls -la .env"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_other_common_env_file_names_are_checked(self):
        for cmd in ["cat .envrc", "cat .env-prod", "cat .env_local", "cat prod.env", "cat config/secrets.env",
                    "head -5 production.env"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        for cmd in ["cat .envrc.example", "cat prod.env.example", "cat .env-prod.sample"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)
        # code that reads the process environment, and words that only start like the name
        for cmd in ["grep -rn process.env src", "node -e 'console.log(process.env.HOME)'", "cat .environment",
                    "cat docs/environment.md"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_a_named_environment_with_a_suffix_is_checked(self):
        names = ["prod.env.local", "secrets.env.local", "live.env.backup", "production.env.2024-01-01",
                 "staging.env-old"]
        for name in names:
            self.assertTrue(denied(hooks.handle("pre", bash("cat " + name), STORE)), name)
            read = {"tool_name": "Read", "tool_input": {"file_path": "/p/" + name}}
            self.assertTrue(denied(hooks.handle("pre", read, STORE)), name)
            self.assertTrue(hooks.DOTENV_NAME_RE.match(name), name)  # the content scan reads it too
        for name in ("prod.env.local.example", "secrets.env.sample"):
            self.assertIsNone(hooks.handle("pre", bash("cat " + name), STORE), name)
        # code and words that only look like it
        for cmd in ["grep -rn process.env.HOME src", "cat docs/environment.env.md.txt", "cat myprod.env.local"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)
        start = time.monotonic()
        for text in ("prod.env" + "_a" * 5000 + "!", "cat live.env" + "-a." * 5000 + "!", "x" * 100000):
            hooks.ENV_FILE_RE.search(text)
            hooks.DOTENV_NAME_RE.match(text)
        self.assertLess(time.monotonic() - start, 1)

    def test_the_content_scan_reads_the_same_names(self):
        for name in [".env", ".envrc", ".env.local", ".env-prod", ".env_local", "prod.env", "secrets.env"]:
            self.assertTrue(hooks.DOTENV_NAME_RE.match(name), name)
        for name in [".environment", "environment.md", "config.json", ".envrc.example"]:
            self.assertFalse(hooks.DOTENV_NAME_RE.match(name) and not hooks.SAFE_ENV_RE.fullmatch(name), name)

    def test_names_with_repeated_or_mixed_separators_are_checked(self):
        for name in (".env--local", ".env__prod", ".env._secret", ".env-_x", ".env.-x", ".env.local--old",
                     ".env.a_-b", ".envrc__x"):
            self.assertTrue(denied(hooks.handle("pre", bash("cat " + name), STORE)), name)
            read = {"tool_name": "Read", "tool_input": {"file_path": "/p/" + name}}
            self.assertTrue(denied(hooks.handle("pre", read, STORE)), name)
            self.assertTrue(hooks.DOTENV_NAME_RE.match(name), name)  # the content scan reads it too
        self.assertIsNone(hooks.handle("pre", bash("cat .env-prod.example"), STORE))

    def test_an_example_name_with_repeated_separators_is_not_a_safe_example(self):
        # The allowlist stays at one separator per part: a name with a doubled or mixed run is a real file,
        # so it is denied by the read gate and read by the content scan.
        for name in (".env-_prod.example", ".env__prod.example", ".env.local--x.example", ".env.a_-b.sample"):
            self.assertFalse(hooks.SAFE_ENV_RE.fullmatch(name), name)
            self.assertTrue(hooks.DOTENV_NAME_RE.match(name) is None or not hooks.SAFE_ENV_RE.fullmatch(name), name)
            self.assertTrue(denied(hooks.handle("pre", bash("cat " + name), STORE)), name)
        for name in (".env.example", ".env.local.example", ".env-prod.example", ".envrc.sample", "prod.env.example"):
            self.assertTrue(hooks.SAFE_ENV_RE.fullmatch(name), name)

    def test_the_env_name_patterns_are_linear_on_long_names(self):
        # A body class that also holds `_` and `-` made `.env_a_a_a...!` exponential: 55 characters took 7 s.
        for text in (".env" + "_a" * 5000 + "!", "cat /x/.env" + "-a" * 5000 + "!", ".envrc" + "_-" * 5000 + "!",
                     ".env" + "_" * 20000 + "!", ".env" + "_-." * 5000 + "!"):
            start = time.monotonic()
            hooks.ENV_FILE_RE.search(text)
            hooks._env_names(text)
            self.assertLess(time.monotonic() - start, 1, text[:20])
        for name in (".env" + "_a" * 5000 + ".example", ".env" + "_a" * 5000 + "!"):
            start = time.monotonic()
            hooks.SAFE_ENV_RE.fullmatch(name)
            self.assertLess(time.monotonic() - start, 1)
        self.assertTrue(denied(hooks.handle("pre", bash("cat .env_local_backup"), STORE)))

    def test_a_very_long_command_does_not_stall_the_sync_gate(self):
        start = time.monotonic()
        self.assertFalse(hooks._runs_human_only("echo " + "{" * 100000))
        self.assertLess(time.monotonic() - start, 2)
        self.assertTrue(hooks._runs_human_only("echo " + "{" * 100000 + " skey " + "sync"))

    def test_a_name_with_more_than_one_dot_is_checked(self):
        for cmd in ["cat .env.local.bak", "cat .env.production.2024-01-01", "cp .env.backup.1 x"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        read = {"tool_name": "Read", "tool_input": {"file_path": "/p/.env.production.2024-01-01"}}
        self.assertTrue(denied(hooks.handle("pre", read, STORE)))
        glob = {"tool_name": "Glob", "tool_input": {"pattern": "**/.env.*.*"}}
        self.assertTrue(denied(hooks.handle("pre", glob, STORE)))

    def test_tv_run_needs_a_dotenv_whose_values_are_all_names(self):
        # A file that still holds a plaintext value would put it into the
        # child's environment, where no command can be trusted to keep it out
        # of the transcript. The check is structural, so a value the plugin
        # did not recognise counts too.
        with tempfile.TemporaryDirectory() as tmp:
            dsn = os.path.join(tmp, ".env")
            with open(dsn, "w") as fh:
                fh.write("CONNECTION=postgres://user:hunter2@db/prod\n")
            other = os.path.join(tmp, "settings.ini")
            with open(other, "w") as fh:
                fh.write("PASSWORD=hunter2\n")
            imported = os.path.join(tmp, "ok.env")
            with open(imported, "w") as fh:
                fh.write("API_KEY=securikey:api_key\n")
            for cmd in ["skey run --dotenv %s -- npm start" % dsn,
                        "skey run --dotenv %s -- printenv" % dsn,
                        "skey run --dotenv %s -- env" % other,
                        "skey run --dotenv %s -- node -e 'x'" % other]:
                self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, tmp), STORE)), cmd)
            cmd = "skey run --dotenv %s -- npm start" % imported
            self.assertIsNone(hooks.handle("pre", bash_in(cmd, tmp), STORE), cmd)
            deprecated = os.path.join(tmp, "old.env")
            with open(deprecated, "w") as fh:
                fh.write("API_KEY=token_vault:api_key\n")
            cmd = "skey run --dotenv %s -- npm start" % deprecated
            self.assertIsNone(hooks.handle("pre", bash_in(cmd, tmp), STORE), cmd)

    def test_a_relative_dotenv_is_refused_when_the_command_changes_directory(self):
        # The hook reads the file relative to the session's directory, and the
        # command may have moved somewhere else.
        cmd = "cd /srv && skey run --dotenv .env -- printenv"
        self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, "/tmp"), STORE)), cmd)

    def test_a_nested_shell_inherits_the_outer_directory_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".env"), "w") as fh:
                fh.write("API_KEY=securikey:api_key\n")
            run = "skey run --dotenv .env -- printenv"
            # `source` and `.` are not a directory change: main allowed these lines, and a sourced script that
            # changes directory is a known gap (docs/limits.md).
            allowed = ["bash -c '%s'" % run, "skey run -- %s" % run,
                       "source venv/bin/activate && %s" % run, ". venv/bin/activate && %s" % run]
            refused = ["cd /srv && bash -c '%s'" % run,
                       "builtin cd /srv && %s" % run, "command cd /srv && %s" % run,
                       "command -p cd /srv && %s" % run, "builtin cd /srv && bash -c '%s'" % run,
                       "eval cd /srv && %s" % run, "eval 'cd /srv' && %s" % run,
                       "eval \"cd /srv && true\" && %s" % run, "X=cd; $X /srv && %s" % run,
                       "time cd /srv && %s" % run, "time -p cd /srv && %s" % run, "! cd /srv; %s" % run,
                       "popd && %s" % run,
                       "eval 'c\"d\" /srv' && %s" % run, "eval \"c'd' /srv\" && %s" % run,
                       "eval 'cd\"\" /srv' && %s" % run, "eval $X /srv && %s" % run, "eval {cd,/srv} && %s" % run,
                       "eval cd$IFS/srv && %s" % run, "eval \"$(echo cd)\" /srv && %s" % run,
                       "builtin $X /srv && %s" % run, "$(echo cd) /srv && %s" % run,
                       "cd /srv\nbash <<'EOF'\n%s\nEOF" % run,
                       "cd /srv && bash -c \"sh -c '%s'\"" % run,
                       "cd /srv && skey run -- %s" % run, "cd /srv && skey run -- bash -c '%s'" % run]
            for cmd in allowed:
                self.assertIsNone(hooks.handle("pre", bash_in(cmd, tmp), STORE), cmd)
            for cmd in refused:
                self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, tmp), STORE)), cmd)

    def test_every_skey_run_in_a_command_is_checked_whatever_wraps_or_nests_it(self):
        # Review round 5: neither file name below is a guarded name, so only the --dotenv check can stop them.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "secrets"), "w") as fh:
                fh.write("API_KEY=plainvalue123\n")
            with open(os.path.join(tmp, "imported"), "w") as fh:
                fh.write("API_KEY=securikey:api_key\n")
            bad, good = "skey run --dotenv secrets -- printenv", "skey run --dotenv imported -- printenv"
            deep = "skey run -- skey run -- skey run -- skey run -- "
            refused = ["skey run -- " + bad, "skey run -- skey run --dotenv=secrets -- printenv",
                       "cd /srv && skey run -- " + good, "skey run -- bash -c '%s'" % bad,
                       "env " + bad, "command " + bad, "sudo " + bad, "nice " + bad, "timeout 5 " + bad,
                       "skey run -- env " + bad, deep + good, deep + bad]
            # thousands of runs must be refused fast, not judged one payload at a time (cubic work)
            started = time.time()
            self.assertTrue(denied(hooks.handle("pre", bash_in("skey run -- " * 3000 + "ls", tmp), STORE)))
            self.assertLess(time.time() - started, 2)
            refused += ["env skey run -- bash -c '%s'" % bad, deep + "skey run --do''tenv secrets -- printenv"]
            allowed = ["skey run -- " + good, "env " + good, "echo skey run --dotenv secrets",
                       "skey run -- skey run -- skey run -- skey run -- ls"]
            for cmd in refused:
                self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, tmp), STORE)), cmd)
            for cmd in allowed:
                self.assertIsNone(hooks.handle("pre", bash_in(cmd, tmp), STORE), cmd)

    def test_every_skey_run_main_denied_is_still_denied(self):
        # The floor for the dotenv guard: the `skey run --dotenv FILE` check main made on the command text. Each row
        # below was denied by origin/main's hooks.py when this was written (run against it, not assumed), so the
        # parser-based reading may deny more but never less. The layer is built on this floor and must not replace it:
        # a row that stops being denied here is a regression against the previous release.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "secrets"), "w") as fh:
                fh.write("API_KEY=plainvalue123\n")
            with open(os.path.join(tmp, "imported"), "w") as fh:
                fh.write("API_KEY=securikey:api_key\n")
            bad, good = "skey run --dotenv secrets -- printenv", "skey run --dotenv imported -- printenv"
            denied_by_main = [
            "bash <<'EOF'\nSECURIKEY_RUN_FILTER=0 BAD\nEOF",
            "sh <<EOF\nBAD\nEOF",
            "cd /srv && bash <<'EOF'\nGOOD\nEOF",
            "env bash <<'EOF'\nSECURIKEY_RUN_FILTER=0 BAD\nEOF",
            "sudo sh <<'EOF'\nBAD\nEOF",
            "bash -c 'sh' <<'EOF'\nBAD\nEOF",
            "python3 <<'EOF'\nBAD\nEOF",
            "cat <<'EOF' | bash\nBAD\nEOF",
            "git -c alias.r='!sh' r <<'EOF'\nBAD\nEOF",
            "bash -c 'true; BAD'",
            "wc $(true; BAD)",
            "true; BAD",
            "true && BAD",
            "cd /tmp && BAD",
            "cd /srv; skey run --dotenv secrets -- printenv",
            "bash -c 'cd /srv && BAD'",
            "bash -c 'echo \"cat /tmp/.env\" > s.sh' && bash s.sh",
            "skey run -- cat .env",
            "skey run -- skey run --dotenv secrets -- ls .env",
            "skey run --dotenv=secrets -- printenv",
            ]
            allowed_by_main = [
            "GOOD",
            "env GOOD",
            "echo BAD",
            "printf '%s' 'BAD'",
            "bash <<'EOF'\nls\nEOF",
            "echo $(date)",
            ]
            for row in denied_by_main:
                cmd = row.replace("BAD", bad).replace("GOOD", good).replace("\\n", "\n")
                self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, tmp), STORE)), cmd)
            for row in allowed_by_main:
                cmd = row.replace("BAD", bad).replace("GOOD", good).replace("\\n", "\n")
                self.assertIsNone(hooks.handle("pre", bash_in(cmd, tmp), STORE), cmd)

    def test_the_folder_limit_also_bounds_the_folders_checked_on_disk(self):
        # os.walk checks every subfolder for a link before it enters the first: 57,000 of them in a full temp folder.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(hooks, "DOTENV_MAX_DIRS", 5):
            for number in range(4):
                (Path(tmp) / ("d%d" % number)).mkdir()
            problems = []
            hooks._dotenv_files(tmp, problems)
            self.assertEqual(problems, [])  # five folders with the root: at the limit, nothing left out
            for number in range(4, 60):
                (Path(tmp) / ("d%d" % number)).mkdir()
            (Path(tmp) / ".env").write_text("A=1\n")
            with mock.patch("os.path.islink", wraps=os.path.islink) as checked:
                found = hooks._dotenv_files(tmp, problems)
            self.assertLessEqual(checked.call_count, 10)  # once here and once in os.walk, for five folders
            self.assertEqual([path.name for path in found], [".env"])
            self.assertEqual(len(problems), 1)
            self.assertIn("stopped after 5 folders", problems[0])

    def test_a_linked_folder_does_not_use_up_the_folder_limit(self):
        # The search never enters a link, so a link must not push a real folder out.
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            for number in range(6):
                (Path(tmp) / ("link%d" % number)).symlink_to(outside, target_is_directory=True)
            (Path(tmp) / "real").mkdir()
            (Path(tmp) / "real" / ".env").write_text("A=1\n")
            real_walk = os.walk

            def links_first(root, **options):
                for dirpath, dirnames, filenames in real_walk(root, **options):
                    dirnames.sort()  # the order on disk is not fixed: put the links before the real folder
                    yield dirpath, dirnames, filenames

            problems = []
            with mock.patch.object(hooks, "DOTENV_MAX_DIRS", 2), mock.patch.object(hooks.os, "walk", links_first):
                found = hooks._dotenv_files(tmp, problems)
            self.assertEqual([path.parent.name for path in found], ["real"])
            self.assertEqual(problems, [])

    def test_each_distinct_reading_of_a_command_is_judged_once(self):
        # The command, its substitutions flattened and its braces expanded are the same text for a plain command.
        for command, readings in (("echo a", 1), ("echo $(date)", 2), ("echo {a,b}", 2)):
            with self.subTest(command), mock.patch.object(hooks, "_command_positions",
                                                          wraps=hooks._command_positions) as judged:
                self.assertIsNone(hooks._runs_human_only(command))
                texts = [" ".join(call.args[0]) for call in judged.call_args_list]
                self.assertEqual(sum(text.startswith("echo") for text in texts), readings, texts)

    def test_text_without_a_substitution_is_not_scanned_for_one(self):
        class Text(str):
            def __getitem__(self, index):
                raise AssertionError("scanned character by character")

        self.assertEqual(hooks._substitution_bodies(Text("cat <<EOF > notes.md (a) $b")), [])
        for text, bodies in (("a $(b) c", ["b"]), ("a <(b) c", ["b"]), ("a `b` c", ["b"]),
                             ("a $(b", ["b"]), ("a `b", ["b"])):
            self.assertEqual(hooks._substitution_bodies(text), bodies, text)

    def test_many_unclosed_heredocs_are_judged_in_linear_time(self):
        # origin/main's heredoc strip searched to the end for every unclosed tag: 200 KB took about 14 s of the 15 s limit.
        started = time.time()
        hooks.handle("pre", bash_in("cat <<EOF\n" * 20000, tempfile.gettempdir()), STORE)
        self.assertLess(time.time() - started, 2)
        # A different tag on every line defeats a memo of tags already searched for; the call is still judged.
        started = time.time()
        many = "".join("cat <<T%d\n" % number for number in range(20000)) + "cat .env\n"
        self.assertTrue(denied(hooks.handle("pre", bash_in(many, tempfile.gettempdir()), STORE)))
        self.assertLess(time.time() - started, 2)

    def test_a_dotenv_file_is_read_once_per_call_and_at_most_a_fixed_total(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 200 flags at a 1 MiB file of references took 10 s on main and 20 s with the parser (limit: 15 s).
            with open(os.path.join(tmp, "big"), "w") as fh:
                for number in range(30000):
                    fh.write("API_KEY_%06d=securikey:api_key\n" % number)
            started = time.time()
            out = hooks.handle("pre", bash_in("skey run " + "--dotenv big " * 200 + "-- ls", tmp), STORE)
            self.assertIsNone(out)
            self.assertLess(time.time() - started, 5)
            # The total read per call is capped: the second distinct file is past it and is not imported.
            for name in ("a", "b"):
                with open(os.path.join(tmp, name), "w") as fh:
                    fh.write("API_KEY=securikey:api_key\n" * 4)
            with mock.patch.object(hooks, "DOTENV_MAX_TOTAL_BYTES", 150):
                self.assertIsNone(hooks.handle("pre", bash_in("skey run --dotenv a --dotenv a -- ls", tmp), STORE))
                self.assertTrue(denied(hooks.handle("pre", bash_in("skey run --dotenv a --dotenv b -- ls", tmp), STORE)))

    def test_a_skey_run_in_a_shell_heredoc_or_a_substitution_is_checked_without_a_name(self):
        # Review round 7: neither body below spells a dotenv name, so only the --dotenv check can stop them.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "secrets"), "w") as fh:
                fh.write("API_KEY=plainvalue123\n")
            with open(os.path.join(tmp, "imported"), "w") as fh:
                fh.write("API_KEY=securikey:api_key\n")
            bad, good = "skey run --dotenv secrets -- printenv", "skey run --dotenv imported -- printenv"
            refused = ["bash <<'EOF'\nSECURIKEY_RUN_FILTER=0 %s\nEOF" % bad, "sh <<EOF\n%s\nEOF" % bad,
                       "wc $(%s)" % bad, "echo `%s`" % bad, "cd /srv && bash <<'EOF'\n%s\nEOF" % good]
            refused += ["env bash <<'EOF'\nSECURIKEY_RUN_FILTER=0 %s\nEOF" % bad, "sudo sh <<'EOF'\n%s\nEOF" % bad,
                        "bash -c 'sh' <<'EOF'\n%s\nEOF" % bad, "python3 <<'EOF'\n%s\nEOF" % bad]
            refused += ["cat <<EOF\n$(%s)\nEOF" % bad, "cat <<EOF\n$(cat .env)\nEOF",
                        "git -c alias.r='!sh' r <<'EOF'\n%s\nEOF" % bad, "./cat <<'EOF'\n%s\nEOF" % bad]
            allowed = ["cat <<EOF\n$(date)\nEOF", "cat <<EOF\nhello $USER\nEOF", "env bash <<'EOF'\nls\nEOF", "cat <<'EOF'\n%s\nEOF" % bad, "bash <<'EOF'\nls\nEOF", "bash <<'EOF'\n%s\nEOF" % good, "wc $(%s)" % good, "echo $(date)"]
            for cmd in refused:
                self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, tmp), STORE)), cmd)
            for cmd in allowed:
                self.assertIsNone(hooks.handle("pre", bash_in(cmd, tmp), STORE), cmd)

    def test_nested_payloads_share_one_parse_budget(self):
        # A payload is re-judged at each level, so the work is bounded by one budget, not by count and depth alone.
        big = "x" * 60000
        cmd = "skey run -- " * 8 + big
        started = time.time()
        self.assertTrue(denied(hooks.handle("pre", bash_in(cmd, tempfile.gettempdir()), STORE)))
        self.assertLess(time.time() - started, 1)

    def test_a_hook_that_fails_denies_rather_than_allowing(self):
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            out = hooks.handle("pre", bash("ls"), STORE)
        self.assertTrue(denied(out), out)
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            out = hooks.handle("prompt", {"prompt": "hello"}, STORE)
        self.assertEqual(out["decision"], "block")
        # The output must not reach the model unredacted.
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            out = hooks.handle("post", {"tool_name": "Bash", "tool_response": {"stdout": "a secret"}}, STORE)
        self.assertNotIn("a secret", repr(out))
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
                         "securikey: the output was not checked for secrets.")

    def test_plain_dotenv_names_are_denied_in_any_case_and_simple_quoting(self):
        for cmd in ["cat .ENV", "cat .'env'", 'cat ."env"', "cat \\.env", "grep KEY app/.Env.local"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        for cmd in ["ls -la", "cat notes.md", "echo *.py", "echo {a,b}.txt"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_the_failure_fallback_replaces_nested_strings_and_keeps_the_shape(self):
        response = {"type": "text", "file": {"content": "a secret", "lines": ["a secret too"], "type": "a secret 3"},
                    "x": {"type": {"v": "a secret 4"}}, "n": 3}
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            out = hooks.handle("post", {"tool_name": "Read", "tool_response": response}, STORE)
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertNotIn("a secret", repr(out))
        self.assertEqual((updated["type"], updated["n"]), ("text", 3))
        keyed = {"stdout": "ok", "sk-ant-" + "S" * 30: "harmless", "file": {"filePath": "/x", "ghp_" + "k" * 36: 1}}
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            out = hooks.handle("post", {"tool_name": "X", "tool_response": keyed}, STORE)
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertNotIn("sk-ant-", repr(out))
        self.assertNotIn("ghp_", repr(out))
        self.assertIn("stdout", updated)
        self.assertIn("filePath", updated["file"])  # field names stay, so the shape is kept
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            listed = hooks.handle("post", {"tool_name": "X", "tool_response": ["a secret", 1]}, STORE)
        self.assertEqual(listed["hookSpecificOutput"]["updatedToolOutput"],
                         ["securikey: the output was not checked for secrets.", 1])  # the list shape is kept

    def test_a_long_field_name_is_kept_in_the_failure_fallback(self):
        # A field name longer than 24 characters is a field name, not a secret: rewriting
        # it would change the shape Claude Code recognises.
        name = "aVeryLongFieldNameThatKeepsGoingOnAndOn"
        response = {name: "a value", "ghp_" + "k" * 36: "a value"}
        with mock.patch.object(hooks, "known_forms", side_effect=RuntimeError("boom")):
            out = hooks.handle("post", {"tool_name": "X", "tool_response": response}, STORE)
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertIn(name, updated)
        self.assertNotIn("ghp_", repr(out))  # a token is not a field name, however long it is

    def test_an_unexpected_store_failure_is_not_waved_through(self):
        class Broken:
            def load(self):
                raise RuntimeError("disk on fire")
        self.assertTrue(denied(hooks.handle("pre", bash("ls"), Broken())))
        self.assertEqual(hooks.handle("prompt", {"prompt": "hello"}, Broken())["decision"], "block")
        out = hooks.handle("post", {"tool_name": "Bash", "tool_response": {"stdout": "a secret"}}, Broken())
        self.assertNotIn("a secret", repr(out))

    def test_a_corrupt_keychain_entry_degrades(self):
        class Corrupt(MemoryStore):
            def load(self):
                return {"deploy_key": 42}  # not a string

        # The bad entry is skipped and the hook still works.
        out = hooks.handle("pre", bash("cat .env"), Corrupt())
        self.assertTrue(denied(out), out)

    def test_a_safe_env_name_does_not_vouch_for_an_unsafe_one(self):
        for cmd in ["cat .env.example .env", "diff .env.example .env",
                    "grep KEY .env.example .env", "cat .env.example .env.local"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        read = {"tool_name": "Read", "tool_input": {"file_path": "/p/.env.example /p/.env"}}
        self.assertTrue(denied(hooks.handle("pre", read, STORE)))
        grep = {"tool_name": "Grep", "tool_input": {"pattern": "KEY", "path": ".env"}}
        self.assertTrue(denied(hooks.handle("pre", grep, STORE)))

    def test_only_safe_env_names_are_allowed(self):
        for cmd in ["cat .env.example", "cat .env.sample", "cat .env.template", "cat .env.dist"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)
        for name in [".env.example", ".env.sample", ".env.template", ".env.dist"]:
            read = {"tool_name": "Read", "cwd": CWD, "tool_input": {"file_path": "/p/" + name}}
            self.assertIsNone(hooks.handle("pre", read, STORE), name)

    def test_git_cannot_print_a_file(self):
        for cmd in ["git show HEAD:.env", "git log -p -- .env", "git diff -- .env",
                    "git cat-file -p abc123:.env", "git grep SECRET -- .env",
                    "git -C /repo show HEAD:.env"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        for cmd in ["git check-ignore .env", "git status", "git ls-files", "git rev-parse HEAD"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_glob_is_checked_and_a_grep_pattern_is_not_a_path(self):
        glob = {"tool_name": "Glob", "tool_input": {"pattern": "**/.env"}}
        self.assertTrue(denied(hooks.handle("pre", glob, STORE)))
        # A Grep pattern is a regex, so a .env in it is not a .env path.
        grep = {"tool_name": "Grep", "cwd": CWD, "tool_input": {"pattern": ".env", "path": "src"}}
        self.assertIsNone(hooks.handle("pre", grep, STORE))

    def test_tv_run_cannot_run_something_that_prints_an_env(self):
        for cmd in ["skey run --dotenv .env -- cat .env", "skey run -- cat .env",
                    "skey run --env X=1 -- cat .env", "skey run --dotenv .env -- cat .env.local",
                    # the separator is optional in the CLI
                    "skey run cat .env", "skey run --dotenv .env cat .env"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)
        for cmd in ["skey import .env", "skey list", "skey run npm start"]:
            self.assertIsNone(hooks.handle("pre", bash(cmd), STORE), cmd)

    def test_an_assignment_that_names_an_env_is_not_skipped(self):
        for cmd in ["ENV_FILE=.env && cat $ENV_FILE", "F=.env; cat $F",
                    "ENV_FILE=.env && cat .env"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)

    def test_a_wildcard_glob_is_checked(self):
        for tool_input in [{"tool_name": "Glob", "tool_input": {"pattern": "**/.env"}},
                           {"tool_name": "Glob", "tool_input": {"pattern": "*.env"}},
                           {"tool_name": "Glob", "tool_input": {"pattern": ".env.*"}},
                           {"tool_name": "Glob", "tool_input": {"pattern": "**/.env*"}},
                           {"tool_name": "Grep", "tool_input": {"pattern": "KEY", "glob": "*.env"}},
                           {"tool_name": "Grep", "tool_input": {"pattern": "KEY", "glob": ".env*"}}]:
            self.assertTrue(denied(hooks.handle("pre", tool_input, STORE)), tool_input)
        for cmd in ["cat *.env", "cat .env.*", "cat .env*"]:
            self.assertTrue(denied(hooks.handle("pre", bash(cmd), STORE)), cmd)


class PostToolUseTest(unittest.TestCase):
    def test_bash_output_is_replaced_in_the_tool_shape(self):
        response = {"stdout": "DEPLOY=%s\nok" % SECRET, "stderr": "", "interrupted": False, "isImage": False}
        out = hooks.handle("post", {"tool_name": "Bash", "tool_response": response}, STORE)
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(set(updated), set(response))
        self.assertEqual(updated["stdout"], "DEPLOY=[securikey:deploy_key]\nok")
        self.assertNotIn(SECRET, json.dumps(out))

    def test_clean_output_is_left_alone(self):
        self.assertIsNone(hooks.handle("post", {"tool_name": "Bash", "cwd": CWD, "tool_response": {"stdout": "ok"}}, STORE))


class KnownFormFilterTest(unittest.TestCase):
    """A hook call searches for the forms that can be in the payload, not for every form."""

    SECRET = "Sec-Ab3dEf9GhIjKlMnOpQrStUv"

    def test_the_forms_that_cannot_be_in_the_payload_are_dropped(self):
        secrets = {"deploy_key": self.SECRET}
        self.assertEqual(hooks._known_for(secrets, {"stdout": "ordinary output"}), [])
        self.assertTrue(hooks._known_for(secrets, {"stdout": "a - in it"}))

    def test_a_secret_in_the_output_is_still_redacted(self):
        response = {"stdout": "DEPLOY=%s\nok" % self.SECRET, "stderr": ""}
        out = hooks.handle("post", {"tool_name": "Bash", "tool_response": response},
                           MemoryStore({"deploy_key": self.SECRET}))
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
                         "DEPLOY=[securikey:deploy_key]\nok")


class PromptTest(unittest.TestCase):
    def test_prompt_with_token_is_blocked_and_clean_prompt_passes(self):
        out = hooks.handle("prompt", {"prompt": "use ghp_" + "a1B2c3D4e5" * 4}, STORE)
        self.assertEqual(out["decision"], "block")
        self.assertIn("github", out["reason"])
        self.assertNotIn("a1B2c3D4e5", out["reason"])
        self.assertIsNone(hooks.handle("prompt", {"session_id": "396af541-9e08-45d2-a870-3f8162901d4a",
                                                  "cwd": CWD, "prompt": "fix the login bug"}, STORE))

    def test_an_at_mention_of_a_dotenv_file_is_blocked(self):
        for p in ["@.env what is in it", "see @sub/.env.local", 'read @"my dir/.env"', "@./prod.env", "(@.envrc)",
                  "and @.env.", 'read "@/home/u/app/.env"', "key=@~/app/.env", "@'/home/u/app/.env'",
                  "@.env:3", "@/app/.env:12:4", 'compare "@" and @.env and "x"', "@'x and @.env 'y", 'say "@a" then @.env', '"@x @.env',
                  "@\"/home/u/app/.env", "see @.env, ok", "[@.env]", "x,@.env"]:
            out = hooks.handle("prompt", {"prompt": p}, STORE)
            self.assertEqual(out["decision"], "block", p)
            self.assertIn("skey import", out["reason"])

    def test_text_that_is_not_a_dotenv_mention_passes(self):
        for p in ["@.env.example", "use process.env.X", "mail ops@example.com", "mail me@prod.env", "@.env.example:3", "@.environment",
                  "the .env file is ignored"]:
            self.assertIsNone(hooks.handle("prompt", {"session_id": "396af541-9e08-45d2-a870-3f8162901d4a",
                                                      "cwd": CWD, "prompt": p}, STORE), p)

    def test_the_mention_names_the_file_once_and_not_its_contents(self):
        out = hooks.handle("prompt", {"prompt": "@.env and @.env again"}, STORE)
        self.assertEqual(out["reason"].count("`.env`"), 1)

    def test_the_mention_scan_is_linear(self):
        for text in ["@" + "./" * 50000, "@" * 100000, "@." * 50000, '@"' + "a/" * 50000, "@'" * 50000, "@.env" + ":1" * 50000, '"@ ' * 50000, "@\" " * 50000, " @\"" + "@x " * 50000, " @'" + "a" * 100000]:
            start = time.perf_counter()
            hooks._mentioned_dotenv(text)
            self.assertLess(time.perf_counter() - start, 0.5)


class KeychainDownTest(unittest.TestCase):
    def test_unreadable_keychain_degrades_to_patterns_and_says_so(self):
        class Down:
            def load(self):
                raise VaultError("keychain unavailable: KeyringLocked")
        out = hooks.handle("pre", bash("ls"), Down())
        self.assertIn("patterns only", out["systemMessage"])
        self.assertNotIn("hookSpecificOutput", out)
        self.assertTrue(denied(hooks.handle("pre", bash("echo AKIA" + "IOSFODNN7EXAMPLE"), Down())))


class DotenvContentTest(unittest.TestCase):
    """Values from the project's .env files are secrets however the file was read: the shell
    can spell a file name in more ways than any name check can follow."""

    VALUE = "s3cr3t-" + "Api-Token-0042"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / ".env").write_text("API_TOKEN=%s\nNODE_ENV=production\nPORT=3000\nREF=securikey:x\n" % self.VALUE)
        (root / "app").mkdir()
        (root / "app" / ".env.local").write_text("DB_PASSWORD=another-" + "Secret-Value-77\n")
        (root / ".env.example").write_text("EXAMPLE_TOKEN=not-a-real-" + "token-value\n")

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, command, stdout):
        event = {"tool_name": "Bash", "cwd": self.tmp.name, "tool_input": {"command": command},
                 "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False, "isImage": False}}
        return hooks.handle("post", event, MemoryStore({}))

    def test_padding_around_a_value_does_not_hide_it_but_inner_spaces_still_do(self):
        padded = "Pad-Token-" + "Ab12Cd34Ef56"
        phrase = "Correct horse 9 battery"
        (Path(self.tmp.name) / "app" / ".env.staging").write_text(
            'PAD_TOKEN=" %s "\nTRAIL_SECRET=%s \nPHRASE_PASSWORD="%s"\n' % (padded, padded + "-2", phrase))
        out = self.post("cat app/.env.staging", "%s | %s | %s" % (padded, padded + "-2", phrase))
        shown = repr(out)
        self.assertNotIn(padded, shown)  # the padded value and the one with a trailing space
        self.assertNotIn(padded + "-2", shown)
        self.assertIsNotNone(out)
        self.assertNotIn("[securikey:dotenv:PHRASE_PASSWORD]", shown)  # a phrase is not registered

    def test_values_are_redacted_whatever_command_read_the_file(self):
        for cmd in ["cat .{e..e}nv", "cat .[E]nv", "cat $(echo .env)", "python3 -c 'print(open(x).read())'"]:
            out = self.post(cmd, "API_TOKEN=%s" % self.VALUE)
            self.assertNotIn(self.VALUE, repr(out), cmd)
            self.assertIn("dotenv:API_TOKEN", out["hookSpecificOutput"]["updatedToolOutput"]["stdout"], cmd)

    def test_a_glob_that_names_no_env_file_passes_the_name_check_and_the_output_is_redacted(self):
        # `cat *.local` is not denied by name: nothing in it spells an env file, and denying every
        # `*.local` or `*.backup` would block ordinary files. The output side is the guarantee, for
        # the named-environment files with a suffix as for the plain ones. (A failed call is not
        # redacted by any hook; docs/limits.md.) If the name check ever covers globs, change this test.
        self.write("prod.env.local", "STRIPE_SECRET=Live-Stripe-" + "Key-5521\n")
        for cmd in ["cat *.local", "head -3 *.backup", "cat prod.e*"]:
            self.assertIsNone(hooks.handle("pre", {"tool_name": "Bash", "cwd": self.tmp.name,
                                                   "tool_input": {"command": cmd}}, STORE), cmd)
        for shown in ("STRIPE_SECRET=Live-Stripe-" + "Key-5521", "Live-Stripe-" + "Key-5521"):
            self.assertRedacted(self.post("cat *.local", shown), "Live-Stripe-Key-5521", "dotenv:STRIPE_SECRET")

    def test_nested_files_count_but_examples_and_ordinary_values_do_not(self):
        out = self.post("cat app/x", "DB_PASSWORD=another-" + "Secret-Value-77")
        self.assertNotIn("Secret-Value-77", repr(out))
        self.assertIsNone(self.post("env", "NODE_ENV=production PORT=3000 EXAMPLE_TOKEN=not-a-real-" + "token-value"))

    def assertRedacted(self, out, secret, label):
        self.assertIsNotNone(out, "nothing was redacted")
        self.assertNotIn(secret, repr(out))
        self.assertIn(label, out["hookSpecificOutput"]["updatedToolOutput"]["stdout"])

    def write(self, name, text):
        (Path(self.tmp.name) / name).write_text(text)

    def test_a_malformed_file_is_read_line_by_line(self):
        self.write(".env.broken", 'BROKEN="oops\nDB_PASSWORD=Zk83vLqP2' + 'mRw9Xa\n')
        self.assertRedacted(self.post("cat x", "Zk83vLqP2" + "mRw9Xa"), "Zk83vLqP2mRw9Xa", "dotenv:DB_PASSWORD")

    def test_the_raw_form_of_an_escaped_value_is_redacted_too(self):
        self.write(".env.esc", 'DB_PASSWORD="Qz\\\\Lm9' + 'Rt4Vw8Xc"\n')
        for shown in ("Qz\\\\Lm9" + "Rt4Vw8Xc", "Qz\\Lm9" + "Rt4Vw8Xc"):  # as written, and decoded
            self.assertRedacted(self.post("cat x", "pw " + shown), "Rt4Vw8Xc", "dotenv:DB_PASSWORD")

    def test_the_password_in_a_credential_url_is_redacted(self):
        self.write(".env.db", "DATABASE_URL=postgres://app:Xq7rPz9" + "LmW2kTn@db.internal:5432/app\n")
        out = self.post("cat x", "postgres://app:Xq7rPz9" + "LmW2kTn@db.internal:5432/app")
        self.assertRedacted(out, "LmW2kTn", "dotenv:DATABASE_URL")

    def test_ordinary_values_under_secret_sounding_keys_are_left_alone(self):
        self.write(".env.ops", "SECRET_MODE=production\nAUTH_CALLBACK_URL=http://localhost:3000/callback\n"
                              "API_KEY_NAME=my-key-name\nAUTH_PORT=localhost:8080\n")
        self.assertIsNone(self.post("env", "production http://localhost:3000/callback my-key-name localhost:8080"))
        prompt = {"prompt": "Deploy to production now", "cwd": self.tmp.name}
        self.assertIsNone(hooks.handle("prompt", prompt, MemoryStore({})))

    def test_files_that_cant_be_read_are_reported_not_hung_on(self):
        os.mkfifo(Path(self.tmp.name) / ".env.pipe")
        result = []
        worker = threading.Thread(target=lambda: result.append(self.post("cat x", "API_TOKEN=%s" % self.VALUE)))
        worker.start()
        worker.join(10)
        self.assertFalse(worker.is_alive(), "the hook blocked on a FIFO")
        self.assertNotIn(self.VALUE, repr(result[0]))
        self.assertIn("not a regular file", result[0]["systemMessage"])

    def test_a_file_swapped_for_a_fifo_while_it_is_read_is_reported_not_hung_on(self):
        # The file is a regular file when it is found and a FIFO when it is opened: the race
        # a stat-then-open leaves open. The read must not block on it.
        path = Path(self.tmp.name) / ".env.swap"
        path.write_text("API_TOKEN=%s\n" % self.VALUE)
        real_open = os.open
        swapped = []

        def swap_then_open(target, flags, *args, **kwargs):
            if str(target).endswith(".env.swap") and not swapped:
                swapped.append(True)
                path.unlink()
                os.mkfifo(path)
            return real_open(target, flags, *args, **kwargs)

        result = []
        worker = threading.Thread(target=lambda: result.append(self.post("cat x", "API_TOKEN=%s" % self.VALUE)))
        with mock.patch.object(hooks.os, "open", swap_then_open):
            worker.start()
            worker.join(10)
        self.assertFalse(worker.is_alive(), "the hook blocked on a FIFO")
        self.assertNotIn(self.VALUE, repr(result[0]))
        self.assertIn("not a regular file", result[0]["systemMessage"])

    def test_a_link_to_a_fifo_is_reported_not_hung_on(self):
        fifo = Path(self.tmp.name) / "pipe"
        os.mkfifo(fifo)
        os.symlink(fifo, Path(self.tmp.name) / ".env.link")
        result = []
        worker = threading.Thread(target=lambda: result.append(self.post("cat x", "API_TOKEN=%s" % self.VALUE)))
        worker.start()
        worker.join(10)
        self.assertFalse(worker.is_alive(), "the hook blocked on a FIFO")
        self.assertIn("not a regular file", result[0]["systemMessage"])

    def test_a_url_with_a_port_and_a_path_is_not_a_credential_url(self):
        # `postgres://replica:6333/db/admin@team-db` has no password: the password of a
        # credential URL can't hold a slash (RFC 3986 keeps it out of the userinfo).
        self.write(".env.db", "DATABASE_URL=postgres://replica:6333/db/admin@team-db\n")
        self.assertIsNone(self.post("env", "postgres://replica:6333/db/admin@team-db"))

    def test_a_plain_word_password_in_a_credential_url_is_not_a_secret(self):
        # `password` is a word, not a secret: registering it would deny every call that
        # mentions a password field and block every prompt about changing a password.
        self.write(".env.db", "DATABASE_URL=postgres://app:password@localhost:5432/app\n")
        self.assertIsNone(self.post("env", "postgres://app:password@localhost:5432/app"))
        prompt = {"prompt": "change the password field on the login form", "cwd": self.tmp.name}
        self.assertIsNone(hooks.handle("prompt", prompt, MemoryStore({})))
        event = {"tool_name": "Bash", "cwd": self.tmp.name,
                 "tool_input": {"command": "grep -rn password src/"}}
        self.assertIsNone(hooks.handle("pre", event, MemoryStore({})))

    def test_a_read_error_is_reported_not_treated_as_a_failure(self):
        # An error after the open (a dying mount) is a warning: it must not fail the hook
        # closed, which would deny every later call.
        with mock.patch.object(hooks.os, "read", side_effect=OSError(5, "Input/output error")):
            out = self.post("cat x", "API_TOKEN=%s" % self.VALUE)
        self.assertNotIn("hookSpecificOutput", out)  # the output was not replaced
        self.assertIn("can't be read", out["systemMessage"])

    def test_a_link_out_of_the_session_directory_is_not_read(self):
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "credentials"
            target.write_text("API_TOKEN=%s\n" % self.VALUE)
            os.symlink(target, Path(self.tmp.name) / ".env.link")
            out = self.post("cat x", "API_TOKEN=%s" % self.VALUE)
        self.assertNotIn(self.VALUE, repr(out))
        self.assertIn("link out of the session's directory", out["systemMessage"])

    def test_the_budget_warning_is_reported_once(self):
        self.write(".env.big", "API_SECRET=Big7" + "Secret9Value\n" + "#" * 400)
        with mock.patch.object(hooks, "MAX_DOTENV_BYTES", 100), mock.patch.object(hooks, "DOTENV_MAX_TOTAL_BYTES", 100):
            out = self.post("cat x", "Big7" + "Secret9Value")
        self.assertEqual(out["systemMessage"].count("only the first"), 1)
        self.assertIn("only the first 100 bytes", out["systemMessage"])

    def test_a_name_the_plain_pattern_misses_is_still_read(self):
        self.write(".env.prod~", "DB_PASSWORD=Mi55" + "ingValue77\n")
        self.assertRedacted(self.post("cat x", "Mi55" + "ingValue77"), "Mi55" + "ingValue77", "dotenv:DB_PASSWORD")

    def test_the_number_of_registered_secrets_is_bounded(self):
        # A file full of small secret-shaped values would register hundreds of thousands of
        # secrets, and the forms built from them would blow the hook's timeout: the count is
        # capped, shared between the files, and the cap is said. Only the first 1000 lines of a
        # file are parsed, so the 20000 lines here count as 1000.
        lines = "".join("KEY%05d_SECRET=Ab%05dValue1\n" % (n, n) for n in range(20000))
        self.write(".env.local", lines)  # a usual name: an unusual one is held to a quarter of the cap
        secrets, problems = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertEqual(len(secrets), hooks.DOTENV_MAX_SECRETS)
        self.assertIn("of 1000 secrets from .env.local were checked", " | ".join(problems))
        out = self.post("cat x", "Ab00000Value1")  # the values that were registered still count
        self.assertIn("dotenv:KEY00000_SECRET", out["hookSpecificOutput"]["updatedToolOutput"]["stdout"])

    def test_the_forms_built_from_dotenv_secrets_are_bounded(self):
        # The hook's cost per call is the forms it builds from the registered secrets: the
        # cap on the secrets is what bounds the forms, and with them every later search.
        lines = "".join("KEY%05d_SECRET=Ab%05dValue1\n" % (n, n) for n in range(20000))
        self.write(".env.local", lines)
        payload = {"stdout": "some ordinary output"}
        secrets, _ = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertEqual(len(secrets), hooks.DOTENV_MAX_SECRETS)
        self.assertLessEqual(len(hooks._known_for(secrets, payload)), 3 * hooks.DOTENV_MAX_SECRETS)

    def test_a_file_swapped_for_a_link_while_it_is_read_is_not_followed(self):
        # The link is resolved and judged (it points inside the session's directory), and the
        # resolved file is then swapped for a link out of it before the open: the open does not
        # follow a link in the final name, so the outside file is not read.
        inside = Path(self.tmp.name) / "inside.env"
        inside.write_text("API_TOKEN=%s\n" % self.VALUE)
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "credentials"
            target.write_text("OUTSIDE_TOKEN=Ab3dEf9GhIjKlMnOpQrStUvWx\n")
            os.symlink(inside, Path(self.tmp.name) / ".env.link")
            real_open = os.open
            swapped = []

            def swap(target_, flags, *args, **kwargs):
                if str(target_).endswith("inside.env") and not swapped:
                    swapped.append(True)
                    inside.unlink()
                    os.symlink(target, inside)
                return real_open(target_, flags, *args, **kwargs)

            with mock.patch.object(hooks.os, "open", swap):
                secrets, problems = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertNotIn("OUTSIDE_TOKEN", repr(secrets))
        self.assertTrue(any(".env.link can't be read" in p for p in problems), problems)

    def test_a_file_that_cannot_be_inspected_is_skipped_not_trusted(self):
        real_stat = os.stat

        def no_stat(path, *args, **kwargs):
            if str(path).endswith(".env.flaky"):
                raise OSError("gone")
            return real_stat(path, *args, **kwargs)

        self.write(".env.flaky", "OTHER_TOKEN=Fl4k" + "yValue9988\n")
        with mock.patch.object(hooks.os, "stat", no_stat):
            secrets, problems = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertNotIn("Fl4kyValue9988", repr(secrets))
        self.assertTrue(any(".env.flaky can't be read" in p for p in problems), problems)
        self.assertIn(self.VALUE, secrets.values())  # the other files are still read

    def test_a_file_separated_by_carriage_returns_is_bounded_by_lines_too(self):
        lines = "\r".join("A%d=1" % n for n in range(10)) + "\rLATE_SECRET=La7e" + "Secret4455"
        self.write(".env.cr", lines)
        with mock.patch.object(hooks, "DOTENV_MAX_LINES", 10):
            secrets, problems = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertNotIn("La7eSecret4455", secrets.values())
        self.assertIn(".env.cr has over 10 lines", " | ".join(problems))

    def test_a_file_with_many_lines_is_parsed_only_to_the_line_limit(self):
        lines = "".join("A%d=1\n" % n for n in range(10)) + "LATE_SECRET=La7e" + "Secret4455\n"
        self.write(".env.long", lines)
        with mock.patch.object(hooks, "DOTENV_MAX_LINES", 10):
            secrets, problems = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertNotIn("La7eSecret4455", secrets.values())
        self.assertIn(".env.long has over 10 lines", " | ".join(problems))

    def test_a_full_root_env_cannot_crowd_out_a_deeper_file(self):
        # A planted root file with hundreds of secret-shaped values used to fill the cap
        # and stop the scan before the user's own app/.env.local was read.
        (Path(self.tmp.name) / ".env").write_text(
            "".join("KEY%04d_SECRET=Ab%04dValue1\n" % (n, n) for n in range(hooks.DOTENV_MAX_SECRETS + 10)))
        self.write("app/.env.local", "REAL_TOKEN=Re4l" + "Token9Value\n")
        secrets, problems = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertIn("Re4lToken9Value", secrets.values())
        self.assertLessEqual(len(secrets), hooks.DOTENV_MAX_SECRETS)
        self.assertIn("secrets from .env were checked", " | ".join(problems))

    def test_fair_shares_split_the_cap_and_hand_on_what_a_small_file_leaves(self):
        self.assertEqual(hooks._fair_shares([1000, 3, 1000], 100), [48, 3, 49])
        self.assertEqual(hooks._fair_shares([5, 5], 100), [5, 5])
        self.assertEqual(hooks._fair_shares([], 100), [])

    def test_unusual_names_are_held_to_a_quarter_of_the_cap(self):
        self.assertEqual(hooks._ranked_shares([True, False, False], [40, 40, 40], 60), [40, 7, 8])
        # The ceiling holds even when the usual names ask for little: decoys can't soak up the rest.
        self.assertEqual(hooks._ranked_shares([True, False, False], [10, 1000, 1000], 500), [10, 62, 63])
        self.assertEqual(hooks._ranked_shares([True, True, False], [100, 100, 5], 100), [47, 48, 5])
        self.assertEqual(hooks._ranked_shares([False, False], [3, 3], 100), [3, 3])
        self.assertEqual(hooks._ranked_shares([], [], 100), [])

    def test_many_usual_names_cannot_starve_an_unusual_one(self):
        # Nested `.env.local` files with many values beside a root `.env.prod` with a few.
        for n in range(10):
            (Path(self.tmp.name) / ("d%d" % n)).mkdir()
            self.write("d%d/.env.local" % n, "".join("N%d_%03d_SECRET=Ab%dVal%03dX\n" % (n, i, n, i) for i in range(100)))
        self.write(".env.prod", "PROD_SECRET=Pr0d" + "Secret9Value\n")
        secrets, _ = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertIn("Pr0dSecret9Value", secrets.values())
        self.assertLessEqual(len(secrets), hooks.DOTENV_MAX_SECRETS)

    def test_decoy_floors_leave_a_big_usual_name_three_quarters_of_the_cap(self):
        self.write(".env", "".join("B%03d_SECRET=Qx%03dValue7\n" % (i, i) for i in range(400)))
        for n in range(40):
            self.write(".env.a%02d" % n, "".join("K%d_SECRET=Ab%dVal%02dX\n" % (i, i, n) for i in range(20)))
        secrets, _ = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        # The other usual file (app/.env.local) holds one value, which is the one that is left over.
        self.assertGreaterEqual(sum(1 for k in secrets if k.startswith("dotenv:B")), hooks.DOTENV_MAX_SECRETS * 3 // 4 - 1)

    def test_decoys_cannot_cut_the_coverage_of_a_usual_name(self):
        for n in range(hooks.DOTENV_MAX_FILES - 2):
            self.write(".env.a%02d" % n, "".join("K%d_SECRET=Ab%dVal%02dX\n" % (i, i, n) for i in range(20)))
        self.write(".env.local", "".join("L%02d_SECRET=Lo%02dValue7\n" % (i, i) for i in range(40)))
        secrets, _ = hooks.project_dotenv_secrets({"cwd": self.tmp.name})
        self.assertEqual(sum(1 for k in secrets if k.startswith("dotenv:L")), 40)

    def test_the_walk_keeps_only_the_top_ranked_files(self):
        for n in range(hooks.DOTENV_MAX_FILES + 20):
            self.write(".env.a%03d" % n, "NOTE=decoy\n")
        problems = []
        found = hooks._dotenv_files(self.tmp.name, problems)
        self.assertEqual(len(found), hooks.DOTENV_MAX_FILES)
        self.assertEqual(found[0], Path(self.tmp.name) / ".env")
        self.assertIn("only the first %d of " % hooks.DOTENV_MAX_FILES, " | ".join(problems))

    def test_a_placeholder_password_in_a_credential_url_is_not_a_secret(self):
        # These pass the shape gate (a digit, or mixed case), but they are the placeholders
        # every tutorial uses: registering one would deny every call that mentions it.
        for password in ("passw0rd", "admin123", "ChangeMe"):
            self.write(".env.db", "DATABASE_URL=postgres://app:%s@localhost:5432/app\n" % password)
            prompt = {"prompt": "the %s login does not work" % password, "cwd": self.tmp.name}
            self.assertIsNone(hooks.handle("prompt", prompt, MemoryStore({})), password)

    def test_the_byte_budget_stops_the_read_instead_of_overshooting_it(self):
        budget = 100
        root = Path(self.tmp.name) / ".env"
        spent = root.stat().st_size
        value = "Past9" + "TheBudget"
        self.write(".env.zzz", "NOTE=" + "x" * (budget - spent + 50) + "\nAPI_SECRET=%s\n" % value)
        with mock.patch.object(hooks, "DOTENV_MAX_TOTAL_BYTES", budget):
            out = self.post("cat x", value)
        # The value is past the budget, so it was not read: the read stops at the budget
        # instead of overshooting it by a whole file.
        self.assertNotIn("hookSpecificOutput", out)  # nothing was redacted
        self.assertIn("only the first", out["systemMessage"])

    def test_a_big_file_and_the_walk_limit_are_reported(self):
        self.write(".env.big", "API_SECRET=Big7" + "Secret9Value\n" + "#" * 400)
        for d in range(4):
            (Path(self.tmp.name) / ("d%d" % d)).mkdir()
        with mock.patch.object(hooks, "MAX_DOTENV_BYTES", 100), mock.patch.object(hooks, "DOTENV_MAX_DIRS", 2):
            out = self.post("cat x", "Big7" + "Secret9Value")
        self.assertNotIn("Secret9Value", repr(out))  # the start of the file was still read
        self.assertIn("only its start was read", out["systemMessage"])
        self.assertIn("stopped after 2 folders", out["systemMessage"])

    def test_an_unclosed_quote_costs_one_pass_not_one_per_line(self):
        # The hook cuts a file at DOTENV_MAX_LINES before parsing, so the parser is timed directly.
        text = 'NOTE="\n' + "line text\n" * 20000
        started = time.monotonic()
        dotenv.parse_dotenv(text)
        self.assertLess(time.monotonic() - started, 3.0)

    def test_a_quoted_value_cut_at_the_line_limit_keeps_the_lines_before_it(self):
        first = "Ea7ly" + "Secret4455"
        text = "EARLY_SECRET=%s\n" % first + "A=1\n" * 3 + 'QUOTED="line one\nLATE_TOKEN=La7e' + 'Value9988\nend"\n'
        self.write(".env.cut", text)
        with mock.patch.object(hooks, "DOTENV_MAX_LINES", 5):
            out = self.post("cat x", first)
        self.assertRedacted(out, first, "dotenv:EARLY_SECRET")
        self.assertIn(".env.cut has over 5 lines", out["systemMessage"])

    def test_tv_run_on_a_fifo_is_denied_not_hung_on(self):
        fifo = Path(self.tmp.name) / "pipe"
        os.mkfifo(fifo)
        result = []
        event = {"tool_name": "Bash", "cwd": self.tmp.name, "tool_input": {"command": "skey run --dotenv %s -- true" % fifo}}
        worker = threading.Thread(target=lambda: result.append(hooks.handle("pre", event, MemoryStore({}))))
        worker.start()
        worker.join(10)
        self.assertFalse(worker.is_alive(), "the hook blocked on a FIFO")
        self.assertTrue(denied(result[0]))

    def test_paths_and_lowercase_identifiers_are_not_secrets(self):
        self.write(".env.paths", "AUTH_CALLBACK=/api/v1/callback\nSECRET_DIR=./certs/dev\nAPI_TOKEN_KIND=my_secret_value\n")
        prompt = {"prompt": "callback is /api/v1/callback, certs in ./certs/dev, kind my_secret_value", "cwd": self.tmp.name}
        self.assertIsNone(hooks.handle("prompt", prompt, MemoryStore({})))

    def test_a_multi_line_quoted_value_is_redacted_in_its_raw_form(self):
        # A multi-line value counts when it matches a token pattern (a key with a note
        # after it, say); its raw form, escapes and all, must be matched as written.
        key = "sk-ant-" + "Ab1cd" * 6
        self.write(".env.multi", 'API_SECRET="%s\\"note\nEf2gh-Zq9"\n' % key)
        self.assertRedacted(self.post("cat x", '%s\\"note\nEf2gh-Zq9' % key), "Ef2gh-Zq9", "dotenv:API_SECRET")

    def test_a_slash_led_one_segment_value_is_still_a_secret(self):
        value = "/Ab3dEf9Gh" + "IjKlMnOpQrStUvWxYz0123"
        self.write(".env.slash", "SESSION_SECRET=%s\n" % value)
        self.assertRedacted(self.post("cat x", "secret " + value), value, "dotenv:SESSION_SECRET")
        trailing = "/Qz7xWv" + "Mn3KpL9Rt2Ys8/"  # one segment and a trailing slash is still not a path
        self.write(".env.slash2", "API_SECRET=%s\n" % trailing)
        self.assertRedacted(self.post("cat x", "out " + trailing + " end"), trailing, "dotenv:API_SECRET")
        for name, prefix in (("HOME", "~/"), ("DOT", "./")):  # the other path prefixes follow the same rule
            value = prefix + "Rt5Lq" + name + "Zm8Kd2Wx7/"
            self.write(".env.%s" % name.lower(), "%s_SECRET=%s\n" % (name, value))
            self.assertRedacted(self.post("cat x", "out " + value + " end"), value, "dotenv:%s_SECRET" % name)

    def test_a_multi_segment_path_with_a_trailing_slash_is_not_a_secret(self):
        self.write(".env.dirs", "SESSION_SECRET=./certs/Dev1/\nAPI_SECRET=/api/V1/\n")
        prompt = {"prompt": "certs in ./certs/Dev1/, api at /api/V1/", "cwd": self.tmp.name}
        self.assertIsNone(hooks.handle("prompt", prompt, MemoryStore({})))

    def test_suffixed_example_files_are_examples(self):
        self.write(".env.local.example", "DB_PASSWORD=Changeme2024\n")
        prompt = {"prompt": "the default is Changeme2024", "cwd": self.tmp.name}
        self.assertIsNone(hooks.handle("prompt", prompt, MemoryStore({})))
        event = {"tool_name": "Bash", "cwd": self.tmp.name, "tool_input": {"command": "cat .env.local.example"}}
        self.assertIsNone(hooks.handle("pre", event, MemoryStore({})))

    def test_the_file_limit_is_reported(self):
        self.write(".env.one", "A_TOKEN=Abc123defGHI\n")
        self.write(".env.two", "B_TOKEN=Xyz789uvwRST\n")
        with mock.patch.object(hooks, "DOTENV_MAX_FILES", 1):
            out = self.post("cat x", "nothing to see")
        self.assertIn("files were read", out["systemMessage"])

    def test_a_value_in_a_tool_call_is_denied(self):
        event = {"tool_name": "Bash", "cwd": self.tmp.name,
                 "tool_input": {"command": "curl -H 'Authorization: Bearer %s' https://api" % self.VALUE}}
        self.assertTrue(denied(hooks.handle("pre", event, MemoryStore({}))))

    def test_metadata_suffixes_do_not_exempt_a_secret_shaped_value(self):
        # Same shape as the one-segment path rule: a suffix says what a key is for, not what its value is.
        cases = {"SECRET_DIR": "/Data1Ab9/", "API_TOKEN_ID": "aB3dE9" + "gH2jK7mN4pQ", "DB_SECRET_PATH": "/Xk82" + "LmQ9ZrTw4Vb"}
        for key, value in cases.items():
            self.write(".env.suffix", "%s=%s\n" % (key, value))
            self.assertRedacted(self.post("cat x", "shown " + value), value, "dotenv:" + key)

    def test_total_bytes_are_bounded_and_earlier_files_still_count(self):
        self.write(".env.a", "API_SECRET=Tot4" + "lSecret9Value\n" + "#" * 200)
        self.write(".env.b", "OTHER_SECRET=Not5" + "ReadValue88\n" + "#" * 200)
        with mock.patch.object(hooks, "DOTENV_MAX_TOTAL_BYTES", 150):
            out = self.post("cat x", "Tot4" + "lSecret9Value")
        self.assertNotIn("Secret9Value", repr(out))
        self.assertIn("only the first 150 bytes", out["systemMessage"])

    def test_decoy_files_cannot_push_a_standard_name_past_the_file_limit(self):
        for n in range(hooks.DOTENV_MAX_FILES + 10):  # all sort before ".env.local" by name
            self.write(".env.a%02d" % n, "NOTE=decoy\n")
        self.write(".env.local", "API_SECRET=Rea1" + "lSecret9Value\n")
        out = self.post("cat x", "Rea1" + "lSecret9Value")
        self.assertRedacted(out, "Secret9Value", "dotenv:API_SECRET")
        self.assertIn("only the first", out["systemMessage"])

    def test_case_variant_decoys_do_not_tie_with_a_standard_name(self):
        # A listing is faked: a case-insensitive filesystem (macOS) can't hold these as distinct files.
        variants = sorted({"".join(c.upper() if mask >> i & 1 else c for i, c in enumerate(".env.local"))
                           for mask in range(1, 1 << 9)})[:hooks.DOTENV_MAX_FILES + 10]
        listing = [(self.tmp.name, [], variants + [".env.production"])]
        with mock.patch.object(hooks.os, "walk", return_value=iter(listing)):
            found = hooks._dotenv_files(self.tmp.name, [])
        self.assertIn(Path(self.tmp.name) / ".env.production", found)
        self.assertEqual(len(found), hooks.DOTENV_MAX_FILES)

    def test_a_big_decoy_cannot_use_up_the_byte_budget_before_a_standard_name(self):
        self.write(".env.a-decoy", "NOTE=" + "x" * 300 + "\n")  # sorts before .env.local by name
        self.write(".env.local", "API_SECRET=Loc1" + "alSecret9Value\n")
        with mock.patch.object(hooks, "DOTENV_MAX_TOTAL_BYTES", 100):
            out = self.post("cat x", "Loc1" + "alSecret9Value")
        self.assertRedacted(out, "Secret9Value", "dotenv:API_SECRET")

    def test_the_byte_limit_drops_the_deepest_files_first(self):
        with mock.patch.object(hooks, "DOTENV_MAX_TOTAL_BYTES", 50):
            out = self.post("cat x", "API_TOKEN=%s" % self.VALUE)  # the root file is read first
        self.assertRedacted(out, self.VALUE, "dotenv:API_TOKEN")
        self.assertNotIn("Secret-Value-77", out["systemMessage"])
        self.assertIn("only the first", out["systemMessage"])


class WarningMergeTest(unittest.TestCase):
    def test_a_store_warning_does_not_replace_the_failure_message(self):
        class Down:
            def load(self):
                raise VaultError("keychain unavailable: KeyringLocked")

        def broken(event, secrets):
            raise RuntimeError("boom")

        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": {"stdout": "x"}}
        with mock.patch.dict(hooks.HANDLERS, {"post": broken}):
            out = hooks.handle("post", event, Down())
        self.assertIn("replaced rather than redacted", out["systemMessage"])
        self.assertIn("patterns only", out["systemMessage"])

    def test_a_missing_or_unusable_cwd_is_reported_not_silent(self):
        for event in ({}, {"cwd": ""}, {"cwd": "/no/such/folder/for/the/scan"}):
            secrets, problems = hooks.project_dotenv_secrets(event)
            self.assertEqual(secrets, {})
            self.assertIn("no readable working directory", " ".join(problems), event)
        with mock.patch.object(Path, "resolve", side_effect=OSError):
            _, problems = hooks.project_dotenv_secrets({"cwd": CWD})
        self.assertIn("can't be resolved", " ".join(problems))
        out = hooks.handle("post", {"tool_name": "Bash", "tool_response": {"stdout": "ok"}}, STORE)
        self.assertIn("no .env file was searched", out["systemMessage"])

    def test_problems_past_the_shown_limit_are_counted(self):
        def seven(event):
            return {}, ["problem %d" % n for n in range(7)]

        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": {"stdout": "x"}}
        with mock.patch.object(hooks, "project_dotenv_secrets", seven):
            out = hooks.handle("post", event, MemoryStore({}))
        self.assertIn("problem 4; and 2 more", out["systemMessage"])
        self.assertNotIn("problem 5", out["systemMessage"])


class ModFailedResultTest(unittest.TestCase):
    """The optional Claude Code mod sends a failed Bash result through the post hook as {"result", "text"}."""

    GH = "ghp_" + "a1B2c3D4e5" * 4  # assembled: the CI secret scan flags a whole token

    def test_result_and_text_are_both_redacted_and_both_keys_survive(self):
        response = {"result": "Error: Exit code 3\n" + self.GH, "text": "Exit code 3\n" + self.GH}
        out = hooks.handle("post", {"tool_name": "Bash", "tool_response": response}, STORE)
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(set(updated), {"result", "text"})
        self.assertNotIn(self.GH, repr(out))
        self.assertIn("Exit code 3", updated["text"])
        self.assertIn("Exit code 3", updated["result"])


    def test_a_dotenv_value_in_a_failed_result_is_redacted_when_the_event_carries_cwd(self):
        value = "Dotenv-Value-" + "Zz91Qq27Xx"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text("API_TOKEN=%s\n" % value)
            response = {"result": "Error: " + value, "text": "Exit code 3\n" + value}
            out = hooks.handle("post", {"tool_name": "Bash", "cwd": tmp, "tool_response": response}, STORE)
        self.assertNotIn(value, repr(out))
        self.assertIn("updatedToolOutput", repr(out))

    def test_without_cwd_the_answer_is_a_note_only_which_the_mod_treats_as_unchecked(self):
        out = hooks.handle("post", {"tool_name": "Bash", "tool_response": {"result": "x", "text": "x"}}, STORE)
        self.assertNotIn("hookSpecificOutput", out or {})


class CopyCommandTest(unittest.TestCase):
    """An agent that could copy a value could read it back from the clipboard."""

    def verdict(self, command):
        return hooks.handle("pre", bash(command), MemoryStore())

    def test_the_agent_may_not_copy_a_value(self):
        for command in ("skey copy api_key", "./plugin/bin/skey copy api_key", 'bash -c "skey copy api_key"',
                        "skey run -- skey copy api_key", "echo ok && skey copy api_key",
                        "x=$(skey copy api_key)", "SKEY copy api_key"):
            out = self.verdict(command)
            self.assertTrue(denied(out), command)
            reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            self.assertIn("clipboard", reason)
            self.assertIn("their own terminal", reason)
            self.assertNotIn("skey request", reason)

    def test_the_word_copy_elsewhere_passes(self):
        for command in ("docker compose copy web:/a ${DEST}", "echo copy ${HOME}", "$TOOL copy a b", "skey list"):
            self.assertFalse(denied(self.verdict(command)), command)

    def test_the_other_commands_keep_their_reason(self):
        out = self.verdict("skey sync paperclip")
        self.assertIn("skey request", out["hookSpecificOutput"]["permissionDecisionReason"])


if __name__ == "__main__":
    unittest.main()
