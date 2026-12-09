"""Commit guard: git is refused while a dotenv file that holds values is one `git add -A` or `git commit` away
from the index.

This judges the state of the repository, not the shell text. A leak through a plain add or commit needs a dotenv
file that holds values and that git would pick up: untracked and not ignored, tracked with a change not yet
committed, or already staged. So when a Bash call contains the word git and the repository is in that state, the
call is refused with the fix (`skey import`, or an ignore rule). An alias, a wrapper, an option, a substitution, a
heredoc or an interpreter one-liner that runs git all pass the one word test, because the word is in the text.
A call that builds the program name (`g''it`, `$'\\x67it'`) or never says git does not: those are listed gaps
(docs/limits.md), not something to close one spelling at a time. Nothing here reads shell, options, `cd` or `-C`.

The pre-hook runs before the permission prompt, in a repo whose .git/config the agent can write, so git is only
asked name-only questions that run no filter, hook or fsmonitor (no `-m`/`--modified`, which re-hashes a file and
runs its clean filter; file content is compared here, in Python), with a minimal environment and a time budget,
and none of the agent's own options are replayed. When git cannot be asked in time the call is refused: the one
override is the owner running the command themselves, so no word in the agent's own command can grant it.
"""
import os
import re
import stat
import subprocess
import time

OVERRIDE = "If this is wrong, run the command yourself: in your terminal, or in Claude Code by typing ! before it."
TIMEOUT_S = 5  # one git call
TOTAL_S = 8  # all git calls of one hook call; the hook itself is cut off at 15 s
MAX_LIST_BYTES = 4 << 20  # a file list longer than this is not read
MAX_FILE_BYTES = 1 << 20  # a dotenv file bigger than this is judged as holding values
RECENT_S = 300  # a commit made in the last five minutes is "just made" for the check after a call
MAX_RECENT = 20  # commits looked at for the check after a call
POST_TOTAL_S = 3  # the check after a call must not eat into the time its hook needs to redact the output
MAX_TOTAL_BYTES = 4 << 20  # dotenv bytes read and parsed in one hook call, all files together (a tracked file is read twice)

_BUDGET = {"left": float(TOTAL_S), "bytes": MAX_TOTAL_BYTES}
# One linear search: no option, quote or separator is read. Case-blind, since `GIT add` runs git on a case-insensitive disk.
_GIT_WORD_RE = re.compile(r"\bgit\b", re.IGNORECASE)
# A call that is plainly read-only: one simple command, `git`, one of git's own read-only subcommands straight after
# it (git's own names cannot be shadowed by an alias, and no option can come first), then plain words. Any other
# character (a quote, `$`, a backtick, `;`, `&`, `|`, `<`, `>`, a bracket, a brace, `*`, `?`, `~`, a backslash, a
# newline) fails the match and sends the call to the state check. An allowlist, so a miss is a refusal, never a leak.
# `diff`, `show` and `blame` are left out: they print file contents.
_PLAIN_READ_RE = re.compile(
    r"git(?:[ ]+(?:status|log|branch|rev-parse|ls-files|remote|tag|describe|shortlog))(?:[ ]+[A-Za-z0-9./_=:@^%+,-]+)*")
# What git says when there is no repository to protect (or one the agent's own git would refuse as well).
_NO_REPO = (b"not a git repository", b"dubious ownership")


class _Unsure(Exception):
    pass


def reset_budget(seconds=TOTAL_S):
    _BUDGET["left"] = float(seconds)
    _BUDGET["bytes"] = MAX_TOTAL_BYTES


def _spend(data):
    """Count the bytes of a dotenv file that is about to be parsed; the work is bounded for the whole call."""
    if data is not None:
        _BUDGET["bytes"] -= len(data)
        if _BUDGET["bytes"] < 0:
            raise _Unsure("too much dotenv text to read")
    return data


def _show(path):
    """A path for a message: printable only, and short, since a file name is text the agent can choose."""
    text = "".join(c if c.isprintable() else "?" for c in path)
    return text if len(text) <= 80 else text[:77] + "..."


def _env():
    keep = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_CONFIG_HOME") if k in os.environ}  # where a global ignore file lives
    keep.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"})
    return keep


def _call(run, directory, args):
    left = _BUDGET["left"]
    if left <= 0:
        raise _Unsure("git calls took too long in all")
    cmd = ["git", "-C", directory, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
           "--no-optional-locks"] + list(args)
    started = time.monotonic()
    try:
        done = run(cmd, capture_output=True, timeout=min(TIMEOUT_S, left), env=_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        _BUDGET["left"] = 0
        raise _Unsure("git took too long")
    except OSError:
        raise _Unsure("git could not be run")
    finally:
        _BUDGET["left"] = max(0, _BUDGET["left"] - (time.monotonic() - started))
    if len(done.stdout) > MAX_LIST_BYTES:
        raise _Unsure("a very long list of files")
    return done


def _git(run, directory, *args):
    """Stdout bytes of one name-only git query; _Unsure when git fails, times out or says too much."""
    done = _call(run, directory, args)
    if done.returncode != 0:
        raise _Unsure("git failed here")
    return done.stdout


def _names(blob):
    return [n.decode("utf-8", "surrogateescape") for n in blob.split(b"\0") if n]


def _worktree_bytes(top, path):
    """The file's bytes; None when it is not a plain small file (a link or a device holds values, for this purpose)."""
    full = os.path.join(top, path)
    try:
        before = os.lstat(full)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
            return None
        with open(full, "rb") as handle:
            return handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None


def _files(run, directory):
    """(tracked, untracked) paths git would pick up from the whole repository (ignored files are left out);
    None when the folder is not a repository."""
    done = _call(run, directory, ["ls-files", "-z", "--full-name", "-t", "--cached", "--others", "--exclude-standard",
                                  "--", ":/"])
    if done.returncode != 0:
        if any(text in (done.stderr or b"") for text in _NO_REPO):
            return None
        raise _Unsure("git failed here")
    tracked, untracked = [], []
    for entry in done.stdout.split(b"\0"):
        if len(entry) < 3:
            continue
        (untracked if entry[:1] == b"?" else tracked).append(entry[2:].decode("utf-8", "surrogateescape"))
    return tracked, untracked


def _staged(run, top, tracked):
    """Paths whose staged copy differs from HEAD (deletions left out)."""
    head = _call(run, top, ["rev-parse", "--verify", "-q", "HEAD"]).returncode == 0
    if not head:
        return set(tracked)  # nothing committed yet: everything in the index is new
    return set(_names(_git(run, top, "diff-index", "--cached", "--name-only", "--no-renames", "--diff-filter=d",
                           "-z", "HEAD")))


def _carried(run, directory, is_imported, is_guarded):
    """Paths of dotenv files that hold values and that git would pick up from the repository at `directory`
    (None when it is not a repository); _Unsure when git cannot be asked."""
    listing = _files(run, directory)
    if listing is None:
        return None
    tracked, untracked = listing
    tracked = [p for p in tracked if is_guarded(os.path.basename(p))]
    untracked = [p for p in untracked if is_guarded(os.path.basename(p))]
    if not tracked and not untracked:
        return []
    top = _git(run, directory, "rev-parse", "--show-toplevel").decode("utf-8", "surrogateescape").strip()
    carried = []
    for path in untracked:
        data = _spend(_worktree_bytes(top, path))
        if data is None or not is_imported(data):
            carried.append(path)
    if tracked:
        staged = _staged(run, top, tracked)
        for path in tracked:
            blob = _call(run, top, ["cat-file", "blob", ":0:" + path])
            held = _spend(blob.stdout) if blob.returncode == 0 else None
            if path in staged and held is not None and (len(held) > MAX_FILE_BYTES or not is_imported(held)):
                carried.append(path)  # staged already: a commit carries it
                continue
            # A clean staged copy is not the end: `commit -a` or an add stages the file in the folder next.
            data = _spend(_worktree_bytes(top, path))
            if data is None:
                if os.path.lexists(os.path.join(top, path)):
                    carried.append(path)  # a link or a very large file: judged as holding values
                continue  # deleted: nothing to carry
            if data != held and not is_imported(data):
                carried.append(path)  # a change a commit -a or an add would stage; an unchanged file is history
    return carried


def _just_committed(run, directory, is_imported, is_guarded, now):
    """Paths of dotenv files that hold values, each judged on the commit that added or changed it, among the commits
    made in the last RECENT_S seconds (at most MAX_RECENT, newest first), each against its first parent (a merge
    by what it brought in). Older history is not the guard's business."""
    top = _git(run, directory, "rev-parse", "--show-toplevel").decode("utf-8", "surrogateescape").strip()
    since = "--since=%d" % int(now - RECENT_S)
    listed = _call(run, top, ["rev-list", "--first-parent", "--parents", "-n", str(MAX_RECENT), since, "HEAD"])
    if listed.returncode != 0:
        return []  # nothing committed yet
    found = []
    for line in listed.stdout.decode("ascii", "replace").splitlines():
        shas = line.split()
        if not shas or not all(re.fullmatch(r"[0-9a-f]{40,64}", sha) for sha in shas):
            raise _Unsure("git gave an unexpected commit list")
        commit, parents = shas[0], shas[1:]
        tree = ["diff-tree", "-r", "--no-commit-id", "--name-only", "--no-renames", "--diff-filter=AM", "-z"]
        names = _names(_git(run, top, *(tree + ([parents[0], commit] if parents else ["--root", commit]))))
        for path in (n for n in names if is_guarded(os.path.basename(n))):
            blob = _call(run, top, ["cat-file", "blob", "%s:%s" % (commit, path)])
            if blob.returncode == 0:
                _spend(blob.stdout)
            if blob.returncode != 0 or len(blob.stdout) > MAX_FILE_BYTES or not is_imported(blob.stdout):
                if path not in found:
                    found.append(path)
    return found


def _worth_judging(command):
    """The word git is in the call, and it is not plain read-only git."""
    return (isinstance(command, str) and bool(_GIT_WORD_RE.search(command))
            and not _PLAIN_READ_RE.fullmatch(command.strip(" ")))


def _shown(paths):
    return ", ".join(_show(p) for p in paths[:3]) + (" and %d more" % (len(paths) - 3) if len(paths) > 3 else "")


def check(command, cwd, is_imported, is_guarded, run=subprocess.run):
    """None unless the Bash command contains the word git while a dotenv file that holds values is one git add or
    commit away from the index; then the full refusal text. is_guarded(basename) says a name is a dotenv file;
    is_imported(bytes) says its content holds names only."""
    if not _worth_judging(command):
        return None  # no git, or plain read-only git, which changes nothing and is allowed whatever the state
    reset_budget()
    directory = cwd or os.getcwd()
    try:
        if not os.path.isdir(directory):
            raise _Unsure("the folder it runs in is not known")
        carried = _carried(run, directory, is_imported, is_guarded)
    except _Unsure as why:
        return ("securikey: could not work out whether a dotenv file that holds values is about to be committed (%s), "
                "so this git command is refused. %s" % (why, OVERRIDE))
    if not carried:
        return None
    return ("securikey: %s is a dotenv file that holds values and git would pick it up, so git is refused until "
            "that is fixed (a pushed secret can't be taken back). Run `skey import <path>` so it holds names only, "
            "or add it to .gitignore or .git/info/exclude (the owner can also unstage it with `git reset`). %s"
            % (_shown(carried), OVERRIDE))


def left_behind(command, cwd, is_imported, is_guarded, run=subprocess.run, now=None):
    """After a Bash call: None, or a warning when a call that contained git (not plain read-only git) left a dotenv
    file that holds values where git would pick it up, or in a commit it just made. The pre-hook judges the state
    before the call runs, so a call that makes the state and uses it passes; this reports it. It cannot undo it:
    the next git call is refused by the pre-hook while the state is unsafe."""
    if not _worth_judging(command):
        return None
    reset_budget(POST_TOTAL_S)
    try:
        directory = cwd or os.getcwd()
        if not os.path.isdir(directory):
            return None  # nothing to look at
        carried = _carried(run, directory, is_imported, is_guarded)
        if carried is None:
            return None  # not a repository
        committed = _just_committed(run, directory, is_imported, is_guarded, time.time() if now is None else now)
    except (_Unsure, OSError) as why:
        return ("securikey: could not check whether this git call left a dotenv file that holds values staged or "
                "committed (%s). Look before pushing." % why)
    if not carried and not committed:
        return None
    parts = []
    if committed:
        parts.append("%s is a dotenv file that holds values in a commit made in the last five minutes" % _shown(committed))
    if carried:
        parts.append("%s is a dotenv file that holds values and git would pick it up" % _shown(carried))
    return ("securikey: %s. Do not push. The owner can undo a commit with `git reset --soft HEAD~1` and then run "
            "`skey import <path>` so the file holds names only, or ignore it. A pushed secret can't be taken back."
            % "; and ".join(parts))
