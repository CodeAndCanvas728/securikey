"""Where the agent harnesses write their history, and a read-only scan of it for secret-shaped values.

The redaction protects what the model sees. A harness writes its own copy first (a session journal,
a transcript, a database), and that copy is not covered. This module finds those places and counts
what is in them: per store, how many items (files or database rows) hold something the plugin calls
secret, and which kinds. It reports counts and labels only: never a value, a line of text or a path.

Nothing here writes. Files are opened read-only, SQLite with `mode=ro`, and a symbolic link or a
file that is not a regular file is not followed or read. The text is matched with `redact.find`, so
no new pattern is added and the scan stays as linear as the filter.
"""
import os
import sqlite3
import time
from collections import Counter
from pathlib import Path

from securikey import redact
from securikey.harnesses import harness_home

CHUNK = 4 * 1024 * 1024  # bytes (or characters) matched at a time
OVERLAP = 16 * 1024  # carried over, so a token cut by a window edge is whole in the next (a PEM key is ~3.3 KB)
DB_TABLES = ("part", "message", "session_message", "session_part")  # OpenCode's history; each has a `data` column


class Found:
    """What one store holds. `items` counts what was looked at, `hits` what held something secret."""

    def __init__(self, label, unit):
        self.label = label
        self.unit = unit  # "files" or "rows"
        self.present = False
        self.items = 0
        self.hits = 0
        self.kinds = Counter()
        self.error = ""  # the type name of the failure that stopped the scan, never its message
        self.skipped = 0  # entries (files, folders) that could not be read, so they are not in the counts
        self.link = False  # the store itself is a symbolic link: not followed, so not looked at
        self.truncated = False


def locations(environ=None):
    """[(label, unit, path)]: the cheap stores first, so a time budget costs the big ones."""
    env = os.environ if environ is None else environ
    home = Path(env.get("HOME") or Path.home())
    claude = Path(env.get("CLAUDE_CONFIG_DIR") or home / ".claude")
    data = Path(env.get("XDG_DATA_HOME") or home / ".local" / "share") / "opencode"
    return [
        ("Vibe session journal", "files", harness_home("vibe", env) / "logs" / "session"),
        ("Pi sessions", "files", harness_home("pi", env) / "sessions"),
        ("OpenCode logs", "files", data / "log"),
        ("OpenCode history database", "rows", data / "opencode.db"),
        ("Claude Code transcripts", "files", claude / "projects"),
    ]


def _windows(text):
    """The text in pieces of at most CHUNK characters that overlap by OVERLAP."""
    if len(text) <= CHUNK:
        yield text
        return
    step = CHUNK - OVERLAP
    for start in range(0, len(text), step):
        yield text[start:start + CHUNK]
        if start + CHUNK >= len(text):
            return


def _labels(text, known):
    labels = set()
    for window in _windows(text):
        labels.update(redact.find(window, known=known))
    return labels


def _file_labels(path, known):
    """The labels in one file, read in overlapping pieces so a large transcript is read whole."""
    labels = set()
    carry = b""
    with open(path, "rb") as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            data = carry + block
            labels.update(redact.find(data.decode("utf-8", "ignore"), known=known))
            carry = data[-OVERLAP:]
    return labels


def _regular_files(root, found):
    """Every regular file under root. Links and special files are skipped, never followed; an entry
    that cannot be read is counted in found.skipped."""
    stack = [root]
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            yield entry.path
                    except OSError:
                        found.skipped += 1
        except OSError:
            found.skipped += 1


def _scan_files(found, root, known, deadline, clock):
    for path in _regular_files(root, found):
        if clock() > deadline:
            found.truncated = True
            return
        try:
            labels = _file_labels(path, known)
        except OSError:
            found.skipped += 1
            continue
        found.items += 1
        if labels:
            found.hits += 1
            found.kinds.update(labels)


def _scan_db(found, path, known, deadline, clock):
    try:
        db = sqlite3.connect(Path(os.path.abspath(path)).as_uri() + "?mode=ro", uri=True, timeout=5)
    except sqlite3.Error as exc:
        found.error = type(exc).__name__
        return
    try:
        present = {name for (name,) in db.execute("select name from sqlite_master where type = 'table'")}
        for table in DB_TABLES:  # constants: nothing from the database is put into a query
            if table not in present:
                continue
            for count, (data,) in enumerate(db.execute("select data from %s" % table)):
                if count % 500 == 0 and clock() > deadline:
                    found.truncated = True
                    return
                if isinstance(data, bytes):
                    data = data.decode("utf-8", "ignore")
                if not isinstance(data, str):
                    continue
                found.items += 1
                labels = _labels(data, known)
                if labels:
                    found.hits += 1
                    found.kinds.update(labels)
    except sqlite3.Error as exc:
        found.error = type(exc).__name__
    finally:
        db.close()


def scan(secrets=None, environ=None, budget=900.0, clock=time.monotonic, places=None):
    """[Found] for each store. secrets: the stored {name: value}, or None to match the patterns only.
    budget: seconds for the whole scan; a store reached after it ran out is marked truncated."""
    known = redact.known_forms(secrets) if secrets else None
    deadline = clock() + budget
    results = []
    for label, unit, path in (places if places is not None else locations(environ)):
        found = Found(label, unit)
        results.append(found)
        if clock() > deadline:
            found.truncated = True
            found.present = os.path.lexists(path)
            continue
        found.link = path.is_symlink()
        try:
            if unit == "rows":
                found.present = path.is_file() and not path.is_symlink()
                if found.present:
                    _scan_db(found, path, known, deadline, clock)
            else:
                found.present = path.is_dir() and not path.is_symlink()
                if found.present:
                    _scan_files(found, path, known, deadline, clock)
        except OSError as exc:
            found.error = type(exc).__name__
    return results
