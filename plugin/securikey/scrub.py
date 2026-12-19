"""`skey scrub`: mask the secrets a harness wrote into its own history, with the placeholders the model sees.

The redaction protects what the model is shown; the transcript, journal or database a harness keeps is a
separate copy (`skey doctor --history` counts it). This module rewrites those copies, using the same
masking as the output filter (`redact.redact`: a stored value becomes [securikey:NAME], a token pattern
[redacted:KIND]), and finds the places with `history.locations`.

Rules this code keeps, because a history rewrite can lose data or break a resume:
- No backup copy of the originals: it would keep every secret. A file is rewritten through a temp file in
  its own folder, checked, and renamed over the original; a SQLite database through one transaction.
- A signed `thinking` block (it carries a `signature`) or `redacted_thinking` block (it carries `data`) is never
  edited: the API verifies them, and a masked one would fail a resume. A hit inside one is counted and left.
  An object that only says "type": "thinking" is masked like any other.
- A file changed in the last ACTIVE_SECS seconds belongs to a live session and is skipped; so is a file that
  changes while it is being rewritten (the rename is refused). OpenCode's database is refused while OpenCode
  runs. A link, a special file or a file with several links is never rewritten.
- A line that does not change keeps its exact bytes; a JSON line that does is written in the style it had, and
  only if that style reproduces the original exactly. Otherwise a .jsonl line is masked as raw text if the
  result is still strict JSON, else left alone and counted; a row or another file is left alone and counted. A rewrite must
  keep the line count, be strict UTF-8 and parse as standard JSON.
- A private key is masked as one block only when its END line is there; a header with none masks its own line
  and nothing after it, so a cut-off log is never swallowed whole.
- Nothing is printed but counts and labels, never a value, a line or a path.
A dry run (`apply=False`) does everything but write.
"""
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

from securikey import history, redact

ACTIVE_SECS = 600  # a file written this recently may belong to a running session
FILE_CAP = 64 * 1024 * 1024  # a file that is not line-based is read whole, up to this
THINKING = {"thinking": "signature", "redacted_thinking": "data"}  # block type -> the field that carries its signature
HARNESS_OF = {
    "Vibe session journal": "vibe",
    "Pi sessions": "pi",
    "OpenCode logs": "opencode",
    "OpenCode history database": "opencode",
    "Claude Code transcripts": "claude",
}
HARNESSES = ("claude", "opencode", "vibe", "pi")
_STYLES = tuple((ascii_only, seps, indent) for indent in (None, 2, 4, "\t") for ascii_only in (False, True)
                for seps in ((",", ":"), (", ", ": "), (",", ": ")))  # how a JSON text may have been written
_BEGIN = re.compile(r"-----BEGIN +" + redact.PEM_HEADER)
_END = re.compile(r"-----END +" + redact.PEM_HEADER)


class _Skip(ValueError):
    """This text cannot be rewritten safely: leave the file or row as it is."""


class Report:
    """What happened to one store. `strings` counts masked strings, `changed` the items (files or rows)."""

    def __init__(self, label, unit):
        self.label = label
        self.unit = unit  # "files" or "rows"
        self.present = False
        self.link = False
        self.items = 0
        self.changed = 0
        self.strings = 0
        self.thinking = 0  # hits left alone inside a signed thinking block
        self.skipped_active = 0
        self.skipped_lines = 0  # JSON lines that hold a secret but no style reproduces: left alone
        self.skipped_other = 0  # unreadable, too large, several links, changed while being rewritten
        self.refused = ""  # why the whole store was not touched
        self.error = ""  # the type name of the failure that stopped it
        self.names = set()  # stored secret names that were masked


def _mask_pem_blocks(text):
    """(text with each private key that has its END line replaced by one placeholder, how many). A header
    with no END line anywhere after it is left for the line-by-line pass, so it cannot eat what follows."""
    out, pos, count = [], 0, 0
    while True:
        begin = _BEGIN.search(text, pos)
        if begin is None:
            break
        end, at = None, begin.end()
        while end is None:
            i = text.find("-----END", at)
            if i < 0:
                break
            end = _END.match(text, i)
            at = i + 1
        if end is None:
            break  # no END after this header, so none after the next ones either
        out.append(text[pos:begin.start()])
        out.append("[redacted:private_key]")
        pos, count = end.end(), count + 1
    out.append(text[pos:])
    return "".join(out), count


def _mask_text(text, known):
    """(masked text, labels). The output filter's masking, kept from running away: stored values are replaced
    in the whole text, a private key only as a block with its END line, every other pattern one line at a
    time, so no pattern can swallow the lines after it."""
    if not redact.redact(text, known=known)[1]:
        return text, []
    text, labels = redact.redact(text, known=known, patterns=False)
    labels = set(labels)
    text, blocks = _mask_pem_blocks(text)
    if blocks:
        labels.add("private_key")
    lines = []
    for part in text.split("\n"):
        masked, found = redact.redact(part, known=(), patterns=True)
        labels.update(found)
        lines.append(masked)
    return "\n".join(lines), sorted(labels)


def _dump_like(original, obj, new):
    """`new` as JSON in the style `original` (the text of `obj`) was written in: separators, indent, escaping
    and the whitespace after it. A text no style reproduces exactly (a lone surrogate, 1e400, mixed escaping)
    is not rewritten: _Skip."""
    core = original.rstrip()
    tail = original[len(core):]
    for ascii_only, seps, indent in _STYLES:
        if json.dumps(obj, ensure_ascii=ascii_only, separators=seps, indent=indent) == core:
            return json.dumps(new, ensure_ascii=ascii_only, separators=seps, indent=indent) + tail
    raise _Skip("no JSON style reproduces this text")


def _signed(node):
    """Whether this dict is a block the API signed: a `thinking` block carries a non-empty `signature`, a
    `redacted_thinking` block non-empty `data`. An object that only says "type": "thinking" (tool data, a quoted
    block, an empty or null signature) was signed by nothing, so it is masked like any other."""
    kind = node.get("type")
    if not isinstance(kind, str) or kind not in THINKING:
        return False
    proof = node.get(THINKING[kind])
    return isinstance(proof, str) and bool(proof)


def _has_secret(node, known):
    if isinstance(node, str):
        return bool(redact.find(node, known=known))
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return _number_name(node, known) is not None
    if isinstance(node, dict):
        return any(_has_secret(k, known) or _has_secret(v, known) for k, v in node.items())
    if isinstance(node, list):
        return any(_has_secret(v, known) for v in node)
    return False


class _RawFloat(float):
    """A float that remembers the token it was read from (`1234567890.50`, `12345678e5`: not what it serializes
    to) and serializes exactly like a float. An integer needs no such thing: its token is its serialization."""
    raw = ""


def _raw_float(token):
    number = _RawFloat(token)
    number.raw = token
    return number


def _number_name(node, known):
    """The name of the stored secret this JSON number is, or None. The whole number must equal a stored form,
    either as it was written (`1234567890.50`, `1e3`) or as it serializes: a longer number that merely contains
    a stored value (a timestamp) is not touched, and token patterns are never tried on a number."""
    forms = {json.dumps(node), getattr(node, "raw", "")}
    for form, name in known:
        if form in forms:
            return name
    return None


def _mask_number(node, known, report):
    """A JSON number that is a stored secret (a numeric PIN or account number written as a bare number)
    becomes the placeholder string."""
    name = _number_name(node, known)
    if name is None:
        return node
    report.strings += 1
    report.names.add(name)
    return "[securikey:%s]" % name


def _mask(node, known, report):
    """The JSON value with every string masked, keeping its shape. A signed thinking block (its `thinking` text
    and `signature` are verified by the API) is returned as it is. A number that is a stored secret becomes a
    string (see _mask_number)."""
    if isinstance(node, str):
        text, labels = _mask_text(node, known)
        if labels:
            report.strings += 1
            report.names.update(labels)
            return text
        return node
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return _mask_number(node, known, report)
    if isinstance(node, list):
        return [_mask(v, known, report) for v in node]
    if isinstance(node, dict):
        if _signed(node):
            if _has_secret(node, known):
                report.thinking += 1
            return node
        out = {}
        for key, value in node.items():
            new_key = _mask(key, known, report)
            if new_key in out:  # two keys that mask to one marker must not drop a value
                n = 2
                while "%s#%d" % (new_key, n) in out:
                    n += 1
                new_key = "%s#%d" % (new_key, n)
            out[new_key] = _mask(value, known, report)
        return out
    return node


def _mask_json_text(text, known, report):
    """(masked text or None when there is nothing to mask, whether the text was JSON). Text that is not
    JSON is masked as plain text."""
    try:
        obj = json.loads(text, parse_float=_raw_float)
    except ValueError:
        masked, labels = _mask_text(text, known)
        if labels:
            report.strings += 1
            report.names.update(labels)
            return masked, False
        return None, False
    before = report.strings
    new = _mask(obj, known, report)
    return (None if report.strings == before else _dump_like(text, obj, new)), True


def _mask_text_file(text, known, report):
    """The masked text of a file that is not line-based JSON, or None when there is nothing to mask. The kind
    is decided by the content, not the name: a JSON document, then each line that looks like JSON, then the
    plain-text pass over the result."""
    if text.lstrip()[:1] in ("{", "["):
        new, is_json = _mask_json_text(text, known, report)
        if is_json:
            return new
    lines, changed = [], False
    for line in text.split("\n"):
        body = line.rstrip("\r")
        if body.lstrip()[:1] in ("{", "["):
            strings, names, thinking = report.strings, set(report.names), report.thinking
            try:
                new, _ = _mask_json_text(body, known, report)
            except _Skip:  # this line only: the plain-text pass below masks its raw stored values and tokens
                report.strings, report.names, report.thinking = strings, names, thinking
                new = _escaped_line(body, known, report)
            if new is not None:
                line, changed = new + line[len(body):], True
        lines.append(line)
    joined = "\n".join(lines)
    masked, labels = _mask_text(joined, known)
    if labels and _signed_blocks(joined) != _signed_blocks(masked):
        raise _Skip("the plain-text pass would edit a signed thinking block")
    if labels:
        report.strings += 1
        report.names.update(labels)
        return masked
    return joined if changed else None


def _escaped_line(body, known, report):
    """The text of a JSON-looking line of a text file that no style reproduces, with each stored value JSON wrote
    escaped masked, or None when it holds none or masking it is not safe. A value that would still survive the
    plain-text pass (an escape spelling we do not generate) is counted as left alone, not claimed as masked. As on
    a .jsonl line, only this line is left when its rewrite is not strict JSON or would edit a signed thinking
    block (counted as a thinking hit); the rest of the file is still masked."""
    raw, escaped = _mask_escaped(body, known)
    if escaped:
        try:
            _strict_line(raw)  # a literal escape spelling inside another string can leave a broken escape
        except ValueError:
            report.skipped_lines += 1  # left as it was; counted once, with or without a survivor
            return None
        before, after = _signed_blocks(body), _signed_blocks(raw)
        if before != after:  # an edit would fail a resume: never written
            report.skipped_lines += 1
            report.thinking += len([block for block in before if block not in after]) or 1
            return None
    probe, _ = _mask_text(raw, known)
    if _line_has_secret(probe, known):
        report.skipped_lines += 1
    if not escaped:
        return None
    report.strings += 1
    report.names.update(escaped)
    return raw


def _strict_line(text):
    """Raise ValueError unless this one line is strict UTF-8 text that parses as standard JSON."""
    text.encode("utf-8")
    json.loads(text, parse_constant=_reject_constant)


def _signed_blocks(text):
    """The signed thinking blocks in each JSON-looking line of `text`, as comparable strings (the whole text
    when it is one line). A raw-text pass sees none of this structure, so its result is checked against it:
    an edited signed block fails a resume."""
    found = []

    def walk(node):
        if isinstance(node, dict):
            if _signed(node):
                found.append(json.dumps(node, sort_keys=True))
                return
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for line in text.split("\n"):
        if line.lstrip()[:1] in ("{", "["):
            try:
                walk(json.loads(line))
            except ValueError:
                pass
    return sorted(found)


def _line_has_secret(body, known):
    """Whether a line holds a stored value or a token in any form, the raw text or the parsed JSON (where an
    escaped value reads back plain)."""
    if redact.find(body, known=known):
        return True
    try:
        return _has_secret(json.loads(body, parse_float=_raw_float), known)
    except ValueError:
        return False


def _mask_escaped(text, known):
    """(text, names) with each stored value replaced where JSON wrote it escaped (a non-ASCII value as \\u00e4 or
    as the character, a quote or slash as an escape). The raw text of a line is otherwise searched for the plain
    form only."""
    names = set()
    for form, name in known:
        for escaped in (json.dumps(form)[1:-1], json.dumps(form, ensure_ascii=False)[1:-1]):
            if escaped != form and escaped in text:
                text = text.replace(escaped, "[securikey:%s]" % name)
                names.add(name)
    return text, names


def _mask_jsonl_line(body, known, local):
    """(masked text, whether the line is JSON) for one line of a .jsonl file; the text is None when the line has
    nothing to mask or cannot be masked safely (then it is left exactly as it was, and counted when it holds a
    secret). A line is first rewritten
    as JSON in its own style; if no style reproduces it, or the result is not strict JSON, the stored values and
    tokens are masked in its raw text, and that is used only when it still parses as strict JSON."""
    strings, names, thinking = local.strings, set(local.names), local.thinking
    try:
        new, is_json = _mask_json_text(body, known, local)
        if new is not None and is_json:
            _strict_line(new)
        return new, is_json
    except ValueError:  # _Skip, or a result that is not strict JSON (NaN, a lone surrogate)
        local.strings, local.names, local.thinking = strings, names, thinking
    raw, escaped = _mask_escaped(body, known)
    raw, labels = _mask_text(raw, known)
    labels = sorted(set(labels) | escaped)
    if not labels:  # nothing in the raw text; a value JSON writes escaped is only seen in the parsed line
        local.skipped_lines += 1 if _line_has_secret(body, known) else 0
        return None, True
    try:
        _strict_line(raw)
    except ValueError:
        local.skipped_lines += 1
        return None, True
    before, after = _signed_blocks(body), _signed_blocks(raw)
    if before != after:  # the raw pass reached into a signed block: never written, counted as a thinking hit
        local.skipped_lines += 1
        local.thinking += len([block for block in before if block not in after]) or 1
        return None, True
    if _line_has_secret(raw, known):  # a value JSON writes escaped survived the raw pass: not masked, so not claimed
        local.skipped_lines += 1
        return None, True
    local.strings += 1
    local.names.update(labels)
    return raw, True


def _line_parts(raw):
    text = raw.decode("utf-8", "surrogateescape")
    body = text.rstrip("\r\n")
    return body, text[len(body):]


def _replace(path, data, before, report):
    """Write `data` (bytes) next to `path`, check it, and rename it over `path`, unless the file changed
    since `before` (its os.stat). The mode and the times are kept."""
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".scrub-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, before.st_mode & 0o7777)
        now = os.stat(path)
        if (now.st_size, now.st_mtime_ns, now.st_ino) != (before.st_size, before.st_mtime_ns, before.st_ino):
            os.unlink(tmp)
            report.skipped_active += 1  # a session wrote to it while it was being read
            return False
        os.replace(tmp, path)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        return True
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _merge(report, local):
    report.items += local.items
    report.changed += local.changed
    report.strings += local.strings
    report.thinking += local.thinking
    report.skipped_lines += local.skipped_lines
    report.names |= local.names


def _scrub_file(path, known, report, apply, now):
    """Mask one file. It is counted in `report` only when it was read through (and, when applying,
    rewritten); a file that fails or changes underneath is left alone and counted as skipped."""
    try:
        before = os.stat(path)
    except OSError:
        report.skipped_other += 1
        return
    if now - before.st_mtime < ACTIVE_SECS:
        report.skipped_active += 1
        return
    lines = path.endswith(".jsonl")
    if not lines and before.st_size > FILE_CAP:
        report.skipped_other += 1
        return
    local = Report(report.label, report.unit)  # counts for this file only, merged on success
    try:
        if lines:
            changes, newlines = {}, 0  # changes: line number -> (new line, whether it was JSON)
            with open(path, "rb") as handle:
                for number, raw in enumerate(handle):
                    newlines += raw.count(b"\n")
                    body, newline = _line_parts(raw)
                    if body:
                        masked, is_json = _mask_jsonl_line(body, known, local)
                        if masked is not None:
                            changes[number] = (masked + newline, is_json)
            data = None
            if changes and apply:
                out = bytearray()
                with open(path, "rb") as handle:
                    for number, raw in enumerate(handle):
                        out += changes[number][0].encode("utf-8", "surrogateescape") if number in changes else raw
                data = bytes(out)
                _check_jsonl(data, changes, newlines)
        else:
            with open(path, "rb") as handle:
                text = handle.read(FILE_CAP + 1).decode("utf-8", "surrogateescape")
            new = _mask_text_file(text, known, local)
            changes = {0: (new, True)} if new is not None else {}
            data = new.encode("utf-8", "surrogateescape") if (changes and apply) else None
            if data is not None:
                data.decode("utf-8")  # strict: a file that is not valid UTF-8 is not ours to rewrite
    except (OSError, ValueError):
        report.skipped_other += 1
        return
    if changes and before.st_nlink > 1:  # a rename would leave the other links holding the secret
        report.skipped_other += 1
        return
    local.items = 1
    local.changed = 1 if changes else 0
    if data is not None:
        try:
            if not _replace(path, data, before, report):
                return
        except OSError:
            report.skipped_other += 1
            return
    _merge(report, local)


def _reject_constant(name):
    raise ValueError("%s is not standard JSON" % name)


def _check_jsonl(data, changes, newlines):
    """Raise ValueError unless the rewrite has the original's line count, every rewritten line is strict UTF-8
    and every rewritten JSON line parses as standard JSON (no NaN or Infinity, which JSON.parse rejects)."""
    if data.count(b"\n") != newlines:
        raise ValueError("the line count changed")
    parts = data.split(b"\n")
    for number, (_, is_json) in changes.items():
        text = parts[number].decode("utf-8")
        if is_json:
            json.loads(text, parse_constant=_reject_constant)


def opencode_running(ps=subprocess.run, db=None):
    """Whether OpenCode may have its database open: a process named opencode, a process that has the database
    file open (lsof), or a live write-ahead log. When it cannot tell it says yes (a missing lsof is only one
    signal fewer)."""
    try:
        out = ps(["ps", "-axo", "pid=,comm="], capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return True
    for line in out.splitlines():
        pid, _, command = line.strip().partition(" ")
        if pid.isdigit() and int(pid) != os.getpid() and os.path.basename(command.strip()) == "opencode":
            return True
    if db is not None:
        try:
            held = ps(["lsof", "-t", "--", str(db)], capture_output=True, text=True, timeout=20, check=False).stdout
            if any(token.isdigit() and int(token) != os.getpid() for token in held.split()):
                return True
        except subprocess.TimeoutExpired:
            return True
        except (OSError, subprocess.SubprocessError):
            pass  # no lsof here: the other two signals remain
        try:
            if os.path.getsize(str(db) + "-wal") > 0:
                return True
        except OSError:
            pass
    return False


def _scrub_db(report, path, known, apply, running, vacuum):
    if apply and running():
        report.refused = "OpenCode is running: quit it (and its background service), then run this again"
        return
    uri = Path(os.path.abspath(path)).as_uri() + ("?mode=rw" if apply else "?mode=ro")
    try:
        db = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
    except sqlite3.Error as exc:
        report.error = type(exc).__name__
        return
    try:
        present = {name for (name,) in db.execute("select name from sqlite_master where type = 'table'")}
        pending = []  # (table, rowid, old, new)
        for table in history.DB_TABLES:  # constants: nothing from the database is put into a query
            if table not in present:
                continue
            for rowid, data in db.execute("select rowid, data from %s" % table):
                if isinstance(data, bytes):  # a BLOB: binding text over it would change its type, so never rewritten
                    report.items += 1
                    if _has_secret(data.decode("utf-8", "replace"), known):
                        report.skipped_other += 1
                    continue
                if not isinstance(data, str):
                    continue
                report.items += 1
                strings_before = report.strings
                try:
                    new, _ = _mask_json_text(data, known, report)
                except _Skip:
                    report.strings = strings_before
                    report.skipped_other += 1
                    continue
                if new is not None:
                    report.changed += 1
                    pending.append((table, rowid, data, new))
        if apply and pending:
            db.execute("pragma secure_delete = on")  # overwritten pages are zeroed, not left behind
            db.execute("begin immediate")
            try:
                for table, rowid, old, new in pending:
                    done = db.execute("update %s set data = ? where rowid = ? and data = ?" % table,
                                      (new, rowid, old)).rowcount
                    if done != 1:
                        raise sqlite3.IntegrityError("a row changed while it was being scrubbed")
                db.execute("commit")
            except BaseException:
                db.execute("rollback")
                raise
            db.execute("pragma wal_checkpoint(truncate)")
            if vacuum:
                db.execute("vacuum")
    except sqlite3.Error as exc:
        report.error = type(exc).__name__
    finally:
        db.close()


def scrub(secrets=None, environ=None, harnesses=None, apply=False, vacuum=False, places=None, now=None,
          running=None, progress=None):
    """[Report] for each store of the chosen harnesses (all when None). apply=False changes nothing.
    progress(report) is called as each store finishes, since a large history takes minutes."""
    known = redact.known_forms(secrets) if secrets else ()
    now = time.time() if now is None else now
    chosen = set(harnesses) if harnesses else set(HARNESSES)
    reports = []
    for label, unit, path in (places if places is not None else history.locations(environ)):
        if HARNESS_OF.get(label) not in chosen:
            continue
        report = Report(label, unit)
        reports.append(report)
        report.link = path.is_symlink()
        try:
            if unit == "rows":
                report.present = path.is_file() and not report.link
                if report.present:
                    _scrub_db(report, path, known, apply, running or (lambda: opencode_running(db=path)), vacuum)
            else:
                report.present = path.is_dir() and not report.link
                if report.present:
                    walked = history.Found(label, unit)
                    for file_path in history._regular_files(path, walked):
                        _scrub_file(file_path, known, report, apply, now)
                    report.skipped_other += walked.skipped
        except (OSError, sqlite3.Error, ValueError) as exc:  # one store failing must not stop the others
            report.error = type(exc).__name__
        if secrets:
            report.names &= set(secrets)
        else:
            report.names = set()
        if progress:
            progress(report)
    return reports


def _count(n, unit):
    one = {"files": "file", "rows": "row", "strings": "string"}[unit]
    return "%d %s" % (n, one if n == 1 else unit)


def line(report, apply):
    """(status, text) for one store."""
    label = report.label
    if report.link:
        return "warn", "%s: is a link, which is not followed" % label
    if not report.present:
        return "ok", "%s: none found" % label
    if report.refused:
        return "warn", "%s: not touched: %s" % (label, report.refused)
    notes = []
    if report.skipped_active:
        notes.append("%s changed in the last %d minutes or while being read, left alone" % (
            _count(report.skipped_active, "files"), ACTIVE_SECS // 60))
    if report.skipped_other:
        notes.append("%s could not be rewritten" % _count(report.skipped_other, report.unit))
    if report.skipped_lines:
        notes.append("%d line(s) in a JSON style scrub cannot reproduce exactly left alone" % report.skipped_lines)
    if report.thinking:
        notes.append("%d hit(s) inside signed thinking blocks left alone (an edit would fail a resume; "
                     "deleting the session removes them)" % report.thinking)
    suffix = ("; " + "; ".join(notes)) if notes else ""
    if report.error:
        return "warn", "%s: stopped (%s) after %s%s" % (label, report.error, _count(report.items, report.unit), suffix)
    if report.changed:
        verb = "masked" if apply else "would mask"
        return "warn" if not apply else "ok", "%s: %s %s in %s of %s%s" % (
            label, verb, _count(report.strings, "strings"), report.changed, _count(report.items, report.unit), suffix)
    status = "warn" if suffix else "ok"
    return status, "%s: nothing to mask in %s%s" % (label, _count(report.items, report.unit), suffix)
