"""`skey doctor`: check, before an unattended agent starts, what would otherwise stall it silently.

A hook that cannot start (no `uv` on the daemon's PATH, a first-run download) blocks every tool
call, and nobody is there to see it. A locked keychain makes the hooks check patterns only, with a
message nobody reads. Each check prints one line and never a secret value, only names and counts.
"""
import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

from securikey import history, hooks
from securikey.store import VaultError, current_service

MIN_CLAUDE = (2, 1, 295)  # the first Claude Code with the hook output fields securikey uses
KEYCHAIN_TIMEOUT = 20.0  # seconds; a daemon cannot answer the macOS keychain prompt
MOD_TESTED = (2, 1, 333)  # the oldest Claude Code the optional hooks module was tested on (up to 2.1.337)
MOD_OFF_KEYS = ("disableAllHooks", "allowManagedHooksOnly")  # settings that stop a hooks module loading
MOD_FILE = Path(__file__).resolve().parent.parent / "hooks" / "register.jsx"


def read_with_timeout(store, timeout):
    """The store's secrets, or a VaultError. A prompt nobody can answer shows up as a timeout."""
    box = {}

    def target():
        try:
            box["secrets"] = store.load()
        except BaseException as exc:  # noqa: BLE001 - handed to the caller, which reports it
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise VaultError("the keychain did not answer within %d s (a prompt nobody can answer?)" % timeout)
    if "error" in box:
        if isinstance(box["error"], VaultError):
            raise box["error"]
        raise VaultError("the keychain could not be read (%s)" % type(box["error"]).__name__)
    return box["secrets"]


def _claude_version(run=subprocess.run):
    try:
        out = run(["claude", "--version"], capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(g) for g in match.groups()) if match else None


def _settings_files(environ, project_dir):
    root = Path(environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude"))
    project = Path(project_dir) if project_dir is not None else Path.cwd()
    return [root / "settings.json", project / ".claude" / "settings.json", project / ".claude" / "settings.local.json"]


def _hooks_turned_off(files):
    """[(file, key)] for each settings file that turns hooks off. An unreadable file says nothing."""
    found = []
    for path in files:
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            found.extend((path, key) for key in MOD_OFF_KEYS if data.get(key) is True)
    return found


def _user_scope_enabled(environ):
    """Whether securikey is enabled in the user settings, which `--setting-sources user` reads."""
    root = Path(environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude"))
    try:
        enabled = json.loads((root / "settings.json").read_text()).get("enabledPlugins", {})
    except (OSError, ValueError, AttributeError):
        return False
    return isinstance(enabled, dict) and any(
        isinstance(k, str) and k.startswith("securikey@") and v for k, v in enabled.items())


def run_checks(store, headless=False, environ=None, which=shutil.which, claude_version=_claude_version,
               timeout=KEYCHAIN_TIMEOUT, mod_file=MOD_FILE, project_dir=None):
    """[(status, text)]: status is "ok", "warn" or "FAIL". Outside headless mode the two checks about
    the unattended setup (Claude Code version, user-scope install) are warnings, not failures."""
    environ = os.environ if environ is None else environ
    soft = "FAIL" if headless else "warn"
    results = []

    uv = which("uv")
    results.append(("ok", "uv is on PATH") if uv else
                   ("FAIL", "uv is not on PATH: every hook would fail to start and block the agent"))

    try:
        secrets = read_with_timeout(store, timeout)
        results.append(("ok", "keychain readable (service %s, %d secrets)" % (store.service, len(secrets))))
    except VaultError as exc:
        results.append(("FAIL", "keychain: %s" % exc))

    version = claude_version()
    if version is None:
        results.append((soft, "claude is not on PATH, so its version is unknown (needs >= %s)" %
                        ".".join(map(str, MIN_CLAUDE))))
    elif version < MIN_CLAUDE:
        results.append((soft, "Claude Code %s is older than %s" % (".".join(map(str, version)),
                                                                   ".".join(map(str, MIN_CLAUDE)))))
    else:
        results.append(("ok", "Claude Code %s" % ".".join(map(str, version))))

    if mod_file.is_file():
        # Doctor cannot see whether Claude Code loaded the module, only that the file ships.
        if version is not None and version < MOD_TESTED:
            results.append(("warn", "the optional Claude Code mod was tested on 2.1.333 and newer; this Claude Code is "
                                    "older, so the mod may not load (the plugin hooks do not depend on it)"))
        else:
            results.append(("ok", "the optional Claude Code mod is present (doctor cannot see it loading); "
                                  "tested on 2.1.333 to 2.1.337"))
        for path, key in _hooks_turned_off(_settings_files(environ, project_dir)):
            results.append(("warn", "%s sets %s, so the optional mod cannot run" % (path, key)))

    results.append(("ok", "securikey is enabled at user scope") if _user_scope_enabled(environ) else
                   (soft, "securikey is not enabled in ~/.claude/settings.json; a run with "
                          "--setting-sources user would not load its hooks"))

    watched, problems = hooks.watched_env_secrets(environ)
    results.extend(("FAIL", problem) for problem in problems)
    if watched:
        results.append(("ok", "%d watched variable(s) set" % len(watched)))
    elif not problems and not environ.get(hooks.WATCH_ENV):
        results.append(("ok", "%s is not set (no injected variables watched)" % hooks.WATCH_ENV))

    results.append(("ok", "keychain service for this process: %s" % (store.service or current_service())))
    return results


HISTORY_BUDGET = 900.0  # seconds for the whole history scan; the database and the transcripts are the slow part


def _count(n, unit):
    one = {"files": "file", "rows": "row", "entries": "entry"}[unit]
    return "%d %s" % (n, one if n == 1 else unit)


def run_history_checks(store, timeout=KEYCHAIN_TIMEOUT, budget=HISTORY_BUDGET, environ=None, places=None,
                       clock=None):
    """[(status, text)] for the history the harnesses write: how many items in each store hold a stored
    secret or a secret-shaped value. Read-only; counts and labels only, never a value or a path. Slow on a
    large history, so `skey doctor` runs it only with --history."""
    results = []
    try:
        secrets = read_with_timeout(store, timeout)
    except VaultError as exc:
        secrets = None
        results.append(("warn", "history: stored secrets were not checked (%s); token patterns only" % exc))
    kwargs = {"clock": clock} if clock is not None else {}
    for found in history.scan(secrets, environ=environ, budget=budget, places=places, **kwargs):
        label = found.label
        unread = ("; %s could not be read" % _count(found.skipped, "entries")) if found.skipped else ""
        if found.link:
            results.append(("warn", "%s: is a link, which is not followed, so it was not looked at" % label))
        elif not found.present:
            results.append(("ok", "%s: none found" % label))
        elif found.error:
            results.append(("warn", "%s: could not be read (%s); %s looked at before it" % (
                label, found.error, _count(found.items, found.unit))))
        elif found.truncated:
            results.append(("warn", "%s: stopped at the time budget after %s, %d with a secret; "
                                    "raise --history-budget" % (label, _count(found.items, found.unit), found.hits)))
        elif found.hits:
            kinds = ", ".join("%s %d" % kv for kv in found.kinds.most_common(6))
            results.append(("warn", "%s: %d of %s hold secret-shaped values (%s)%s. The redaction protects what the "
                                    "model sees, not what the harness wrote here" % (
                                        label, found.hits, _count(found.items, found.unit), kinds, unread)))
        elif found.skipped:
            results.append(("warn", "%s: %s looked at, none holds a secret%s (check the permissions)" % (
                label, _count(found.items, found.unit), unread)))
        else:
            results.append(("ok", "%s: %s looked at, none holds a secret" % (label, _count(found.items, found.unit))))
    return results
