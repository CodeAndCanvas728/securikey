"""Put a value on the macOS clipboard, and empty the clipboard later if it still holds it.

`osascript` instead of `pbcopy`: only the pasteboard API can mark a value as concealed (clipboard managers that
honour the mark do not keep it), hold it on this Mac, and read the change counter that makes the clear safe.
"""
import contextlib
import signal
import subprocess
import sys

from securikey.store import VaultError

OSASCRIPT = ["/usr/bin/osascript", "-l", "JavaScript", "-e"]
COPY_TIMEOUT = 10  # seconds

# Reads the value from stdin and prints the change counter. The option 1 is "current host only": the value
# stays off Universal Clipboard.
COPY_SCRIPT = """
ObjC.import('AppKit')
function run() {
  const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
  const text = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)
  const board = $.NSPasteboard.generalPasteboard
  board.prepareForNewContentsWithOptions(1)
  if (!board.setStringForType($(''), 'org.nspasteboard.ConcealedType') ||
      !board.setStringForType(text, 'public.utf8-plain-text')) throw new Error('copy failed')
  return String(board.changeCount)
}
"""

# Arguments: the change counter after the copy, and the seconds to wait. Any later copy moves the counter.
CLEAR_SCRIPT = """
ObjC.import('AppKit')
function run(argv) {
  $.NSThread.sleepForTimeInterval(Number(argv[1]))
  const board = $.NSPasteboard.generalPasteboard
  if (String(board.changeCount) === argv[0]) board.clearContents
}
"""


@contextlib.contextmanager
def uninterrupted():
    """Ignore Ctrl-C, a closed terminal and a kill for the length of the block. Once the value may be on the
    clipboard, its clear has to be scheduled. Helpers started inside ignore them too, so Ctrl-C cannot stop one
    after its write. The block is short: every helper it waits for has a timeout."""
    held = [(number, signal.signal(number, signal.SIG_IGN))
            for number in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)]
    try:
        yield
    finally:
        for number, handler in held:
            signal.signal(number, handler)


def available():
    return sys.platform == "darwin"


def copy(value):
    """Copy the value and return the clipboard's change counter. The value goes in on stdin only, and the
    helper's own output is never shown: an error could quote what it was given."""
    try:
        done = subprocess.run(OSASCRIPT + [COPY_SCRIPT], input=value.encode(), capture_output=True,
                              timeout=COPY_TIMEOUT)
        if done.returncode == 0:
            return int(done.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    # The write may have happened before the failure (a timeout), and without a counter it cannot be cleared.
    raise VaultError("the copy failed; the clipboard may still hold the value, so copy something else over it")


def clear_later(count, seconds):
    """Empty the clipboard after `seconds` unless something else was copied since `count`. Returns at once;
    the helper has its own session, so it outlives the terminal."""
    subprocess.Popen(OSASCRIPT + [CLEAR_SCRIPT, str(count), str(seconds)], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
