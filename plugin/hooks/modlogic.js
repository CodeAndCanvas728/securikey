// Pure logic for the optional Claude Code module. No imports, no $ access, no I/O,
// so node can test all of it. The hooks are wired up in register.jsx.

// The same rule as NAME_RE in plugin/securikey/store.py (a Python test compares the two).
export const NAME_PATTERN = '^[a-z][a-z0-9_]{0,63}$'
const NAME_RE = new RegExp(NAME_PATTERN)

export const WITHHELD = 'securikey: the output of this failed command was withheld because it could not be checked for secrets.'

const MAX_REASON = 200

export function validName(name) {
  return typeof name === 'string' && NAME_RE.test(name)
}

// Text the agent wrote and the user will read: no control, bidi or invisible characters,
// one space between words, at most MAX_REASON characters.
export function cleanReason(text) {
  if (typeof text !== 'string') return ''
  let out = ''
  for (const ch of text) {
    const c = ch.codePointAt(0)
    if (c === 9 || c === 10 || c === 13 || c === 8232 || c === 8233) out += ' '
    else if (c < 32 || (c >= 127 && c <= 159)) continue
    else if (c >= 8203 && c <= 8207) continue // zero-width, direction marks
    else if (c >= 8234 && c <= 8238) continue // bidi embeddings and overrides
    else if (c >= 8288 && c <= 8297) continue // word joiner, invisible operators, isolates
    else if (c === 65279) continue // byte order mark
    else out += ch
  }
  return out.split(/\s+/).filter(Boolean).join(' ').slice(0, MAX_REASON)
}

// The input shows one dot per character held. Everything up to the first non-dot is what is
// already held; the rest is what was just typed or pasted. Fewer dots means characters were deleted.
export function holdTyped(shown, held, dot) {
  let kept = 0
  while (kept < shown.length && shown[kept] === dot) kept++
  return held.slice(0, Math.min(kept, held.length)) + shown.slice(kept)
}

// The PostToolUse event that "skey hook post" reads on stdin.
// cwd lets skey search the project's dotenv files for values to hide.
export function redactionEvent(result, text, cwd) {
  const event = { tool_name: 'Bash', tool_response: { result, text } }
  if (typeof cwd === 'string' && cwd !== '') event.cwd = cwd
  return event
}

// What "skey hook post" printed. Nothing printed means nothing was found. Anything else must carry
// updatedToolOutput with the same keys and types as the original, or this throws (the caller withholds).
// A note alone (skey could not search dotenv files or read the keychain) throws too: unchecked is not clean.
export function redactedFrom(skeyStdout, original) {
  if (skeyStdout.trim() === '') return { result: original.result, text: original.text, changed: false }
  const parsed = JSON.parse(skeyStdout)
  const updated = parsed?.hookSpecificOutput?.updatedToolOutput
  if (updated === null || typeof updated !== 'object') throw new Error('skey printed no updatedToolOutput')
  for (const key of ['result', 'text']) {
    if (typeof updated[key] !== typeof original[key]) throw new Error('skey changed the shape of ' + key)
  }
  return { result: updated.result, text: updated.text, changed: true }
}
