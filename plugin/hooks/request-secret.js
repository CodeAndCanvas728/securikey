// request_secret: Claude asks for a secret, the user types it into a masked box, and it is stored with
// "skey add" over stdin. Claude learns the name and nothing else.
import { validName } from './modlogic.js'

const ADD_TIMEOUT_MS = 10000

async function storedNames(deps) {
  const out = await deps.run([...deps.skey, 'list'], { stdin: '', timeoutMs: ADD_TIMEOUT_MS })
  if (out.exitCode !== 0) throw new Error('skey list failed')
  const names = new Set()
  for (const line of out.stdout.split('\n')) {
    const name = line.replace(/\s+\(config\)\s*$/, '').trim()
    if (name && !name.startsWith('(')) names.add(name)
  }
  return names
}

// e: { name, reason }. state.pending is shared with the pane. deps: see the tests for the full list.
export async function requestSecret({ e, state, deps }) {
  const name = typeof e.name === 'string' ? e.name.trim() : ''
  if (!validName(name)) {
    return { result: 'Secret names use lowercase letters, digits and underscore, starting with a letter (up to 64 characters).' }
  }
  if (state.pending) return { result: 'securikey is already waiting for a secret. Ask for one at a time.' }
  try {
    if ((await storedNames(deps)).has(name)) {
      return { result: name + ' already exists. Replacing a value is a rotation: ask the user to run skey rotate ' + name + ' in a terminal.' }
    }
  } catch {
    return { result: 'The stored names could not be read, so nothing was asked.' }
  }

  const req = { name, reason: typeof e.reason === 'string' ? e.reason : '', value: '', answer: undefined }
  state.pending = req
  let answer
  try {
    const opened = await deps.openPane()
    if (!opened.isPlaced) {
      return { result: 'The box cannot open in this terminal (too narrow). Ask the user to run skey add ' + name + ' in a terminal.' }
    }
    const deadline = (await deps.now()) + deps.waitMs
    while (req.answer === undefined && !deps.signal.aborted && (await deps.now()) < deadline) await deps.pause()
    answer = req.answer
  } catch {
    return { result: 'The box failed; nothing was saved.' }
  } finally {
    if (state.pending === req) state.pending = null
    try { await deps.closePane() } catch { /* the pane is already gone */ }
  }
  if (answer === undefined) return { result: 'The box timed out or was interrupted. ' + name + ' was not saved.' }
  if (answer === '') return { result: 'The user cancelled. ' + name + ' was not saved.' }

  try {
    const out = await deps.run([...deps.skey, 'add', name], { stdin: answer, timeoutMs: ADD_TIMEOUT_MS })
    if (out.exitCode !== 0) return { result: 'Saving ' + name + ' failed; nothing was stored.' }
  } catch {
    return { result: 'Saving ' + name + ' failed; nothing was stored.' }
  }
  return { result: 'The user entered ' + name + '. It was saved. You cannot see the value.' }
}
