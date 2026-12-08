import test from 'node:test'
import assert from 'node:assert/strict'
import { failedCallHook, failedCallError } from '../../plugin/hooks/failed-call.js'
import { WITHHELD, redactionEvent } from '../../plugin/hooks/modlogic.js'

const SKEY = ['uv', 'run', '--quiet', '--script', '/p/bin/skey']
const WITHHELD_RESULT = { deny: WITHHELD }
const redacted = (result, text) => JSON.stringify({ hookSpecificOutput: { updatedToolOutput: { result, text } } })

function setup(r, run) {
  const calls = []
  const deps = { skey: SKEY, run: async (argv, opts) => { calls.push({ argv, opts }); return run(argv, opts) } }
  return { calls, deps, next: async () => r }
}

test('a result that is not an error is returned as it is, and skey is not run', async () => {
  const r = { result: 'r', text: 't' }
  const s = setup(r, async () => { throw new Error('must not run') })
  assert.equal(await failedCallHook({}, s.next, s.deps), r)
  assert.equal(s.calls.length, 0)
})

test('an error result goes through skey hook post and comes back as a refusal carrying the redacted text', async () => {
  // Checked live on Claude Code 2.1.337: a rewritten result object loses the error flag or fails the Bash
  // output-shape check; a refusal reaches the model as a tool error with this text and keeps the flag.
  const r = { ref: 1, isError: true, result: 'r', text: 't' }
  const s = setup(r, async () => ({ exitCode: 0, stdout: redacted('R', 'T') }))
  assert.deepEqual(await failedCallHook({}, s.next, s.deps), { deny: 'T' })
  assert.equal(s.calls.length, 1)
  assert.deepEqual(s.calls[0].argv, [...SKEY, 'hook', 'post'])
  assert.equal(s.calls[0].opts.stdin, JSON.stringify(redactionEvent('r', 't')))
})

test('without a text field the redacted result string is the refusal text', async () => {
  const r = { isError: true, result: 'r' }
  const s = setup(r, async () => ({ exitCode: 0, stdout: JSON.stringify({ hookSpecificOutput: { updatedToolOutput: { result: 'R' } } }) }))
  assert.deepEqual(await failedCallHook({}, s.next, s.deps), { deny: 'R' })
})

test('an error with nothing to hide is returned unchanged', async () => {
  const r = { isError: true, result: 'r', text: 't' }
  const s = setup(r, async () => ({ exitCode: 0, stdout: '' }))
  assert.equal(await failedCallHook({}, s.next, s.deps), r)
})

test('a note from skey with no replacement (dotenv files or keychain unchecked) withholds the output', async () => {
  const r = { isError: true, result: 'r', text: 't' }
  const s = setup(r, async () => ({ exitCode: 0, stdout: JSON.stringify({ systemMessage: 'securikey: some dotenv values were not checked' }) }))
  assert.deepEqual(await failedCallHook({}, s.next, s.deps), WITHHELD_RESULT)
})

test('the session folder is sent to skey so dotenv values can be found', async () => {
  const r = { isError: true, result: 'r', text: 't' }
  const s = setup(r, async () => ({ exitCode: 0, stdout: '' }))
  s.deps.cwd = '/work/proj'
  await failedCallHook({}, s.next, s.deps)
  assert.equal(s.calls[0].opts.stdin, JSON.stringify(redactionEvent('r', 't', '/work/proj')))
  assert.equal(JSON.parse(s.calls[0].opts.stdin).cwd, '/work/proj')
})

test('every way skey can fail withholds the output', async () => {
  const r = { isError: true, result: 'r', text: 't' }
  for (const run of [
    async () => ({ exitCode: 1, stdout: '' }),
    async () => { throw new Error('timed out') },
    async () => ({ exitCode: 0, stdout: 'not json' }),
    async () => ({ exitCode: 0, stdout: '{}' }),
  ]) {
    const s = setup(r, run)
    assert.deepEqual(await failedCallHook({}, s.next, s.deps), WITHHELD_RESULT)
  }
})

test('a cwd lookup that fails withholds the output instead of passing it on', async () => {
  const r = { isError: true, result: 'r', text: 't' }
  const s = setup(r, async () => { throw new Error('must not run') })
  s.deps.cwd = async () => { throw new Error('no session') }
  assert.deepEqual(await failedCallHook({}, s.next, s.deps), WITHHELD_RESULT)
})

test('a cwd given as a function is awaited and sent', async () => {
  const r = { isError: true, result: 'r', text: 't' }
  const s = setup(r, async () => ({ exitCode: 0, stdout: '' }))
  s.deps.cwd = async () => '/work/proj'
  await failedCallHook({}, s.next, s.deps)
  assert.equal(JSON.parse(s.calls[0].opts.stdin).cwd, '/work/proj')
})

test('a rejection from the tool propagates', async () => {
  const deps = { skey: SKEY, run: async () => ({ exitCode: 0, stdout: '' }) }
  await assert.rejects(failedCallHook({}, async () => { throw new Error('tool failed') }, deps), /tool failed/)
})

test('a refusal from beneath is returned untouched', async () => {
  const r = { deny: 'no' }
  const s = setup(r, async () => { throw new Error('must not run') })
  assert.equal(await failedCallHook({}, s.next, s.deps), r)
})

test('the catch handler refuses and never runs the call again', async () => {
  // A next that would run the Bash command a second time and hand back its raw output; `called` is the
  // unverified field the old handler relied on.
  let ran = 0
  const next = Object.assign(async () => { ran++; return { result: 'raw', text: 'raw' } }, { called: false })
  assert.deepEqual(await failedCallError({}, {}, next), WITHHELD_RESULT)
  next.called = true
  assert.deepEqual(await failedCallError({}, {}, next), WITHHELD_RESULT)
  assert.equal(ran, 0)
})
