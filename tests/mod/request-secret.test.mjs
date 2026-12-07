import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { requestSecret } from '../../plugin/hooks/request-secret.js'

const SKEY = ['skey']

// Fake dependencies. "answer" is typed into the pane after answerAfter pauses (undefined: never).
function setup({ list = '(no secrets stored)\n', answer, answerAfter = 2, placed = true, addExit = 0, addEcho = '', listExit = 0, step = 1000 } = {}) {
  const state = { pending: null }
  const log = { run: [], opened: 0, closed: 0, pauses: 0 }
  let t = 0
  const deps = {
    skey: SKEY,
    waitMs: 5000,
    signal: { aborted: false },
    now: async () => (t += step),
    openPane: async () => { log.opened++; return { isPlaced: placed } },
    closePane: async () => { log.closed++ },
    pause: async () => { log.pauses++; if (log.pauses === answerAfter && answer !== undefined) state.pending.answer = answer },
    run: async (argv, opts) => {
      log.run.push({ argv, opts })
      if (argv[argv.length - 1] === 'list') return { exitCode: listExit, stdout: list }
      return { exitCode: addExit, stdout: addEcho, stderr: addEcho }
    },
  }
  return { state, log, deps }
}
const ask = (s, e = { name: 'my_key', reason: 'for the test' }) => requestSecret({ e, state: s.state, deps: s.deps })

test('a bad name is refused before anything opens', async () => {
  const s = setup()
  const { result } = await ask(s, { name: 'STRIPE_KEY', reason: 'x' })
  assert.match(result, /lowercase letters, digits and underscore/)
  assert.equal(s.log.opened, 0)
  assert.equal(s.log.run.length, 0)
})

test('an existing name is refused and the user is told to rotate', async () => {
  for (const name of ['github', 'api_key']) {
    const s = setup({ list: 'github\napi_key  (config)\n' })
    const { result } = await ask(s, { name, reason: 'x' })
    assert.match(result, /skey rotate/)
    assert.equal(s.log.opened, 0)
    assert.equal(s.log.run.every((c) => c.argv.includes('list')), true)
  }
})

test('a pane that cannot be placed closes and points at the terminal', async () => {
  const s = setup({ placed: false })
  const { result } = await ask(s)
  assert.match(result, /skey add my_key/)
  assert.equal(s.log.closed, 1)
  assert.equal(s.log.run.some((c) => c.argv.includes('add')), false)
  assert.equal(s.state.pending, null)
})

test('Esc stores nothing', async () => {
  const s = setup({ answer: '' })
  assert.equal((await ask(s)).result, 'The user cancelled. my_key was not saved.')
  assert.equal(s.log.run.some((c) => c.argv.includes('add')), false)
})

test('a typed value reaches skey add on stdin and nowhere else', async () => {
  const s = setup({ answer: 'v4lu3' })
  const { result } = await ask(s)
  const add = s.log.run.find((c) => c.argv.includes('add'))
  assert.deepEqual(add.argv, ['skey', 'add', 'my_key'])
  assert.equal(add.opts.stdin, 'v4lu3')
  assert.equal(add.argv.join(' ').includes('v4lu3'), false)
  assert.equal(result, 'The user entered my_key. It was saved. You cannot see the value.')
})

test('a failed add says nothing was stored', async () => {
  const s = setup({ answer: 'v4lu3', addExit: 1 })
  assert.equal((await ask(s)).result, 'Saving my_key failed; nothing was stored.')
})

test('a second request while one is pending is refused and leaves the first alone', async () => {
  const s = setup()
  const first = { name: 'other', reason: '', value: '', answer: undefined }
  s.state.pending = first
  const { result } = await ask(s)
  assert.match(result, /already waiting/)
  assert.equal(s.state.pending, first)
  assert.equal(s.log.opened, 0)
})

test('no answer before the deadline times out', async () => {
  const s = setup()
  assert.match((await ask(s)).result, /timed out/)
  assert.equal(s.state.pending, null)
})

test('the pane is closed and the request let go on every path', async () => {
  for (const opts of [{ answer: 'x1' }, { answer: '' }, { placed: false }, {}, { answer: 'x2', addExit: 1 }]) {
    const s = setup(opts)
    await ask(s)
    assert.equal(s.log.closed, 1, JSON.stringify(opts))
    assert.equal(s.state.pending, null, JSON.stringify(opts))
  }
  const s = setup({ answer: 'x3' })
  s.deps.openPane = async () => { throw new Error('no surface') }
  assert.match((await ask(s)).result, /nothing was saved/)
  assert.equal(s.state.pending, null)
})

test('no result ever holds the value, even when skey echoes it', async () => {
  for (let i = 0; i < 20; i++) {
    const value = randomBytes(12).toString('hex')
    for (const addExit of [0, 1]) {
      const s = setup({ answer: value, addExit, addEcho: value })
      const { result } = await ask(s)
      assert.equal(result.includes(value), false)
    }
  }
})
