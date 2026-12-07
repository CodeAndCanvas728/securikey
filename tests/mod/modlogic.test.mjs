import test from 'node:test'
import assert from 'node:assert/strict'
import * as m from '../../plugin/hooks/modlogic.js'

const ESC = String.fromCharCode(27)
const BIDI = String.fromCharCode(8238)
const ZW = String.fromCharCode(8203)

test('validName mirrors the skey name rule', () => {
  for (const ok of ['a', 'github', 'stripe_key', 'a' + '1'.repeat(63)]) assert.ok(m.validName(ok), ok)
  for (const bad of ['', 'A', '1a', 'a-b', 'a b', 'STRIPE_KEY', 'a' + '1'.repeat(64), 'ab\n', null, 7]) assert.ok(!m.validName(bad), String(bad))
})

test('NAME_PATTERN is the literal the Python drift test reads', () => {
  assert.equal(m.NAME_PATTERN, '^[a-z][a-z0-9_]{0,63}$')
})

test('cleanReason strips controls, bidi and zero-width, collapses space, caps length', () => {
  assert.equal(m.cleanReason('hi' + ESC + '[31m  there' + BIDI + '\n\tx' + ZW + 'y'), 'hi[31m there xy')
  assert.equal(m.cleanReason('a'.repeat(500)).length, 200)
  assert.equal(m.cleanReason(undefined), '')
  assert.equal(m.cleanReason(42), '')
})

test('holdTyped keeps what is held and takes what was typed, pasted or deleted', () => {
  const D = '•'
  assert.equal(m.holdTyped(D.repeat(3) + 'ab', 'abc', D), 'abcab')
  assert.equal(m.holdTyped(D.repeat(2), 'abc', D), 'ab')
  assert.equal(m.holdTyped('hunter2', '', D), 'hunter2')
  assert.equal(m.holdTyped(D.repeat(4) + 'x', 'abcd', D), 'abcdx')
  assert.equal(m.holdTyped('', 'abc', D), '')
})

test('redactionEvent builds the PostToolUse event skey hook post reads', () => {
  assert.deepEqual(m.redactionEvent('r', 't'), { tool_name: 'Bash', tool_response: { result: 'r', text: 't' } })
  assert.deepEqual(m.redactionEvent('r', 't', '/p'), { tool_name: 'Bash', tool_response: { result: 'r', text: 't' }, cwd: '/p' })
})

test('redactedFrom reads skey output and fails on anything unexpected', () => {
  const o = { result: 'r', text: 't' }
  assert.deepEqual(m.redactedFrom('', o), { result: 'r', text: 't', changed: false })
  assert.deepEqual(m.redactedFrom('  \n', o), { result: 'r', text: 't', changed: false })
  const ok = JSON.stringify({ hookSpecificOutput: { updatedToolOutput: { result: 'R', text: 'T' } } })
  assert.deepEqual(m.redactedFrom(ok, o), { result: 'R', text: 'T', changed: true })
  assert.throws(() => m.redactedFrom('not json', o))
  assert.throws(() => m.redactedFrom('{}', o))
  assert.throws(() => m.redactedFrom(JSON.stringify({ hookSpecificOutput: { updatedToolOutput: { result: 'R' } } }), o))
  assert.throws(() => m.redactedFrom(JSON.stringify({ hookSpecificOutput: { updatedToolOutput: { result: 1, text: 'T' } } }), o))
})
