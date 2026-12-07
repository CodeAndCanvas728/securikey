// SecuriKey's optional Claude Code module. It adds two things the plugin hooks cannot do, and is never
// relied on for a guarantee: the Python hooks stay the control, and this file does nothing where Claude
// Code has no hooks-module API.
//   1. A failed Bash call's output is redacted (Claude Code skips PostToolUse for a failed call).
//   2. request_secret: Claude asks, the user types the value into a masked box, "skey add" stores it.
// The logic is in modlogic.js, failed-call.js and request-secret.js (node tests); this file only wires
// them to the mods API and draws the pane.

import { failedCallHook } from './failed-call.js'
import { requestSecret } from './request-secret.js'
import { WITHHELD, cleanReason, holdTyped } from './modlogic.js'

const TOOL = 'mcp__securikey__request_secret'
const PANE = 'securikey-box'
const DOT = String.fromCharCode(8226)
const WAIT_MS = 10 * 60_000

// The one request being collected right now. The typed value lives only here until it is stored.
const state = { pending: null }

// skey is run by the plugin's own absolute path, as hooks.json does, never looked up on PATH: a
// planted "skey" earlier on PATH would otherwise receive what the user types.
const skeyOf = (root) => ['uv', 'run', '--quiet', '--script', String(root) + '/bin/skey']

async function registerBox($) {
  await $.tool.register({
    name: 'request_secret',
    description:
      'Ask the user for a secret (API key, token, password) without it entering the conversation. ' +
      'The user types it into a masked box and SecuriKey stores it in the OS keychain under the name you give. ' +
      'You are told only that it was stored; use it later by name (skey run --env VAR=name -- command). ' +
      'The name is lowercase letters, digits and underscore, starting with a letter. A name that already exists is refused. ' +
      'Use this INSTEAD of asking the user to paste a secret into chat.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Secret name, e.g. stripe_key' },
        reason: { type: 'string', description: 'One short line telling the user why it is needed' },
      },
      required: ['name', 'reason'],
    },
    isDeferred: false,
  })
}

// The value is never drawn: the field shows one dot per character and the real text stays in p.value.
function drawBox($, e, p) {
  const { Box, Text, Input } = $.ui.resolve(e)
  const reason = cleanReason(p.reason)
  return (
    <Box flexDirection="column" paddingX={1}>
      <Text bold>Claude is asking for <Text color="yellow">{p.name}</Text></Text>
      {reason ? <Text dimColor>{reason}</Text> : null}
      <Input
        key="secret"
        label="value "
        placeholder="type or paste it here, it stays masked"
        value={DOT.repeat(p.value.length)}
        submitLabel="save"
        autoFocus
        onInput={(text) => {
          p.value = holdTyped(text, p.value, DOT)
          $.ui.invalidate('ui.render')
        }}
        onSubmit={() => { p.answer = p.value }}
      />
      <Text dimColor>{p.value.length ? p.value.length + ' characters - ' : ''}Enter saves - Esc cancels - Claude never sees the value</Text>
    </Box>
  )
}

export function register(on) {
  // Give Claude the tool in interactive sessions (a headless run has nobody to type into the box).
  on('session.start', async ($, e, next) => {
    if (e.isInteractive !== false) await registerBox($)
    return next(e)
  })
  on('session.attach', async ($, e, next) => {
    await registerBox($)
    return next(e)
  })

  // 1. A failed Bash call: redact its output through "skey hook post", or withhold it.
  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const run = (argv, opts) => $.process.run(argv, { stdin: opts.stdin, timeoutMs: opts.timeoutMs })
    return failedCallHook(e, next, { run, skey: skeyOf($.plugin.root), cwd: () => $.session.cwd() })
  }).catch(async ($, e, next) => (next.called ? { deny: WITHHELD } : next(e)))

  // 2. The masked box.
  on('tool.call', { tool: TOOL }, async ($, e, next) => {
    if ((await $.session.surfaces()).length === 0) {
      return { result: 'securikey needs an interactive session to collect a secret. Ask the user to run skey add <name> in a terminal.' }
    }
    const run = (argv, opts) => $.process.run(argv, { stdin: opts.stdin, timeoutMs: opts.timeoutMs })
    const result = await requestSecret({
      e,
      state,
      deps: {
        run,
        skey: skeyOf($.plugin.root),
        waitMs: WAIT_MS,
        signal: next.signal,
        now: () => $.clock.now(),
        openPane: () => $.ui.open({ id: PANE, title: 'securikey', focus: true, closeOnEscape: true, rows: 7 }),
        closePane: () => $.ui.close({ id: PANE }),
        // A hook's own run time is capped at 10 s, but time inside a mods API call is not counted.
        pause: () => $.process.run(['sleep', '0.3'], { timeoutMs: 5000 }),
      },
    })
    $.ui.invalidate('ui.render')
    return result
  }).catch(async ($) => {
    try { await $.ui.close({ id: PANE }) } catch { /* already closed */ }
    state.pending = null
    return { result: 'securikey could not collect the secret; nothing was saved.' }
  })

  on('ui.render', { component: 'Pane' }, async ($, e, next) =>
    (e.requestId !== PANE || !state.pending) ? next(e) : drawBox($, e, state.pending))

  // Esc (or any close of the pane) before Enter means cancel.
  on('ui.close', async ($, e, next) => {
    if (e.id === PANE && state.pending) state.pending.answer = ''
    return next(e)
  }).catch(($, e, next) => next(e))
}
