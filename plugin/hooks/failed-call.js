// The failed-call hook: Claude Code runs PostToolUse only for a call that succeeds, so a secret in a
// failed Bash call's output reaches the model. This hook wraps the call, and when the result is an
// error it sends it through "skey hook post" (the production redaction) and answers with the redacted text.
//
// The answer is a refusal ({ deny: text }), not a rewritten result. Checked live on Claude Code 2.1.337:
// a string result fails Bash's output-shape check, and an object result is accepted but drops the error
// flag. A refusal reaches the model as a tool error with exactly this text and the error flag set.
import { WITHHELD, redactionEvent, redactedFrom } from './modlogic.js'

const TIMEOUT_MS = 10000

// The catch of the Bash hook: an error that got past failedCallHook means the output was not checked, so the
// call is refused. It never calls next, so it cannot run the command a second time and pass on its raw output.
export function failedCallError() {
  return { deny: WITHHELD }
}

// e, next: the tool.call event and its continuation. deps.run(argv, { stdin, timeoutMs }) resolves
// { exitCode, stdout } and rejects on a spawn failure or timeout; deps.skey is the argv prefix of skey, deps.cwd the session's folder (a value or an async function, read inside the try so a failure withholds).
export async function failedCallHook(e, next, deps) {
  const r = await next(e)
  // A refusal from beneath, or a call that worked (PostToolUse covers it): nothing to do here.
  if (r.deny !== undefined || !r.isError) return r
  try {
    const out = await deps.run([...deps.skey, 'hook', 'post'], {
      stdin: JSON.stringify(redactionEvent(r.result, r.text, typeof deps.cwd === 'function' ? await deps.cwd() : deps.cwd)),
      timeoutMs: TIMEOUT_MS,
    })
    if (out.exitCode !== 0) return { deny: WITHHELD }
    const red = redactedFrom(out.stdout, { result: r.result, text: r.text })
    if (!red.changed) return r
    const shown = typeof red.text === 'string' ? red.text : red.result
    return { deny: typeof shown === 'string' ? shown : WITHHELD }
  } catch {
    // Redaction could not be checked, so the output is not passed on.
    return { deny: WITHHELD }
  }
}
