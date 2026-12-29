---
name: securikey
description: Handles API keys, tokens, passwords and .env files without ever exposing their values. Use when a command needs a credential, when a .env file is involved, when the user wants to store or rotate a secret, or when output shows [securikey:NAME] or [redacted:KIND].
---

# SecuriKey

Secrets live in the OS keychain. You work with their **names**; values reach only the process that needs them. Hooks block any tool call or prompt that contains a secret and redact secrets from tool output before you see it, for calls that succeed and for commands started with `skey run`. Output of a *failing* command that did not go through `skey run` is not redacted.

## Rules
- A new random secret (JWT secret, DB password, webhook secret): run `skey gen <name>` yourself. It makes the value, stores it and prints only that it did, so you never see it; use it with `skey run --env VAR=<name> -- <command>`. It refuses a name that exists (replacing a value is the user's). Never generate a value in shell and pipe it in.
- Never ask the user to paste a secret into the chat. If a `request_secret` tool is listed, call it with the name and a one-line reason: the user types the value into a masked box and it is stored; you are told only that it was. It refuses a name that already exists (tell the user to run `skey rotate <name>` in their terminal). Otherwise ask them to run `skey add <name>` **in their own terminal** (it prompts with hidden input). Names: lowercase letters, digits, `_`.
- Never put a secret value in a command, file, or message. Never try to recover a redacted value (`[securikey:NAME]`, `[redacted:KIND]`): the redaction is the point.
- Don't read `.env` files (a hook blocks it). `.env.example` is fine.
- While a `.env` file holding values is one `git add` or `git commit` away from the index (untracked and not ignored, changed, or staged), every Bash call that contains the word git is refused, except plain read-only ones such as `git status` or `git log`. Don't work around it: run `skey import <file>` so it holds names only, add it to .gitignore, or ask the user to unstage it. If it says it could not work out the state, ask the user to run the command with `!`.

## Commands
| Need | Command |
|---|---|
| See which secrets exist | `skey list` |
| Run a command with a secret | `skey run --env GITHUB_TOKEN=github -- gh api user` |
| Run with a project's .env | `skey run --dotenv .env -- npm run dev` |
| Make a .env safe to commit | `skey import .env` (values move to the keychain; the file keeps `securikey:<name>`), `--dry-run` first |
| Remove a secret | `skey rm <name>` |
| Paste a key somewhere by hand | the user runs `skey copy <name>` in their own terminal (macOS; it prints only the name and clears the clipboard after 45 s). A hook refuses it from you; never read the clipboard yourself |
| A stored value that is configuration, not a secret (a local server address) and keeps getting blocked | the user runs `skey add --config <name>`, or `skey config <name> on` for an entry that exists, in their own terminal (they refuse to run from you: a marked value is no longer redacted). `skey list` shows `(config)`. Storing a new value makes it a secret again |
| Replace a secret's value | the user runs `skey rotate <name>` in their own terminal (the old value stays redacted for 7 days). Do not wait: file `skey request rotate <name> --generate --reason "<why>"` (`--generate` makes the new value without anyone seeing it; leave it out when the user must supply it) and carry on |
| Any other command only the user can run (`sync`, `config`) | `skey request sync paperclip` or `skey request config <name> on\|off`, then carry on. The user answers with `skey approve` at their terminal; `skey pending` shows what became of it. A request holds no value, and approving it is the user's decision, so never ask them to approve it in chat |
| Create the keychain's names in Paperclip | the user runs `skey sync paperclip` in their own terminal (a hook refuses `skey sync` and `skey rotate` from you: they send values to a server) |
| Use a secret Paperclip granted this run | `skey run --env-from-paperclip VAR=key -- <command>` |
| Check the setup before an unattended run | `skey doctor --headless` |
| See what the harnesses wrote down (counts only) | `skey doctor --history` |
| Mask secrets in what the harnesses wrote down | `skey scrub` shows counts and changes nothing; the user runs `skey scrub --apply` in their own terminal (it refuses from an agent) |
| Find out which of several keys a service holds (it rejects one with 403), without anyone revealing a value | the user hashes each copied candidate in their own terminal and you compare 12-character prefixes: see [references/compare-by-hash.md](references/compare-by-hash.md) |

`skey run` passes the command's exit status through and redacts any secret in its stdout and stderr itself, **even when the command fails**. Claude Code skips the redaction hook for any other command that exits non-zero, so a secret such a command prints reaches you unredacted: run commands that handle a secret through `skey run`. (An optional module may redact a failed Bash call too, but do not rely on it.)

If a needed name is missing, tell the user the exact `skey add <name>` command to run, then continue once they confirm.

If `skey` prints a hint to run `skey migrate`, the user's secrets are still under the pre-3.0.0 name: ask them to run `skey migrate` in their own terminal (it prints names and counts only). `token_vault:<name>` references in a dotenv file still work but are deprecated; `securikey:<name>` is current.
