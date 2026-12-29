# Changelog

## [3.15.0] - 2026-12-29

### Added
- `skey copy <name>` puts a stored value on the clipboard and prints only the name (macOS, your own terminal only). The clipboard is emptied after 45 seconds unless something else was copied since. The value is marked as concealed for clipboard managers and kept off Universal Clipboard. The audit log records the name.
- The pre-hook refuses the command from an agent, with its own reason: an agent that could copy a value could read it back.

### Why
Pasting a key somewhere by hand needed a shell pipeline that left the key on the clipboard for good.

### Gotchas
- The hook also refuses text that quotes the command (a commit message, a search): describe it instead.
- It does not judge a program name built by an expansion before the word copy. `copy` is not in `HUMAN_ONLY`, because that set would refuse ordinary commands that hold `${` and the word copy.
- Ctrl-C, closing the tab and `kill` are ignored while the value is copied (normally a fraction of a second), so the clear is always scheduled.
- What this does not protect against is in `docs/limits.md`.

## [3.14.3] - 2026-12-29

### Changed
- The check for owner-only commands reads a plain command once instead of three times, and skips the substitution scan where there is nothing to find. Why: judging a 200 KB command took over 2 s in the PR hook, which failed the repo gate's own time limit. No verdict changes.
- The search for dotenv files no longer checks every subfolder on disk before its 1,000-folder limit applies. Why: in a folder with 57,000 subfolders the limit saved little.
  - Gotcha: folders that can't be listed now count towards the limit when there are more folders than it allows; the warning still says the search stopped.

## [3.14.2] - 2026-12-14

### Fixed
- In a file that is not `.jsonl`, a JSON-looking line that no style reproduces now gets the two things a `.jsonl` line already had. A stored value that JSON wrote escaped (a non-ASCII or quoted password) is masked on that line, and a value that would still survive the plain-text pass (an escape spelling scrub does not generate, such as upper-case `Ä`) is counted as "N line(s) ... left alone" instead of staying in the file unreported. The signed-block rule holds, line by line as on a `.jsonl` file: if masking the escaped form would edit a signed thinking block (or leave the line not strict JSON), that line alone is left and counted (the hit is counted with the thinking hits) and the rest of the file is still masked.

### Why
An automated security review of the merged 3.14.1 code found the text-file path silently left such a value. Narrow: it needs a file that is not `.jsonl` (OpenCode's logs, Vibe's other files), an unreproducible JSON line and an escaped stored value together, and none was skipped in a dry run on the author's history. No new matching rule: the same helpers as the `.jsonl` path.

### Gotchas
- The escaped-value rewrite of a line is used only if the result still parses as standard JSON, as on a `.jsonl` line: a stored value can also appear as a literal escape spelling inside another string (`\\u00e4...`), and replacing it there leaves a broken escape. Then the line is left as it was and counted once. The new tests cover a `1e400` line and a mixed-spacing line, which no style writes back; the first draft of this entry wrongly said `1e400` no longer reaches the skip path.
- On a counted line the plain-text pass may still mask its raw values: the count means a stored value survives there, not that the line is untouched.
- A line can be counted and also rewritten: its escaped form is masked, but another spelling of the value survives, so it is counted as left alone. The summary line says "left alone" for both, as the `.jsonl` path does.
- Not covered: a multi-line JSON document in a file that is not `.jsonl`, which no style reproduces, is still refused whole and not counted line by line (it never reaches this path).
- Review fix: the text path now restores the thinking count when its JSON attempt is rolled back, as the `.jsonl` path does, so a signed-block hit is counted once.

## [3.14.1] - 2026-12-11

### Fixed
- The scrub command now masks a stored secret that was written as a bare JSON number (a numeric account number or id; a value shorter than 8 characters is never a stored secret to the filter, so a 4 to 6 digit PIN is not covered): it becomes the `[securikey:NAME]` placeholder string. The whole number must equal a stored value, as it was written or as it serializes, so a timestamp that merely contains one is not touched; token patterns are never tried on a number.
- One JSON line that no style can reproduce exactly (`1e400`, a lone surrogate) no longer makes the whole `.jsonl` file be skipped. Its raw text is masked instead (a stored value is found as written and in the escaped forms JSON writes), and used only if the result is still strict JSON and holds no stored value in its parsed form (no `NaN`, no `Infinity`, valid UTF-8); otherwise that line alone is left as it was and counted ("N line(s) in a JSON style scrub cannot reproduce exactly left alone"), and the other lines are masked. In another kind of file such a line no longer stops the file either: the plain-text pass masks it.
- The thinking exemption now applies only to a block that carries a non-empty signature (`signature` on a `thinking` block, `data` on a `redacted_thinking` block). An object that merely says `"type": "thinking"`, such as quoted text in tool data, or one with an empty or null signature, is masked like any other. A stored number inside a signed block is counted with the other hits left there.

- The raw-text passes never edit a signed thinking block. The raw fallback for a line no style reproduces, and the plain-text pass over a file that is not line-based JSON, see only text, so each now compares the signed blocks of the line (or file) before and after: if any would change, nothing is written. A `.jsonl` line is left alone and counted (and the hit is counted with the thinking hits); a text file is left whole and counted as not rewritten. The thinking count is also restored when the failed JSON attempt is rolled back, so a block is counted once and never as "left alone" when it was edited.

### Why
An automated security review of the merged 3.14.0 code found these. None showed up in a dry run on the author's history (nothing was skipped as unrewritable), but each could leave a secret in place.

### Gotchas
- Not fixed, documented in `docs/limits.md`: a private key spread over raw non-JSON lines of a `.jsonl` file. The harnesses write one JSON object per line, where a key is one escaped string and is masked, so no code path was added for it.
- A number written non-canonically in a file (`1234567890.50`, `12345678e5`) is found by the token as written, but its line is left alone and counted: it reads back as a different text, so no JSON style reproduces the line, and raw masking would leave invalid JSON.
- A line with a stored secret outside a signed block and another hit inside one is left whole when no JSON style reproduces it: protecting the block means not writing the raw edit, so the other hit stays (counted). Deleting that session removes both.
- A number that equals a stored value becomes a string, so a typed field (a timestamp) with the same digits as a stored value of 8 or more digits would change type. Only a stored value shaped like a bare number can do it; not changed in this release.
- A number is matched by its text, not its value: a stored `4827193056` is not found as `4827193056.0` or `4.827193056e9`. Another spelling of the same secret; listed as a limit rather than another matching rule.
- A line holding a literal `NaN` or `Infinity` is not strict JSON, so it is left alone and counted (a line's hit there stays).
- Database rows keep the old rule: a row no style reproduces is left alone and counted.
- Ships the learning on CI's Python 3.11: reproduce a red CI with that interpreter, and keep argparse `choices` off optional positionals (the 3.14.0 scrub bug).

## [3.14.0] - 2026-12-09

### Added
- `skey scrub [claude|opencode|vibe|pi ...] [--apply] [--vacuum]`: masks the secrets the harnesses wrote into their own history, with the placeholders the model sees. A dry run by default (counts per store, no change); `--apply` runs only at a terminal. `plugin/securikey/scrub.py` holds the work and reuses the store locations of `history.py` and the masking of `redact.py`.

### Why
`skey doctor --history` (3.13.0) found stored secrets in OpenCode's database and logs, Claude Code transcripts and Vibe's journal, and nothing removed them.

### Gotchas
- No backup of the originals is kept: it would keep every secret. Safety comes from other measures: a file is written to a temp file next to it, checked (same line count, every rewritten JSON line parses), and renamed over the original only if the original did not change meanwhile; the mode and times are kept; the database is changed in one transaction (any failed or changed row rolls everything back) with `secure_delete` on and the log truncated.
- A `thinking` or `redacted_thinking` block and any `signature` value are never edited: the API verifies them. A hit inside one is counted and reported.
- A file written in the last 10 minutes (a live session), a link, a special file and a file with several links are skipped; OpenCode's database is refused while OpenCode (or its background service) runs, or its write-ahead log is live. A dry run does not need OpenCode stopped.
- A line that does not change keeps its exact bytes; a JSON line (or file) that does is written in the style it had (separators, indent, escaping, trailing newline).
- Checked by hand: a Claude Code session whose command and output were masked this way resumed with the same session id and the model read the placeholder.
- `--apply` needs the keychain (stored values are the main thing to mask); a dry run falls back to token patterns and says so. It uses the full output filter, so it can mask more than `doctor --history` counts. A masked key that collides with another becomes `[...]#2`, as in the output filter.
- The terminal check is `require_terminal`, the control that does not read shell text, so `scrub` is not added to the hook's list of owner-only commands.
- It masks the set the output filter masks (one shared function: stored values less configuration marks, values rotated out in the last days, dotenv values under the folder it runs in, watched variables), so a leaked value that was since rotated is masked too.
- The pattern for a private key runs to the end of the text when its END line is missing. Applied to a whole file that deleted everything after a stray header (found in review), so scrub masks a key only as a block with its END line and otherwise works one line at a time.
- A JSON line or row is rewritten only when a usual style reproduces the original exactly, and the rewrite is checked for line count, strict UTF-8 and standard JSON (no `NaN` or `Infinity`); otherwise it is left alone and counted. A file that is not valid UTF-8 is never rewritten.
- A file's kind is decided by its content (JSON document, JSON lines, plain text), not its name. A `signature` key is masked like any string; only thinking blocks are left, and the report says deleting the session removes those hits.
- OpenCode is also detected by `lsof` on its database. One store failing is reported by error type and does not stop the others. A BLOB row is never rewritten.
- The harness names are checked by `cmd_scrub`, not by argparse `choices`: Python 3.11 tests the empty default of a `nargs="*"` positional against `choices` and rejected `skey scrub` with no argument (CI runs 3.11; the bug hid on newer Pythons). `tests/test_scrub.py` pins the parser structure, since only 3.11 shows the failure itself.
- Left on purpose: a secret inside JSON text inside a JSON string, a process that keeps an old file open across the rename, and the body lines of a key whose END line is missing.

## [3.13.0] - 2026-12-09

### Added
- `skey doctor --history`: a read-only count of what the harnesses wrote down. It scans the Claude Code transcripts, OpenCode's history database and logs, Vibe's session journal and Pi's sessions, and prints one line per store: how many files or rows hold a stored secret or a secret-shaped value, and which kinds (stored secrets by name). `--history-budget SECONDS` limits the time (default 900), checked between files and every 500 rows, so one very large file can overshoot it.
- `plugin/securikey/history.py`: where each harness keeps its history, and the scanner. The later scrub command reuses it.

### Why
The redaction protects what the model sees, not what the harness writes first. On the owner's machine, with the 44 stored secrets matched by value as well as the token patterns, the scan found 381 of 283,625 OpenCode history rows (private keys among them), 101 of 2,665 Claude Code transcript files, 1 of 1,736 Vibe journal files and 1 of 12 OpenCode logs; Pi showed none. A pattern-only scan had shown none in Vibe, so matching stored values matters. `docs/limits.md` said "not covered" without a measure.

### Gotchas
- Opt-in: a full scan took 9 minutes 20 seconds on a 2.2 GB OpenCode database and 2.1 GB of transcripts, so plain `skey doctor` is unchanged.
- It reports counts and kinds only, never a value, a line or a path, and it changes nothing: files are opened read-only, SQLite with `mode=ro`, links and special files are not followed.
- A hit means secret-shaped, not proven real: JWT shapes dominate and can be sample data. A stored secret is matched by value, so those hits are exact.
- A store is read in 4 MiB pieces that overlap by 16 KiB, so a long transcript is read whole and a token on a piece's edge is still seen.
- An entry that cannot be read (a locked folder, a file without permission) is counted and shown as a warning on its store's line, and a store that is itself a link is reported, not followed: neither is shown as a clean "none holds a secret".
- Warnings never fail the exit code: the line is information, and the fix (scrubbing) is a separate command.

## [3.12.0] - 2026-12-08

The commit guard also looks after a git call: a Bash call that made the unsafe state and then used it is reported.

### Added
- `commitguard.left_behind`, called from `post_tool_use` and `post_tool_use_failure` for a Bash call that contained the word git (not plain read-only git). It runs the same state judgement as the pre-hook (now one shared function, `_carried`) and adds one more look: a commit made in the last five minutes whose own change added or changed a dotenv file that holds values. When either holds, the user gets a `systemMessage` and the model gets the same text as `additionalContext`: do not push, and the owner's way out (`git reset --soft HEAD~1`, `skey import`, an ignore rule). The output is not touched, and a redaction in the same output still happens.
- If git cannot be asked in time the warning says so ("look before pushing") instead of staying silent.
- Tests: `PostCheckTest` in `tests/test_commit_guard.py` (a file left where git would pick it up, a commit just made, old history, names-only and removed files, clean and ignored states, no git started for other calls, no repository, a git that times out, both hooks, and a warning next to a redaction).

### Why
The pre-hook judges the repository before a call runs, so a call that makes the state and uses it (a script that writes a dotenv file and runs `git add -A && git commit`) passes; PR 45 lists it as a gap. Detecting it needs no shell reading, only the same state check afterwards, so this reports it the moment it happens instead of never. The next git call is also refused by the pre-hook while the file is staged or changed, and the warning names the step before anything is pushed.

### Gotchas
- It reports, it cannot undo or block: a push in the same call (`... && git push`) is already done. Only a pre-hook could stop that, and it cannot see the state the call itself makes.
- "Just made" is a commit time within five minutes (`RECENT_S`), so history is still not the guard's business: a leaky commit older than that is not reported again on every git call. The window is the commit's own committer time, so a call that runs longer than five minutes before it commits, a clock far off from git's, or a committer date set on purpose (`GIT_COMMITTER_DATE`) is not reported. That is the limit of a warning that keeps no state between the two hooks. Ruled out: refusing `git push` while any commit not on a remote holds a value (a repository with no remote, or an old leaky commit in its history, would be locked out of git for good) and recording HEAD in the pre-hook (state between hooks, not available in every harness).
- The check after a call has its own budget so it cannot delay the redaction in the same hook: 3 s of git time (the pre-hook keeps 8 s), and 4 MiB of dotenv text read and parsed (a tracked file is read twice, so about 2 MiB of tracked files), all for one call; past the cap the warning says it could not check, and the pre-hook refuses as unsure. The byte and time caps apply to the pre-hook too, so a repository with very large or very many dotenv files can no longer make it parse for the whole hook timeout. A first version also capped the number of files at 200; the review found that it refused repositories whose dotenv files hold names only, which 3.11.0 passes, so only the byte and time caps remain.
- The check after a call looks at every commit of the last five minutes (at most 20, newest first), each against its first parent (a merge by what it brought in), and judges a dotenv file on the commit that added or changed it, so `git commit -m a && git commit --allow-empty -m b` and a later commit that removes the file do not hide the leak (the history still holds it). The warning says "a commit made in the last five minutes", since a commit that long ago may not be this call's.
- An exception in the check after a call is a note ("could not check"), not a stopped session: the hook wrapper catches it.
- Claude Code runs `PostToolUse` only for a call that succeeds, so the failure hook runs the same check too (a failed `git add -A && false` can still leave a file staged).
- Cost: for a call that contains the word git and is not plain read-only git, one more `ls-files`, a `rev-parse` and a `rev-list` of the last five minutes, plus a `diff-tree` per commit in that window (at most 20) and a `cat-file` per dotenv file in it; no cost for other calls.

## [3.11.0] - 2026-12-08

A commit guard: while a dotenv file that holds values is one `git add` or `git commit` away from the index, an agent's Bash calls that contain the word git are refused.

### Added
- `plugin/securikey/commitguard.py`, called from `pre_tool_use` before the dotenv-name check. It judges the state of the repository, not the shell text: one name-only `git ls-files` lists what git would pick up, and a guarded dotenv name that is untracked and not ignored, tracked with an uncommitted change, or staged, and holds values, refuses the call. A file that is an example or template, is ignored, or holds names only (`skey import`) passes. The refusal names the file and the fix (`skey import`, an ignore rule, `git reset`).
- The only text it reads is the word `git`, plus an allowlist that lets plain read-only git (`git status`, `log`, `branch`, `rev-parse`, `ls-files`, `remote`, `tag`, `describe`, `shortlog` with plain words, one simple command) through in any state. It fails closed: any other character or subcommand goes to the state check, so a miss is a refusal, never a leak. When git cannot be asked in time (failure, timeout, unknown folder, a very long list) the call is refused; the one override is the owner running the command (a terminal, or `!` in Claude Code).
- Tests: `tests/test_commit_guard.py` (real temp repos; a repository whose config points `core.fsmonitor`, `core.hooksPath` and a clean filter at a script runs nothing; every spelling that earlier rounds had to be patched one by one is one test of the state; the known gaps are pinned). A bench section for the git cost.

### Why
Idea 4 of the secret-box review (2026-12-07). A pushed secret cannot be taken back. The first version read the command (options, aliases, wrappers, `cd`, substitutions, heredocs) to predict what git would stage, and every review round found another spelling the prediction missed: a parser-differential game with no end, which the Oct 31 learning already warns against. The state a leak needs does not depend on the spelling, so the guard checks that state and nothing else.

### Gotchas
- Git runs from the pre-hook, before the permission prompt, in a repository whose `.git/config` the agent can write. So the query is name-only, with `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, a 5 s timeout (8 s for all calls of one hook call) and none of the agent's options. `ls-files -m` would re-hash a changed file and run its `filter.*.clean`, so changed tracked files are compared with `cat-file blob` in Python; a test with a marker proves nothing runs.
- A repository with an unprotected dotenv file cannot run `git add`, `commit`, `push`, `diff` or any unusual git call through the agent until it is fixed (`skey import`, an ignore rule); plain read-only git still works. That is the price of not reading the command; the message says what to do.
- Closed after the review of 8fbdefa: `XDG_CONFIG_HOME` is passed on to git (a global ignore file is read as the agent's git reads it); the refusal offers `git reset` as the owner's step; the hostile-config test now covers the tracked-file path; README no longer says no spelling gets round the guard without the same-call gap; the cost figure is the measured 20 to 50 ms. Not done: `ls-files --directory` for large repos (it hides a dotenv file inside a new untracked folder) and a `post_tool_use` re-check of the state (a follow-up).
- Known gaps, listed in `docs/limits.md` and pinned in `KnownGapsTest`: another folder (`git -C other`, `cd other && git ...`), `git add -f` of an ignored dotenv file, a script run in another call or without the word git (a name built by quoting too), and a call that changes the state and then uses it (the state is judged before the call runs). The word is matched without regard to case (`GIT add` runs git on a case-insensitive disk). A clean staged copy no longer hides a changed file in the folder from `commit -a`. Not closed one spelling at a time.
- Checked live on Claude Code 2.1.339 with the first version of this plugin in a scratch repo holding a fake `.env`: the agent's `git add -A` and its commit were refused and a user-typed `!` command ran, so `!` is a real override. The live check was not repeated for this rewrite; the override does not depend on the guard.
- Replaces the first version (3.11.0 on this branch, never released): about 1,100 lines of shell reading in `hooks.py` and `commitguard.py` and 70 tests of spellings are gone. Nothing outside the guard changed; `tests/test_hooks.py` and `tests/test_paperclip.py` are as on main.

## [3.10.2] - 2026-12-08

The failed-Bash hook of the optional Claude Code module fails closed.

### Fixed
- The catch handler of the failed-Bash hook (`plugin/hooks/register.jsx`) ran the call again with `next(e)` whenever `next.called` was falsy, and passed its raw output on. It now always refuses with the withheld message (`failedCallError` in `failed-call.js`) and never calls `next`.

### Why
Found by the automated security review after 3.10.0 (MEDIUM). `next.called` came from another mod's pattern and was never checked in the mods API; if it was unset, an error after the command ran could re-run it and hand the model unredacted output, the leak the module exists to close.

### Gotchas
- Not checked live: the error path cannot be triggered on demand; the node test covers the handler. The `ui.close` catch still re-calls `next(e)`; that is a double close, not a leak, and was left alone.

## [3.10.1] - 2026-12-07

A quoted password assignment is now masked in tool output.

### Fixed
- `export DB_PASSWORD="x"` and `PGPASSWORD='x' psql` came back unmasked: the `password_assignment` value stops at a quote, so a quoted value never matched. Two new output-tier kinds, `password_quoted` (double quotes, backslash escapes allowed) and `password_squoted` (single quotes, no escapes, as in a shell), mask the value between the quotes (it may hold spaces, `;&,`, the other quote character and an escaped quote).

### Why
Found by the automated security review after 3.10.0. Output of `cat`, `env` or a Dockerfile quotes values as often as not.

### Gotchas
- The quoted value is bounded at 200 characters, so a line of unclosed quotes stays linear; a longer quoted password is not matched.
- A quoted stand-in (`"$DB_PASS"`, `"${X}"`, `"changeme"`) is still left alone. Not changed: `DB_PASSWORD=$K9X2LMQ7RT8WZP3N` (an all-capitals name with digits counts as a variable) stays unmasked; see the stand-in learning.

## [3.10.0] - 2026-12-07

Many more secrets that were never stored are recognised, in two tiers.

### Added
- **About 45 more exact provider formats** join the token patterns (GitLab, npm, SendGrid, Slack app and webhook, Discord webhook, Hugging Face, PyPI, Sentry, Pinecone, Heroku, Docker Hub, Figma, Supabase, Atlassian, Mapbox, Telegram, age keys, New Relic, Dynatrace, HubSpot, Linear, Shippo, Braintree and more; `skey patterns` lists them all). They act everywhere a token pattern acts: a prompt that holds one is blocked, a tool call that holds one is refused, and output is redacted. `slack` now covers `xoxe-`. Stripe `sk_test_` keys are masked in output only, never refused, because documentation quotes them; `pi_..._secret_...` client secrets refuse like any shared format (Stripe says not to log them).
- **An output-only tier** (`OUTPUT_PATTERNS` in `redact.py`) masks, in tool output only: a password in a connection string, a token as the user part of a URL, a credential in a query string, `--password x`, `--api-key=x`, `curl -u user:pw`, `mysql -pPW`, `DB_PASSWORD=x`, `Bearer` and `Basic` headers, and vendor shapes that are too weak to refuse a command on. Only the value is replaced (`postgres://app:[redacted:url_password]@db`). A value that is, as a whole, a variable, a template, a placeholder or an already redacted tag is left alone; one that merely starts with `$` or is written in capitals is masked.
- `skey patterns` prints the two tiers under their own headings.
- `tests/test_pattern_corpus.py`: a hide/keep table. Every hide row must be masked and every keep row must come back unchanged; every pattern is timed on 100 KB of its prefix and of repeated tokens.

### Why
Nine provider patterns missed most providers, and every password with no vendor prefix. The shapes are adapted from secret-box (MIT, ray-amjad/claude-code-mods). Loose shapes are output-only on purpose: a false match there hides a word, while in a prompt or tool call it would refuse an ordinary command.

### Gotchas
- A regex of the output tier hides a word from the model. If a later Edit copies `[redacted:...]` back into a file, the file holds the placeholder: re-read it first. The keep rows in the corpus are what hold false matches down; add one when you meet a new one.
- Python's lookbehind must be fixed width, so a prefix with alternatives of unequal length is a list of fixed-width heads (`_word` in `redact.py`). The prefix is written first and the boundary checked behind it: with the boundary first the engine tried every position, and `find` took 2.7 times as long on 1 MB; now it takes 1.3 times as long (0.071 s to 0.091 s).
- A kind with a hint (`HINTS`) is skipped when the text lacks the hint. A kind that ignores case has a lower-case hint and is listed in `_CASE_BLIND`.
- `ci/scan_secrets.py` now also loads the patterns from `redact.py` by path, so a new shared pattern is scanned for without a second copy.
- A Kubernetes bootstrap token is not matched (too common in host names).
- A connection-string host may hold `_` (compose service names) or be a bracketed IPv6 address; the password is masked then too. A connection-string password is bounded at 200 characters (a longer one is not matched) and runs to the last `@` of its URL token; the URL may be followed by `)`, `,`, `;`, `!` or the end of the text, not only `/`. The other output-tier values run to their end, however long.
- `skey request` refuses a reason that holds a stored value or a shared-tier token. An output-tier match is masked in the reason before it is filed, so ordinary prose about `--token` is filed and no password reaches the file.
- A hint check lower-cases a text once per scan, not once per case-blind kind; `test_a_megabyte_is_not_much_slower_than_with_the_original_nine_patterns` pins the cost relative to the old nine patterns (measured on a sample that holds password flags: `find` 1.3x, `redact` about 2.6x; the lower-casing itself is about 1 ms per MB, the cost is the patterns that run).
- A `Basic` value that starts its own string is masked, so a header under its own key in a structured result is covered.

## [3.9.0] - 2026-12-07

An optional Claude Code module: failed Bash calls are redacted, and an agent can ask for a secret through a masked box. The Python plugin hooks stay the guarantee; the module does nothing where Claude Code has no hooks-module API.

### Added
- `plugin/hooks/register.jsx`, named in `hooks/hooks.json` under `modules`. Its logic is plain ESM with injected dependencies (`modlogic.js`, `failed-call.js`, `request-secret.js`) and is covered by `node --test "tests/mod/*.test.mjs"` (a directory argument works on newer Node but runs as a file on Node 22, the version CI uses).
- Failed Bash calls: a `tool.call` hook wraps the call and, for an error result, sends `{result, text}` through `skey hook post` and refuses the call with the redacted text, which reaches the model as a tool error with the error flag set (gotcha: on Claude Code 2.1.337 a rewritten result either failed Bash's output-shape check or lost the error flag, so a refusal is the shape that works). A failure with nothing to hide passes through unchanged. The session folder is sent with the event so `skey` can search the project's dotenv files, and an answer that is only a note (dotenv files or keychain unchecked) withholds the output: unchecked is not clean. If `skey` is missing, exits non-zero, times out or prints something unreadable, the output is withheld instead of passed on. This narrows the biggest stated limit (Claude Code runs `PostToolUse` only for a call that succeeds). `skey` is run by the plugin's own absolute path (`$.plugin.root`), never looked up on PATH, so a planted `skey` cannot receive what the user types.
- `request_secret(name, reason)`: a masked box (one dot per character; the real text stays in the module's memory) stores a new secret with `skey add` over stdin. The agent is told only the name. A name that already exists is refused (replacing a value is a rotation, which stays terminal-only). The agent's reason line is stripped of control and direction characters and cut to 200 characters. It covers adding a secret only: never `--config`, `sync`, `rotate`, `config` or `approve`.
- `skey doctor` reports whether the module file ships, warns when the Claude Code version is older than the range it was tested on, and warns about `disableAllHooks` or `allowManagedHooksOnly` in the user and project settings.
- CI runs the node tests.

### Why
Claude Code skips `PostToolUse` for a failed call and a hook cannot rewrite that error, so a secret a failing command printed reached the model; adding a secret meant a trip to a terminal. A hooks module can rewrite a failed call's result and open a pane, which hooks cannot.

### Gotchas
- Tested only on Claude Code 2.1.333 to 2.1.337 (checked live, interactively, in tmux); the plugin itself still supports 2.1.295 and later. Mods load only in a trusted folder and can be switched off by `disableAllHooks`, a managed policy or a remote switch; the module cannot tell you it is off.
- Names are lowercase (`^[a-z][a-z0-9_]{0,63}$`, the rule of `skey add`): an env-style `STRIPE_KEY` is refused. A test compares the module's copy of the rule with `store.NAME_RE`.
- `$.process.run` takes the stdin text as `stdin`. The option `input` is silently ignored and gives the child an empty stdin. A non-zero exit resolves with `exitCode`; only a failure to start rejects.
- The module loader refuses a bare read of `$` (such as `Object.keys($)`), and a hook that passes `$` around must keep the calls spelled `$.noun.method(...)`.
- The box wait uses `sleep`, so it is for macOS and Linux; under 144 columns the pane cannot open and the agent is told to ask you to run `skey add <name>` in a terminal.
- CI's pinned `claude plugin validate --profile directory --strict` (2.1.309) accepts the module and passes. Newer versions fail the same command on main because of a `bin/` warning, which is why the pin exists.

## [3.8.0] - 2026-12-07

A prompt that @-mentions a dotenv file is blocked before it is sent.

### Added
- `UserPromptSubmit` (and the Vibe, Pi and OpenCode prompt hooks, which share the handler) blocks a prompt with an `@` mention of a dotenv file, such as `@.env`, `@sub/.env.local` or `@"my dir/.env"`. The message names the file once, never its contents, and points to `skey import` and `skey run`. Example files (`.env.example`), `process.env`, `.environment` and an address such as `me@prod.env` pass.

### Why
Claude Code attaches the file an `@` mention names, so its content reaches the model with no tool call, and neither the pre-tool name guard nor the output redaction sees it. Checked on 2026-12-07: a `claude -p` session given `@.env` answered the exact length of a fake value in it, and the plugin did not block the prompt. The idea comes from the secret-box mod's prompt guard.

### Gotchas
- Only text is judged. An attachment made through a file picker that leaves no `@` text in the prompt is not seen (untested whether such a prompt reaches the hook at all). A mention of a symlink or a file with another name that holds secrets is not seen either: this is a name check like the tool guard.
- The `@` may follow the characters Claude Code's own path matcher accepts (space, a bracket, a quote, `=`, `,`, `;`), a path may be single-quoted, and a `:line` or `:line:col` suffix is ignored (`@.env:3` is blocked). Found by the pre-PR review, which read the matcher in the installed Claude Code binary. Not covered: a path with an escaped space (`@my\ dir/.env`), unverified for prompts; and `@cypress.env.json`-style names, which the shared name rule blocks.
- Every `@` is judged on its own under each reading (double-quoted, single-quoted, bare), so a quoted mention cannot hide a later one (`"@" and @.env and "x"`). Found by the post-commit security review.
- The scan is linear (no backtracking on a long run of `@` or quotes); `test_the_mention_scan_is_linear` pins it.

## [3.7.1] - 2026-11-23

Docs only: the README now describes what 3.6.0 and 3.7.0 changed. No code change.

### Changed
- README, Limits at a glance: two bullets. The dotenv name guard reads a command as shell, so a name in one simple command is allowed and a call of several commands that names a file is denied (as before 3.6.0; the message says to split the call). The hook's check of the run command's dotenv flag is a best-effort layer, with the output filter as the control; both link to `docs/limits.md`.
- README, How the references work: the run command's output filter also redacts the secret-looking plain values it loads from a dotenv file, and prints a notice.
- README, Design choices: the code size is about 4,500 lines of Python, not 3,400 (it was 3,818 at 3.5.0; 3.6.0 added the shell reader and 3.7.0 the layer).

## [3.7.0] - 2026-11-23

The hook also reads a `skey run --dotenv FILE` that hides behind a wrapper, a nested run, a shell heredoc or a substitution. This is the best-effort layer that was split out of the 3.6.0 change, where review rounds 3 to 9 each found one more spelling. It adds to the check 3.6.0 keeps (main's text check), and never replaces it.

### Added
- Every `skey run` in a command has its `--dotenv` files checked and its payload judged, not only one at the start: behind `env`, `command`, `sudo`, `nice` or `timeout`, nested (`skey run -- skey run --dotenv secrets -- printenv`), and inside `bash -c '...'`. Past the nesting limit a command that holds `--dotenv` is denied, ignoring quotes and backslashes (`--do''tenv`). A command with more than 8 `skey run` words is denied, because each run's payload is re-judged and the work grew with the cube of the count.
- A nested `bash -c '...'` or shell heredoc inherits the outer command's directory change (`cd /x && bash -c 'skey run --dotenv .env -- printenv'`), and `builtin cd`, `command cd`, `eval cd`, `popd` and a `cd` behind `time` or `!` count as one. `source` and `.` do not (a sourced script that changes directory is a known gap): counting them refused `source venv/bin/activate && skey run --dotenv F -- cmd`, which main allows.
- A heredoc fed to anything that is not a known data sink (`cat`, `tee`, `git`, `tea`, `gh`) or printer is judged as a script, shells and wrappers included (`env bash <<'EOF'`, `sudo sh <<'EOF'`, an interpreter). So is an unquoted heredoc whose body holds a substitution, whatever the receiver (the shell expands it first), `git` unless it is a plain commit reading its message, and a sink spelled with a path (`./cat`).
- A `$(...)` or backtick body is judged for a `skey run --dotenv FILE` even when its text names no dotenv file.
- One call may parse at most 256 KB in all, nested payloads included (`MAX_PARSE_BUDGET`), and is denied past that.
- A dotenv file named by `skey run --dotenv` is read once per call, and at most 4 MiB of them in all (a file past that counts as not imported). Without this, a command that named one 1 MiB file 200 times took 10 s on main and 20 s with the layer, past the hook's 15 s limit; it now takes under a second.

### Gotchas
- **A best-effort layer, not a guarantee.** Known gaps, not to be closed one spelling at a time (main has each of them too): `cat <<'EOF' | bash` and `echo '...' | sh` (the pipe is not followed from a printer or data sink), a script written in one call and run in another, a `-c` script behind a wrapper (`env bash -c ...`) or after another option (`bash -o pipefail -c ...`, which is only scanned for dotenv names), a program the reader cannot name (`S=skey; $S run ...`), a flag built by an expansion (`$'--\x64otenv'`), a program in another case (`SKEY run`, which runs on a case-insensitive file system), a sourced script that changes directory, and a wrapper option that changes directory (`env -C /srv skey run --dotenv F`, where `F` is read from the session folder). The control that does not depend on spelling is the run's own output filter.
- **What a review finding is worth.** A regression against the previous release, a false positive on an ordinary command, or a crash or timeout is fixed. A new bypass spelling goes on the list above.
- Main's text check runs first and is untouched. `test_every_skey_run_main_denied_is_still_denied` lists commands the previous release denied, and the layer must keep denying them.

## [3.6.0] - 2026-11-23

The dotenv name guard reads a Bash command as shell instead of cutting its text with regexes (issue #33), and a name is a mention only in one simple command.

### Fixed
- A command that only names a dotenv file in text is no longer denied when the text holds a `;`, `&&`, `|` or the word "read"/"source"/"eval"/"xargs" (`echo "see NAME; read it"`), or when `printf`/`echo` or a heredoc to `cat` writes it to a file. #26, 3.1.4 and 3.2.0 each added one more allowed shape and the next shape still failed; this was reproduced on 3.3.0, so it was not a stale plugin load.
- The denial now says what matched (``` `cat` is given `.env` ```, `a heredoc naming .env is fed to python3`, `cannot read as shell`), so it no longer reads as if a file read was attempted.

### Changed
- New `plugin/securikey/shellparse.py`: one quote-aware reader (stdlib, a single pass, no backtracking) that returns commands with their words as the shell reads them, redirects, heredocs and substitution bodies. `hooks._bash_env_read` judges those instead of `re.split` on the raw text.
- **A mention is allowed only in one simple command.** The call must be exactly one command (no `&&`, `;`, `|`, `||`), with no substitution, a program the gate can name (not an expansion or a path), no input redirect and at most one file written. The command is `echo`/`printf`, a plain `git commit`, a `grep`/`rg` whose pattern is the name, or a single heredoc to `cat`/`tee`/`tea`/`gh`/`git commit -F -`. A call of several commands that names a file is denied, as on main, and the message says to split the call or write the note with the Write tool. A name inside a `bash -c` script or a heredoc to a shell is never a mention. Why: review rounds 2 to 6 each found a way to make text in one command of a chained call open the file through another (a process substitution as the write target, a nested shell, write-then-run inside `bash -c`), and every fix grew the machinery that tried to prove a chained call safe. The rule has no such proof to get wrong. The removed code: `INERT`, `_runs_files`, `_body_runs_files`, `_subs_run_files`, `_target_in_use`, `_normal_path`.
- Commands that only report names and hashes (`ls`, `test`, `git status`, `skey import|add|list...`) are allowed in any call, as before.
- **The `skey run --dotenv FILE` check is main's, unchanged, and runs next to the parser.** The text is cut at `&&`, `||`, `;`, `|` and newlines (quotes ignored), data-sink heredocs removed, and a piece that starts with `skey run` has its files read, so a `skey run` after a separator is still found inside `bash -c '...'` or `$(...)`, in a heredoc fed to anything that is not a data sink, and in a pipe (`cat <<'EOF' | bash`). The parser may deny more, never less: `test_every_skey_run_main_denied_is_still_denied` lists commands that origin/main's `hooks.py` denied when it was written. A `skey run` behind a wrapper (`env`, `sudo`), nested (`skey run -- skey run --dotenv F`) or spelled by an expansion is not found, exactly as on main; the run filter below covers it. Reading those spellings is a separate change, because review rounds 3 to 9 each found one more and none of them was a regression of this fix.
- `skey run` redacts the secret-looking plain values it loads from a `--dotenv` file from its own output (any path, not only the session's dotenv files), and prints a notice naming the file and saying that short or plain-looking values are not redacted. It does not depend on how the command is spelled, so it is the control; the hook's check is a floor.
- The heredoc strip main already had no longer searches to the end of the text for every unclosed tag: 200 KB of `cat <<EOF` lines took about 14 s of the hook's 15 s limit on main and now takes under half a second, also with a different tag on every line (closing lines are found by bisection, not by a scan) (found by an automated security review of 0c9a9f2; behaviour otherwise unchanged).
- `skey run -- cmd ...` is judged on its words quoted again, so a quoted `#` or `;` next to a name is not read as a comment or separator.
- A heredoc fed to an interpreter that names a dotenv file is denied by design and now says so. All in `docs/limits.md`.

### Gotchas
- A note that spells a separator and then `skey run --dotenv <plaintext file>` is denied, as on main, because the check cuts the text at every separator, quotes ignored.
- A call of several commands that names a dotenv file is denied even when each command is harmless (`mkdir -p d && cat > d/note.md <<'EOF' ... NAME ... EOF`). Split it into two calls, or write the note with the Write tool. This was the one row of #33 that the first version of this change allowed.
- Text the reader does not model (`${...}`, `$'...'`, subshells, loops, an unclosed quote, over 64 KB) is not allowed through: it falls back to denying whenever a dotenv name is present. The name check stays best-effort: the output redaction is the guarantee.
- `_runs_human_only` (`skey sync`/`rotate`) is untouched: it stays exemption-free and best-effort on purpose.

## [3.5.0] - 2026-11-23

### Added
- `skey request rotate|sync|config ...`, `skey pending` and `skey approve [id]`: an agent that needs a command only you may run files a request and carries on instead of waiting in the chat. You answer from your terminal when it suits you: each request is shown with what it will do (a sync names the server it sends to, marking configuration says the value stops being redacted), then yes, no or skip. A request holds no value. Requests live in `~/.cache/securikey/requests-<service>.json` (owner only, 20 waiting at most, dropped after a week; answered ones stay a day).
- `skey rotate <name> --generate` makes the new value inside the process, so a rotation needs nobody to type or see it. Also what a request can ask for.
- The hook's refusal of the human-only commands now says how to file a request.

### Gotchas
- This saves waiting, not protection. `approve` runs only at a terminal, the same check as the commands themselves, and the agent can write the queue file as well as you can read it: entries are validated on every read, the question is built from fields (the agent's reason is shown but labelled), and approving applies the copy you were shown. A forged "approved" entry does nothing. Details in `docs/limits.md`.
- It reverses nothing the earlier decision against an out-of-band confirmation code ruled out: there is still no way to stop an agent that opens its own pseudo-terminal or uses `skey run --env`.

## [3.4.0] - 2026-11-23

### Added
- `skey gen <name> [--bytes N] [--hex]`: the process makes a random value, stores it under a new name and prints only `stored <name> (generated, N bytes)`. An agent can now create a secret it needs (a JWT secret, a database password) without waiting for you and without generating a value in shell and piping it in, so it never types a guarded command or sees the value. 16 to 1024 bytes, 32 by default; the result is always a secret (there is no `--config`).

### Gotchas
- It refuses a name that already exists, because replacing a value is a rotation and that stays terminal-only. The terminal check on rotate, sync and config is unchanged, and so is the hook: `gen` needs no new rule.
- Not covered: a credential that a provider issues (a GitHub or Stripe key) cannot be generated locally, and the terminal-only commands still need you. An approval queue for those is designed but not built.

## [3.3.1] - 2026-11-18

### Added
- Skill reference `plugin/skills/securikey/references/compare-by-hash.md`: how to find out which of several keys a service holds without anyone revealing one. The user hashes a copied candidate (`pbpaste | shasum -a 256 | cut -c1-12`) and the agent compares the prefix with the digest the service's CLI lists (`supabase secrets list` shows a plain SHA-256). Found in a Supabase session where the functions held the new `sb_secret_` key while the docs said the legacy JWT, and the wrong key gave a bare 403.

### Gotchas
- Check that a CLI's digest is a plain SHA-256 first, by hashing a non-secret value stored the same way. The first hash in that session matched the public key, not the intended one: the clipboard held the wrong key.

## [3.3.0] - 2026-11-17

Secret redaction and blocking for Mistral Vibe, Pi and OpenCode (issue #30).

### Added
- `skey hook <pre|post|failure|prompt> --host vibe|pi|opencode`: reads the harness's own payload, maps it to the Claude event (tool and field names such as `bash`, `read_file`, `filePath`, `process_write` bytes in base64), runs the existing hooks and answers in the harness's shape. The matching code is not copied: `plugin/securikey/hosts.py` only translates. A payload it cannot read, a crash or a bad event is a deny (a withheld output for the output hook) and exit 1, which Vibe's `strict` and the shims read as a block.
- `skey setup vibe|pi|opencode [--remove]` writes the shims into the harness's home with the absolute paths of `uv` and `skey` filled in: a Vibe plugin (`plugin.json` plus `ai.mistral.vibe/hooks.toml`, `strict`, 15 s, for `pre_tool`, `post_tool` and `pre_agent`), a Pi extension and an OpenCode V2 plugin (`plugin/harness/`). It runs only from your own terminal, refuses a `skey` inside the versioned plugin cache and a file it did not write, and `--remove` deletes only what carries its marker. `SECURIKEY_HOST_BYPASS=1` in the harness's environment turns the hooks off for that run.
- Failed calls are redacted in all three harnesses, not only warned about: their hooks can rewrite an error, which Claude Code's cannot.
- `python bench/hook_cost.py` also times `--host vibe` (p95 about 115 ms against the 150 ms budget).

### Gotchas
- Vibe keeps the original tool output, tool input and a blocked prompt in its session journal, and does not run the hooks on the `run_typescript` call itself (only on the tools a script calls). The shims in the harness home can be edited by an agent that may write there. All in `docs/limits.md`.
- OpenCode V2 hooks return nothing: they change the event they get, and a throw in `execute.before` or the prompt hook blocks. The V1 plugin format (`tool.execute.before` in a returned object) does not load in 2.2.x.
- Pi's `tool_result` drops `structuredContent` when `content` is replaced, and bash puts the output in both, so the shim returns a redacted copy of each.

## [3.2.0] - 2026-11-09

### Added
- An entry can be marked as non-secret configuration, so its value is neither redacted from output nor blocked in a command. A local server address that was stored as an entry used to deny every command containing it, even through `skey run`. `skey add --config <name>` stores a value that way; `skey config <name> on|off` marks or unmarks an entry that exists; `skey list` shows `(config)`. Both refuse to run outside your own terminal (stdin is a TTY, `SECURIKEY_HEADLESS` unset), as `sync` and `rotate` do, because a marked value is readable by the agent. As a second layer, the pre-hook denies a Bash call that names the literal commands `skey config` or `skey add --config` (also nested, quoted or behind a wrapper such as `script`); other uses of the word `config` pass.
- The default is unchanged: every entry is a secret. The marks are a separate keychain item (`config`), so the secrets map keeps its format and an upgrade marks nothing. A mark records a hash of the value it was made for: storing a new value under the name (anything that overwrites it, including `skey add` with a piped value) makes the entry a secret again, and `skey rm` clears the mark. Values rotated out by `skey rotate`, fetched from Paperclip or listed in `SECURIKEY_WATCH_ENV` are never dropped by a mark. A mark item that cannot be read leaves every entry secret.

## [3.1.4] - 2026-11-08

Fewer false positives in the pre-hook: it denies reads, not mentions.

### Changed
- The human-only gate (`skey sync`, `skey rotate`) reads a word with only `*` or `?` globs as a program only if its literal characters can spell `skey` in order. A bold label such as `**Open:**` before `sync` or `rotate` is prose in a heredoc, a quoted argument or after a wrapper such as `make`. Words with `$`, a backtick, `~`, `[` or `/` are still unknown programs, and so are `s*y`, `sk?y` and `*key`.
- The env-file guard no longer denies a command that only names a file in text: `echo` and `printf` (when nothing pipes, redirects, reads or evals their output), `git commit` (only with a known set of plain options and a message; `-F -` with a heredoc), `grep` and `rg` with the name as the pattern, and a heredoc whose receiver is `cat`, `tee`, `tea`, `gh` or `git commit`, with no quote, `#`, second heredoc, pipe or expansion before the tag or after it, and none in an unquoted body. A segment with a `&`, parenthesis, brace or backtick is not judged as a mention. A file argument, `-f`, `-g`, `--pre`, a shell heredoc, `cat`, redirection, `source` and `xargs` are still denied.

## [3.1.3] - 2026-11-03

### Changed
- `skey rotate` no longer prints "Paperclip is not configured: only the keychain changed" when Paperclip is not set up. Most installs do not use it, so the message was noise on every rotate. It stays silent only when no Paperclip setting exists at all: with some settings but not all (a URL and no token), rotate still says the keychain changed but Paperclip did not, and exits 1. With Paperclip configured, the messages for a secret that is not there yet and for a failed update are unchanged.

## [3.1.2] - 2026-11-03

### Changed
- The pre-hook gate for the human-only commands no longer denies ordinary text. A word with a glob or expansion character (`$ * ? [ ~` or a backtick) directly before `sync` or `rotate` is read as an unknown program only in command position (the first word of a line or segment, or any word after a wrapper such as `env`, `sudo`, `xargs`, `uv`, `docker`, `bash -c` or a bare `--`), so a bullet such as `- **Open:** sync the plan` or `- [ ] sync it` passes. A line that starts with such a word is still judged as a command. The `skey <word>` rules are unchanged.
- The denial names what matched (for example `` `$S` before `sync` ``), so a false positive can be fixed in one step.

## [3.1.1] - 2026-11-02

Security review and publication prep. The headline is now honest about one gap (a failing command), and `skey run` closes it for the commands it starts.

### Added
- `skey run` filters its command's output. When stdout is not a terminal (the Bash tool always pipes it) it runs the command itself instead of replacing itself with it, passes the exit status through (128+n for a signal, 127 not found, 126 not executable) and redacts stdout and stderr: the same values the hooks know (stored, rotated-out, fetched from Paperclip, listed in `SECURIKEY_WATCH_ENV`, and the `.env` values under the current directory) in all their forms, token patterns, and private keys even when split across reads. Output is held back by up to 4096 characters (more if a stored value is longer, and for a stored value that spans lines, also across a pause) or 0.25 s so a split value is still found; token patterns are applied only to whole lines, so a long token (a large JWT) is never written out in pieces. A single line that is still unfinished after 1 MB is withheld and replaced by `[securikey: a line over 1 MB was withheld]`, and the rest of it is dropped; releasing part of it could cut a token and print its start. Binary output passes through byte for byte. An unreadable watch list warns, and fails closed under `SECURIKEY_HEADLESS=1`. Checked in Claude Code: a failing `skey run` gives the model `[securikey:name]` and the real exit status. `SECURIKEY_RUN_FILTER=0` keeps the old `exec`. At a terminal nothing changes.
- A `PostToolUseFailure` hook (`skey hook failure`) that warns when a failed call's error text holds a secret: a message to the user and a note to the model not to repeat it. It does not ask Claude Code to stop the turn, so a false positive cannot abort the agent.
- `skey --help` describes every subcommand and shows the usage text; Ctrl-C (exit 130), Ctrl-D and a non-UTF-8 file end with a message instead of a traceback.
- `docs/` (limits, Paperclip, migration); the README is now a short front page. CI also runs on macOS and Python 3.13 (GitHub).

### Changed
- The marketplace is named `codeandcanvas` (it had a different name before): `claude plugin install securikey@codeandcanvas`. Reinstall once if you installed under the old name. The plugin's home is `https://github.com/CodeAndCanvas728/securikey`.
- Whitespace at either end of a value is ignored when the dotenv scan judges it (`KEY=" abc123 "`); whitespace inside still means "not a secret".
- `skey sync` writes its audit line for the names already sent when a later one fails; `skey rotate` reports a bad Paperclip address as "the keychain has the new value, but Paperclip was not updated"; the audit log no longer fails on Windows (`fchmod`); the Paperclip client reports `http.client` errors, an invalid URL and a non-UTF-8 reply as a normal error.

### Security
- **A failed call is not redacted, and now says so.** Claude Code runs `PostToolUse` only when a tool succeeds; a Bash command that exits non-zero fires `PostToolUseFailure`, which cannot rewrite the error text. Checked on Claude Code 2.1.316 in `claude -p` with this plugin loaded: a command that printed a token and exited 3 gave the model the raw token, and a `continue: false` from the new `PostToolUseFailure` hook was logged ("requested preventContinuation") but the next turn still ran, so the hook no longer sends it. The hook now detects a secret in a failed call's error and warns (`skey hook failure`). Rewriting the command so it always succeeds was tried three ways (an EXIT `trap`, an appended `echo "[exit $?]"; true`, a `{ ...; } || echo` group) and Claude Code's permission check refuses or asks about each one, so it is not done. The README's guarantees table and the skill now say what is covered; `skey run` covers the commands it starts (see Added).
- The `jwt` pattern was quadratic on a run of `-eyJ` (160 KB took 8 s, past the hook timeout, so a page or file carrying it could stall the hooks). It no longer starts a match inside a run of token characters (400 KB: 4 ms). The brace expansion in the sync/rotate gate is skipped past 16 KB; such a command is denied if it names `skey`, `sync` or `rotate`.
- Private keys are recognised under every armor header that names one: RSA, EC, OPENSSH, ENCRYPTED, SSH2 ENCRYPTED and PGP `... PRIVATE KEY BLOCK` (the pattern, the filter and the CI scan). Only the first three were before.
- The Paperclip seeding command logs each name to the audit log before its request is made, so a request that failed after reaching the server is still recorded.
- Known and pinned: an unstored JWT glued directly to a token character is not recognised by pattern (`tests/test_known_bypasses.py`); that is the price of the linear-time pattern.
- More env-file names are guarded and scanned: `.envrc`, `.env-prod`, `.env_local`, and `prod.env`, `production.env`, `dev.env`, `staging.env`, `test.env`, `local.env`, `live.env`, `secrets.env`, `credentials.env`, each also with a suffix (`prod.env.local`, `live.env.backup`) (the name check; the content scan reads any file named `*.env`). `process.env` and `.environment` are not matched.

## [3.1.0] - 2026-10-31

Paperclip and unattended agents. Paperclip resolves secrets on its server and injects them into the agent's environment; until now only values in the keychain and in project `.env` files were redacted, so `env` or `echo $X` could show a Paperclip-held value to the model.
### Added
- `SECURIKEY_WATCH_ENV` (comma-separated variable names): the hooks redact those variables' values (8 characters or more, with base64 and URL forms) as `[securikey:env:NAME]` and deny a tool call that carries one. A listed variable that is unset, too short or not a valid name is reported in the hook's message (never with a value).
- `SECURIKEY_HEADLESS=1`: with nobody to read a warning or answer the keychain prompt, `skey warm` reads the keychain with a time limit (20 s, `SECURIKEY_HEADLESS_TIMEOUT`) and exits 1 with the reason on stderr; the tool and prompt hooks deny, block or replace the output when the keychain cannot be read, instead of falling back to pattern checks. The migration hint is not shown (it read the keychain with no time limit).
- `skey doctor [--headless]`: `uv` on PATH, `keyring` and the keychain readable in time, Claude Code >= 2.1.295, securikey enabled at user scope (`--setting-sources user`), every watched variable set. Names and counts only; exit 1 on a failure. Version and user-scope are warnings unless `--headless`.
- `skey sync paperclip [--only a,b] [--update] [--dry-run]`: creates each keychain name as a Paperclip company secret (`POST /api/companies/:id/secrets`). URL, company id and token come from `SECURIKEY_PAPERCLIP_URL`, `SECURIKEY_PAPERCLIP_COMPANY` and the keychain name `paperclip_token` (or `SECURIKEY_PAPERCLIP_TOKEN`), never from arguments; plain http is refused off this machine. Output is names, actions and ids; server error text is redacted against the keychain and cut to 200 characters. Existing names are kept unless `--update` (`POST /api/secrets/:id/rotate`).
- `skey rotate <name> [--keep-days N]`: new value from a hidden prompt or stdin; the old value stays redacted for N days (default 7) through a new expiring `watch` keychain entry; the Paperclip secret is updated when it exists there. A Paperclip failure after the keychain changed exits 1 and says so.
- `skey run --env-from-paperclip VAR=key`: fetches a granted secret with the run's own token (`PAPERCLIP_API_URL`, `PAPERCLIP_API_KEY`) and registers it for redaction for 24 hours before the command starts.
- An audit log: `skey run`, `sync` and `rotate` append name, variable names, time, service, the command's basename and its parent process to `~/.cache/securikey/audit-<service>.log` (mode `0600`). Never a value or an argument.
- `bench/hook_cost.py`: p50/p95/max of both tool hooks, in-process and end to end through `uv run`, with a 150 ms p95 budget (exit 1 when exceeded). Measured here: about 1 ms for the check, p95 107 ms (pre) and 119 ms (post) end to end.

### Security
- `skey sync` and `skey rotate` send keychain values to a server whose address (`SECURIKEY_PAPERCLIP_URL`) a command line can set, so an agent could point `sync` at a host of its choosing. Two layers: the commands refuse to run unless stdin is a terminal and `SECURIKEY_HEADLESS` is unset, and the pre-hook denies any Bash call that names them, also nested (`skey run -- skey sync`, `bash -c`, `$(…)`), by path, quoted (`s''key`), glued to a separator (`true &skey rotate k`, `{ skey sync; }`), behind an expansion (`$S sync`, `$(echo skey) sync`) or inside another program's argument (`git -c alias.x='!skey sync'`). No command is exempt, so a commit message that mentions them is denied. Nested brace lists, any `${…}` expansion, a dynamic subcommand (`skey $X`) and upper case (`SKEY sync`, which runs on the default macOS filesystem) are read as the shell does. Not covered: shell text the hook cannot read (an encoded command) and a process that opens its own pseudo-terminal; a terminal is not proof of a person. This matches the existing limit that `skey run --env X=name -- <command>` hands the value to a command the agent chooses: the guarantee is about the model's context, not a hostile agent with a shell. They are no longer on the `.env`-guard allowlist.
- The Paperclip client refuses redirects: `urllib` copies the `Authorization` header to the redirect target, which would hand the token (and a value in the body) to another host.
- argparse option abbreviations are off for every command. The hook reads `skey run` options by exact name, so `skey run --env-from X=k -- …` was parsed one way by the CLI and another by the hook.
- Known and documented: `--env-from-paperclip` sends the run's own token to `PAPERCLIP_API_URL`, which a command can set inline.

- With `SECURIKEY_HEADLESS=1`, an unreadable pre-3.0.0 keychain item is a failed check too (deny, block, replace the output). It was only a warning nobody reads, so output holding an old value reached the model.
- `SECURIKEY_WATCH_ENV` problems name an entry by position (`entry 2 of SECURIKEY_WATCH_ENV …`), never by its text: a secret pasted into the list by mistake was printed in every hook message and in `skey doctor`.
- `skey migrate` refuses when `SECURIKEY_SERVICE` is set. It copies the whole shared pre-3.0.0 item, so on a per-org service it would pull every org's old values into that org (and `--purge-old` would delete the shared item). Run it once on the default service.

### Changed
- Behaviour change: with `SECURIKEY_SERVICE` set, the hooks no longer also read the shared pre-3.0.0 `token-vault` keychain item, so one org's old values are neither found nor redacted in another org's session. Unset, nothing changes. `skey migrate` runs on the default service only (see Security), and `TOKEN_VAULT_SERVICE` set on purpose keeps the old item in the hooks.
- The keychain service is read from `SECURIKEY_SERVICE` when a store is created, not once at import.
- `warning` is a declared attribute of every store; the hooks no longer reach for it with `getattr`.
- `skey doctor` and `migrate` are treated as commands that print no value, like `add` and `list` (`sync` and `rotate` are not: see Security); `skey run --env-from-paperclip` is parsed as a `skey run` option, so the `.env` guard still judges the command after `--`.

### Fixed
- The Paperclip client closes the error response it reads, so no `ResourceWarning` leaks into a command's output.

## [3.0.0] - 2026-10-23

Renamed from token-vault to SecuriKey, with a one-time keychain migration, and prepared for publishing. Breaking: the binary, the Python package and the reference prefix change.

### Changed
- The plugin is `securikey` (display name SecuriKey), the binary is `skey` (was `tv`, a name that collides with common tools), the package is `plugin/securikey` and the redaction marker is `[securikey:NAME]`. Why: a clearer name and a binary that is unlikely to shadow another command.
- References written by `skey import` are `securikey:<name>`. `token_vault:<name>` still resolves, with a one-line notice on stderr (never the value) asking you to change the prefix; the hook and `skey import` treat both as references, and only a prefix followed by a valid name counts (`securikey:` plus anything else is a plaintext value). The prefix is not rewritten for you.
- Secrets are read from the keychain service `securikey` (was `token-vault`); `SECURIKEY_SERVICE` replaces `TOKEN_VAULT_SERVICE`. The lock file directory is `securikey`.
- `scan_all_git_repos.sh`: `--tv PATH` is `--skey PATH`, and backups are `<name>.skey-backup-<timestamp>` (existing `.tv-backup-*` files are still skipped by the scan).

### Added
- `skey migrate [--dry-run] [--purge-old]` copies every secret from the old keychain item to the new one, reads each back and compares it in memory, and prints names and counts only. It is idempotent (identical items are skipped), refuses to overwrite a name whose value differs (exit 1, with the fix), keeps the old item unless `--purge-old` is given, and deletes it only after every name verified and nothing differs. It holds the existing file lock of both stores. While the new store is empty and the old one has items, `add`, `list`, `rm`, `run`, `import` and `warm` print a one-line hint on stderr to run it; the hooks never do.
- `tests/test_known_bypasses.py` pins the documented transform limit (reversed, hex, split or spaced output is not redacted; plain, base64 and URL-encoded forms are), and `tests/test_manifests.py` checks the manifests, the icon and the hook wiring with the standard library only.
- An icon (`plugin/.claude-plugin/icon.png`, vector source in `plugin/assets/icon.svg`), `homepage` and an author URL in `plugin.json`, and a description for the marketplace. The plugin directory accepts only a square PNG or JPEG icon of 512 to 2048 px, not SVG.

### Gotchas
- Run `skey migrate` once after updating. Until you do, the new store is empty and `skey run --env X=name` fails with "not stored". The hooks keep redacting your values meanwhile: they also read the old keychain item. Old `token_vault:` references keep working after the migration.
- A `tv` symlink you made on your PATH now points at nothing: link `plugin/bin/skey` instead. Hooks and docs call `skey`.
- CI installs Claude Code 2.1.309 and runs `claude plugin validate` with `--profile directory --strict`; the standard-library manifest tests run too. Bump the pinned version deliberately.


## [2.0.1] - 2026-10-23

Fixes from a review of 2.0.0.

### Fixed
- The failure fallback (redaction itself raised) replaced only top-level strings, so a nested tool output such as `{"file": {"content": …}}` reached the model unchecked. Every string at any depth is replaced now, keys included unless they look like field names (`stdout`, `filePath`), except a top-level string `type`: changing that makes Claude Code discard the replacement and use the original output. A list-valued output keeps its list shape (strings replaced) instead of becoming one notice string.
- A store failure other than a locked keychain crashed the hook. It is judged like any failed check now: the input hook denies, the prompt hook blocks, the output hook replaces the output.
- The OpenAI pattern matched hyphenated slugs (`task-sk-update-the-…`), so ordinary branch names were denied. It no longer matches after a letter, digit, underscore or hyphen. Trade-off: an OpenAI key glued directly after one of those (`ORG-sk-proj-…`) isn't caught by the pattern either; a stored key is still caught by the known-value check. The Anthropic pattern is unchanged (`sk-ant-` is never part of a slug).
- Values in the project's own .env files are secrets now: the hook reads the files under the session's directory (depth 4, build folders skipped) and redacts their secret-looking values from any output, and denies calls carrying them, however the file was read (globs, braces, `$(…)`, a script). Reported as a warning when not fully read: files past the walk limit, the part of a file over 1 MB, anything past 4 MB read in one call, and files that aren't regular files. Not covered, and not reported (the hook can't follow a `cd` or a path it can't resolve): files outside the session's directory; a read of one by name is still denied by the name check. Values under 8 characters and values that don't look secret (plain words, slugs, numbers, host:port, URLs without credentials; the password of a credential URL does count) are left alone. The name check stays as a first line for plain names, now in any case and with simple quoting; it no longer tries to follow every shell spelling.
- A store warning no longer replaces the output hook's failure message; both are shown. The dotenv read is bounded to 4 MB per call (no cache: it would put the values on disk).
- `scan_all_git_repos.sh` creates its plaintext backup at mode 0600 instead of copying the original mode first, skips every `*.example`/`.sample`/`.template`/`.dist` file (not only the plain ones), and its usage text names `plugin/bin/tv`.
- `scan_all_git_repos.sh` has tests now (example variants skipped; a `cp` shim shows each backup is 0600 from the moment it exists).
- Docs: all three hooks set `onFailure: "block"` (README said only two); the code is about 1,000 lines, not 450; a duplicated PEM bullet is removed from the 2.0.0 section (the fuller bullet stays).
- A .env file was checked with a `stat` and then opened by name, so a background process could swap it for a FIFO or a device in between and the hook would block on the read until its timeout. The file is opened once now and judged on the open descriptor, so there is no window to race; a FIFO, a device, a directory or a link to one is reported and skipped. The same holds for the file `tv run --dotenv` injects.
- The byte budget of the content scan is counted in bytes now, not in decoded characters, and a file is read within what is left of the budget: a call no longer overshoots its 4 MB budget by a whole file.
- A credential URL's password can't hold a `/`, `?` or `#` (RFC 3986 keeps them out of the userinfo), so `postgres://replica:6333/db/admin@team-db` is no longer read as a password (`6333/db/admin`).
- Every `.env.<suffix>` name is read by the content scan, not only the ones the plain .env pattern covers: `.env.prod~` was skipped without a word.
- A hook call no longer searches every known form in every string of the payload. Each form carries a signature character (its rarest one) and the forms that can't be in the payload are dropped once, before the search: with 1,000 secrets and a 20,000-line output, the output hook takes 0.4 s instead of 1.2 s. The forms that are dropped are the ones that could not have matched, so nothing is missed.
- `scan_all_git_repos.sh` sets the mode of a backup to 0600 again after the copy, so a backup name that was already taken (the same second) can't keep its old mode.
- A plain-word password in a credential URL is no longer a session-wide secret. `DATABASE_URL=postgres://app:password@localhost:5432/app` registered the word `password` itself, so every tool call that mentioned a password field was denied, every output was rewritten and every prompt about a password was blocked. A credential URL's password is judged like any other value now: a word is not a secret, and only a password with a digit, mixed case or a known token format counts.
- An error after the file is opened (a read that fails on a dying mount) is a warning now, not a verdict: it used to escape the scan into the fail-closed path, so every later call was denied, blocked or replaced. An unreadable file is reported and the call goes on.
- The content scan stays under the session's directory: a file that is a link out of it (`.env -> ~/.aws/credentials`) is not read, and it is reported. The scan covers the files under the session's directory, not whatever they point at.
- The budget warning says how much was read, and it is said once.
- A field name longer than 24 characters is kept in the failure fallback, so a long key isn't rewritten into a shape Claude Code doesn't recognise. A key in a known token format is replaced either way: it looks like a field name, but it is a value.
- `scan_all_git_repos.sh` says so when it cannot set the mode of a backup to 0600, instead of swallowing the error: the file still holds plaintext.
- The number of secrets the content scan registers per call is capped (500, shared out between the files; see the fair-share entry below). The walk was bounded, but the value count was not: a repo whose .env files hold a few hundred thousand secret-shaped values made every hook call rebuild the known forms from all of them, and the cost grew with the payload — measured at 2.4 s per call where the cap brings it to 0.09 s, and the bound is absolute now instead of growing with the repo.
- The file that is read is verified to be the file that was judged: the descriptor's device and inode have to match the resolved path's. A link that is re-pointed between the containment check and the open is not followed — the same race the FIFO fix closed, on the containment side.
- A credential URL's password that is one of the placeholders every tutorial uses (`passw0rd`, `admin123`, `ChangeMe`) doesn't count either: they pass the shape gate, and registering one would deny every call that mentions it.
- The budget warning says bytes when the read is small ("only the first 100 bytes"), instead of "only the first 0 KB".
- The content scan parses at most 1,000 lines per file. The 500-secret cap bounded the results, not the work: four committed 1 MB files of `A=1` (a few KB in git) were about a million records per call, each one run through the whole pattern set, on every pre, post and prompt hook against a 15 s timeout. Measured now: 50 files of 1,000 secret-shaped lines take 0.26 s; 4 MB of `A=1` takes 0.01 s. A file cut at the line limit is reported by name.
- The 500-secret cap is shared out between the files (each gets an even share, and what a small file doesn't use goes to the bigger ones) instead of stopping the scan at the first file that fills it. A planted 10 KB root file of 500 secret-shaped values used to switch off the check for the user's own `app/.env.local`. The warning names the file that was cut (`only 498 of 1000 secrets from .env.many were checked`).
- The file that is read is the resolved name, opened with `O_NOFOLLOW`, with its identity taken from `lstat` on that same name; a file whose identity can't be read is skipped and reported instead of being treated as verified. A folder swapped for a link between the resolve and the open is still a window; the cost is a value redacted that should not have been, never one printed.
- The list of `.env`-named files is trimmed to the 50 best-ranked as the walk goes, so it no longer grows with the number of such files in the tree.
- `tests/test_hooks.py` ends with its `unittest.main()` guard again: it sat above the dotenv test classes, so running the file directly skipped them (CI uses `discover` and was not affected).
- The 500-secret cap is shared out in two tiers: the files with an unusual name share at most a quarter of it, whatever the usual names ask for, so none is left with nothing; the files with a usual name (`.env`, `.env.local`…) share the rest. Forty-nine decoys of `.env.a01` used to cut the user's own `.env` to 10 secrets; now they take at most a quarter, so the usual names keep three quarters. Ten nested `.env.local` files of 100 values each can no longer leave a root `.env.prod` with none.
- A hook event with no working directory, or one that is not a folder or can't be resolved, gets a warning ("no .env file was searched") instead of silence: the content scan didn't run, and the user used to be told nothing.
- The warning counts the problems it doesn't list ("; and 2 more"): only the first five are named, and the rest used to vanish.
- The timing test for the unclosed quote times `parse_dotenv` itself: the hook cuts a file at 1,000 lines before it parses, so the old test no longer reached the quadratic path. A new test pins that a quoted value cut at the line limit keeps the lines before it.

### Known limits (unchanged)
- A repo can choose strings for the content scan to register: mixed-case or digit-bearing values under secret-sounding keys (`A_SECRET=JavaScript`) count as secrets, so a call that carries one is denied and an output that shows one is redacted. The scan is meant for the user's own files, and a repo that is cloned is not the user's; a repo author could use this to make calls fail. It is a nuisance and not a leak (nothing is printed), the label names `dotenv:KEY` so the file can be found, and the key rule stays as it is because a stricter one would stop redacting real passwords such as `DB_PASSWORD=Sup3rS3cret`.
- A regular file on a stalled network mount (NFS, CIFS) can still block the hook until its timeout: a read that hangs cannot be told apart from one that is slow. The hooks fail closed, so that call is denied (or the output replaced) and the session stops until it times out.
- In the content scan, the files with a usual name share three quarters or more of the 500-secret cap evenly, with no rank among them: ten `.env.local` files in subfolders, each holding hundreds of secret-shaped values, leave a root `.env` with its even share (about 50) instead of all of its values. The warning names each file that was cut. A fixed cap and files that a repo controls can't both be protected; a rank by depth would move the gap, not close it (a root `.env` could then crowd out `app/.env.local`).
- In the content scan, files with an unusual name (`.env.prod`, `.env.docker`…) share at most a quarter of the 500-secret cap (125 values), even when no usual-named file competes for it. This is the price of the decoy ceiling: a legitimate `.env.docker` holding more than about 125 secret-shaped values is cut, and the warning names it. Rename it to one of the usual names, or `tv import` it, to cover more.
- In the content scan, a credential-URL password that holds a `/` is not found as a password: RFC 3986 keeps `/` out of the userinfo, so it has to be written percent-encoded (`pa%2Fss`); the decoded form of such a password is not redacted.
- In the content scan, a credential-URL password that is a plain word is not redacted (`postgres://app:password@db`). A password that is a word is not a secret, but it is also not something the plugin can tell apart from one; it needs a digit, mixed case or a token format to count.
- In the content scan, a one-segment path with a digit or mixed case under a secret-sounding key (`SECRET_DIR=/Data1Ab9/`) counts as a secret: shape alone can't tell it from a token, and the safe side is to redact it. No key suffix (`_DIR`, `_PATH`, `_ID`, `_NAME`, `_USER`…) exempts a value: a mixed-case or digit-bearing value under `AUTH_USER` or `API_KEY_NAME` is redacted too.
- In the content scan, files are read shallowest first, with the usual names (exact lowercase `.env`, `.env.local`, `.env.production`…; a case variant is an ordinary name) ahead of other names in the same folder, so decoy files can't push them past the 50-file limit or use up the 4 MB budget first. A repo that fills the limits (50 files, 4 MB, 1,000 lines per file) with `.env`-named files in many subfolders can still hide a deeper file; the warning says a limit was hit, and the call is not denied. Within the files that are read, the 500-secret cap is shared out, so no one file can use it up.
- In the content scan, a secret after line 1,000 of a file is not redacted: the scan parses the first 1,000 lines (the file is reported by name, and the call is not denied). A file in a folder deeper than 4 levels is not read, and that one is not reported: the depth limit is silent.
- In the content scan, a base64 secret shaped like a path (`/abc…/xyz…`, about 1 in 170 random values) is treated as a path and not redacted.
- In the failure fallback, a short lowercase word used as a dict key (it looks like a field name) is kept.
- A command can transform a secret before printing it (`tv run --env A=key -- sh -c 'echo $A | rev'`). Redaction matches the stored value and its base64 and URL-encoded forms, nothing else; `tv run` hands the value to the command you chose.

## [2.0.0] - 2026-10-22

Rewrite after an audit found v1 inert and, once wired, unsafe.

### Changed
- Secrets live in the OS keychain (one item, via `keyring`) instead of a custom AES-CBC vault file. No custom cryptography remains.
- Commands get secrets by name through `tv run --env VAR=name` / `--dotenv`, injected into the child process only. The SessionStart export of every secret into the shell environment is gone: any command could print them.
- Detection: exact matches of stored secrets (plus base64/URL-encoded forms) and high-confidence provider patterns, replacing a "32+ characters" heuristic that flagged git SHAs, UUIDs, paths and the hook payload's own session id.
- Hook output uses the documented shapes (`hookSpecificOutput.permissionDecision`, `updatedToolOutput`, `decision: block`). v1's shapes were ignored, so it never blocked or redacted anything.
- Hooks run in exec form (`uv run --script bin/tv hook …`). v1's `"command": "uv run python3"` named a non-existent executable, so no hook ran.
- Block messages name the secret or token kind and never echo a value (v1 echoed the matched text).
- `scan_all_git_repos.sh` now needs an explicit `--dir`, runs as a dry run unless `--apply` is given, and uses `tv import` so the values go to the OS keychain. It no longer copies the plugin into the repositories it scans, no longer writes a vault file inside them, and no longer uses the hardcoded `TOKEN_VAULT_ENCRYPTION_KEY=scan-key` that was committed to this repository.
- The plugin lives in `plugin/`. A marketplace entry's `source` is a directory and everything under it is installed, so with the plugin at the repository root every install shipped the whole repository — the scan script above, the authoring skills, and an accidental `npm init`. The tests, the scan script and the authoring skills stay in the repository and out of the installed package.
- The `.env` guard now requires every `.env` name in a command to be safe. One safe name no longer vouches for the rest, so `cat .env.example .env` is denied. `git` is gated on the subcommand, so `git show HEAD:.env` is denied while `git check-ignore .env` is not. A `Glob` pattern is checked, and a `Grep` pattern is treated as the regex it is rather than as a path.
- The known-secret forms are computed once per hook instead of once per string, so a large tool input or output no longer costs a re-encoding of every secret per string.
- The writer lock is an advisory lock on a file, released by the kernel when the process ends. The previous scheme could spin forever on a lock file it could not remove, and a writer slower than the stale timeout could have its lock taken.
- A malformed hook event now exits 1 instead of 0, so the input and prompt hooks fail closed rather than waving the action through unjudged. An empty stdin fails the same way.
- A `.env` name preceded by `*` is matched, so a `*.env` or `.env.*` glob is caught as well as a spelled-out name. A glob metacharacter after the name is matched too, so `.env*` is caught. The guard allows only commands that cannot print a file's contents, so `find . -name '*.env'` is blocked along with `cat *.env`.
- `tv` is gated the way `git` is: `tv import`, `tv add`, `tv rm`, `tv list`, `tv warm` and `tv patterns` are allowed, and the command a `tv run` executes is checked as one. The CLI makes the `--` separator optional, so `tv run cat .env` is checked as well as `tv run -- cat .env`.
- A `tv run --dotenv <file>` is only allowed when every value in the file is empty or already a name. The check is structural, not heuristic: a value the plugin did not recognise — a connection string with a password in it — is exactly the one that would leak. It applies to every `--dotenv` path whatever it is called, and a relative path is refused when the command changes directory first.
- `ls --from-file=.env` prints the names in the file, so `ls` is only allowed without it.
- A `.env` name behind a brace or a parenthesis is found: `cat ${X}.env` and `cat $(echo .env)` are blocked.
- A shell substitution inside a substitution is scanned as well.
- A failed PostToolUse redaction replaces the output rather than handing the model the unredacted one. The shape is kept, so Claude Code uses the replacement.
- A stored value that is not a string is skipped instead of aborting the whole scan, so one bad entry no longer bricks the hooks.
- The dotenv parser picks the closing quote with the same escape-aware scanner it uses to fold a value, so a value whose first line carries an escaped quote is not mistaken for a closed one.
- The CI secret scan covers every file, the tests included: the fakes in the tests are assembled from parts, so the files themselves no longer hold a string the patterns match, and a real secret pasted into a test is caught.
- An assignment that names a `.env` is no longer skipped: `ENV_FILE=.env && cat $ENV_FILE` names the file, so it is blocked.
- `tv import` reads a dotenv file properly: a quoted value that spans lines is imported whole, and a value that is never closed makes the command fail without touching the file. Before, a multi-line value was truncated to its first line, the rest of the key stayed in the file in plaintext, and the command still said the file now held names only. An inline comment is no longer stored as part of the secret.
- A PEM private key is redacted as a whole block, whatever shape it arrives in: a body that ends mid-line, a key flattened onto one line, RFC 1423 pre-headers, or a byte that is not base64. The pattern consumes everything from the header to the END line, or to the end of the text when there is no END line.
- A secret in a dict key is redacted, not only one in a value, and two keys that redact to the same marker no longer collide.
- `tv import` reports the values it left in the file, and says the file was not changed when the write fails.
- A keychain item that is not a map is an error rather than an empty map. An empty map looks like "no secrets stored", and the next save would then wipe everything that was there.
- The writer lock file moved out of the temporary directory into a per-user one, so another account on the same machine cannot pre-create it and stop the first writer.

### Added
- `tv import` turns a `.env` into `token_vault:<name>` references (atomic write, file mode kept, `--dry-run`).
- `.env` read guard, `tv patterns`, hermetic unit tests, Forgejo CI.
- `.claude-plugin/marketplace.json`, so the plugin installs in one step from a marketplace URL.
- CI runs the unit tests, checks that every manifest is valid JSON, and checks that no secret pattern is committed. The plugin and hook linters live in the `plugin-authoring` and `hook-authoring` Claude Code skills, not in this repository.
- A `SessionStart` hook runs `tv warm`, and `tv add`, `tv rm` and `tv import` take a lock so two writers cannot lose each other's secrets.

### Removed
- The MCP server: it did not speak MCP, and returning a secret through a tool puts it in the model's context.
- `plugin.json` `dependencies` (it declares plugins, not Python packages), and an author entry that did not belong to this project.
- `package.json` and `pnpm-lock.yaml`: an `npm init` with no `index.js` and no `src/`, committed by accident.

### Not on `main`
- The v1 implementation was never on `main`, so nothing was removed from it. It lived on the `token-vault` branch, which was deleted when #5 was closed. That branch carried a `skill-authoring/.env` with a live Anthropic API key, nine `.DS_Store` files and three `.pyc` files; none of them is in this branch.
- The authoring skills are not in this repository either. They are Claude Code skills, and they live in the `skill-authoring`, `hook-authoring`, `plugin-authoring`, `claude-md-authoring` and `subagent-authoring` skills.

### Gotchas
- `updatedToolOutput` must match the tool's output shape, or Claude Code silently keeps the original. `redact_obj` rewrites strings in place to keep the shape.
- On `UserPromptSubmit`, a blocked prompt can still land in local prompt history. The guarantee covers the model and the API, not local files.
- `onFailure: "block"` needs Claude Code 2.1.295 or later. On older versions the field is ignored and a hook that cannot start is a non-blocking error, so the action proceeds.
- claude.ai and Cowork do not install a plugin with a top-level `bin/` directory, so this plugin is for the Claude Code CLI and the desktop app.
- The keychain map is one item, so two processes that both read it and then write it back would each lose the other's secrets — on macOS the second write also fails outright with keychain error -25299. `tv add`, `tv rm` and `tv import` hold a lock for the whole read-modify-write.
- `tv warm` runs at session start, so `uv` resolves keyring and macOS asks for keychain access before the first tool call rather than during it.
- The `.env` guard matches the file name in the command. `find . -name '*.env'` is blocked, because `find` can print a file with `-exec`.
- If the keychain is locked the hooks fall back to pattern matching only, so a stored secret in an unknown format would pass through the output unredacted.
- `scan_all_git_repos.sh` backs a file up to `<name>.tv-backup-<timestamp>` with mode 0600 until the import succeeds, then deletes it: the value is in the keychain by then and a plaintext copy has no reason to stay on disk. A backup that survives a failed import is skipped by the next run, and the summary says how many are left.
