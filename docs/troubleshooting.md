# Troubleshooting

Common failures with concrete fixes. Ordered roughly by how often they come up during dogfooding.

---

## `stamp merge` fails with "gate CLOSED"

```
error: gate CLOSED: missing approved verdicts for: standards.
```

**Cause:** One or more required reviewers hasn't approved for the current `(base_sha, head_sha)` pair. Verdicts are SHA-bound — if you've committed new changes since your last review, the old approvals are for a different diff and don't count.

**Fix:**
```sh
stamp review --diff main..my-feature   # re-run reviewers on current HEAD
stamp status --diff main..my-feature   # confirm gate is open
stamp merge my-feature --into main
```

If a reviewer returns `changes_requested`, read its prose (in the `stamp review` output) or via `stamp log --reviews --limit 1`, apply the fix, commit, and re-review. Each commit moves `head_sha`, so always re-review after every commit.

---

## `stamp merge` fails with "pre-merge checks failed"

```
running 1 required check against merged tree: build
  ✗ build              exit=1  1245ms
FAILED: build (npm run build)
──────────────────────────────────
error: pre-merge checks failed: build. Merge rolled back. Fix and re-run.
```

**Cause:** One of `.stamp/config.yml`'s `required_checks` for the target branch exited non-zero. The merge has been **rolled back** — your working tree is exactly as it was before `stamp merge`.

**Fix:** Run the failing command locally (it's printed in the failure output) to see the real error. Fix it on your feature branch. Commit. Re-review (head_sha changed). Re-merge.

```sh
npm run build           # reproduce locally
# ... fix the bug ...
git commit -am "fix build"
stamp review --diff main..my-feature
stamp merge my-feature --into main
```

---

## `stamp push` is rejected by the server

```
remote: stamp-verify: rejecting refs/heads/main
remote:   commit 8b4f3c12 has no Stamp-Payload / Stamp-Verified trailers. 
remote:   Every commit to 'main' must be a stamped merge.
 ! [remote rejected] main -> main (pre-receive hook declined)
```

**Possible causes + fixes:**

1. **You made a direct commit to main** (not via `stamp merge`). Every commit on a protected branch must be a signed merge.
   Fix: reset main to the last stamped commit, put your change on a feature branch, go through `stamp review → merge → push`.

   ```sh
   git log --oneline -5                  # find the last stamped merge
   git reset --hard <last-stamped-sha>
   git checkout -b fix-something
   # ...re-apply the change...
   ```

2. **`signer_key_id` not in `.stamp/trusted-keys/`**. Your local signing key's public half isn't committed to the repo. Solution:
   ```sh
   stamp keys list                       # shows your local fingerprint
   stamp keys trust ~/.stamp/keys/ed25519.pub    # copy your pub key into trusted-keys
   git add .stamp/trusted-keys && git commit -m "stamp: trust my machine's key"
   # now repeat the review → merge → push cycle so the trusted-keys commit
   # itself lands first
   ```

3. **The server-side hook is stale** — you redeployed stamp-cli to Railway but existing repos still have the old hook copy. Refresh:
   ```sh
   ssh <your-stamp-remote> 'for r in /srv/git/*.git; do
     cp /etc/stamp/pre-receive.cjs  "$r/hooks/pre-receive"
     cp /etc/stamp/post-receive.cjs "$r/hooks/post-receive"
     chmod +x "$r/hooks/pre-receive" "$r/hooks/post-receive"
   done'
   ```

4. **Non-fast-forward push** — someone else pushed to main in the meantime, or you rebased. Pull, re-review, re-merge.
   ```sh
   git fetch origin
   # at this point main and origin/main have diverged — resolve per your workflow
   ```

---

## Reviewer returns `denied` unexpectedly

The reviewer thinks the *approach* is wrong, not just the implementation details. Check:

1. Is the reviewer right? Sometimes the answer is yes and you should pick a different approach.
2. If not, the prompt is miscalibrated. `denied` should be rare — reserved for architectural mismatches and identity violations. If it's firing on things that should be `changes_requested`, the verdict-criteria section of the prompt needs tightening. See `docs/personas.md`.

Either way, the merge is blocked until this reviewer's latest verdict on this SHA pair is `approved`. Your options:

- Rework the change so the reviewer is happy → commit → re-review
- Edit the reviewer's prompt to fix calibration → re-review (`stamp reviewers test <name> --diff ...` to iterate without polluting the DB)
- Remove the reviewer from the branch's `required` list if it's fundamentally wrong for this project (rare)

---

## `stamp merge` fails with "required by rule but not defined"

```
error: reviewer "old-reviewer" is required by branch rule "main" but not
       defined in the merged .stamp/config.yml ... Merge rolled back.
```

**Cause:** You tried to remove a reviewer from `reviewers:` while it was still in `branches.<name>.required:`, in a single change. The branch rule is enforced against the *committed* config (the post-merge tree), and that config no longer defines the reviewer it requires — so the merge can't be attested.

**Why this is subtle:** the *gate* check (whose approvals are needed) uses the **pre-merge** required list, so the merge passes the gate. It's the post-merge attestation step that catches the inconsistency. The merge is rolled back, so your working tree is exactly as it was before `stamp merge`.

**Fix — split into two commits:**

```sh
# 1. Drop it from required: but keep it defined.
$EDITOR .stamp/config.yml      # remove `old-reviewer` from branches.main.required
                               # leave reviewers.old-reviewer in place
git commit -am "stamp: drop old-reviewer from required"
stamp review --diff main..HEAD
stamp merge HEAD --into main
stamp push main

# 2. Now that main no longer requires old-reviewer, remove it entirely.
$EDITOR .stamp/config.yml      # delete reviewers.old-reviewer
git rm .stamp/reviewers/old-reviewer.md
git commit -m "stamp: drop old-reviewer entirely"
stamp review --diff main..HEAD
stamp merge HEAD --into main
stamp push main
```

**For the placeholder→real swap specifically:** if you're trying to replace the `example` placeholder with real reviewers on a freshly-provisioned repo, **use `stamp bootstrap` instead** — it handles the chicken-and-egg automatically in one command (and keeps `example` defined-but-unrequired so the swap is re-runnable).

---

## `stamp init` says "already initialized"

Fine if you cloned a repo that was already stamped. `stamp init` is idempotent — in that case it just ensures your local keypair exists in `~/.stamp/keys/` and initializes `.git/stamp/state.db`. The output will say "synced to existing .stamp/ config" rather than "scaffolded fresh repo."

If you genuinely want to re-scaffold from scratch (lose existing `.stamp/` config + reviewer prompts), delete `.stamp/` manually and re-run `stamp init`.

---

## `stamp ui` crashes with "Raw mode is not supported"

You're running stamp ui under a non-interactive shell (pipe, non-TTY). The TUI needs a real terminal. Run it directly:

```sh
stamp ui
```

not:

```sh
echo q | stamp ui              # won't work
stamp ui | less                # won't work either
```

Modern versions of stamp detect this before invoking ink and print a clear error + exit 1. If you see the "Raw mode is not supported" stacktrace instead, you're on an old build — `npm install -g @openthink/stamp` the latest.

---

## Mirror push to GitHub fails

Visible in the push output as:
```
remote: mirror: push to github.com/<you>/<repo> failed (exit 128)
remote: mirror: fatal: Authentication failed
remote: mirror: main push already accepted; mirror out-of-sync.
```

**Note:** the main push already succeeded — your stamp-protected remote advanced correctly. Only the GitHub mirror is behind.

**Likely causes:**

1. **`GITHUB_BOT_TOKEN` env var not set** on the server. Check:
   ```sh
   ssh <stamp-server> 'test -s /etc/stamp/env && grep -q GITHUB_BOT_TOKEN /etc/stamp/env && echo YES || echo NO'
   ```
   If `NO`, set it on Railway: `railway variables --set "GITHUB_BOT_TOKEN=<pat>"`. A redeploy happens automatically.

2. **PAT expired or revoked.** Regenerate at github.com/settings/tokens, update the Railway var.

3. **Branch protection rule** on the GitHub mirror doesn't allow the bot's identity. Check `Settings → Branches → main`'s "Restrict who can push" list.

4. **Target GitHub repo doesn't exist.** First push to a fresh mirror requires the GitHub repo to already exist. Create it empty and retry.

5. **`Permission denied (publickey)` on the mirror leg** — the GitHub
   repo has **no deploy key registered** for this server (or a stale one).
   This is the half-provisioned state from issue #64: an older `stamp
   provision` could create the mirror repo but abort before the deploy-key
   step, and every later push then half-fails exactly like this. Confirm
   with `gh api repos/<owner>/<repo>/keys` (empty array = no key). Repair
   from a local checkout of the repo:
   ```sh
   stamp provision --migrate-bypass    # fetches the server's per-repo key, registers it
   stamp push main --resync-mirror     # re-runs the mirror leg so the mirror catches up
   ```
   If a **stale** `stamp-mirror` key is registered (one that doesn't match
   the server's), `--migrate-bypass` refuses to replace it and prints both
   fingerprints. Verify the new one out-of-band, then re-run with
   `--replace-key --expect-fingerprint SHA256:...` (see
   [docs/github-ruleset-setup.md](./github-ruleset-setup.md#rotating-the-stamp-mirror-key)).
   The key is **per-repo and server-side** — don't compare it against
   `~/.stamp/mirror-keys/` or another repo's registered key; those are
   different keys by design.

After fixing, resync the mirror without waiting for the next real push:
```sh
stamp push main --resync-mirror
```
(`--resync-mirror` asks the server to re-feed the branch tip through the
mirror hook even when the push itself is a no-op. Needs a server image
with the `resync-mirror` verb, and an owner or admin key: a `member` is
refused with exit 3. On older images, fall back to the manual `git push`
printed in the mirror error itself.)

---

## `stamp/verified` commit status missing or red on a GitHub PR

After 0.7.10, the mirror hook posts a per-commit `stamp/verified` status to GitHub for every commit in a mirrored push. If a commit shows up red on a `<stamped-branch> → main` PR, or no `stamp/verified` row appears at all, the hook printed the reason to stderr at push time:

```
remote: mirror: stamp/verified failure for <sha8> on github.com/<owner>/<repo>
remote: mirror: status post for <sha8> on github.com/<owner>/<repo> failed — HTTP 403 …
```

**`failure` with reason "no Stamp-Payload / Stamp-Verified trailers":** the commit landed without going through `stamp merge`. Either the protected-branch list in `.stamp/config.yml` doesn't cover this branch (a bypass-able branch can carry direct commits), or the commit predates stamp adoption. Re-create the commit via the standard flow if you want it green.

**`failure` with reason "signer key … not in trusted-keys at this ref":** the commit is signed, but by a key whose public counterpart isn't committed under `.stamp/trusted-keys/`. Either the operator rotated keys without re-merging the new public key onto the protected branch first, or the merge was signed by a key that was never authorized. Add the public key under `.stamp/trusted-keys/` via a stamped merge, then re-push.

**No `stamp/verified` row at all on a commit:** the GitHub status POST itself failed. The hook logs the HTTP error at push time. Common causes:
- `GITHUB_BOT_TOKEN` PAT lacks the `commit statuses: write` (or fine-grained equivalent) on the mirror repo.
- The hook hit the per-push cap (100 statuses) for an unusually large initial mirror — older commits in the range will not have a row. For a branch tip, re-run the hook's own verification and status post with `ssh git@<host> resync-mirror <repo> [<branch>...]` (owner/admin). For an older commit, **verify it before posting anything** — `stamp/verified` is a claim that the attestation checked out, and a hand-posted `success` on an unverified SHA marks an unstamped commit green:
  ```sh
  # Post success ONLY if stamp verify exits 0 for this exact commit.
  stamp verify <sha> && gh api -X POST repos/<owner>/<repo>/statuses/<sha> \
    -f state=success -f context=stamp/verified -f description="backfill after stamp verify"
  ```
  Anyone holding a token with commit-status write can post this status, so treat `stamp/verified` as only as strong as the custody of `GITHUB_BOT_TOKEN` (keep it statuses-only and scoped to the mirror; see docs/quickstart-server.md).

The stamp push itself is unaffected by status-post failures — they're best-effort.

---

## "Reviewer not configured" from `stamp reviewers test`

```
error: reviewer "standards" is not configured. Run `stamp reviewers list`.
```

`stamp reviewers test` requires the reviewer to be registered in `.stamp/config.yml` with a `prompt:` pointing to an existing file. If you're writing a new reviewer:

```sh
stamp reviewers add standards
# ^ creates the prompt file AND registers in config
```

Just dropping a `.md` file in `.stamp/reviewers/` isn't enough — the config entry is what makes it visible to the tool.

---

## "No reviews for this commit" in `stamp log <sha>`

You're looking at a commit whose reviews happened on a **different machine** (fresh clone; teammate's laptop; CI). The reviewer verdicts on the attestation payload are there (they're part of the signed trailer), but the *prose* lives in `.git/stamp/state.db` per-machine — only on the machine where `stamp review` ran.

No real fix: the prose is gone as far as your local install is concerned. The verdicts (approved / requested / denied) and check results are still visible from the attestation alone.

Future improvement: push reviewer prose as git notes so it travels with the commit. Not yet implemented.

---

## Typecheck / build check passes locally but fails in merge

`stamp merge` runs checks on the **post-merge tree**, not your current branch's tree. If your feature branch passes `npm run build` but the merge fails, something in main has changed since you branched off and the combination fails.

Fix:
```sh
git checkout my-feature
git merge main                       # pull main into feature first
# ...resolve conflicts or fix combined-state errors...
git commit -am "merge main"
stamp review --diff main..my-feature
stamp merge my-feature --into main
```

---

## `stamp review` fails with `subtype=error_max_turns` (or wall-clock abort)

A reviewer subprocess can fail with either of:

```
reviewer "product" run failed (subtype=error_max_turns) — turn trace at /repo/.git/stamp/failed-runs/1715520000000-product.log (14 tool calls captured) — raise STAMP_REVIEWER_MAX_TURNS (currently 8) or set reviewers.product.max_turns in .stamp/config.yml to extend it
reviewer "product" exceeded 300000ms wall-clock budget — turn trace at /repo/.git/stamp/failed-runs/1715520000000-product.log (3 tool calls captured) — raise STAMP_REVIEWER_TIMEOUT_MS (currently 300000ms) or set reviewers.product.timeout_ms in .stamp/config.yml to extend it
```

Both write a structured turn trace (the tool-call sequence + input hashes the reviewer made before failure) to `<repoRoot>/.git/stamp/failed-runs/<unix-ms>-<reviewer>.log` so an operator can diagnose without re-running. The file is mode `0600`, parent `0700`, JSON-shaped, and contains no raw model prose or unhashed tool inputs.

The defaults are tight on purpose — a misbehaving reviewer prompt with `WebFetch` + MCP can otherwise iterate for as long as the SDK allows, racking up Anthropic spend per invocation. Three knobs (narrowest-wins resolution):

- **`reviewers.<name>.max_turns`** in `.stamp/config.yml` (committed, hashed) — per-reviewer cap on model/tool round-trips. Use when one reviewer legitimately needs headroom and the others don't.
- **`reviewers.<name>.timeout_ms`** in `.stamp/config.yml` — per-reviewer wall-clock budget.
- **`STAMP_REVIEWER_MAX_TURNS`** / **`STAMP_REVIEWER_TIMEOUT_MS`** env vars (defaults `8` / `300000`) — operator-side global overrides; don't enter the attestation hash chain.

If you set `STAMP_REVIEWER_THINKING=1` (or `reviewer_thinking: { <name>: true }` in `~/.stamp/config.yml`), the reviewer thinks by the model's own default, which on Claude 5 models is adaptive and can be slow. Unset it before raising the budgets. Reviewers on `claude-opus-5-5` or `claude-fable-*` always think adaptively, because those models have no thinking-off mode; the README's "Extended thinking" section has the per-model table.

### Distinguish the two failure modes before raising the budget

Open the spool file and skim the `tool_calls` array:

```sh
cat /repo/.git/stamp/failed-runs/1715520000000-product.log | jq '.tool_calls[] | .tool'
```

1. **The reviewer is looping** — same tool name repeated, or alternating between two tools with the same input hash. Fix the prompt, not the budget. The most common cause is a prompt that says "look at the commit messages" — `git diff` output does **not** include commit messages, so a reviewer that needs them must run `git log <base>..<head>` itself via `Bash`. State that explicitly in the prompt.
2. **The reviewer legitimately needs more headroom** — distinct, productive tool calls (Read on relevant files, an MCP call that returned data, then verdict prep), just too many for an 8-turn budget. Raise the cap. For a one-off invocation, use the env vars; for a durable raise on one specific reviewer, edit `.stamp/config.yml`:

```yaml
reviewers:
  product:
    prompt: .stamp/reviewers/product.md
    max_turns: 20
    timeout_ms: 600000
```

```sh
# Or, ad-hoc operator override
STAMP_REVIEWER_MAX_TURNS=20 STAMP_REVIEWER_TIMEOUT_MS=600000 \
  stamp review --diff main..HEAD
```

`stamp prune --older-than <duration>` walks both `failed-parses/` and `failed-runs/`, so the spool doesn't grow unbounded on noisy reviewers.

---

## `stamp review` fails with "not in the env allowlist"

After upgrading, a reviewer config that uses `$VAR` interpolation under `mcp_servers.<server>.env` (e.g. `LINEAR_API_KEY: $LINEAR_API_KEY`) fails fast with a message like:

```
reviewer "product" declared mcp_servers.linear.env.LINEAR_API_KEY referencing
$LINEAR_API_KEY, but LINEAR_API_KEY is not in the env allowlist. Add
LINEAR_API_KEY to STAMP_REVIEWER_ENV_ALLOWLIST (operator env, comma-separated)
or to mcp_servers.linear.allowed_env in .stamp/config.yml. By default no
operator env-vars are exposed to MCP servers.
```

This is the AGT-038 / audit-L2 hardening: MCP env-var interpolation is allowlist-gated, default-deny. Two fixes (use both for defense-in-depth):

1. Export `STAMP_REVIEWER_ENV_ALLOWLIST=LINEAR_API_KEY,GITHUB_TOKEN,...` on the machine that runs `stamp review` — comma-separated, no spaces required. This is the operator-side trust anchor; keep it tight.
2. Add `allowed_env: [LINEAR_API_KEY]` to the server block in `.stamp/config.yml`, alongside the existing `command:` / `args:` / `env:` keys. This flows into `mcp_sha256` attestation so a later flip is visible as drift.

Distinguish the two failure modes:

- **`not in the env allowlist`** — name is missing from both lists above. Fix: widen one of them.
- **`is not set in the environment ... Export it before running 'stamp review'`** — name is allowlisted but the env var itself isn't exported. Fix: export it (or pick a different reviewer config).

See `docs/personas.md` for the full design discussion (operator-env vs. per-config trade-offs and the threat model).

---

## `review_server (<name>): warning: ...` lines from `stamp review`

When `.stamp/config.yml` sets a `review_server`, `stamp review` passes on the server's own `warning:` and `note:` lines to stderr even when the review succeeds (AGT-2278). Each relayed line starts with the source and reviewer name, then the server's original text:

```
review_server (security): warning: MAX_DIFF_BYTES="5MB" is not a positive integer; using the default 1048576
```

These lines describe the **server's** configuration (for example an invalid `MAX_DIFF_BYTES`, `REVIEW_TIMEOUT_MS` or `STAMP_REVIEWER_MODEL`), so the fix belongs in the server's environment, not your repo. The review result is still valid.

- Because of the `review_server (<name>): ` prefix, these lines don't start with `warning:`. To find them, grep for `review_server (` rather than `^warning:`.
- Terminal escape sequences are removed. At most 20 lines / 4 KB are shown per reviewer, and a final `… N more server notices suppressed` line counts the rest. Other server stderr stays hidden.
- When a review fails, the server's whole stderr, also with escape sequences removed, is in the error under `server stderr:`.

---

## Showing verbatim MCP server names in the public mirror (`STAMP_HASH_MCP_NAMES`)

The `Stamp-Payload` trailer's `tool_calls[]` audit trace records each tool the reviewer's agent invoked. Tool *inputs* are SHA-256 hashed (so file paths, search terms, and MCP arguments stay out of the mirror); tool *names* are **also hashed by default** for MCP-hosted tools — `mcp__<server>__<tool>` becomes `mcp__sha256:<hex8>__sha256:<hex8>`. Built-in SDK tools (`Read`, `Grep`, `Bash`, …) are unaffected. The local `state.db` rows used by `stamp reviewers show` always carry verbatim names regardless of the flag, so operators retain full local visibility — only the mirrored attestation is redacted.

The data-minimization stance is the v1.2 default (audit M-PR1). Operators with all-public MCP servers, or who want verbatim names while debugging an attestation by eye, can opt out:

```sh
export STAMP_HASH_MCP_NAMES=0
```

on the machine that runs `stamp merge`. The verifier treats `tool_calls[].tool` as opaque audit data, so the flag does not affect signature verification — flipping it for one merge and back for the next produces a mixed-shape mirror history and that's fine.

---

## `stamp review` fails with "spooled to .git/stamp/failed-parses/…"

When a reviewer doesn't call `submit_verdict` and its response also lacks a parseable `VERDICT:` line as its last non-empty line, `stamp review` writes the full raw model output to a per-machine spool file at `<repoRoot>/.git/stamp/failed-parses/<unix-ms>-<reviewer-slug>.txt` (mode `0600`; parent directory mode `0700`) and surfaces only the path, the reviewer name, and the line count in the thrown Error. The raw output stays out of stderr — and out of any centralised log collector that pipes stderr — because reviewer prose frequently quotes diff lines verbatim. To inspect the spooled output, `cat` the path printed in the error; to clean up old spools, run `stamp prune --older-than <duration>` (see next section).

---

## Pruning old review prose and failed-parse spools

Every `stamp review` records the reviewer's full prose response (including any diff lines or file content the reviewer's `Read`/`Grep`/`Glob` calls pulled in) into `<repoRoot>/.git/stamp/state.db`. Failed parses additionally write the raw model output to a sibling file under `<repoRoot>/.git/stamp/failed-parses/`. Both are per-machine, never pushed, chmoded `0600` (with parent dir `0700`), but on long-lived repos both grow indefinitely. Three operator situations call for a prune:

- **Long-lived repos.** Months of review history can grow `state.db` to several MB; the bulk is the `issues` column (verbatim prose). A periodic `stamp prune --older-than 90d` keeps the file's size bounded without losing the most recent verdicts that `stamp reviewers show` and `stamp log --reviews` rely on.
- **Noisy reviewer with spool buildup.** If LLM rate limiting, prompt drift, or malformed responses produce frequent failed parses, the spool directory grows. `stamp prune` walks `.git/stamp/failed-parses/` in the same pass and unlinks files older than the same `--older-than` threshold.
- **Rotating sensitive content out of local prose.** If a recent diff carried a credential or other sensitive string and a reviewer quoted it back, that text now lives in either `state.db` or a spool file. Pruning rows + spools older than the rotation window strips both along with them.

`stamp prune --older-than <duration>` runs both passes — DB rows AND spool files — under one threshold and one invocation. Use `--dry-run` first to preview both:

```sh
stamp prune --older-than 30d --dry-run
stamp prune --older-than 30d           # actually delete + VACUUM + unlink
```

`<duration>` accepts `<n>d` (days), `<n>h` (hours), or `<n>m` (minutes) — e.g. `30d`, `12h`, `90m`. Whitespace, leading `+`, and zero values are rejected. The non-dry-run path runs `VACUUM` after the DB delete so the file actually shrinks; the output is two blocks separated by a blank line — `<n> review rows pruned (...); db size <before> → <after> bytes` for the DB pass and `<n> failed-parse spool files pruned` for the spool pass. **Pruned data is unrecoverable** — neither `state.db` nor the spool directory has an upstream copy. If you want to keep an audit trail of older verdicts, copy `state.db` and the spool directory aside before pruning.

**Config-driven retention advisory.** Instead of remembering to run `stamp prune` manually, you can commit a `retention:` block to `.stamp/config.yml`. After every `stamp review` run, stamp checks whether any rows or spool files exceed your configured thresholds and prints an advisory line to stderr:

```yaml
# .stamp/config.yml
retention:
  reviews: 90d    # advisory fires when any review row is older than 90 days
  spools: 30d     # advisory fires when any spool file is older than 30 days
```

Sample advisory output after a review run:

```
note: state.db has 3 reviews older than 90d; run `stamp prune --older-than 90d` to clean up
note: state.db has 1 spool file older than 30d; run `stamp prune --older-than 30d` to clean up
```

Both fields are optional — omitting a field suppresses its advisory entirely. The `retention:` block is advisory-only by default so prose history is never silently deleted. To auto-prune instead of advising, set `retention.auto_prune: true` (review rows are pruned under `reviews` and spool files under `spools`, each with its own threshold):

```yaml
retention:
  reviews: 90d
  auto_prune: true   # calls `stamp prune` automatically after each review
```

**Nothing is pruned unless you ask.** stamp keeps local review prose until you run `stamp prune` or turn on `auto_prune`; there is no default expiry, so upgrading never deletes history. `stamp init` writes the `retention:` block commented out, for you to uncomment. The prose sits in `.git/` next to the code it quotes, so pruning it mainly controls disk use and how long a quoted secret lingers on this machine.

The stamp server keeps its own copies separately. An hourly sweep drops PR titles, bodies and paths from delivered peer events after an hour, and deletes peer events and patches after `STAMP_PEER_EVENT_RETENTION_DAYS` (default 30) and cached server-side verdicts (reviewer prose) after `STAMP_SERVER_VERDICT_RETENTION_DAYS` (default 30). Set either to `0` to keep everything. See `server/README.md`, "Where user data lives".

The advisory is silenced by `STAMP_SUPPRESS_LLM_NOTICE=1`; auto-prune is not (it's an explicit operator opt-in, not a notice). Duration syntax (`<n>d`, `<n>h`, `<n>m`) is validated at config-load time — a typo surfaces immediately as a `parseConfigFromYaml` error rather than silently at advisory time.

---

## OpenAI-compatible reviewer: no verdict / "produced no verdict"

```
error: openai-compatible reviewer "security" (model qwen3-coder-30b) produced no
  verdict: unknown error. The model may not support tool-calling …
```

The openai-compatible reviewer runs in one-shot mode: if the model doesn't emit a `VERDICT:` line as
the last non-empty line of its response, stamp has no verdict to record and fails the
reviewer (keeping the gate closed). Common causes and fixes:

1. **Model didn't follow the prompt.** The one-shot reviewer prompt always appends a
   `VERDICT: <choice>` instruction. If the model is too small or too instruction-confused
   to follow it reliably, try a larger or more instruction-tuned model.

2. **Chat-template sentinels in the response.** Some server builds (e.g. `mlx_lm.server`
   with certain models) leak `<|im_end|>` or similar tokens after the last line. The
   adapter scrubs known sentinels, but the model may use a different variant. Check the
   raw response with a `curl` test against your endpoint and report unrecognised tokens as
   a bug.

3. **Tools crash caused the server to return an error.** If
   `STAMP_OPENAI_COMPATIBLE_TOOLS=1` is set (or the legacy `STAMP_LOCAL_TOOLS=1`, or
   `openai_compatible_tools: true` / `local_tools: true` in `~/.stamp/config.yml`), the
   adapter sends the OpenAI `tools` field. Several backends — notably `mlx_lm.server` —
   crash or return HTTP errors when `tools` are present. Either unset the variable, remove
   the config field, or switch to a server that handles OpenAI tool-calling correctly.

Note the message does NOT suggest tool-calling when the failure was at the transport
(a 401, an unreachable endpoint) — that case has its own section below.

---

## OpenAI-compatible reviewer: missing or rejected API credential

Two distinct failures, both naming the endpoint and the fix.

**No credential configured for a provider that requires one:**

```
error: no API credential for the openai-compatible reviewer endpoint
  https://api.openai.com/v1 — it resolves to provider "openai" (OpenAI), which rejects
  unauthenticated requests. Supply a key with STAMP_OPENAI_API_KEY=<key> (or
  OPENAI_API_KEY) in the environment, or add a `provider_keys:` entry for "openai" to
  ~/.stamp/config.yml — keys: https://platform.openai.com/api-keys. Nothing is sent
  until a credential is available.
```

Nothing was sent: stamp refuses the request rather than shipping a placeholder token and
letting you interpret a bare 401.

**A credential was sent and rejected:**

```
error: openai-compatible endpoint https://api.deepseek.com/v1 returned HTTP 401
  (unauthorized) — the credential from STAMP_DEEPSEEK_API_KEY was rejected.
  Provider "deepseek": check that the key in STAMP_DEEPSEEK_API_KEY is valid for
  https://api.deepseek.com/v1 and has not expired or been revoked.
```

The message names the SOURCE the key came from (an env var name or a config key), never
the key itself. To see what stamp will resolve without running a review:

```sh
stamp config reviewers show
#   security  openai-compatible:gpt-5  [openai-compatible provider=openai model=gpt-5 @ https://api.openai.com/v1]
#   https://api.openai.com/v1  provider=openai  credential from STAMP_OPENAI_API_KEY
```

Credentials are resolved **per provider, from the endpoint host** — an OpenAI key is
never sent to DeepSeek, and an ambient `OPENAI_API_KEY` is never forwarded to an endpoint
that isn't `api.openai.com`. If you point a reviewer at your own gateway, set
`STAMP_<HOST>_API_KEY` (e.g. `STAMP_LLM_CORP_TEST_API_KEY`) or a `provider_keys:` entry
keyed by the hostname.

A **loopback** endpoint (`localhost`, `127.0.0.1`, `::1`) never requires a credential —
a placeholder token goes out, exactly as it always has.

---

## OpenAI-compatible reviewer: when to use it vs Anthropic

A model on your own box is the right choice for the **small/iterative inner loop**: delta
reviews between rounds, focused one-file changes, or any diff you want to stay fully
on-host without consuming a metered Anthropic review.

Whichever endpoint you use, this path is **one shot, with no repo reads and tools off by
default**, and a reviewer with `enforce_reads_on_dotstamp` is honoured by inlining the
changed `.stamp/` files into the diff rather than by letting the model read them. The
verdict gates `stamp merge` all the same — the review is not equivalent to an Agent-SDK
one at the same model tier.

**Use `STAMP_REVIEWER_BACKEND=anthropic` (or omit the scheme from config) for:**
- Large or cross-cutting diffs (many files, large context window) where a small model
  is likely to hallucinate or miss findings.
- Cold reviews of a new branch where no delta is available.
- When you need the prior-review ratchet prose (Anthropic-path-only for now).

On ~32GB Apple Silicon, unified memory is shared between the model weights, KV cache,
and OS. A single large-context review sits near the rail; three concurrent reviewers
on a ~28K-token diff have been observed to OOM. If you see Metal GPU OOM errors:
- Switch that review to `STAMP_REVIEWER_BACKEND=anthropic`, or
- Reduce the diff size (commit smaller; use delta reviews after round 1).

(All reviewers run **sequentially** whenever any of them uses this backend, precisely to
avoid that contention — including when the endpoint is hosted.)

The `STAMP_LOCAL_REVIEW_MAX_BYTES` env var (used by the pipeline skill's
auto-routing logic) lets you set a byte threshold above which reviews automatically
route to the Anthropic backend. The concrete threshold depends on your hardware and
model — TBD pending a full benchmark.

---

## `stamp pr listen` skips an event

The listener checks every event against your local clone of the repo (the path mapped in `~/.stamp/peer-repos.yml`) before it spends anything on triage. It does not fetch for you, so most skips are fixed by fetching. Each skip prints `note: skipping event for PR #<n> — <reason>`:

| Reason starts with | What it means | Fix |
| --- | --- | --- |
| `protected_tip_not_found` | `origin/HEAD` is not set in the mapped clone. The listener uses it as the protected branch tip. | `git -C <clone> remote set-head origin --auto` then `git -C <clone> fetch origin` |
| `base_sha_not_found` | The PR's base commit is not in the clone yet. | `git -C <clone> fetch origin` |
| `base_sha_not_on_protected_branch` | The base commit is not on the default branch as your clone knows it. Either the clone is stale, or the PR really is based off another branch (those are never reviewed). | Fetch; if it persists, the event cites a base off the protected branch. |
| `revoked at protected tip` | The author is an `operator` at the PR's base but no longer in `.stamp/trusted-keys/manifest.yml` at the default branch tip. Revocations take effect once your clone has fetched them. | Expected after a key is removed. Re-add the key through stamp review if it should still be trusted. |
| `data-flow gate: …` | The repo has not consented to sending diffs to this listener's LLM host. | Land `data_flow: { peer_review_endpoints: [api.anthropic.com] }` (or your `ANTHROPIC_BASE_URL` host) in `.stamp/config.yml` through stamp review. It must be present at both the PR's base and the default branch tip. Bedrock, Vertex and Foundry routing are always refused. |
| `repo "…" is not mapped` | No local clone is mapped for this repo. | Add it to `~/.stamp/peer-repos.yml`. |
| `base_sha/head_sha missing` | The server sent an event without full commit ids, usually a `re-review-requested` event from a server older than the listener. | Upgrade the stamp server. |

A listener that gets 401/403 when it connects or reconnects exits with status 1: the server is refusing your account the event stream. On a server with members, an admin grants the repos with `stamp users grant <name> --repo <org>/*`.

## `stamp pr open` fails with "has no stamp signing key enrolled"

The server only accepts a PR broadcast signed by the caller's own enrolled stamp key. Accounts seeded from `AUTHORIZED_KEYS`, or created by an invite accepted without a stamp key, have none. Ask an admin for an invite (`stamp invites mint`) and accept it with `stamp invites accept` on the machine whose `~/.stamp/keys/ed25519` signs your broadcasts. A "`requested_by_fp` … is not the stamp key enrolled" error means you are broadcasting from a machine whose stamp key differs from the enrolled one; the same re-enrollment fixes it.

## `repo_id` is not declared after provision, bootstrap or migration

`stamp provision`, `stamp bootstrap` and `stamp init --migrate-to-server-attested` declare `repo_id: <org>/<repo>` in `.stamp/config.yml` only when the stamp server says it signs `repo_id` into approvals. They ask with `ssh -p <port> git@<host> stamp-server-pubkey --capabilities`; a current server prints one JSON line, `{"approval_repo_id":true}`. If the command printed `note: .stamp/config.yml was left without repo_id …`, the reason is in the note: no server was known, the `origin` URL has no `<org>/<repo>` shape, or the server did not answer (an older server refuses the flag). Upgrade the server, then add the line the note shows as an admin-signed `.stamp/` change. If the config already declares one, the command leaves it alone and prints `repo_id already declared: <id>`.

The probe is an ordinary ssh call: on a terminal, ssh can ask you to accept a new host key or unlock your key, exactly like stamp's other ssh calls. Run headless, it cannot ask, so the probe fails and `repo_id` stays undeclared (the safe default). Run the ssh command above once by hand to accept the host key, then add `repo_id` yourself.

## Renaming a repo that declares `repo_id`

`repo_id` names the repo the server reviewed for, and verifiers accept approvals for the id declared at the target branch's tip **or** at the merge base. To rename (for example after moving the repo to a new org):

1. Make sure the server has the repo's prompts under the new `<org>/<repo>` (per-repo overrides live there) and, on a server with members, that reviewers have a grant for the new name.
2. Change `repo_id:` in `.stamp/config.yml` to the new id as an admin-signed `.stamp/` change, reviewed and merged like any other.
3. Open branches cut before the rename keep verifying with approvals for the old id, because their merge base still declares it. Once a branch is rebased onto the renamed tip, only the new id is accepted: re-run `stamp review` on it.

So during a rename both ids are briefly accepted for older branches. That is deliberate (in-flight work isn't stranded), and it ends as branches rebase.

## Stamp server won't boot: `error: refresh-repo-hooks: cannot …`

On every boot, before sshd starts, the server re-installs the stamp hooks into each `/srv/git/<repo>.git/hooks/` and strips hook-redirecting settings from each repo's `config`. It stops the boot rather than run with hooks it could not install. The error names the path:

- `cannot remove hook-redirecting keys from <path>` — `core.hooksPath`, `include.path` or `includeIf.*.path` is set in that config file and could not be removed. Open a root shell in the container (`railway ssh`, `docker exec`), inspect the file, and remove the key as the git user: `su -s /bin/sh git -c 'git config --file <path> --unset-all core.hooksPath'`. Someone may have planted it to skip the pre-receive hook, so check how it got there.
- `cannot create staging dir` — the `/srv/git` volume is not mounted, not writable by root, or full.
- `cannot create <repo>/hooks`, `cannot stage <hook> for <repo>`, `cannot install <path>` — that repo's `hooks/` directory is in a state root cannot fix (wrong file type, permissions, full disk). Inspect the named repo; moving the bad `hooks/` aside lets the next boot recreate it.

Warnings (`skipping symlinked repo path`, `was a symlink; replacing the link`, `removed '<key>' from <path>`) do not stop the boot, but each one means something in a repo directory was not as stamp left it. Investigate how it got there.

## `/invite/accept` or peer endpoints return 500 after a crash

Since AGT-2878 the HTTP listener opens `users.db` read-only, in a directory
where it can't create files. If a `git`-run writer (an SSH verb,
`stamp-enroll`) crashed mid-transaction and left a hot
`/srv/git/.stamp-state/users.db-journal`, the listener's reads fail until the
next `git` writer rolls the journal back. Any SSH verb that writes (for
example `stamp users list` touching `last_seen_at`) or a container restart
clears it. The SSH key resolver runs as `git` and is unaffected.

`/invite/accept` answering 500 with `enrollment broker` in the container log
means the listener could not run `sudo -n -u git /usr/local/sbin/stamp-enroll`
(missing sudoers rule or binary — rebuild the image) or the broker failed.

## Stamp server refuses to boot: `listener ... is not owned by root` or `more than one hard link`

The entrypoint found `/srv/git/.stamp-state/listener/` owned by someone other
than root, or `listener.db` hardlinked. Only root creates these, so treat it
as a sign of tampering by a process with `git` access: inspect, remove the
directory, and redeploy. The peer-review board starts empty; membership
(`users.db`) is unaffected.

## When all else fails

- `stamp log --limit 5` — see what recently landed (or didn't)
- `stamp verify <sha>` — re-run the full local verification on any commit; tells you exactly which verification step fails
- `git log --first-parent main` — raw git view of what's on main, for cross-reference
- Railway logs — if the failure is server-side, the hook's stderr is there: `railway logs -n 50 -d`
