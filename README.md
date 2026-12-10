# stamp-cli

> **stamp 2.0 — server-attested reviews.** The LLM call moves into stamp-server,
> which holds its own signing key and signs every verdict. A forged review now
> requires forging a server signature — the operator no longer constructs both
> sides of "what the LLM saw" and "what the LLM said." On the 1.x line and
> upgrading? See the [**1.x → 2.x migration guide**](./docs/migration-1.x-to-2.x.md).
> 1.x receives security patches only; install `@openthink/stamp@1` (the newest
> 1.x, currently 1.11.0) if you need to stay on it.

Local, headless pull-request system for agent-to-agent code review workflows.

An author-agent opens a diff, reviewer-agents consume it and return structured
feedback, the author iterates until merge rules are satisfied, and the merge
is pushed to a remote that cryptographically rejects any push that wasn't
properly reviewed and signed. In 2.x, the reviewer LLM lives on stamp-server,
the verdict carries a server signature, and trust-anchor changes (the
reviewer prompts themselves, the trusted-key manifest, `path_rules`) require
admin counter-signatures.

**Not a GitHub replacement.** GitHub is for humans collaborating. stamp-cli
is for agent fleets cycling fast while keeping `main` clean. No web UI, no
PR dashboard, no human comment threads in core. Just a CLI + a git hook.

Part of the [OpenThink](https://openthink.dev) suite.

**Docs:** [server quickstart](./docs/quickstart-server.md) (from-zero project on a stamp server) · [DESIGN](./DESIGN.md) (spec) · [server-attested reviews](./docs/plans/server-attested-reviews.md) (2.x design + threat model) · [threat model](./docs/threat-model.md) (who attacks, how, what defends) · [ROADMAP](./docs/ROADMAP.md) (what's shipped + what's next) · [personas](./docs/personas.md) (writing reviewer prompts) · [local-only mode](./docs/local-only-mode.md) (no-trust iteration via `stamp review --plan` + Claude Code skill) · [1.x → 2.x migration](./docs/migration-1.x-to-2.x.md) (upgrade guide) · [troubleshooting](./docs/troubleshooting.md) · [server](./server/README.md) (Railway deploy) · [CHANGELOG](./CHANGELOG.md)

## Install

```sh
npm install -g @openthink/stamp
```

Node 22.12+ required. We use `node:sqlite` and `node:crypto`'s Ed25519 APIs
(built-in from 22.5), and the CLI parser, commander 15, is ESM-only and
declares Node >=22.12.

Published tarballs carry an SLSA build attestation via npm's Trusted
Publishing, so you can verify chain-of-custody against the GitHub Actions
run that produced the release:

```sh
npm audit signatures
```

## Quick start

**Pick your trust model first** — it determines which command you run and
what trust guarantees you actually get. In 2.x, the trust ladder is explicit:

| Mode | Origin is… | Trust source | Enforcement |
|---|---|---|---|
| **Server-gated attestations** (trust model, recommended) | A stamp server you deployed | Server signs every verdict; admin-cap keys gate `.stamp/**` changes | Pre-receive hook rejects unstamped pushes; v4 envelope verified end-to-end |
| **Attested PRs** (trust model) | GitHub | Server signs every verdict; verified in CI against a public key (asymmetric) | `stamp verify` required PR check (the SHA-pinned `verify-attestation` action) |
| **Local-only** (advisory, no trust) | Anywhere | None — `--plan` / `--headless` produce no attestation | Discipline-only; signs merges but the remote doesn't enforce anything |

The two **trust models** are server-gated attestations and Attested PRs;
both ride on server-attested verdicts and produce verifying v4 attestations.
Local-only is an advisory mode for fast reviewer iteration when you haven't
deployed a server — it makes no trust claim. **Pick deliberately**; they're
not interchangeable.

The GitHub-primary path (PR verification) is the natural fit for teams that
already merge through GitHub PRs. The reviewer flow stays local (`stamp review` runs your AI personas on
your machine, full speed and full control), the resulting attestation is
content-addressed (survives squash + rebase + merge-commit), and the PR's
green-check requirement keeps the human in the merge loop. No server to
host, no on-call, no separate trust root.

### Server-gated path

If you've deployed a stamp server (see [`docs/quickstart-server.md`](./docs/quickstart-server.md)
for the full Railway walkthrough), `stamp provision myproject --org <github-org>`
does the whole setup in one command: bare repo, clone, GitHub mirror (added to
the clone as the `github` remote) and bootstrap. Pass `--yes` to run it with no
TTY; it skips only bootstrap's merge prompt. By hand, the from-zero flow is
three commands:

```sh
ssh stamp new-stamp-repo myproject              # provision bare repo + hook
git clone ssh://stamp/srv/git/myproject.git
cd myproject && stamp bootstrap                  # install real reviewers + trusted-keys manifest, push
```

`stamp bootstrap` detects the freshly-provisioned placeholder state, scaffolds
the three starter reviewers (security, standards, product) plus the
`.stamp/trusted-keys/manifest.yml` declaring trust capabilities, and lands
them on `main` via a single signed merge that the server hook accepts. From
there `stamp review` calls the server's `stamp-review` SSH verb to fetch each
verdict; verdicts come back signed and persist in the v4 attestation envelope
the merge commit carries.

Migrating an existing 1.x repo? Use `stamp init --migrate-to-server-attested`
— it scaffolds the trusted-keys manifest, `path_rules`, and `review_server`
config without touching your reviewer prompts. See the
[migration guide](./docs/migration-1.x-to-2.x.md) for the full walkthrough.

### GitHub-primary path — Attested PRs

For teams whose source of truth is GitHub, `stamp init` against a github.com
origin auto-scaffolds `.github/workflows/stamp-verify.yml` (the verifier that
runs the SHA-pinned `verify-attestation` action on every PR):

```sh
cd myproject
stamp init                               # scaffolds .stamp/ + stamp-verify.yml (auto)
git add .stamp .github && git commit -m "stamp: scaffold PR verification"
git push origin main
# In GitHub: Settings → Branches → main → Require status checks →
# add `stamp verify` (the workflow's job name) as required
```

`stamp init` wires the advisory PR-check: the verifier runs on every PR and
verdicts are produced locally. For **server-attested** verdicts (signed by
stamp-server) without mirroring your full source into the server, use the
server-attested deployment — see the
[migration guide](./docs/migration-1.x-to-2.x.md).

Per-PR developer flow:

```sh
git checkout -b feature
# ...make changes, commit...
stamp review --diff main..HEAD           # calls stamp-server's stamp-review verb;
                                          # verdicts come back signed by the server key
stamp attest --into main --push origin   # signs the v4 attestation envelope + atomically
                                          # pushes branch + refs/stamp/attestations/<patch-id>
# Open the PR; the workflow runs stamp/verify-attestation against your branch
# Reviewer's check goes green → human clicks merge in the GitHub UI
```

> **2.0.1:** server-side v3 PR-attestation production (AGT-355) ships in
> this release. `stamp attest` now folds server-signed approvals into a
> v3 envelope when the branch rule declares `review_server`; the GH
> Action accepts the envelope directly with no 1.x-action pin needed.

**Joining an existing Attested-PR repo as a new contributor.** The flow
above is written from the perspective of the operator who scaffolded
the repo. If you're contributor #2+ joining a repo that's already on
Attested-PRs, you need to be enrolled on its review server before
your `stamp review` calls are accepted:

```sh
npm install -g @openthink/stamp        # Node 22.12+
stamp keys generate                    # ~/.stamp/keys/ed25519{,.pub}
# Ask a maintainer to mint you an invite:
#   stamp invites mint <you> --role member
stamp invites accept <share-url>       # enrolls your pubkey on the server
# Then the per-PR flow above works.
```

The maintainer's `stamp invites mint` and your `stamp invites accept`
together deposit your pubkey into the server's trusted-keys set; without
that, the server rejects review requests signed by your key.

The attestation is keyed on the **content** of the diff (`git patch-id`), so
it survives every GitHub merge strategy: squash, rebase, and merge-commit
all preserve the same patch-id and the same attestation.

By default the gate is **loose on base advancement** (matches GitHub's
"approval persists when main moves" semantic) — the patch-id-equivalence is
sufficient. Set `strict_base: true` under your branch rule in
`.stamp/config.yml` to require re-attest whenever the target branch's tip
advances.

### Local-only path

`--mode local-only` and `--no-pr-check` are independent flags — local-only
controls what `AGENTS.md` says about enforcement; `--no-pr-check` controls
whether the workflow file is scaffolded. To get the pre-1.6.0 behavior
(`.stamp/` + `AGENTS.md` only, no GitHub Action), pass BOTH:

```sh
cd myproject
stamp init --mode local-only --no-pr-check   # scaffolds .stamp/ + AGENTS.md only
git add .stamp AGENTS.md && git commit -m "stamp: advisory config"
git push origin main
```

`--mode local-only` alone (without `--no-pr-check`) still drops the workflow
— operators using local-only often mirror to GitHub for visibility, and the
PR check makes that mirror useful as a gate. Skip the workflow only when you
explicitly don't want it.

You can still run `stamp review` / `stamp merge` / `stamp verify` against this
repo — the merge commits carry signed attestations and `stamp verify <sha>`
validates them on any clone. What you don't get: server-side rejection of
unstamped pushes. Anyone with repo write access can `git push origin main`
of any commit, stamped or not.

### Local-only iteration mode (no server, no attestation)

Local-only mode is a sibling pathway focused on fast reviewer feedback during iteration when you have not deployed a stamp server. `stamp review --plan --diff <revspec>` emits a structured JSON plan (diff + reviewers + per-reviewer prompts + fence hex) on stdout and a `note:`-prefixed no-trust advisory on stderr. The plan is consumed by a parent agent — the [`stamp-review` Claude Code skill](./skills/stamp-review.md) ships in this repo — which fans out one subagent per reviewer in parallel, surfaces their verdicts, and reprints the no-attestation banner. **No verdict signed, no server round-trip, no `stamp merge` gate change.** See [`docs/local-only-mode.md`](./docs/local-only-mode.md) for the consumer contract, the schema-versioning rules, the security boundary, and the headless fallback (AGT-341, in flight).

### Local-test (no server, on-disk bare repo)

Run everything on one machine using a bare git repo on disk as the "remote".
Useful for learning the flow before deploying a real server.

```sh
# Install + initialize a fresh project
mkdir myproject && cd myproject
git init -b main
stamp init                     # scaffolds .stamp/ with three starter reviewers
                               #   (security, standards, product) + keypair in
                               #   ~/.stamp/keys/. Use --minimal to scaffold a
                               #   single placeholder reviewer instead.

# Commit the scaffolded .stamp/ directory so the reviewers + trusted key are
# part of the repo's history before you start working.
git add .stamp && git commit -m "stamp: scaffold starter reviewers"

# Provision a bare "remote" with the verify hook
cd ..
./node_modules/@openthink/stamp/scripts/setup-repo.sh \
    /tmp/myproject.git \
    ./node_modules/@openthink/stamp/dist/hooks/pre-receive.cjs \
    ~/.stamp/keys/ed25519.pub

# Wire up the remote
cd myproject
git remote add origin /tmp/myproject.git

# Work:
git checkout -b feature
# ...make changes, commit...
stamp review --diff main..feature    # three reviewers run in parallel
stamp status --diff main..feature    # gate status; exit 0 if open, 1 if closed
git checkout main
stamp merge feature --into main      # signed merge commit
stamp push main                      # hook verifies; main advances on remote
```

The scaffolded reviewer prompts are generic starting points. Before relying
on them for real code review, edit them to match your project's stack,
conventions, and domain — see [`docs/personas.md`](./docs/personas.md).

Any push that isn't a properly signed stamped merge will be rejected by the
hook with a clear reason.

## Concepts

- **Reviewer** — a persona defined by a prompt file at
  `.stamp/reviewers/<name>.md`. `stamp init` scaffolds three starter
  reviewers (`security`, `standards`, `product`) calibrated for generic
  TS/JS projects — edit them to fit your codebase. Use `--minimal` for
  a single placeholder instead. Prompts must end with a `VERDICT:
  approved|changes_requested|denied` line.
- **Verdict** — a reviewer's judgment on a specific diff. Recorded per
  reviewer per `(base_sha, head_sha)` in `.git/stamp/state.db`.
- **Gate** — for each required reviewer, the latest verdict must be
  `approved`. Config lives at `.stamp/config.yml`.
- **Attestation** — `stamp merge` signs a payload (base/head/target/approvals)
  with Ed25519 and attaches it as `Stamp-Payload` + `Stamp-Verified`
  commit-message trailers on the merge commit.
- **Hook** — `stamp-verify` runs server-side on pre-receive. Reads config
  and trusted keys from the target branch's tree at push time, re-runs
  every check the client ran.

See [`DESIGN.md`](./DESIGN.md) for the full spec and [`docs/ROADMAP.md`](./docs/ROADMAP.md) for current status + upcoming work.

## Commands

**Core review cycle:**

```
stamp init [--mode <mode>]                 # scaffold .stamp/ + keypair; idempotent. Also ensures
                                           #   AGENTS.md at repo root with deployment-mode-aware
                                           #   guidance. --mode is server-gated|local-only;
                                           #   auto-detected from origin if omitted (forge-direct
                                           #   origins default to local-only with a loud warning).
stamp bootstrap                            # one-shot: replace placeholder example reviewer
                                           #   with real reviewers on a fresh server-provisioned
                                           #   repo. Its merge prompts y/N like `stamp merge`;
                                           #   pass --yes to run unattended (CI, build worker).
                                           #   See `stamp bootstrap --help`.
stamp provision <name> [--org <org>]       # server-gated setup in one command: bare repo on the
                                           #   stamp server, clone, optional GitHub mirror (added
                                           #   as the `github` remote), then bootstrap. --yes skips
                                           #   only bootstrap's merge prompt; with no TTY and no
                                           #   --yes it stops before any remote work.
                                           #   See `stamp provision --help`.
stamp review --diff <revspec>              # run all configured reviewers in parallel
stamp review --diff <revspec> --only <name> # run a single reviewer
stamp status --diff <revspec>              # gate check; exit 0 if open, 1 if closed
stamp merge <branch> --into <target>       # operator confirmation → merge → required_checks → sign
                                           #   prompts y/N (with base/head SHAs) before any ref moves.
                                           #   bypass: --yes flag, STAMP_REQUIRE_HUMAN_MERGE=0,
                                           #   or branches.<name>.require_human_merge: false in config.
                                           #   audit H1.
stamp push <target>                        # plain git push; hook stderr forwarded
stamp push <target> --resync-mirror        # also ask the server to re-feed branch tips through
                                           #   the post-receive hook, so a repaired GitHub mirror
                                           #   catches up without waiting for the next real push
                                           #   (owner/admin only)
stamp verify <sha>                         # verify a merge commit's attestation locally
```

**PR-check mode (alternative to `stamp merge` for GitHub PR workflows):**

```
stamp attest [<branch>] --into <target> [--push <remote>]
                                           # validate the gate, sign an attestation envelope,
                                           #   write to refs/stamp/attestations/<patch-id>;
                                           #   with --push, also git push --atomic branch +
                                           #   attestation ref to <remote> in one transaction
stamp verify-pr <head> --base <ref> --into <branch>
                                           # consumer side; used by the verify-attestation action
                                           # action and runnable locally for debugging
```

**User & invite management (server-gated mode only):**

```
stamp invites mint <name> --role <admin|member>     # mint a single-use invite token
stamp invites accept <share-url>                    # redeem an invite token
stamp users list                                    # enumerate enrolled users
stamp users promote <name> --to <admin|owner>       # owner-only
stamp users demote <name> --to <admin|member>       # owner-only
stamp users remove <name>                           # owner / admin-removes-member
stamp users set-name <name> --to <new-name>         # claim a human name (default is user-<hex>)
stamp users prune --idle-for <Nd>                   # remove idle users (never owners/self)
stamp users grant <name> --repo <org>/<repo|*>      # owner/admin: scope a member to repos
stamp users revoke <name> --repo <org>/<repo|*>     # owner/admin: remove a repo grant
stamp users grants <name>                           # list a user's repo grants
stamp trust grant <name>                            # stage a per-repo signing-trust PR
```

> **Identity privacy (AGT-422).** `stamp users list` is readable by every
> enrolled user, so short_names are visible to the whole team. To avoid
> exposing the PII conventionally found in SSH key comments
> (`firstname.lastname@laptop`), seeded and invited keys default to a
> **content-addressed** `user-<8-hex>` short_name and the key comment is
> **stripped** before the pubkey is stored. A human-readable name is set
> only with `stamp invites accept --short-name` or `stamp users set-name`.
> A name freed by a removal or rename is reserved: members can't claim it,
> owners and admins can assign it. `last_seen_at` is recorded on every
> authenticated command so `stamp users prune --idle-for <Nd>` can retire
> stale accounts; members see only their own.

**Peer review (needs `STAMP_PEER_REVIEWS_ENABLED=1` on the server):**

```sh
stamp pr open <branch>                 # push, gh pr create, broadcast to listeners
stamp pr listen --org <org>            # review peers' PRs (repo must consent; see "Data flow / privacy")
stamp pr ping [pr-url]                 # ask seat-holders to re-review after new commits
stamp peer test --event <fixture>      # dry-run triage against a saved event
stamp peer log [--raw] [--limit <n>]   # read ~/.stamp/peer-watch.log
stamp peer drafts list|show <id>|delete [<id>] [--all --older-than 30d --yes]
```

**Browsing history:**

```
stamp log                                  # first-parent commit list w/ attestation summary
stamp log <sha>                            # drill-down: decoded attestation + review prose
stamp log --branch <name>                  # filter by branch
stamp log --reviews                        # raw DB-row view of every review invocation
stamp ui                                   # interactive TUI: list → detail → review prose
```

**Managing reviewers (persona development):**

```
stamp reviewers list                              # configured reviewers + prompt file status
stamp reviewers add <name> [--no-edit]            # scaffold + register; --no-edit skips $EDITOR
stamp reviewers edit <name>                       # open existing reviewer's prompt
stamp reviewers test <name> --diff <revspec>      # invoke reviewer w/o recording to DB
stamp reviewers show <name> [--limit <n>]         # verdict history + stats for calibration
stamp reviewers remove <name> [--delete-file]     # de-register; optional rm of .md
stamp reviewers fetch <name> --from <source@ref>  # install + pin from canonical source (prefer a commit SHA as ref)
                                                   #   add --expect-prompt-sha <hex> (or --expect-tools-sha / --expect-mcp-sha)
                                                   #   to anchor first-fetch trust against an out-of-band published manifest
stamp reviewers verify [<name>]                   # check prompt/tool/mcp against lock; exit 3 on drift
```

**Reviewer backend & model selection** (per-user, `~/.stamp/config.yml`; full detail under [Configuration](#configuration)):

```
stamp config reviewers show                       # what WILL run per reviewer: backend, model, endpoint, credential source
stamp config reviewers set <name> <model-id>      # pin a reviewer's model (anthropic, or openai-compatible:<id>)
stamp config reviewers clear <name> | --all       # drop one pin, or the whole file
stamp config reviewers set-endpoint <url>         # pin the openai-compatible endpoint (localhost, OpenAI, DeepSeek)
stamp config reviewers clear-endpoint             # remove it (both spellings)
stamp config reviewers set-tools <on|off>         # opt the openai-compatible backend into the `tools` field
stamp config reviewers clear-tools                # remove the opt-in (both spellings)
stamp review --diff <revspec> --backend <kind> --model <id> --endpoint <url>
                                                  # one-run override; flag > env > config > default; never persisted
```

**Key management:**

```
stamp keys generate                        # create ~/.stamp/keys/ed25519{,.pub}
stamp keys list                            # local + trusted keys in this repo
stamp keys export                          # print your public key
stamp keys trust <pub-file>                # deposit a key into .stamp/trusted-keys/
```

**Trust-anchor administration (2.x, server-gated mode):**

```
stamp admin list-keys                                # show manifest entries (name, fingerprint, capabilities)
stamp admin add-key <pubkey.pub> --name <n> --capabilities admin,operator
                                                     # add a key to .stamp/trusted-keys/manifest.yml +
                                                     #   copy the pubkey into .stamp/trusted-keys/.
                                                     #   refuses non-public-key PEMs.
stamp admin revoke <sha256:fingerprint>              # remove entry from manifest.yml
stamp admin sign --pending [<sha>]                   # list/collect admin counter-sigs for
                                                     #   in-flight .stamp/** commits. Sigs land in
                                                     #   refs/notes/stamp-trust-anchor-sigs, folded
                                                     #   into the v4 envelope at merge time
```

`revoke` and `add-key` mutate `.stamp/trusted-keys/manifest.yml`, so the
resulting commits trip the `path_rules` gate and need admin counter-sigs
collected via `stamp admin sign --pending <sha>` before they can land.
Revocation is **lenient**: past attestations remain valid (they reference
the manifest snapshot as it was at attestation time); only future merges
are blocked.

**Server config & repo management (server-gated mode):**

```
stamp server config <host:port>            # write ~/.stamp/server.yml (--user, --repo-root-prefix)
stamp server config --show | --unset       # print or remove it
stamp server pubkey [--repo <owner>/<repo>] # mirror-push deploy key (per-repo with --repo)
stamp server-repos list [--trash]          # live repos, or soft-deleted ones
stamp server-repos delete <name>           # soft delete to trash; --purge hard-deletes,
                                           #   --also-github <owner/repo> deletes the mirror
stamp server-repos restore <name>          # bring back from trash (--from <entry>, --as <name>)
stamp server-repos purge --older-than <Nd> # empty trash older than N days
```

**Signed reviewer manifests (persona sources):**

```
stamp manifest sign <manifest.json>        # write <manifest.json>.sig with your stamp key
stamp manifest verify <manifest.json>      # check it (--sig <path>, --key <pem>)
```

**Maintenance:**

```
stamp prune --older-than <duration>        # drop old review rows + failed-parse spools (--dry-run)
stamp update                               # upgrade stamp to the latest npm release
```

## Configuration

`.stamp/config.yml`:

```yaml
branches:
  main:
    required: [security, standards, product]   # reviewers that must approve
    required_checks:                           # mechanical checks run pre-merge
      - name: build
        run: npm run build
      - name: typecheck
        run: npx tsc --noEmit
  develop:
    required: [security]

reviewers:
  security:  { prompt: .stamp/reviewers/security.md }
  standards: { prompt: .stamp/reviewers/standards.md }
  product:   { prompt: .stamp/reviewers/product.md }
```

Reviewer names are arbitrary — pick whatever matches your team's review
dimensions. The prompt file is the reviewer's full system prompt; the only
contract is that it must end with a `VERDICT:` line. See
[`docs/personas.md`](./docs/personas.md) for how to write good reviewer prompts.

`required_checks` run on the **post-merge tree** before the commit is signed.
Any non-zero exit blocks the merge and rolls it back. Results are attested
into the commit's signed payload; the server hook verifies that attestation
matches the committed config.

> **Security note.** `required_checks[].run` values execute as shell commands
> on the merger's machine via `spawnSync(cmd, { shell: true })`. Anyone who
> can land a PR that touches `.stamp/config.yml` can introduce arbitrary
> code that will run on the next person to call `stamp merge`. The 1.x
> mitigation is the reviewer gate itself: `.stamp/config.yml` changes go
> through the same reviewers as any other code change, and your security
> reviewer prompt should treat `required_checks` edits as high-scrutiny.
> Unlike GitHub Actions, these commands are **not** sandboxed. See
> [`DESIGN.md`](./DESIGN.md#security-model) for the full threat model and
> the 2.x server-attested resolution, which moves `.stamp/**` (including
> `required_checks`) under admin-only signing via `path_rules`.

Optional: `.stamp/mirror.yml` enables GitHub mirroring via the post-receive
hook. See [`server/README.md`](./server/README.md).

### Forbidding AI-agent attribution in commit messages (opt-in)

Some teams don't want agent attribution — `Claude-Session:` trailers,
`Co-Authored-By: Claude …`, "Generated with Claude Code" footers,
`claude.ai/code/session_…` links — in their history. Reviewers can't
enforce that reliably (they review the diff, and they're probabilistic),
so stamp ships a deterministic commit-**message** check. It never looks at
diffs. It is **off by default**.

Turn it on with `STAMP_FORBID_AI_ATTRIBUTION=1` (also accepts
`true`/`yes`/`on`). It is enforced in two places:

- **`stamp merge`** (when the merging shell has the env var set, or the
  repo config enables it) refuses before writing any merge commit if a
  commit in `<target>..<branch>` or the merge message matches. The error
  names each offending SHA and line and says how to fix it (reword with
  `git commit --amend` / `git rebase -i`, then re-review and re-merge). The
  target branch is left untouched.
- **The server `pre-receive` hook** (when the server container has the env
  var set) rejects a push whose **newly introduced** commits match —
  commits reachable from the pushed tip but from no ref already on the
  server (`git rev-list <new> --not --all`), merged-in feature commits
  included. History that's already on the server never blocks a push.
  The rejection is printed by `stamp push` / `git push`. See
  [`server/README.md`](./server/README.md#ai-attribution-policy) for
  enabling it on a deployment.

Default patterns (case-insensitive, matched against each line of the
message):

| id | pattern |
| --- | --- |
| `claude-session-trailer` | `^\s*Claude-Session:` |
| `co-authored-by-claude` | `^\s*Co-Authored-By:.*\b(Claude\|anthropic)\b` |
| `generated-with-claude-code` | `Generated with \[?Claude Code` |
| `claude-ai-session-url` | `claude\.ai/code/session_` |

Per-repo override in `.stamp/config.yml` (all keys optional):

```yaml
commit_policy:
  forbid_ai_attribution:
    enabled: true              # true/false wins over the env var either way
    extra_patterns:            # literal strings added to the defaults
      - '^Assisted-By:'        # (leading ^ = start of line)
    disable_patterns:          # default pattern ids to drop
      - claude-ai-session-url
```

`extra_patterns` are **literal**, case-insensitive substrings, not
regexes (a leading `^` anchors to the start of the line). They run in the
server hook against pushed message text, and a user-written regex there
would be a catastrophic-backtracking (ReDoS) risk.

`forbid_ai_attribution: true` / `false` is accepted as shorthand for
`enabled:`. Both enforcement points read this block from the target
branch's **current** config (the working tree at merge time, the pre-push
tip on the server), so a branch can't switch the check off for its own
commits. A malformed block makes `stamp merge` refuse with a config error;
the server hook prints a warning and keeps enforcing whatever parsed.

### 2.x: server-attested config

In 2.x server-gated mode, three additional config surfaces apply:

```yaml
# .stamp/config.yml
repo_id: acme/widget                         # optional; binds server-signed approvals to this repo (see below)

branches:
  main:
    required: [security, standards, product]
    review_server: ssh://git@stamp.example.com:22   # the stamp server that runs and signs reviews

path_rules:                                  # top-level map: glob pattern -> rule
  ".stamp/**":
    require_capability: admin
    minimum_signatures: 2
    bypass_review_cycle: true                # reviewers can't approve their own prompt changes
```

```yaml
# .stamp/trusted-keys/manifest.yml — declares each key's capabilities
keys:
  alice:
    fingerprint: sha256:aaa...
    capabilities: [admin, operator]
  review-server-prod:
    fingerprint: sha256:ddd...
    capabilities: [server]
    role_source: server                      # auto-published by stamp-server; don't hand-edit
```

The manifest's canonical-JSON snapshot hash is bound into every attestation
as `trusted_keys_snapshot_sha256` — that's the load-bearing primitive behind
lenient revocation. Hand-edit by running `stamp admin add-key` /
`stamp admin revoke` (see the [Trust-anchor administration](#trust-anchor-administration-2x-server-gated-mode)
commands above), not by editing the YAML directly.

#### Binding approvals to the repo (`repo_id`)

`repo_id: <org>/<repo>` is the id this repo's prompts live under on the
stamp server. Once it is declared, the server signs the reviewed id into
every approval, and the pre-receive hook, `stamp verify-pr` and
`stamp merge` refuse an approval signed for any other repo (or one with no
`repo_id`). That stops an approval minted under a more lenient repo's
prompts from gating this one. Repos that declare nothing verify as before.

New repos get it by default: `stamp provision`, `stamp bootstrap` and
`stamp init --migrate-to-server-attested` ask the server
(`stamp-server-pubkey --capabilities`, which prints one JSON line) and
write `repo_id` only if it says it signs it. Otherwise they print the line
to add later. A repo that already declares one is left alone
(`repo_id already declared: <id>`).

To add it to an existing repo, declare it only as the last step of the
upgrade order in
[server/README.md, "Upgrading the server to this release"](./server/README.md#upgrading-the-server-to-this-release).
Renaming a repo: see
[docs/troubleshooting.md](./docs/troubleshooting.md#renaming-a-repo-that-declares-repo_id).

### Per-user reviewer-model selection

`~/.stamp/config.yml` lets each operator pick which model — and which
backend, Anthropic or an OpenAI-compatible endpoint (see below) — each
reviewer runs on. Defaults are written by `stamp init` (and lazily on
first `stamp review` after upgrade) — Sonnet 5.5 on the Anthropic backend
across the three starter personas, run with extended thinking off (see
[Extended thinking](#extended-thinking) below):

```yaml
reviewers:
  security: claude-sonnet-5-5
  standards: claude-sonnet-5-5
  product: claude-sonnet-5-5
```

Defaults are written only when the file does not exist yet. A file written
by an earlier stamp (which defaulted to `claude-sonnet-4-6`) keeps its pins;
move it with `stamp config reviewers set <name> claude-sonnet-5-5`.

Tune with the CLI rather than hand-editing:

```
stamp config reviewers show
stamp config reviewers set security claude-opus-4-7
stamp config reviewers clear security        # remove one entry
stamp config reviewers clear --all           # delete the whole file
stamp config reviewers set-endpoint <url>    # pin the openai-compatible endpoint (see below)
stamp config reviewers clear-endpoint        # remove it (both spellings)
stamp config reviewers set-tools <on|off>    # opt into the OpenAI `tools` field
stamp config reviewers clear-tools           # remove the opt-in (both spellings)
```

Or override any of it for a single run, without writing to this file:

```
stamp review --diff main..feature --backend openai-compatible --model gpt-5 --endpoint https://api.openai.com/v1
```

`--backend` / `--model` / `--endpoint` resolve narrowest-wins — flag beats
`STAMP_REVIEWER_BACKEND` / `STAMP_OPENAI_COMPATIBLE_*`, which beats this file,
which beats the shipped defaults — through the exact same resolver, so it's
not a second way reviewers get selected. `--endpoint` is rejected at parse
time when combined with `--backend anthropic` (the Agent SDK has no
configurable endpoint), and it moves the off-host disclosure below exactly
like an env-var-selected endpoint would.

Reviewers without a pinned model fall back to the agent SDK's default. The
file is per-user (not committed) and intentionally NOT included in the
reviewer attestation hash chain — cost/speed is operator infrastructure,
not committed review policy. Different operators on the same repo can
pick different models without merge-conflicting over preference.

Note: when two operators run reviews on the same diff with different
models pinned, each operator records their own verdict in their own
state.db (same as today's reviewer-prompt model). Stamp does not assume
verdicts are model-portable.

#### Extended thinking

Anthropic reviewers run with extended thinking **off** (since 3.6.0). Claude 5
models think adaptively when a request doesn't say otherwise, which made
reviews slow and could spend the whole output budget before the verdict. A
reviewer reads a diff and returns a verdict, so stamp sends each model's
thinking-off value instead:

| Model | What stamp sends |
|---|---|
| `claude-sonnet-5-5` | `thinking: {type: between_tools}`: no thinking before the answer, only between tool calls. (`disabled` is rejected by this model.) |
| `claude-sonnet-5`, `claude-opus-5`, `claude-haiku-5-5`, any `claude-*-4-*` or `claude-3*` | `thinking: {type: disabled}` |
| `claude-opus-5-5`, `claude-fable-*` | nothing. These models are adaptive-only and reject both values. |
| anything else | nothing. The model keeps its default. |

This applies to every Anthropic reviewer call: trusted-mode reviews (Agent
SDK), `--headless`, server-side reviews, and the `stamp pr listen` built-in
reviewer. On the Agent SDK path stamp carries the value to the API through
the Claude Code CLI's `CLAUDE_CODE_EXTRA_BODY` env var, because the SDK's own
`thinking` option cannot express `between_tools`. If you already set
`CLAUDE_CODE_EXTRA_BODY` yourself, stamp keeps it and adds `thinking` only
when your object has no `thinking` key.

To turn thinking back on (the model's own default):

```sh
STAMP_REVIEWER_THINKING=1 stamp review --diff main..feature   # every reviewer, this run
```

```yaml
# ~/.stamp/config.yml: one reviewer, persistently
reviewer_thinking:
  security: true
```

`STAMP_REVIEWER_THINKING=0` forces thinking off even where
`reviewer_thinking:` turns it on. On a stamp server, set
`STAMP_REVIEWER_THINKING` in the server's environment. Like the model choice,
thinking is per-user infrastructure and is not part of the attestation hash
chain.

#### OpenAI-compatible reviewer backend (local, OpenAI, or DeepSeek)

A reviewer can run against any server that speaks the OpenAI
`/chat/completions` API instead of the Anthropic Agent SDK — a model on your
own machine (LM Studio, `mlx_lm.server`, llama.cpp's `llama-server`, vLLM), or
a hosted provider such as **OpenAI** or **DeepSeek**. One adapter covers all
of them; they differ only in base URL and API key.

Pin the reviewer's model with the `openai-compatible:` scheme:

```yaml
reviewers:
  security: openai-compatible:lmstudio-community/Qwen3-Coder-30B-A3B-Instruct-MLX-4bit
  standards: claude-sonnet-5-5                                  # Anthropic
openai_compatible_endpoint: http://localhost:8080/v1   # mlx_lm.server; LM Studio uses :1234
```

Pointed at a model on this box, nothing is metered and nothing leaves the
host. Pointed at OpenAI or DeepSeek, the diff goes to that provider (and the
data-flow disclosure in `stamp review` says so).

The id after `openai-compatible:` is whatever the server reports at
`GET <endpoint>/models` — or the provider's model id (`gpt-5`,
`deepseek-chat`).

`stamp config reviewers set security openai-compatible:<model-id>` works
through the same CLI; the endpoint is hand-edited (it's machine-specific).
Mix and match — some reviewers openai-compatible, some Anthropic — per
reviewer.

##### API credentials (per provider)

A hosted provider needs a key. Credentials are resolved **from the endpoint**,
never from one shared "the API key" — so pointing a reviewer at DeepSeek can
never send an OpenAI key, and an endpoint stamp doesn't recognise never
receives a vendor key at all.

The endpoint's host determines a **provider id**: `api.openai.com` → `openai`,
`api.deepseek.com` → `deepseek`, any loopback address → `local`, anything else
→ the hostname itself. Resolution then goes, highest precedence first:

1. `STAMP_<PROVIDER>_API_KEY` — e.g. `STAMP_OPENAI_API_KEY`,
   `STAMP_DEEPSEEK_API_KEY`, `STAMP_MY_LLM_CORP_TEST_API_KEY`.
2. the vendor's conventional variable — `OPENAI_API_KEY` / `DEEPSEEK_API_KEY`,
   consulted **only** when the endpoint is that vendor's own host.
3. `provider_keys:` in `~/.stamp/config.yml`.

```sh
STAMP_OPENAI_API_KEY=sk-… \
  STAMP_REVIEWER_BACKEND=openai-compatible \
  STAMP_OPENAI_COMPATIBLE_MODEL=gpt-5 \
  STAMP_OPENAI_COMPATIBLE_ENDPOINT=https://api.openai.com/v1 \
  stamp review --diff main..feature
```

```yaml
# ~/.stamp/config.yml — persistent form (0600, under a 0700 ~/.stamp)
provider_keys:
  openai: sk-…
  deepseek: sk-…
```

Prefer the env-var form where you have one: it keeps the secret out of a file.
A key is **never** written to `.git/stamp/state.db`, printed by
`stamp config reviewers show` or `stamp log`, echoed in a config validation
error, or included in a spooled failure trace — and if a provider echoes the
bearer token back in an error body, the adapter redacts it before the message
is surfaced.

**A localhost endpoint needs no credential at all** — a placeholder token is
sent, exactly as before. Only providers stamp knows are authenticated
(currently OpenAI and DeepSeek) treat a missing key as a hard failure; every
other endpoint keeps the pre-existing behaviour.

**When it's misconfigured**, you get the endpoint, the provider, and the fix
rather than a raw fetch error:

```
error: no API credential for the openai-compatible reviewer endpoint
  https://api.openai.com/v1 — it resolves to provider "openai" (OpenAI), which
  rejects unauthenticated requests. Supply a key with STAMP_OPENAI_API_KEY=<key>
  (or OPENAI_API_KEY) in the environment, or add a `provider_keys:` entry for
  "openai" to ~/.stamp/config.yml … Nothing is sent until a credential is available.

error: openai-compatible endpoint https://api.deepseek.com/v1 returned HTTP 401
  (unauthorized) — the credential from STAMP_DEEPSEEK_API_KEY was rejected.
  Provider "deepseek": check that the key in STAMP_DEEPSEEK_API_KEY is valid …
```

**Per-run override.** Set `STAMP_REVIEWER_BACKEND=anthropic` to force every
reviewer onto the Anthropic agent-SDK path for a single run, ignoring any
`openai-compatible:` config — for someone who normally runs local but wants to
review on Claude this time:

```
STAMP_REVIEWER_BACKEND=anthropic stamp review --diff main..feature
```

It uses your logged-in Claude session (no `ANTHROPIC_API_KEY` needed) and
accepts the post-June-15 metering. An `openai-compatible:` reviewer's model id
isn't valid for Anthropic, so it falls back to the SDK default model;
reviewers pinned to a real Anthropic model keep it.

The symmetric `STAMP_REVIEWER_BACKEND=openai-compatible` forces every reviewer
onto the one-shot backend for a single run, without editing
`~/.stamp/config.yml`:

```
STAMP_REVIEWER_BACKEND=openai-compatible \
  STAMP_OPENAI_COMPATIBLE_MODEL=qwen3-coder-30b \
  STAMP_OPENAI_COMPATIBLE_ENDPOINT=http://localhost:8000/v1 \
  stamp review --diff main..feature
```

The model comes from `STAMP_OPENAI_COMPATIBLE_MODEL` (falling back to the
reviewer's configured scheme value), and the endpoint from
`STAMP_OPENAI_COMPATIBLE_ENDPOINT` (falling back to
`openai_compatible_endpoint`, then the adapter default). If no model can be
resolved, it falls back to the Anthropic default rather than calling the
endpoint with an empty model. Because it's per-run env — not a config write —
it's safe to use from automation that runs concurrently (e.g. open-team
dispatch), where mutating the shared `~/.stamp/config.yml` would race.

##### Legacy `local` names (still supported, indefinitely)

This backend was called `local` before it could reach a hosted provider. Every
old name still works and resolves identically — nothing needs migrating:

| Legacy (still works) | Canonical |
|---|---|
| `reviewers: { security: local:<model> }` | `openai-compatible:<model>` |
| `local_endpoint:` | `openai_compatible_endpoint:` |
| `local_tools:` | `openai_compatible_tools:` |
| `STAMP_REVIEWER_BACKEND=local` | `STAMP_REVIEWER_BACKEND=openai-compatible` |
| `STAMP_LOCAL_MODEL` | `STAMP_OPENAI_COMPATIBLE_MODEL` |
| `STAMP_LOCAL_ENDPOINT` | `STAMP_OPENAI_COMPATIBLE_ENDPOINT` |
| `STAMP_LOCAL_TOOLS` | `STAMP_OPENAI_COMPATIBLE_TOOLS` |

If both spellings are set, the canonical one wins. Config files are
round-tripped under whichever key you wrote, so `stamp config reviewers set`
never rewrites your file into the new spelling behind your back.

Stored review rows keep the literal backend kind `local` (they are never
rewritten); `stamp log --reviews` displays it as `openai-compatible`.

**Which backend actually ran?** Every verdict records the backend kind, model
id, and endpoint that produced it, so you never have to reconstruct it from
config files:

```
stamp config reviewers show     # what WILL run, per reviewer, incl. endpoint + credential source
stamp log --reviews             # what DID run, on a `backend:` line per row
stamp log <merge-sha>           # the same, read out of the signed attestation
```

Because the endpoint is recorded, an OpenAI review and a DeepSeek review are
distinguishable in the record:

```
backend:   openai-compatible / gpt-5 @ https://api.openai.com/v1
backend:   openai-compatible / deepseek-chat @ https://api.deepseek.com/v1
backend:   openai-compatible / qwen3-coder-30b @ http://localhost:8000/v1
```

`stamp review` also names the backend per reviewer before it runs them. Rows
recorded by a stamp older than this feature report `backend: unknown` — they
are never back-filled with a guess. Provenance is part of the verdict-cache
key too, so switching backends re-runs the review instead of replaying the
other model's verdict.

**Trust posture is identical to the Anthropic path.** An openai-compatible
reviewer produces a verdict that gates `stamp merge` exactly like the SDK
reviewer; the trust anchor is unchanged — your machine produces the verdict,
the signed merge + the server's pre-receive hook are what get verified.
Moving inference off the SDK doesn't touch that boundary. (And because a run
against a model on this host sends nothing off-box, it skips the Anthropic
data-flow consent gate — useful for regulated / air-gapped repos. A run
against OpenAI or DeepSeek does *not* skip it: the diff leaves the host, and
stamp says so.)

**Setup.** Any OpenAI-compatible server works. Two common ones:

- **`mlx_lm.server`** (Apple Silicon): `mlx_lm.server --model <hf-repo-id> --port 8080` → endpoint `http://localhost:8080/v1`.
- **LM Studio**: load the model → **Developer** → **Start Server** → endpoint `http://localhost:1234/v1`.

Then `curl <endpoint>/models` for the exact model id, put it after
`openai-compatible:`, and set `openai_compatible_endpoint` to match. For a
hosted provider use `https://api.openai.com/v1` or `https://api.deepseek.com/v1`
and the provider's own model id.

**Supported envelope.** A model on your own box is the right tool for the **small/iterative
inner loop** — a delta review between rounds, a focused one-file change, or any diff
you want to stay fully on-host without consuming a metered Anthropic review. Large or
cross-cutting diffs (many files, large context) are better served by the Anthropic
backend (`STAMP_REVIEWER_BACKEND=anthropic`) where a hosted model runs without
unified-memory pressure. The concrete size threshold and latency numbers depend on your
hardware and model choice; measure on your machine and set `STAMP_LOCAL_REVIEW_MAX_BYTES`
in your env to automate the routing (the `5·0` review-backend selection in the pipeline
skill respects it). Numbers are TBD pending a full benchmark on 32GB Apple Silicon.

**Tool-calling (opt-in).** By default, the local reviewer suppresses the OpenAI `tools`
field and relies on the one-shot core's last-line `VERDICT:` fallback — reliable across
every backend, including `mlx_lm.server` which crashes server-side when `tools` are
present. If your local server correctly implements OpenAI function-calling (verify with
a test request first), you can opt into the structured `submit_verdict` path:

```sh
# Per-run opt-in (highest precedence):
STAMP_OPENAI_COMPATIBLE_TOOLS=1 stamp review --diff main..feature

# Or persist it in ~/.stamp/config.yml:
openai_compatible_tools: true
```

With tools enabled the reviewer receives the `submit_verdict` schema and the structured
verdict path is preferred; the `VERDICT:` line parser stays as a fallback.

**Known limitations — this path is deliberately second-class.** State them
plainly, because a verdict from it gates `stamp merge` exactly like an
Agent-SDK one:

- **Single-shot.** One model turn per reviewer. No agentic loop, no retries,
  no MCP.
- **No repo reads.** The reviewer sees the diff, not the surrounding tree. It
  cannot open a file, grep, or follow a symbol.
- **Tools off by default.** The OpenAI `tools` field is suppressed unless you
  opt in (see above), because `mlx_lm.server` crashes server-side when it is
  present. The verdict then comes through the one-shot core's last-line
  `VERDICT:` parser.
- **`enforce_reads_on_dotstamp` is honoured by inlining, not by reading.** A
  reviewer with that flag set (the `security` default) cannot open the changed
  trust-anchor files itself, so stamp appends the full head content of every
  changed `.stamp/*` file into the diff it sends (`collectDotstampContext`).
  The model still inspects the change; it just never performs a tool read.
- **No prior-review ratchet prose.** Anthropic-path-only for now — this path
  still gets the narrowed delta diff across rounds.

### Reviewer execution budgets

Each reviewer subprocess runs under bounds that can be set in three
places, narrowest-wins: per-reviewer fields in `.stamp/config.yml`
(committed policy, hashed into the attestation), operator env vars on
the calling shell (per-shell, not committed), or the built-in default.

| Knob | Env var (default) | `.stamp/config.yml` field | What it caps |
|---|---|---|---|
| Turn cap | `STAMP_REVIEWER_MAX_TURNS` (`8`) | `reviewers.<name>.max_turns` | Model/tool round-trips. Hitting it surfaces as `reviewer "<name>" run failed (subtype=error_max_turns) — turn trace at <path>; raise STAMP_REVIEWER_MAX_TURNS or set reviewers.<name>.max_turns to extend it`. |
| Wall-clock | `STAMP_REVIEWER_TIMEOUT_MS` (`300000`) | `reviewers.<name>.timeout_ms` | Time per reviewer. Hitting it aborts the SDK call and writes a turn trace. |
| Diff size | `STAMP_REVIEW_DIFF_CAP_BYTES` (`204800`) | — (operator-side only) | Per-reviewer diff size; bypass per-invocation with `--allow-large`. Lives here because diff size is operator-bounded input rather than per-reviewer execution policy. |

The defaults are tight enough that a pathological reviewer gives up in
single-digit minutes rather than racking up Anthropic spend silently.
Reach for the committed `.stamp/config.yml` form when one reviewer
legitimately needs headroom (e.g. a `product` reviewer that does Linear
ticket reconciliation) but raising the global env would over-budget the
others; reach for the env vars for ad-hoc operator overrides.

```yaml
# .stamp/config.yml — example: heavy product reviewer
reviewers:
  security:  { prompt: .stamp/reviewers/security.md }
  standards: { prompt: .stamp/reviewers/standards.md }
  product:
    prompt: .stamp/reviewers/product.md
    max_turns: 20
    timeout_ms: 600000
```

```sh
# Operator-side global override for a one-off ad-hoc run
STAMP_REVIEWER_MAX_TURNS=20 STAMP_REVIEWER_TIMEOUT_MS=600000 \
  stamp review --diff main..HEAD
```

When a reviewer trips the cap, a structured turn trace is written to
`<repoRoot>/.git/stamp/failed-runs/<unix-ms>-<reviewer>.log` (mode
`0600`, parent `0700`, JSON; lists the tool-call sequence and input
hashes that the reviewer made before failure — never raw model prose
or unhashed inputs). Use it to distinguish a looping prompt from a
legitimately under-budgeted reviewer. `stamp prune --older-than <dur>`
walks both `failed-runs/` and `failed-parses/`. See
[`docs/troubleshooting.md`](./docs/troubleshooting.md) for the full
runbook.

## Deployment topologies

Three ways to run stamp-cli in a real setting, trading setup cost for
enforcement strength. This is the *topology* axis (where the remote lives
and what can enforce a gate) — orthogonal to the trust model you pick in
the quick-start above. Choose based on whether your remote can run a
pre-receive hook — GitHub can't, so the choice matters.

**1. Self-hosted remote — full enforcement (recommended).**
A server you control runs `git + sshd` with stamp-cli's pre-receive
hook installed. Every push is rejected at the server if it isn't a
properly signed stamped merge, so author-agents can't bypass the gate
even with working credentials.
Easiest path: deploy `server/Dockerfile` to Railway, Fly, or any
container host — see [`server/README.md`](./server/README.md) for the
Railway walkthrough. Minimalist alternative: any Linux host with `git +
sshd + Node 22.12+` — create a bare repo, drop
`dist/hooks/pre-receive.cjs` into `hooks/pre-receive` (chmod +x), done.
The hook is self-contained.

**2. Self-hosted remote + GitHub mirror — full enforcement + GitHub ecosystem.**
Run the stamp server as source-of-truth; commit `.stamp/mirror.yml` to
mirror verified commits to a GitHub repo via the post-receive hook.
Deploy pipelines (Actions, Vercel, Netlify) integrate with the GitHub
copy. GitHub branch protection restricts pushes on the mirror to the
bot identity, so the only way anything lands on GitHub's `main` is via
a verified push through your stamp server. Humans can still fork/PR on
GitHub, but those PRs can't merge. See
[`server/README.md`](./server/README.md)'s GitHub mirror section.

**3. Local-only — weakest enforcement, lowest setup.**
Skip the server entirely. stamp-cli still produces signed merge commits
locally, and `stamp verify <sha>` validates them anywhere — but anyone
with push access to your remote (e.g. GitHub `main` without branch
protection, or with protection that doesn't require the hook) can
bypass the gate. You get the attestation audit trail without running
infrastructure. Suitable for solo use or small trusted teams.

## For agent authors

stamp-cli is designed for agents as the primary user. What that means in
practice:

- **Output is prose** by default. LLMs read prose natively. A few
  commands emit JSON for scripts (`stamp users list --json`,
  `stamp users grants --json`, `stamp review --plan`).
- **Control flow is exit codes.** Agent loops branch on them.
- **State is files.** `.stamp/config.yml`, `.git/stamp/state.db` (chmoded
  `0600`; parent `.git/stamp/` chmoded `0700`), git commit trailers. Easy
  to inspect, hard to lose. To bound retention on long-lived repos, run
  `stamp prune --older-than 30d` — one invocation cleans both DB rows
  and any failed-parse spool files under `.git/stamp/failed-parses/`.
  Use `--dry-run` first to preview.
- **Operations are idempotent.** `stamp init` is safe to re-run. `stamp
  review` accumulates history; re-invoking doesn't corrupt anything.

The canonical unattended loop:

```sh
# Unattended-loop intent: agent has no TTY, so confirm-on-merge would
# block forever. Declare the bypass once at shell scope.
export STAMP_REQUIRE_HUMAN_MERGE=0

while :; do
  stamp review --diff main..$BRANCH
  if stamp status --diff main..$BRANCH; then
    git checkout main
    stamp merge "$BRANCH" --into main
    stamp push main
    break
  fi
  # author-agent reads review output, patches code, commits, loops
done
```

`stamp merge` defaults to interactive confirmation (audit H1: residual
risk of LLM-verdict-as-merge-authorization). Three opt-out paths:
`--yes` per-invocation, `STAMP_REQUIRE_HUMAN_MERGE=0` per-shell, or
`branches.<name>.require_human_merge: false` in `.stamp/config.yml`
(committed and reviewer-gated like any other config). They skip only the
prompt; the review gate and required checks still apply. `--yes` and the
env var are chosen by whoever runs `stamp merge`, so an agent with a shell
can pass them too, and stamp prints `note: confirmation prompt skipped
(…)` on stderr when it does. The prompt is a checkpoint for merges a
person runs. To keep every merge in a person's hands, don't give the agent
a shell that can run `stamp merge` with your key (see
[threat model](./docs/threat-model.md), attacker 3).

For trust-anchor changes specifically, set
`reviewers.<name>.enforce_reads_on_dotstamp: true` on the reviewer
that verifies them (typically `security`). When that reviewer
approves a diff that touches `.stamp/*`, every modified path must
appear in its `Read` trace; otherwise the verdict is overridden to
`changes_requested` with a diagnostic prose pointing at the missing
files. Defends against a prompt-injected reviewer waving through
its own trust anchors. Audit-H1 defense-in-depth.

Keep the reviewer's persona consistent with the flag: a prompt that
puts `.stamp/` out of scope steers the model away from the very Reads
the flag requires. `stamp reviewers verify` lints for that
contradiction and exits 3 (the lock-drift convention) when it finds
one; `--no-persona-lint` skips the check if the heuristic misfires.
The runtime enforcement is unaffected by the lint either way — stamp
also injects an up-front Read directive that supersedes persona scope
exclusions, so a compliant reviewer can pass in one round.

**Exit-code cheat sheet:**

| Command | 0 | non-zero (check stderr to disambiguate) |
|---|---|---|
| `stamp review` | reviewers ran and recorded | invocation failed (reviewer crash, DB error) — verdict may or may not be approved; always follow with `stamp status` to check the gate |
| `stamp status` | gate open (all required reviewers approved) | gate closed — at least one required reviewer missing or non-approved |
| `stamp merge` | merge signed, on main | stderr says which case: `gate CLOSED:` (need reviews), `confirmation required:` (no TTY + no opt-out — set `STAMP_REQUIRE_HUMAN_MERGE=0` or pass `--yes`), `merge cancelled:` (operator answered 'n' at the prompt), `pre-merge checks failed:` (merge rolled back, need fix), or a git-merge conflict message (working tree needs resolution) |
| `stamp push` | remote accepted | stderr has `remote: stamp-verify: rejecting ...` for hook rejections, or a standard git error for network/auth issues |
| `stamp verify` | attestation valid | stderr names the specific verification step that failed (signature invalid, untrusted signer, SHA mismatch, missing check, etc.) |

Distinct exit codes per failure mode are on the roadmap — for now, agents should regex on the stderr markers above to disambiguate.

**Tuning reviewer prompts.** Use `stamp reviewers test <name> --diff <revspec>`
when iterating on a prompt — it invokes the reviewer against a diff **without
recording to the DB**, so you can tweak the prompt, retest, and not pollute
history. Pattern:

```sh
$EDITOR .stamp/reviewers/my-reviewer.md
stamp reviewers test my-reviewer --diff main..test-violations
# read output, adjust prompt, repeat
```

See [`docs/personas.md`](./docs/personas.md) for reviewer-prompt guidance and
[`docs/troubleshooting.md`](./docs/troubleshooting.md) for common failures
with concrete fixes.

## Data flow / privacy

stamp-cli runs reviewers by sending the diff to Anthropic. Operators
working with sensitive content should know the data-flow contract before
running their first `stamp review`. To disable LLM-using stamp surfaces
entirely on a host (regulated environment, DPA-bound deployment, air-gap),
set `STAMP_NO_LLM=1` — `stamp review`, `stamp reviewers test`, and
`stamp bootstrap` will refuse to start with a clear error, and no diff
content will leave the host. The signing, verification, merge, and log
primitives (`stamp keys`, `stamp merge`, `stamp verify`, `stamp log`,
the pre-receive hook) all continue to work; an operator can capture
manual-review verdicts in `state.db` out-of-band before merge if
required.

**What gets sent to Anthropic on every `stamp review`:**

- The full unified diff between `base_sha` and `head_sha`, including all
  added and removed lines, comments, fixtures, and any strings or
  credentials present in the changeset.
- The reviewer's prompt file (read from the merge-base tree).
- The configured tool allowlist + MCP server names for that reviewer.

**What stays local:**

- Reviewer prose, verdicts, and tool-call traces are persisted to
  `.git/stamp/state.db` (a sqlite file under the repo's git common
  dir; per-machine, not committed, not pushed). The DB is chmoded
  `0600` and its parent directory `0700` on every open so peer users
  on shared/dev machines can't read review prose. Failed parses
  additionally write the raw model output to a per-machine file under
  `.git/stamp/failed-parses/<unix-ms>-<reviewer>.txt` (mode `0600`),
  also never pushed. To bound retention — long-lived repos accumulate
  every review's verbatim model output indefinitely — use
  `stamp prune --older-than <duration>` (e.g. `stamp prune
  --older-than 30d`; one invocation cleans both DB rows and old spool
  files under the same threshold; `--dry-run` previews both passes
  without deleting).
- **Content posture of the `issues` (prose) column.** Reviewer prompts
  instruct the model to quote specific `file:line` snippets, so the
  `reviews.issues` column accumulates verbatim excerpts of the most
  sensitive parts of every diff reviewed on this machine. The `0600`/`0700`
  modes protect against peer users, but `state.db` is **not** excluded from
  backups or `tar`-the-repo workflows and is shared across worktrees (it
  lives in the git common dir). **On a machine reviewing PHI/PCI or other
  regulated content, treat `.git/stamp/state.db` (and the
  `.git/stamp/failed-parses/` spool) as carrying that classification** —
  apply matching backup and retention controls. Four retention knobs:
  `stamp init` prints a weekly `stamp prune` schedule snippet;
  `STAMP_REVIEW_PROSE_TTL_DAYS` makes `stamp prune` null prose older than
  the TTL (keeping the verdict rows); `stamp review --no-prose` records
  verdict + hashes only, never persisting prose for that run; and the
  committed `retention:` block in `.stamp/config.yml` fires an advisory (or
  auto-prune when `retention.auto_prune: true`) after every `stamp review`
  so you don't have to remember to schedule the prune manually. See
  [troubleshooting.md](./docs/troubleshooting.md) for the `retention:` config syntax.
- Your Ed25519 signing key (`~/.stamp/keys/`) never leaves your machine.

**What gets attached to the merge commit and mirrored to GitHub:**

- The signed `Stamp-Payload` trailer carrying approvals, base/head
  SHAs, signer key fingerprint, and a tool-call audit trace (tool
  names + input hashes — not the diff content itself).
- Each approval's reviewer **provenance**: backend kind and model id, and
  the endpoint as `sha256:<16 hex>` of its URL rather than the URL itself,
  so an internal gateway or LAN model host is not published in mirrored
  history (AGT-2249). `STAMP_HASH_PROVENANCE_ENDPOINT=0` records the URL
  verbatim; the local `state.db` row always keeps it.

**Disclosure on run.** Two notices fire on stderr:

- The first `stamp review` in a repo prints a short one-time note
  pointing at this section, recorded under `.git/stamp/llm-notice-shown`
  and not repeated.
- **Every** `stamp review` prints a terse per-invocation marker —
  `note: diff sent off-host for review (N reviewers).` — so the data
  flow is visible even in an agent loop or CI run that misses the
  one-time note. It is mode-neutral: it reads accurately whether the
  diff goes directly to Anthropic or through a `review_server` that
  calls Anthropic on the client's behalf.

Both are suppressed unconditionally with `STAMP_SUPPRESS_LLM_NOTICE=1`
— agent loops, CI workers, environments where the disclosure is already
baked into team docs.

**Sub-processor disclosure & consent (`data_flow`).** Anthropic is a
**sub-processor** for stamp-cli: every review ships the diff to it (or to
a `review_server` that does). An optional top-level `data_flow:` block in
`.stamp/config.yml` lets operators make that explicit and, for regulated
repos, gate review on a committed acknowledgement:

```yaml
data_flow:
  # Echoed to stderr on every `stamp review` (suppressible). Free-form prose.
  disclosure: |
    Reviews send the diff to Anthropic (sub-processor). Do not place
    PHI/PCI in a branch reviewed on an account without a ZDR contract.
  # Opt-in regulated gate. When true, `stamp review` REFUSES to run unless
  # `confirmed: true` is also committed. Omit (or set false) for
  # disclosure-only behaviour — the block echoes but never blocks.
  require_confirmation: true
  # The committed acknowledgement. Reviewed like any other config change,
  # so accepting the sub-processor disclosure leaves an audit record.
  confirmed: true
```

**Which providers may see the diff (`review_endpoints`).** Reviewers can
run on Anthropic or on any OpenAI-compatible host (OpenAI, DeepSeek, a
corporate gateway), and each provider is another sub-processor, possibly in
another jurisdiction. To pin the set, commit the hosts `stamp review` may
send this repo's diffs to:

```yaml
data_flow:
  review_endpoints: [api.anthropic.com]
```

When the list is present, a review whose off-host reviewer would reach any
other host — an unlisted openai-compatible endpoint, an `ANTHROPIC_BASE_URL`
gateway, or Bedrock/Vertex routing that cannot be pinned to a host — is
refused before the diff leaves the machine, naming the reviewer and host
(AGT-2249). Reviewers on this host need no entry. Absent means no
restriction. `review_server` branches are exempt: there the stamp-server
chooses the provider.

**Peer listeners (`stamp pr listen`).** A peer listener reviews *someone
else's* PR, under its own operator's provider account. It runs unattended,
so it fails closed. It skips any event unless the PR's repo lists, at
both the event's `base_sha` and the protected tip, the host the
listener's LLM endpoint resolves to (`api.anthropic.com`, or the host of
`ANTHROPIC_BASE_URL`):

```yaml
data_flow:
  peer_review_endpoints: [api.anthropic.com]
```

Committing this list is the repo's consent, and so every author's, to
peer LLM review at those endpoints. Entries are compared with the
endpoint URL's host including any port, so a gateway on a non-default
port is listed as `host:port`. A listener whose model is on its own host
needs no entry. Bedrock, Vertex and Foundry routing can't be tied to a
host and is always refused. `require_confirmation` without `confirmed`
refuses peer review too.

Each listener also needs, per mapped clone in `~/.stamp/peer-repos.yml`,
`origin/HEAD` set (`git remote set-head origin --auto`) and regular
fetches: the PR's `base_sha` must be on the default branch as the clone
knows it, and a key revoked there stops being reviewed once the clone has
fetched the revocation. On a server with members, a member's listener
needs a grant (`stamp users grant <name> --repo <org>/*`); without one it
gets a 403 and exits 1. Skip reasons and fixes are in
[docs/troubleshooting.md](./docs/troubleshooting.md#stamp-pr-listen-skips-an-event).
`stamp pr open` needs your stamp signing key enrolled on the server
(through `stamp invites accept`).

**Where peer-review data is kept.** `stamp pr open` sends the PR's title,
body, changed paths and URL to the stamp-server, which relays the title,
paths and URL (not the body) to listeners allowed to see that repo. The
server stores the broadcast in its listener database (`listener.db`, next to
`users.db`) only until it is delivered: an
hour after broadcast the title, body and paths are dropped from the row, and
events, patches and cached server-side verdict prose are deleted after 30
days (`STAMP_PEER_EVENT_RETENTION_DAYS`,
`STAMP_SERVER_VERDICT_RETENTION_DAYS`; see `server/README.md`). Each
listener machine keeps `~/.stamp/peer-watch.log` (mode `0600`): one line per
triage with the repo, PR URL, SHAs, author fingerprint and decision, and
only hashes and lengths of the title, body and paths — never the text
(AGT-2249). Drafts saved by `stamp pr listen` are the listener's own review
prose about someone else's PR, kept in `~/.stamp/drafts/` (`0600`) until
`stamp peer drafts delete` removes them (`--all --older-than 30d --yes`
prunes by age).

The block is read from the merge-base tree like every other policy field,
so a feature branch cannot ship its own `confirmed: true` to wave its own
introduction past the gate. It is purely additive — it does **not** enter
the reviewer attestation hash, so existing attestations and `stamp verify`
are unaffected.

**Anthropic's data handling.** Reviewer calls go through the Claude
Agent SDK, which inherits whatever auth + retention posture you have
configured for Claude Code on your machine (Anthropic API key, Zero
Data Retention contract, etc.). **`STAMP_ANTHROPIC_NO_RETAIN=1` is a
documented no-op** in this build: the Agent SDK exposes no honoured
request-level zero-retention control, and Anthropic
[Zero Data Retention](https://docs.anthropic.com/en/docs/about-claude/data-retention)
is an *account-level* contract — it cannot be toggled per request via an
env var or header. Setting the flag prints a warning to that effect rather
than implying a guarantee that isn't there; to actually bound exposure,
arrange a ZDR contract with Anthropic or set `STAMP_NO_LLM=1` to stop
sending diffs off-host. See Anthropic's
[privacy policy](https://www.anthropic.com/privacy) and
[usage policy](https://www.anthropic.com/legal/aup) for the
authoritative terms; configure accordingly before running stamp on
content you're not free to share.

## Security model

**What this protects against.** Author-agents cannot merge unreviewed code,
cannot forge merges (the signing key isn't on disk anywhere they can
exfiltrate without the operator's explicit consent), and cannot bypass the
remote's verification. In 2.x server-gated mode, the operator also cannot
forge a reviewer verdict without compromising stamp-server's signing key
or stealing it from the server — the operator's machine never sees the
prompt the server used, and the server signs the verdict, prompt hash, and
diff hash together.

**What this doesn't protect against:**

- **Server compromise.** If stamp-server's review-signing key is stolen,
  forged verdicts verify cleanly until rotation. Mitigated by standard
  infra hygiene plus lenient revocation: revoking the compromised key
  via `stamp admin revoke` blocks future merges without invalidating past
  ones. Rotate by adding the new key first, collecting admin sigs on the
  manifest change, then revoking the old key in a follow-up commit.
- **Local-only mode (no server).** Produces no attestation by design — `--plan`
  and `--headless` are iteration aids, not trust claims. Anything producible
  without a server can be forged by the operator. See
  [`docs/local-only-mode.md`](./docs/local-only-mode.md).
- **The human holding the operator key in 1.x.** 1.x operator-trust mode
  still relies on convention to bind verdict to model invocation. The 2.x
  upgrade closes this gap structurally; the
  [migration guide](./docs/migration-1.x-to-2.x.md) walks the upgrade per-repo.

For the full threat model, deferred-to-Phase-2 list, and the cryptographic
guarantees behind the v4 envelope, see
[`docs/plans/server-attested-reviews.md`](./docs/plans/server-attested-reviews.md)
and [`DESIGN.md#security-model`](./DESIGN.md#security-model).

## License

stamp-cli itself is MIT-licensed.

**Third-party dependency notice.** stamp-cli invokes reviewers via
[`@anthropic-ai/claude-agent-sdk`](https://www.npmjs.com/package/@anthropic-ai/claude-agent-sdk),
which is distributed under Anthropic's proprietary license ("SEE LICENSE IN
README.md" on the package). Running `stamp review` — or installing stamp-cli
via npm at all — binds you to Anthropic's terms of service for API usage and
their SDK's license. Review those before integrating stamp-cli into
distributed products.

All other runtime dependencies are permissively licensed (MIT, ISC, BSD,
Apache-2.0).

---

Built by [Saltline Digital](https://saltline.digital) — custom software and AI
automation for small businesses.
