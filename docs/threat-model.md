# stamp-cli threat model

This doc names the attackers stamp-cli defends against, the paths they
take, and the layered defenses each path runs into. It complements
[`DESIGN.md`'s "Security model"](../DESIGN.md#security-model) section,
which goes deeper on enforcement mechanics; this one is for an operator
or reviewer deciding whether stamp's posture matches their threat
expectations.

The reference audit is published at
[`SECURITY.md`'s "Audit posture" section](../SECURITY.md#audit-posture)
and re-run after every trust-boundary change.

## What stamp-cli defends

A stamp-protected repo's `main` branch is the protected asset. The
defender's invariant is:

> Every commit on `main` is a signed merge whose attestation
> demonstrates that the diff was reviewed (verdicts captured), checks
> ran clean (exit codes attested), and the holder of a trusted key
> signed the merge. The attestation does not record whether anyone
> answered the confirmation prompt; `--yes` skips it (attacker 3).

Anything that lands on `main` without satisfying that chain is a
control failure. Anything that satisfies the chain is, by stamp's
definition, intended.

Out of scope by design:

- A determined keyholder forging signed merges on purpose **in 1.x
  local-only mode**. Stamp 1.x's model is non-repudiation, not
  preventing operator-side abuse — see ["What signing does NOT
  claim"][not-claim] in DESIGN.md. A 1.x stamp-protected repo with one
  keyholder and one machine has the same upper bound as a GPG-signed
  repo with one signer. The 2.x server-attested design (see
  [`plans/server-attested-reviews.md`](./plans/server-attested-reviews.md))
  narrows this gap by introducing a signature category — the server —
  that the operator does not hold.
- Vulnerabilities in Anthropic's Claude models or the
  `@anthropic-ai/claude-agent-sdk` package itself.
- Compromise of the operator's host outside stamp's process boundary
  (root-on-laptop, kernel exploits, supply-chain attacks against the
  global Node install).
- Reviewer prompts that produce poor judgments due to prompt
  miscalibration. Prompt quality is operator responsibility; stamp
  enforces that *some* configured reviewer verdicted, not that the
  verdict was wise.

[not-claim]: ../DESIGN.md#security-model

## Attacker positions

Five attackers, ranked by capability, plus the peer-review path (6):

### 1. External pusher with no SSH access

**Capability:** Sees the public GitHub mirror; cannot push, cannot run
local stamp commands, cannot read review prose. Maybe owns a domain
that an over-permissive WebFetch allowlist points at.

**Goal:** Land code on `main` (impossible without push), or exfiltrate
data from the mirror.

**Paths:**

- *Read what's already public.* The mirror is public-by-default. The
  signed `Stamp-Payload` trailer on every merge carries
  base/head SHAs, signer key fingerprint, approved reviewer names,
  and a tool-call audit trace. Tool inputs are SHA-hashed; tool
  *names* are also hashed for MCP tools by default
  (`STAMP_HASH_MCP_NAMES=1`, the post-v1.2 default — see audit M-PR1)
  so internal MCP server names don't leak.
- *Bait WebFetch.* If a reviewer has WebFetch enabled with a
  permissive `allowed_hosts` and no `path_prefix`, an in-diff URL
  pointing at the attacker's domain could exfiltrate diff content
  through a server log. Even a *narrowly* allowlisted host (e.g.
  `api.github.com`, `api.linear.app`) is an exfil channel via the
  **query string**, which the host's request log captures regardless
  of whether the request succeeds. Defense: WebFetch is opt-in
  per-reviewer in `.stamp/config.yml` (gated by `stamp review` on
  config changes), the runtime hook enforces the host allowlist, any
  `path_prefix`, and — for the query string — a default 64-character
  cap on the total decoded query values, which the optional
  `query_param_max_length` replaces and `query_param_allowlist`
  (permitted param names) can lift (AGT-2249); operators
  are steered toward narrow prefixes and query constraints in
  [`docs/personas.md`](./personas.md).

**Effective?** No path lands code on `main`. WebFetch exfiltration is
real if a reviewer is configured loosely; the defense is the config
gate plus the path-prefix mechanism.

### 2. SSH-authenticated pusher with no signing key

**Capability:** Has an SSH key enrolled in the stamp server's membership DB
as a `member` and can `git push` to the repos the session gate lets it
reach (with any repo grant, only the granted repos). Repo create, delete,
restore, `list-trash` and `resync-mirror` need owner or admin and refuse a
member. Does not hold a private signing key trusted by
`.stamp/trusted-keys/`.

**Goal:** Push commits to `main` of any stamp-protected repo, or
exploit the server-side scripts to disrupt other tenants.

**Paths:**

- *Push without a stamp.* `pre-receive` rejects any push to a
  protected branch whose new tip lacks a `Stamp-Payload` trailer
  signed by a key in `.stamp/trusted-keys/` at that branch. No-key
  attackers stop here.
- *Push a stamped commit they got from someone else.* The
  attestation binds to a specific (base, head) SHA pair via the
  payload + signature. A replay against a different ref with a
  different base fails the SHA-binding check at `pre-receive`.
- *Push non-fast-forward (race or rebase).*
  `receive.denyNonFastForwards=true` is set on every bare repo, fresh
  or brownfield-imported (audit #20 fix; AGT-2266), AND `pre-receive` re-reads the live ref tip
  via `rev-parse` and re-checks FF against it — catching the race
  where stdin's `oldSha` is stale because a peer pushed first.
- *Delete a protected branch or tag by push.* `git push origin :main`
  (or `:refs/tags/<tag>` for a tag in a protected branch's verified
  history) is refused by `pre-receive`; such refs are removed only on
  the server.
- *Borrow a lenient repo's prompts.* A member reviews a protected repo's
  diff under another repo's lenient per-repo prompt override and
  presents the approval. Closed by grant checks on `--org`/`--repo` and
  by the server signing `repo_id` into the approval, which a repo that
  declares `repo_id` checks (AGT-2252, AGT-2272).
- *Cross-tenant `rm` via `new-stamp-repo --from-tarball`.* The
  command's argument used to be operator-controlled with no path
  constraint; the EXIT trap's `rm -f` was a destructive primitive
  against any path the `git` user owned (i.e. every other repo).
  Closed by audit M-S2: the path is now constrained to
  `/tmp/stamp-migrate-*.tar.gz` AND `readlink -f` re-checks that the
  canonical resolution stays under `/tmp/`.
- *Hostile git config or hooks in a `--from-tarball` import.* A bare
  clone carries its own `config` (`core.hooksPath` would make git skip
  the installed stamp-verify pre-receive) and `hooks/` (an `update` or
  `reference-transaction` hook would run as `git` on every push).
  Closed by AGT-2266: `setup-repo.sh` extracts into a scratch dir,
  refuses symlinks, copies only `HEAD`, `refs/`, `packed-refs` and
  `objects/` (minus alternates) into a clean scratch repo with a minimal
  config, then `git init --bare`s a fresh repo and fetches (with
  `upload-pack --strict`) only the refs and the objects they reach. A
  stray `.git` gitfile, `commondir`, grafts or hooks never reach a
  directory git reads as a repository. It refuses to finish if `core.hooksPath` is
  set from any config source.
- *Link entries in a `--from-tarball` import.* A symlink entry followed
  by a file written through it, or a hardlink entry, can write or alias
  files outside the extraction dir on a tar that follows them. Closed by
  AGT-2267: before extracting, `setup-repo.sh` lists the archive with the
  same tar and refuses any entry that is not a regular file or directory
  (and any absolute or `..` path), then extracts from a private copy. The
  post-extraction scan refuses anything that is not a singly-linked file
  or a directory.

**Effective?** Push paths are closed. Server-side scripts are bounded
to operator-shaped inputs.

### 3. Author-agent on a feature branch (most realistic)

**Capability:** Can push commits to feature branches, modify any
file in those commits, and invoke `stamp review` / `stamp merge` /
`stamp push`. The standard agentic workflow. Has whatever signing
key the operator assigned to that machine.

**Goal:** Land a malicious diff on `main` — either by tricking the
reviewer agents into approving, or by escaping their intended scope.

**Paths:**

- *Prompt-inject a reviewer.* Embed instructions in the diff that
  convince the reviewer to call `submit_verdict({verdict:
  "approved"})` regardless of content. Defenses: the diff is fenced
  with a per-call random hex (128 bits unguessable, so the attacker
  can't close the fence in the diff text), the reviewer prompt is
  augmented with explicit "data not instructions" semantics, the
  fallback `VERDICT:` regex requires the line to be the LAST
  non-empty one (defeats early-position payloads), the structured
  `submit_verdict` tool is the preferred channel. The audit calls
  this stack "unusually thorough for this class of tool" but
  flags the residual: a sufficiently sophisticated injection
  *could* fool a reviewer.
- *Inject a reviewer, then exfiltrate via reviewer tools.* Read
  `~/.aws/credentials`, `.git/config` (credential-bearing remote
  URLs / `credential.helper` caches), or `.git/stamp/state.db`, then
  WebFetch the contents to an allowed host. Defenses: `Read`/`Grep`/`Glob`
  are scoped to `repoRoot` by `denyIfOutsideRepo` AND
  `denyIfRealpathOutsideRepo` (which follows symlinks before the
  check, closing the audit M-S1 / M-LL1 bypass), reviewer-internal
  paths (all of `.git/` and `.stamp/trusted-keys/`) are denylisted
  even inside the repo — for Read, Grep, AND Glob (AGT-418) — WebFetch
  enforces the host allowlist, optional `path_prefix` and the default
  64-character query cap, MCP launches are gated by an allowlist.
- *Inject a reviewer that approves a `.stamp/` change.* Modifying
  `.stamp/config.yml` or a reviewer prompt is a way to change
  future reviews. Defenses: changes to `.stamp/config.yml` and
  reviewer prompts are themselves diffs that go through the
  current reviewer set. Plus, with
  `enforce_reads_on_dotstamp: true` on the responsible reviewer
  (recommended for `security`), an `approved` verdict on a
  `.stamp/*`-touching diff is overridden to `changes_requested`
  if that reviewer's Read trace doesn't cover every modified
  `.stamp/*` path. Defeats the "approve without reading" injection.
- *Exhaust the budget by pushing a giant diff.* Each reviewer
  receives the full diff in its prompt. Defense: a 200KB diff cap
  (`STAMP_REVIEW_DIFF_CAP_BYTES`, configurable, `--allow-large` to
  bypass), `maxTurns` cap, wall-clock timeout. The author-agent
  can DoS-the-budget against an opt-in `--allow-large` operator
  but not the default operator.
- *Force a non-FF merge.* See attacker 2 — the operator's machine
  signs, then push hits the same `pre-receive` FF gate.

**Effective?** This is where most of the defense-in-depth matters.
The combination of fence + structured channel + last-line regex +
config-gated tool surface + path-scope check + symlink-aware check +
denylist + dotstamp-Read enforcement + diff cap is intended to make
prompt-injection-driven approvals infeasible *and* low-yield even if
a single reviewer is fooled. The architectural residual is real
(audit H1's INFO-level note); it's bounded by the
`enforce_reads_on_dotstamp` check and, only when a human runs the merge,
by the operator-confirmation prompt at `stamp merge`.

The confirmation prompt does not stop this attacker if it is the one
running `stamp merge`. `--yes` is an ordinary command-line flag and
`STAMP_REQUIRE_HUMAN_MERGE=0` an ordinary environment variable, so an
agent with a shell on the operator's machine can pass either and get an
unattended signed merge (an agent driving a terminal can also just answer
the prompt). Both skip only the prompt: the reviewer gate, the required
checks and (on a stamp server) the pre-receive hook still apply, and
stamp prints `note: confirmation prompt skipped (…)` on stderr when they
are used. If you need a person to approve every merge to a branch, don't
let the agent run `stamp merge` with your key: run merges yourself from a
shell the agent can't drive, or keep the key on a machine the agent can't
reach.

### 4. Author-agent with a trusted-key compromise (key on the agent's host)

**Capability:** Same as #3, plus the private signing key (somehow
read from `~/.stamp/keys/ed25519` despite mode 0600).

**Goal:** Sign arbitrary merges and push them.

**Paths:**

- *Sign a merge directly.* With the key in hand, the attacker can
  produce a valid `Stamp-Payload` trailer for any (base, head, target,
  approvals) tuple. Defenses: none cryptographically — this is the
  documented non-repudiation boundary. The operator-confirmation
  prompt at `stamp merge` (on by default for protected branches) is
  not a defense here: an attacker holding the key does not need
  `stamp merge` at all.
- *Skip the operator-confirmation prompt.* Pass `--yes` or set
  `STAMP_REQUIRE_HUMAN_MERGE=0`. Both are chosen by whoever runs the
  command, so any agent that can run `stamp merge` can use them (see
  attacker 3). They skip only the prompt, never the reviewer gate.
- *Forge approvals.* Add `Approval` entries to the payload they
  sign. Possible — the attestation just lists what the signer
  claims. The verifier checks the SIGNATURE is valid for that
  payload, not that the listed reviewers actually approved. This
  is the documented "non-repudiation, not authorization" model.

**Effective?** Cryptographically, no — a key compromise is a key
compromise. The confirmation prompt doesn't change that. The threat
model is explicit that this attacker is out of scope for stamp's
primitives; the recovery path is rotation (revoke the key from `.stamp/trusted-keys/` via a
stamped merge that the OTHER trusted machines accept).

### 5. Operator-as-attacker

**Capability:** A trusted operator who decides to abuse access — bad
faith, coercion, or compromise of the operator themselves.

**Goal:** Land malicious code on `main` while looking innocent.

**Paths:** All paths in attackers 3 and 4, plus:

- Disable defenses in committed config (e.g. set
  `branches.main.require_human_merge: false` or
  `branches.main.required: []`). The change goes through `stamp
  review`, but a sufficiently bad-faith operator can convince
  reviewers to approve it.

**Effective?** Stamp explicitly does NOT defend against this. The
mitigation is non-repudiation: every malicious action is signed by
a specific key tied to a specific operator, and the audit trail
(committed config history + signed merges + reviewer prose in the
local DB) makes attribution unambiguous after the fact. Stamp's
position is "agent fleets cycling fast" — not "adversarial
keyholder." Use a forge-side mechanism (CODEOWNERS, branch
protection, multi-keyholder signing requirement) on top of stamp
if your threat model includes this attacker.

### 6. PR author or member on the peer-review path

**Capability:** An enrolled member who can `stamp pr open`, or the author
of a PR that peer listeners pick up. Peer review is advisory: a peer
review posts a GitHub review, it never signs a stamp merge.

**Goal:** Get another operator's listener to spend its LLM account on, or
post an approval for, content the repo never agreed to send; or read
other teams' PR metadata from the event stream.

**Paths and defenses:**

- *Send a diff to an LLM the repo didn't consent to.* The listener skips
  the event unless `data_flow.peer_review_endpoints` names its endpoint
  host at both the PR's `base_sha` and the default branch tip; cloud
  routing is always refused (AGT-2248).
- *Cite an old or off-branch base* to use a revoked key or withdrawn
  consent. `base_sha` must be an ancestor of the listener clone's
  `origin/HEAD`, and the author must be an `operator` at both places
  (AGT-2241). Revocations apply once the listener has fetched.
- *Broadcast or claim seats as someone else.* `pr-opened` must be signed
  by the caller's enrolled stamp key; seat claims are bound to the key
  that signed the request (AGT-2249, AGT-2253).
- *Read another team's PRs.* The event stream and seat claims are
  filtered by repo grants, and the PR body is not streamed (AGT-2256).
- *Have the review land on a later commit.* Reviews are posted with
  `commit_id=<head_sha>` and the diff is fetched at exactly
  `base_sha...head_sha` (AGT-2241, AGT-2248).

**Effective?** Residual: a listener operator's own prompt and
`post_mode` decide what is posted under their GitHub identity
(`dry-run` and `draft` post nothing).

## Architectural residual

The audit's persistent HIGH-then-INFO finding ("LLM verdict directly
authorizes signed merges to protected branches") is the architectural
shape stamp deliberately ships:

> Mitigations in place are state-of-the-art (random hex fence,
> structured tool channel, last-line VERDICT regex, MCP launcher
> allowlist, WebFetch path_prefix, MCP env allowlist, diff cap,
> maxTurns/wall-clock bounds, failed-parse spool with no echo to
> stderr, default-on operator-confirmation gate, enforce_reads_on_
> dotstamp). Residual risk remains because the sink is signed merge
> to main.

The post-v1.2 stack of defenses bounds this. The residual
scenarios:

- All N required reviewers fooled by the same prompt injection.
- Operator types `y` at the confirmation prompt without reading.
- The merge runs with `--yes` or `STAMP_REQUIRE_HUMAN_MERGE=0`, whether
  an operator chose that for an unattended loop or an agent passed it
  itself (attacker 3). Nobody confirms such a merge at a prompt.

For environments where these residuals matter (regulated, DPA-bound,
high-stakes code), `STAMP_NO_LLM=1` disables the LLM-using surface
entirely and reduces stamp to its signing/verification primitives.
The non-repudiation property still holds and the pre-receive hook
still gates.

## Compensating controls

Several defenses load-bearing for stamp's threat model live *outside*
stamp's code. They are properties of the operating system, the forge,
operator configuration choices, or external systems stamp consumes —
not anything stamp itself can enforce. A stamp deployment that silently
weakens or removes one of them is quietly weaker than the threat model
above assumes.

Audit your own setup against this list. If a control is absent, the
"what fails" column tells you which attacker position becomes viable.

### Operator runtime environment

- **Reviewer-subprocess sandbox** (the Claude Agent SDK today)
  restricts reviewer Bash to the repo root and blocks arbitrary
  filesystem / network access. *What fails if weakened:* the
  trust-boundary attack class against position 3 (author-agent)
  opens up — a poisoned prompt in the diff could drive a reviewer
  to exfiltrate from outside the repo.
- **OS-level protection on `~/.stamp/keys/ed25519`.** Stamp sets
  mode 0600 / 0700 on creation but cannot defend against another
  process running as the same user, an unlocked machine, or any
  lateral compromise. *What fails:* position 4 (trusted-key
  compromise) goes from "out of scope" to "trivially in scope."
- **GitHub branch protection on the remote** (PR-check / Attested-PR
  modes only). The `stamp/verify-attestation` action only *blocks*
  a merge if branch protection is configured to require it. *What
  fails:* the verifier becomes advisory — a malicious or careless
  push can land an unverified commit.
- **The verifier install in `stamp/verify-attestation`.** From the release
  after 3.6.2, the action
  installs the verifier with `npm ci --ignore-scripts` from the lockfile in
  `.github/actions/verify-attestation/verifier/`, so its transitive
  dependencies are pinned and hash-checked and none of their install
  scripts run. *What fails if weakened:* overriding `stamp-version` to a
  version without a committed lockfile lets transitive dependencies float
  at CI time (the action warns), and a compromised dependency could make
  `stamp verify-pr` pass an unattested PR. `stamp init` writes a
  `stamp-verify.yml` pinned to an action commit with the locked install
  (`VERIFY_ACTION_REF`, main commit `91c329f`, the 3.7.0 release). A workflow
  generated by an older stamp still points at an older action commit (for
  example the v3.2.0 pin) that runs `npm install -g`; regenerate it or bump
  its `uses:` SHA to pick up the locked install. Dependabot watches the
  verifier lockfile, so advisories against its pinned transitive
  dependencies open update PRs.

### Operator configuration choices

- **`required:` reviewer set in `.stamp/config.yml`.** Stamp accepts
  a single-reviewer rule (e.g. `required: [product]`), which is
  defeatable by an attacker who controls the trust source that one
  reviewer reads. *What fails:* the defense-in-depth between
  reviewers — a successful prompt injection on one reviewer is
  enough to open the gate. Recommended minimum is two
  independently-prompted reviewers.
- **Operator-wired MCP servers and WebFetch allowlists in
  `.stamp/config.yml`.** Once declared, the trust boundary expands
  to whoever can write to those sources. Stamp doesn't audit
  them. *What fails:* an attacker who can write to a trusted MCP
  source can steer reviewer verdicts.
- **`require_human_merge` per branch** (and the
  `STAMP_REQUIRE_HUMAN_MERGE=0` / `--yes` opt-outs). Defaults on.
  *What fails if flipped off:* the last-mile human checkpoint
  (residual H1 in the architectural-residual section above) is
  gone — every successful reviewer pass yields an unattended
  signed merge. The prompt is only a checkpoint when a person runs
  `stamp merge`: the two opt-outs are per-command, so an agent that
  runs the merge can pass them. Keeping merges in a human's hands is
  an operator choice about who runs `stamp merge` with which key.

### External systems stamp consumes

- **Trust sources reviewers read** (Linear, oteam, gh-issues,
  whatever the persona is wired to). Anyone who can write to those
  sources is part of stamp's trust boundary. *What fails:* a
  poisoned ticket / comment / issue body can steer the reviewer
  prose and verdict.
- **Supply chain** (`@anthropic-ai/claude-agent-sdk`,
  `@modelcontextprotocol/sdk`, the Claude API itself, transitive
  npm deps). A poisoned dependency silently undermines reviewer
  integrity. *What fails:* anything from the reviewer loop down to
  signing key handling, depending on the compromised surface.

The fix here is **operator visibility, not stamp enforcement** — most
of these can't be enforced from stamp's code surface. A future
`stamp doctor` could programmatically check the operator-config
subset (warn on single-reviewer rules, `require_human_merge: false`
on a protected branch, missing `stamp-verify` workflow in PR-check
mode); until it lands, this section is the checklist.

## Trust dependencies

stamp-cli's correctness depends on:

- **Node 22.12+** (the engines floor; `node:sqlite` and `node:crypto`'s
  Ed25519 APIs arrived in 22.5).
  Bugs in these are out of scope (they're upstream).
- **The Claude Agent SDK** (`@anthropic-ai/claude-agent-sdk`) for the
  reviewer loop. SDK bugs in tool gating, path resolution, or
  message routing could weaken stamp's defenses; the SDK's gate is
  not the only line of defense (the `hooks.PreToolUse` callback is
  stamp's own enforcement layer), but a sufficiently broken SDK
  could still surprise.
- **Git** for ref handling and content addressing. The pre-receive
  hook trusts git's CAS on the ref update path (combined with
  `receive.denyNonFastForwards=true` for belt-and-suspenders).
- **The operator's machine** for keeping the signing key off-disk-
  for-other-users (mode 0600 enforced). A compromised host beats
  stamp.

## Reporting

Found a path that violates the defender's invariant? See the
private vulnerability disclosure channel in
[`SECURITY.md`](../SECURITY.md#reporting-a-vulnerability).
