# Changelog

All notable changes to `@openthink/stamp` are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/); versions follow [SemVer](https://semver.org/).

---

## Unreleased

---

## 3.7.0 — 2026-12-09

A stamp-server hardening release: members are scoped to repos with
`stamp users grant`, the HTTP listener loses write access to the membership
DB, every SSH session goes through a gate, and removed users stay removed.
`stamp init` pins the verify action with a locked verifier install. Headless
`stamp provision` can finish, and its clone knows about the mirror
([#86](https://github.com/OpenThinkAi/stamp-cli/issues/86)). Server
operators: read the upgrade notes first.

### Upgrade notes

Read these before deploying this release; details are in the entries below.

- **Order:** follow `server/README.md`, "Upgrading the server to this
  release" (the upgrade order and the operator checklist are kept there
  only).
- **Verify action pin:** `stamp init` now pins the hardened
  `verify-attestation` action at the 3.7.0 commit (`91c329f`). Existing
  repos pick it up when their `stamp-verify.yml` is regenerated or its
  `uses:` ref is bumped.
- **Server operators:** after the first boot, re-check `stamp users list`
  (removed users the old seeder re-imported are back and must be removed
  again); `AUTHORIZED_KEYS` no longer enrolls keys (use `stamp invites mint`
  or `stamp-break-glass add`); on servers with members, grant peer
  listeners and members who use per-repo overrides their repos
  (`stamp users grant <name> --repo <org>/*`); optionally
  set `STAMP_PROMPTS_ALLOWED_SIGNERS` (Phase B prompt signatures) and the
  retention variables `STAMP_PEER_EVENT_RETENTION_DAYS` /
  `STAMP_SERVER_VERDICT_RETENTION_DAYS` (default 30 days, `0` keeps).
- **`STAMP_PROMPTS_CACHE_ROOT`** must now be a dot-dir directly under
  `/srv/git` (default `/srv/git/.prompts-cache`); any other value stops the
  boot. Reviewer settings set on the container (`STAMP_REVIEWER_MODEL`,
  `STAMP_REVIEWER_THINKING`, `MAX_DIFF_BYTES`, `REVIEW_TIMEOUT_MS`) start
  taking effect on this deploy.
- **`STAMP_SERVER_DB_PATH`** set to anything but
  `/srv/git/.stamp-state/users.db` now stops the boot (AGT-2238).
- **Peer listeners** skip every event until the repo lands
  `data_flow.peer_review_endpoints`, and need `origin/HEAD` set in each
  mapped clone (`git remote set-head origin --auto`).
- **Members without an enrolled stamp key** can no longer `stamp pr open`;
  they re-enroll through an invite.
- **Reviewer WebFetch** query strings are capped at 64 characters unless the
  entry sets `query_param_max_length` or `query_param_allowlist`.
- **Publishing (maintainers):** create the `npm-publish` GitHub environment
  and set it on the npm Trusted Publisher before the next release (see
  CONTRIBUTING). npm has no `legacy-1` dist-tag; the docs now say so and give
  the manual `npm dist-tag add` step.

### Added

- **`stamp users grant` / `revoke` / `grants`** — owners and admins scope
  members to `<org>/<repo>` pairs (or a whole org with `<org>/*`) on the
  stamp server. See the per-repo override change below.
- **`stamp provision --yes`** — forwarded to the bootstrap step and nothing
  else: it skips the confirmation prompt on the one merge bootstrap performs,
  the same narrow scope as `stamp bootstrap --yes`
  ([#66](https://github.com/OpenThinkAi/stamp-cli/issues/66)).
- **`github` remote for the mirror.** When provision creates a GitHub mirror,
  the new clone gets a `github` remote pointing at it
  (`git@github.com:<org>/<name>.git`), the same remote layout
  `--migrate-existing` leaves.

- **`data_flow.review_endpoints`** (optional): the hosts `stamp review` may
  send this repo's diffs to. When present, a locally run reviewer whose
  provider host is not listed (an openai-compatible OpenAI/DeepSeek endpoint,
  an `ANTHROPIC_BASE_URL` gateway, cloud routing) refuses the review before
  anything leaves the machine.
- **`stamp provision` warns about other write-enabled deploy keys** on the
  mirror, which GitHub's repo-scoped DeployKey bypass would also exempt.
- **`stamp reviewers fetch` warns on trust-on-first-use from a tag or
  branch** with no signed manifest or `--expect-prompt-sha`; docs recommend
  a commit SHA as the ref.

### Changed

- **Per-repo prompt overrides need a repo grant (security).** The `--org` /
  `--repo` a `stamp review` client sends to the server pick the per-repo
  prompt override, and were only shape-checked: any enrolled member could
  review a diff under another repo's (possibly lenient) override and use the
  signed approval elsewhere. The server now binds the pair to the caller.
  Owners and admins are unaffected. Members need a grant
  (`stamp users grant <name> --repo <org>/<repo>` or `<org>/*`) for an
  override to apply; a member with no grants still reviews under the default
  prompts, but a review naming a repo that has an override is refused (exit 3).
  A member with any grant can review only granted repos. **Upgrade note:** if
  you use per-repo overrides, grant your members their repos, or their reviews
  of those repos will be refused.

- **The peer-review event stream is bound to repo grants (security).**
  `GET /peer/events?org=...` (what `stamp pr listen` subscribes to) checked
  enrollment only, so any member could name another team's org and receive
  its PR titles, bodies, changed paths and URLs. The `?org=` list is now
  filtered against the caller's repo grants, and every event is re-checked
  against the subscriber's current grants at `<org>/<repo>` level (a grant for
  one repo no longer exposes its siblings; a revoked grant or removed account
  stops delivery without a reconnect). The PR body is no longer included in
  streamed events; title and paths still are, and listeners already fetch the
  real PR with `gh`. Owners and admins are unaffected. **Upgrade note:**
  unlike reviews, the stream fails closed for members with no grants: their
  `stamp pr listen` now gets a 403 until an admin runs
  `stamp users grant <name> --repo <org>/*` (or a specific repo).
  Single-operator servers, where the listener is an owner or admin, need no
  change. `stamp pr listen` now prints a `warning:` naming any `--org` the
  server dropped for lack of a grant, and exits 1 when a reconnect is refused
  with 401/403 instead of retrying forever.
- **`stamp-review` caps `--org` / `--repo` at 100 characters**, the same shape
  `stamp users grant --repo` accepts. The "not granted" error for a per-repo
  override now names the caller instead of a `<your-short-name>` placeholder,
  and `stamp users grant` / `revoke` / `grants` errors describe the grant rules
  instead of the role-management ones (which mentioned `--to`).

- **A headless provision without `--yes` now stops before any remote work.**
  With no TTY and no opt-out (`--yes` or `STAMP_REQUIRE_HUMAN_MERGE=0`),
  provision exits with a hint to pass `--yes` before it creates the server
  repo, clone, mirror, deploy key or Ruleset. Previously it did all of that
  and then failed at bootstrap's merge. `--dry-run` still works without a TTY,
  and its plan now says how the bootstrap merge will be confirmed.

- **`retention.auto_prune` honours each threshold separately** (AGT-2270).
  It used to prune review rows and spools together under each duration, so
  the shorter of `retention.reviews` / `retention.spools` applied to both.
- **`stamp reviewers add` / `remove` and `stamp bootstrap` keep
  `.stamp/config.yml` comments** (including the commented-out `retention:`
  block `stamp init` writes) and the top-level keys they don't change;
  bootstrap no longer drops keys such as `data_flow`.
- **`stamp peer drafts delete --all --older-than <duration> --yes`** prunes
  drafts by age.
- **The SSH session gate:** an unknown command is refused with a list of
  what the gate serves; a malformed forced command exits 2 (was 1); exit 3
  is documented as "denied, or no such repo". `stamp server-repos` and
  `stamp push --resync-mirror` explain an exit 3 as a role refusal instead
  of a bare "failed (exit 3)".
- **`stamp pr listen`:** the per-event reason for a cloud-routed endpoint is
  shorter (the startup warning carries the fix), as is the data-flow bullet
  in `--help`. The CLI help for `invites accept --short-name` describes the
  new default.
- **`stamp bootstrap` / `stamp provision` / `stamp init
  --migrate-to-server-attested` print `repo_id already declared: <id>`**
  when the config already declares one, instead of printing nothing
  (AGT-2243). The capability probe keeps ssh's normal prompting, like
  every other stamp ssh call (no `BatchMode`); headless, it fails and
  leaves `repo_id` undeclared.
- **README command list** gains the `stamp server`, `stamp server-repos`,
  `stamp manifest` and `stamp prune` commands, checked against `--help`.
- **Docs sweep** (AGT-2243): new troubleshooting entries for peer-listener
  skip reasons, `stamp pr open` without an enrolled stamp key, an undeclared
  `repo_id`, renaming a repo that declares `repo_id`, and a boot halted by
  `refresh-repo-hooks`; a README section on `repo_id`;
  `server/README.md` "Upgrading the server to this release"; the README's
  2.x config example now shows `review_server` and `path_rules` in their real
  shape; the peer-review runbook no longer says `post_mode: dry-run` posts;
  the default 64-character WebFetch query cap in DESIGN and the threat
  model; a peer-review attacker position in the threat model; peer-review
  commands in the README command list; the `legacy-1` dist-tag claim
  corrected (npm has only `latest`; 1.x users install `@openthink/stamp@1`).
  `stamp pr open --help` names the enrolled-stamp-key prerequisite and
  `stamp reviewers fetch --help` recommends a commit SHA as the ref.
- **Server settings that silently did nothing now reach `stamp-review`.**
  sshd strips the container env from SSH sessions, and the entrypoint never
  persisted `STAMP_REVIEWER_MODEL`, `STAMP_REVIEWER_THINKING`,
  `MAX_DIFF_BYTES`, `REVIEW_TIMEOUT_MS` or `STAMP_PROMPTS_CACHE_ROOT` to
  `/etc/stamp/env`, so the verb always used its defaults (`MAX_DIFF_BYTES`
  was also read before the env file was loaded). `STAMP_ENV` and
  `STAMP_PROMPTS_DIR_INSECURE_TEST_ONLY` are persisted too, so a dev/test
  `STAMP_PROMPTS_DIR` no longer makes every review fail as "production". A
  new test fails when the verb reads a variable the entrypoint neither
  writes nor lists as deliberately not passed. `write_env_var` refuses a
  value containing a newline (it would have written a second line).
- **`stamp-review` reads the prompts cache at `STAMP_PROMPTS_CACHE_ROOT`**
  instead of always `/srv/git/.prompts-cache`, the same root the boot-time
  clone and `stamp-workers` write. The entrypoint refuses a root the SSH
  gate could serve or one of the server's own dot-dirs.
- **The boot-time prompts clone uses the default deploy key**
  (`/srv/git/.ssh-client-keys/prompts_repo_key`) when
  `STAMP_PROMPTS_DEPLOY_KEY_PATH` is unset and a key is there, as runtime
  refreshes already did, and the entrypoint re-pins that key `git:git 0600`.
  The docs no longer tell you to set the variable to the default path or to
  leave the cache root alone.
- **`stamp merge` says when nobody confirmed a merge** (AGT-2238). With
  `--yes` or `STAMP_REQUIRE_HUMAN_MERGE=0` it prints `note: confirmation
  prompt skipped (…)` on stderr instead of skipping the prompt silently
  (`stamp bootstrap --yes` and `stamp provision --yes` too). The committed
  `require_human_merge: false` opt-out stays quiet.
- **Docs say what `--yes` does and doesn't do** (AGT-2238). The threat
  model, SECURITY.md and README no longer claim that skipping the merge
  prompt needs host access: `--yes` and `STAMP_REQUIRE_HUMAN_MERGE=0` are
  chosen by whoever runs `stamp merge`, so an agent with a shell can pass
  them. They skip only the prompt, never the review gate. To keep every
  merge in a person's hands, don't let the agent run `stamp merge` with
  your key.
- **The membership DB path is fixed** (AGT-2238). `STAMP_SERVER_DB_PATH`
  reached the listener, `stamp-workers` and the seeder but not the SSH key
  resolver or the verbs, so moving the DB split membership. The entrypoint
  now refuses any value but the default.
- **`stamp-review` warns about a bad `MAX_DIFF_BYTES` or
  `REVIEW_TIMEOUT_MS`** (AGT-2238): one `warning:` line on its stderr when
  the value isn't a positive integer, then the default, where it used to
  fall back silently.
- **Docs tidy** (AGT-2238): the server upgrade order now lives only in
  `server/README.md` ("Upgrading the server to this release"), and the
  README, CHANGELOG and migration guide link to it; `stamp reviewers fetch
  --from` has shorter help; the docs say `stamp-server-pubkey
  --capabilities` prints one JSON line. The unused `PHASE_B_CACHE_ROOT`
  export is gone (use `DEFAULT_PROMPTS_CACHE_ROOT` from
  `src/server/promptsCachePaths.ts`).
- **`stamp review` shows the server's warnings on a successful review**
  (AGT-2278). With a `review_server`, the server's stderr used to be shown
  only when a review failed, so warnings such as an invalid
  `MAX_DIFF_BYTES`, `REVIEW_TIMEOUT_MS` or `STAMP_REVIEWER_MODEL` were never
  seen. Lines starting with `warning:` or `note:` are now printed to stderr
  as `review_server (<reviewer>): ...`, with terminal escape sequences
  removed and at most 20 lines / 4 KB per reviewer (a final line says how
  many more notices were dropped). Other server stderr stays hidden. When a
  review fails, the server's stderr is still shown in full in the error,
  but escape sequences are now removed from it as well. See
  `docs/troubleshooting.md`.

### Fixed

- **Root-run membership DB writers work on hosts with
  `fs.protected_regular = 2`** (server image rebuild required). Railway's
  kernel refuses an `O_CREAT` open of an existing file in a sticky,
  group-writable directory unless the caller owns the file or the
  directory, root included. After AGT-2878 `users.db` is `git:stamp-db` in
  the `root:git 3771` state dir, so `stamp-seed-users` (every boot) and
  `stamp-break-glass` (lockout recovery) got a read-only connection and
  failed with `attempt to write a readonly database`; boot logged
  `WARNING: stamp-seed-users failed` and the peer-table move never dropped
  the old tables. Writable opens of an existing DB now use a `file:` URL
  with `?mode=rw`, which opens without `O_CREAT`. The next boot finishes
  the move. See `server/README.md`, Troubleshooting.

### Security

- **The HTTP listener can no longer write the membership DB** (AGT-2878;
  server image rebuild required). The public `stamp-http` listener used to
  share a writable `users.db` with the `git` user, so a listener compromise
  could write a user row with any role, owner included. Now `users.db` is
  `git:stamp-db 0640` in a `root:git 3771` directory: the listener reads it
  and can create nothing beside it. Its writable state (peer-review patches,
  events, its own rate limits) moves to
  `/srv/git/.stamp-state/listener/listener.db`, which grants no access.
  `/invite/accept` is redeemed by a new broker, `stamp-enroll`. It runs as
  `git` through one no-argument sudoers rule and takes the role from the
  invite row only. A request naming another role (owner included) is
  refused, and the invite stays unused. Invite tokens are now stored as
  SHA-256 hashes. The first boot moves the peer tables and hashes pending
  tokens, idempotently. The invite-accept request and responses are
  unchanged. Peer HTTP requests no longer update `last_seen_at`.
- **`stamp init` now writes a `stamp-verify.yml` that uses the locked
  verifier install** (AGT-2874). `VERIFY_ACTION_REF` moves from the v3.2.0
  action, which ran an unlocked `npm install -g` with install scripts
  enabled, to the 3.7.0 action (main commit `91c329f`), which installs
  with `npm ci --ignore-scripts` from the committed lockfile, including
  the AGT-2880 refresh below. Existing repos pick it up when they
  regenerate `stamp-verify.yml` or bump its `uses:` SHA.
- **The verifier lockfile is refreshed and watched by Dependabot**
  (AGT-2880). Transitive dependencies with published advisories (hono,
  ws, cross-spawn, @hono/node-server) move to patched versions within
  their existing ranges; the verifier itself stays at 1.11.0. A new npm
  Dependabot entry covers `.github/actions/verify-attestation/verifier`.
- **The server image's builder stage installs with `npm ci --ignore-scripts`**
  (AGT-2880), so no dependency lifecycle script runs in the stage that
  builds the hook bundles and root-run helpers.
- **`server/README.md` no longer understates a listener compromise**
  (AGT-2880). Write access to the membership DB lets an attacker pick the
  role on a row it adds, so the role check does not limit it; the README
  now says so and says what to do.
- **Brownfield `--from-tarball` imports no longer keep the tarball's git
  config or hooks.** `setup-repo.sh` used to extract the uploaded bare clone
  in place, so a `core.hooksPath` in its config made git skip the stamp-verify
  pre-receive, and hooks it shipped (`update`, `reference-transaction`, ...)
  ran as the server's git user on every push. The import now builds a fresh
  bare repo and fetches only refs and objects into it, rejects tarballs
  containing symlinks, sets `receive.denyNonFastForwards true` on this path
  too. Brownfield import of a shallow clone now fails with a clear message.
- **`setup-repo.sh` refuses to finish if `core.hooksPath` is set from any
  config source**, on both the fresh and brownfield paths. A server whose git
  user has a global or system `core.hooksPath` used to get repos where git
  never ran the stamp-verify hook; `new-stamp-repo` now fails instead, removes
  the half-built repo, and says how to find and unset the setting.
- **The `stamp/verify-attestation` action locks down the verifier install.**
  It used to run `npm install -g @openthink/stamp@<version>`, which ignores
  stamp's lockfile: every transitive dependency floated to the newest version
  its semver range allowed at CI time, and their install scripts ran in the
  job that verifies the attestation. The default verifier (1.11.0, unchanged,
  so v2 envelopes still verify) now installs with `npm ci --ignore-scripts`
  from a lockfile committed beside the action
  (`.github/actions/verify-attestation/verifier/`), pinning every transitive
  dependency and checking its integrity hash. An overridden `stamp-version`
  also installs with `--ignore-scripts` and warns that its transitive
  dependencies are not locked. The action's PR event fields now reach bash
  via `env:` instead of `${{ }}` interpolation inside `run:`. Repos pick this
  up when the action ref in `stamp-verify.yml` is bumped to a release that
  contains it.
- **Brownfield `--from-tarball` imports refuse link entries before
  extracting anything.** The pre-extraction check used to look only at entry
  names, so a symlink entry followed by a file written through it, or a
  hardlink entry, reached the extracting tar and depended on that tar's own
  protections. `setup-repo.sh` now lists the archive with the tar that will
  extract it and refuses any entry that is not a regular file or directory
  (symlinks, hardlinks, devices, fifos, and busybox-style link names on
  regular entries), as well as absolute and `..` paths, then extracts from a
  private copy of the tarball. The post-extraction scan stays as a second
  layer and now also refuses special files and multiply-linked files.
- **`stamp pr listen` honours the reviewed repo's `data_flow` consent before
  any LLM call.** The listener sent another author's PR title and changed
  paths to a Haiku triage call and the full diff to a review call, under the
  listener operator's provider account, without checking the repo's
  committed `data_flow` block the way `stamp review` does. It now reads
  `.stamp/config.yml` from the mapped clone at the event's `base_sha` and at
  the protected tip (`origin/HEAD`, so an author can't cite a commit from
  before consent was withdrawn). It skips the event, before triage, unless
  in both places a new
  `data_flow.peer_review_endpoints` list names the host its LLM endpoint
  resolves to (`api.anthropic.com` by default, or the host of
  `ANTHROPIC_BASE_URL`). An armed `require_confirmation` without `confirmed`
  also refuses. The listener is unattended, so it fails closed instead of
  prompting. A loopback endpoint needs no entry, and Bedrock/Vertex/Foundry
  routing can't be tied to a host, so it is always refused. Each event that
  passes prints an off-host marker plus the repo's `disclosure`. The diff is
  now fetched at exactly `base_sha...head_sha` through the GitHub compare
  API instead of `gh pr diff`, so the review posted against `head_sha`
  covers that commit even if the author pushes again. A `head_sha` GitHub
  can't resolve refuses the review and releases the seat. The failure line
  now reads `✗ could not fetch diff at base...head (gh): …` (was
  `could not fetch diff (gh)`).
  **Upgrade note:** listeners skip every event until the repo opts in. To
  allow peer LLM review, land
  `data_flow: { peer_review_endpoints: [api.anthropic.com] }` (or your
  gateway's host) in `.stamp/config.yml` through stamp review. Older stamp
  versions ignore the new key.
- **The stamp server's boot-time hook refresh no longer follows symlinks
  in a repo.** Each boot, root re-copied the stamp hooks into every
  `/srv/git/<repo>.git/hooks/` with `cp` + `chown` + `chmod`. Those repos are
  owned by the git user, so a symlink planted at `hooks/pre-receive` (or a
  symlinked `hooks/` directory) made root overwrite the link's target and
  re-own it `root:root 0755`. The refresh now skips a symlinked repo path,
  replaces a symlinked or non-directory `hooks/` with a real directory, and
  renames each hook into place from a root-only staging directory, so a
  planted link is replaced, never written through. It now runs before any
  git-user process starts. The break-glass refresh in `server/README.md` runs
  the same routine instead of the old `cp` loop.
- **The stamp server's HTTP listener no longer runs with the container's
  secrets or as `git`.** `stamp-http-server` (public port 8080) was started
  with `su -p git`, so it inherited the whole container env
  (`GITHUB_BOT_TOKEN`, `ANTHROPIC_API_KEY`, platform variables) and, as `git`,
  could read `/etc/stamp/env`, the deploy keys and every repo. It now runs as
  a new system user `stamp-http` (not in the `git` group, no sudo rule) from
  `env -i` with only the variables its code reads; the one secret it keeps is
  `STAMP_PROMPTS_WEBHOOK_SECRET`. It reaches `users.db` through a new
  `stamp-db` group shared with `git`. The prompts poll, webhook-triggered
  prompts refresh and trash sweep, which need git's files, moved to a new
  git-user `stamp-workers` process with its own allowlist and no socket; the
  listener hands a verified webhook to it through a trigger file. Repos,
  `.trash` and the prompts cache are closed to other users, and `/srv/git`
  can't be listed by them. Runtime prompts refreshes of a keyless (HTTPS or
  `file://`) prompts repo no longer fail on a missing default deploy key.
  See `server/README.md` "What the HTTP listener can reach".

  **Upgrade:** automatic on the first boot of the new image: `.stamp-state`
  becomes `root:stamp-db 3770`, `users.db` and its sidecars group
  `stamp-db`, `/srv/git` mode `1751`, and existing repos, `.trash` and the
  prompts cache lose their "other" bits. Prompts-poll, prompts-trigger and
  trash-sweep log lines now carry the `stamp-workers` prefix. A new env var
  the listener or workers read must be added to
  `server/lib/allowlisted-env.sh`. Tooling that reads repos on the volume as
  a non-`git` user must run as `git` or root.

- **Protected tags can no longer be deleted by push.** A tag pointing into a
  protected branch's verified history (the tags the pre-receive hook admits)
  is now refused on `git push origin :refs/tags/<tag>`, like protected
  branches since AGT-2254. Operators delete such a tag on the server.
- **Boot strips hook-redirecting config from every repo.** Each boot removes
  `core.hooksPath`, `include.path` and `includeIf.*.path` from every
  `/srv/git/*.git/config` and from the git user's global config (as the git
  user) and logs each removal, so a
  value planted by a git foothold can no longer route pushes around the
  stamp pre-receive. A key that cannot be removed fails the boot.
- **`pr-opened` broadcasts are bound to the SSH caller.** The payload's
  author key must be the caller's enrolled stamp signing key; members with
  no enrolled stamp key are refused with a message to re-enroll through an
  invite.
- **Phase B prompts can be signature-verified.** Set
  `STAMP_PROMPTS_ALLOWED_SIGNERS` to an OpenSSH `allowed_signers` file and
  the server accepts a prompts-repo tip only if `git verify-commit` finds a
  signature by a listed key; a refused tip leaves the last verified prompts
  in place (a cache that does not itself verify fails the boot). Boots
  without it warn that the prompts are trusted unverified.
- **Server-side retention for peer events and verdict prose.** An hourly
  sweep in `stamp-workers` drops PR title/body/paths from delivered peer
  events after an hour and deletes peer events/patches and cached
  server-side verdicts (reviewer prose) after 30 days
  (`STAMP_PEER_EVENT_RETENTION_DAYS`, `STAMP_SERVER_VERDICT_RETENTION_DAYS`;
  `0` keeps).
- **Invite accept strips the SSH key comment** (user@host) before storing
  the key, like the `AUTHORIZED_KEYS` seed path. **`stamp users list` shows
  a member only their own `last_seen_at`.**
- **`peer-watch.log` no longer keeps other authors' PR text.** Each triage
  line keeps routing fields and only hashes/lengths of the title, body and
  changed paths; the log is `0600`, and peer drafts are `0600` in a `0700`
  dir.
- **Reviewer endpoints are hashed in attestations.** Provenance in the
  signed (and mirrored) attestation records the endpoint as
  `sha256:<16 hex>` of its URL; `STAMP_HASH_PROVENANCE_ENDPOINT=0` restores
  the URL. The local `state.db` row keeps it.
- **WebFetch query strings are capped by default.** With no
  `query_param_max_length` / `query_param_allowlist` on the entry, the
  decoded query values of a reviewer WebFetch may total at most 64
  characters.
- **verify-attestation validates its outputs.** The composite action
  rejects a `target-branch` that is not a plain branch name (a newline used
  to be able to inject output keys); its `setup-node` pin is now v7.1.0 and
  Dependabot covers it. The npm publish job runs in the `npm-publish`
  environment so the Trusted Publisher can require it (see CONTRIBUTING).

- **AGT-2270 low-severity hardening (stamp server).** `stamp-pr-opened`
  refuses a `patch_id` that is not a 40-hex patch-id, answers a re-broadcast
  of the same patch by its author as a no-op (`already_broadcast: true`)
  and refuses a patch id another member already broadcast with a clean
  error instead of crashing. The peer POST routes refuse a malformed
  `patch_id` (400 `patch_id_invalid`), and `POST /peer/claim-seat` answers
  an unknown patch with 409 `patch_not_found` (was 500), which
  `stamp pr listen` skips without retrying. Listener log lines escape
  control characters, so a request value can no longer forge a log entry.
  `stamp-review` and `stamp-pr-opened` no longer send stack traces or
  server paths to the SSH client: an unexpected error prints its class and
  message, and a missing reviewer prompt prints only its category.
- **Freed short names are reserved.** A name freed by `stamp users remove`,
  `prune-idle` or a rename can't be claimed by a member through
  `set-name` or at invite accept (`short_name_retired`), because
  `stamp trust grant <name>` resolves a name to whatever key holds it.
  Owners and admins can still assign one; the previous holder can take
  their own name back.
- **`stamp invites accept` defaults to a PII-free short name**
  (`user-<8 hex of your SSH key>`, was `<username>-<hostname>`), sends the
  key without its comment, and its confirmation says that server-side
  reviews send diffs to the server's LLM provider.
- **The generated `stamp-verify.yml` pins `actions/checkout` to a commit
  SHA** (v7.0.1) instead of the mutable `@v4` tag. Only newly written
  workflows get it; an existing `stamp-verify.yml` keeps its line until
  edited.
- **`stamp review` warns when an `npx` MCP server has no exact version**
  (`name@x.y.z`); docs recommend pinning or `node_modules/.bin/<name>`.
- **`stamp pr listen` strips terminal escape sequences** from everything it
  prints (server responses and SSE comments, PR titles, gh and LLM output).
- **`stamp pr listen` refuses partial diffs.** A compare diff GitHub
  refuses as too large, output cut at the local buffer, or a diff at the
  compare API's 300-file limit skips the event with a reason instead of
  being reviewed.
- **Server image.** The builder moves to `node:24-alpine3.24` (alpine3.21
  leaves support around 2026-11) and the runtime installs `nodejs~24`, the
  major the bundles are built for. The HTTP listener and `stamp-workers`
  run under a restart loop, and the healthcheck probes the HTTP port as
  well as sshd. The boot-smoke merge check now also runs for changes under
  `scripts/`, `src/hooks/` and `.npmrc`.
- **`delete-stamp-repo --purge` names the GitHub mirror** that still holds
  the purged repo's history. Boot warns about members seeded from
  `AUTHORIZED_KEYS` whose key has since been removed from it (they keep
  access until `stamp users remove`). `server/README.md` gains a data
  inventory (with Anthropic and GitHub as sub-processors), a server-side
  review disclosure, backup retention guidance, and a note to gate
  tag-triggered publish jobs on a protected environment.

- **Repo create, delete, purge and restore need owner or admin.**
  `new-stamp-repo`, `delete-stamp-repo` (soft delete and `--purge`) and
  `restore-stamp-repo` did no role check, so any enrolled key, a `member`
  included, could create repos, take any repo offline, irreversibly purge
  a repo and its trash copies, or restore a trashed repo under another
  name. Each verb now resolves the caller from `SSH_USER_AUTH` against the
  membership DB before touching `/srv/git` and refuses a `member` with
  exit 3. `stamp provision` and `stamp server-repos` keep working for the
  operator keys `AUTHORIZED_KEYS` seeds, which are admins.
- **Every SSH session goes through a gate, so members can no longer read
  trash, the prompts cache or (once scoped) other teams' repos.** git-shell
  served `git-upload-pack` for any path the `git` user could read, so any
  enrolled key, a `member` included, could clone every repo, the
  soft-deleted repos in `/srv/git/.trash` and `/srv/git/.prompts-cache`.
  The `AuthorizedKeysCommand` resolver now prints each key as
  `command="stamp-gate <user-id>",restrict`, and `entrypoint.sh` writes the
  legacy `AuthorizedKeysFile` the same way. The gate resolves the caller
  from `SSH_USER_AUTH`, serves git only for live `/srv/git/<name>.git` repos
  (dot-dirs, nested paths, `~` and `..` are refused for every role), and
  re-quotes the command before handing it to git-shell. A member with no
  repo grants can still use every live repo; a member with any
  `stamp users grant` can use only the repos whose `.stamp/mirror.yml`
  `github.repo` matches a grant. `list-trash` and `resync-mirror` now need
  owner or admin, and `list-stamp-repos` is refused to members with grants.
  **Upgrade notes:** clone and push URLs must name `/srv/git/<name>.git`
  (or `/srv/git/<name>`); interactive `ssh git@<host>` logins and pty
  requests are refused; to clone a trashed repo, restore it first. A key in
  `AUTHORIZED_KEYS` that is not in users.db (seeding failed, or the user was
  removed) is now refused instead of being let in by the legacy file, so
  with an unreadable users.db nobody gets in. Members who ran
  `stamp push --resync-mirror` need an admin to run it.
- **The server pre-receive hook refuses to delete a protected branch.**
  `git push origin :main` used to pass the hook, and since a protected
  branch can't be recreated by push, the repo stayed broken until an
  operator re-seeded it. A branch counts as protected when a rule in its own
  pre-push config or the default branch's config matches it. Unprotected
  branches and tags can still be deleted.
- **The npm publish workflow no longer runs dependency code while it holds
  the OIDC token.** `publish.yml` is split into three jobs. `build`
  (`contents: read`) installs with `npm ci --ignore-scripts`, typechecks,
  builds and packs the tarball. `publish` (`id-token: write` only) downloads
  that tarball and publishes it with `--ignore-scripts --provenance`, with no
  checkout and no install. `tag` (`contents: write`) pushes the release tag
  and runs only git. The build checkout no longer persists the
  `GITHUB_TOKEN` in `.git/config`.
- **Malformed `path_rules` entries fail closed.** A rule with a wrong-typed or
  missing field (e.g. `minimum_signatures: "2"`, `bypass_review_cycle: yes`,
  an empty `require_capability`) used to be dropped with a warning, leaving
  its paths (typically `.stamp/**`) ungated. The rule is now kept and each bad
  field takes a strict default: `require_capability: admin`,
  `minimum_signatures: 1`, `bypass_review_cycle: false`. A rule body that is
  not a map gets all three; a `path_rules:` value that is not a map gates every
  path (`**`). The stderr warning still names the field. Applies to the
  pre-receive hook, `stamp verify-pr`, `stamp attest`, `stamp merge` and
  `stamp admin sign`.
  The defaults stay satisfiable by one admin, so the commit that fixes the
  typo can still land.
- **`stamp provision --migrate-bypass` no longer replaces a mismatched
  `stamp-mirror` deploy key on its own.** That key is a Ruleset bypass actor,
  and the migration used to delete it and register whatever key the stamp
  server reported. A key substituted on the server would then become a bypass
  actor at the next routine reconciliation. A mismatch now stops the run and
  prints the registered and reported fingerprints. To rotate, pass
  `--replace-key --expect-fingerprint SHA256:...` with a fingerprint you
  verified out-of-band. The run proceeds only if the server's key matches it.
  `--expect-fingerprint` alone also pins a first-time registration. See
  docs/github-ruleset-setup.md, "Rotating the `stamp-mirror` key".
- **Maintenance-line publishes no longer take `latest` on npm.** The publish
  workflow now picks the dist-tag from the branch. Only `main` publishes to
  `latest` (or a prerelease label). `release/<N>.x` publishes to `legacy-<N>`
  and refuses versions of another major, and any other ref fails closed.
  Previously a bare `1.x.y` from `release/1.x` was tagged `latest`, which
  would have silently downgraded unpinned installs to the 1.x verifier.
- **`stamp pr listen` binds an event's `base_sha` to the protected branch
  before trusting the manifest at it.** The listener used to authorize a
  PR author against `.stamp/trusted-keys/manifest.yml` at whatever
  `base_sha` the author put in the event, so a revoked key could cite a
  commit from before its removal, or a commit on another branch where it
  had added itself, and still get reviewed. Now `base_sha` must be an
  ancestor of the local clone's `origin/HEAD`, and the author must be an
  `operator` both at `base_sha` and at that tip. Events missing a full
  `base_sha` or `head_sha` are skipped, and `re-review-requested` events
  get the same check (the server now includes the patch's `base_sha` and
  `head_sha` in them; upgrade the server first, or a new listener skips
  re-review events from an old server as missing those fields). Listeners
  need `origin/HEAD` set in each mapped
  clone (`git remote set-head origin --auto`) and should fetch regularly:
  a revocation takes effect once the listener has fetched it.
- **Peer reviews are pinned to the event's `head_sha`.** The listener posts
  through `gh api repos/<owner>/<repo>/pulls/<n>/reviews` with
  `commit_id=<head_sha>` instead of `gh pr review`, which has no commit
  option and attached the review to whatever the PR head was when the post
  landed, including commits pushed after the review started.
- **Server-signed approvals are bound to the repo they were reviewed for**
  (AGT-2272, closing the AGT-2252 residual). The approval did not record
  which `--org`/`--repo` the server reviewed under, and that pair picks the
  per-repo prompt override, so a member granted a lenient repo and a
  protected one (or `<org>/*`) could review a protected-repo diff under the
  lenient repo's override and present the approval on the protected repo.
  The server now signs `repo_id: <org>/<repo>` into every approval. A repo
  opts in by declaring its id as top-level `repo_id: <org>/<repo>` in
  `.stamp/config.yml` (the id its prompts live under on the server; until
  you set it, `stamp review` prints the value it is using today). Once
  declared at the target branch's tip or the merge base, the pre-receive
  hook, `stamp verify-pr` and `stamp merge` refuse any approval signed for
  another id, and any approval with no `repo_id`. No schema bump: v5
  envelopes, existing history and repos that declare no id verify as
  before. Declare it only after the upgrade order in `server/README.md`,
  "Upgrading the server to this release"; declaring it before the server
  is upgraded blocks every merge. A malformed `repo_id` (anything
  but `<org>/<repo>`) is now a config error in the CLI, where an unknown
  key used to be ignored.
- **New repos declare `repo_id` by default when the server signs it**
  (AGT-2276). `stamp provision`, `stamp bootstrap` and
  `stamp init --migrate-to-server-attested` ask the stamp server first
  (`stamp-server-pubkey --capabilities`, which a current server answers
  with `{"approval_repo_id":true}`) and, if it signs `repo_id` into
  approvals, write `repo_id: <org>/<repo>` into `.stamp/config.yml`, in
  place, keeping comments. The id is the pair `stamp review` already sends
  for an undeclared repo (the last two segments of the `origin` URL), so
  prompt selection does not change; a pair that is not a well-formed id is
  never written. A server that predates the probe refuses the flag, and
  then (or when the probe fails, or no server is known) nothing is written
  and the command prints the line to add once the server is upgraded, so
  an old server is never broken. The Shape 4 activation whitelist admits
  adding a well-formed top-level `repo_id`; changing or removing one is
  still refused. Repos that already declare `repo_id` are left alone.
- **`stamp users remove` revokes SSH access for real, including after a
  restart.** sshd also read `/home/git/.ssh/authorized_keys`, which the
  entrypoint rewrote from `AUTHORIZED_KEYS` on every boot, and
  `stamp-seed-users` re-imported every `AUTHORIZED_KEYS` key as admin on
  every boot, so a removed user came back on the next restart while their
  key stayed in the env var. sshd_config now sets `AuthorizedKeysFile none`
  in the prepended hardening block, the entrypoint no longer writes that
  file (and deletes a stale copy), and the membership DB is the only source
  of SSH access. `AUTHORIZED_KEYS` now bootstraps only an empty membership
  DB, once: the seeder records a marker in `users.db` and never imports
  from the env var again. A new root-only `stamp-break-glass` CLI
  (`/usr/local/sbin`, `root:root 0700`, not an SSH verb) adds or
  re-promotes a key from a root shell in the container (`railway ssh`,
  `docker exec`) for an operator who is locked out. See server/README.md,
  "Locked out (break-glass)".
  **Upgrade notes:** on the first boot of the new image, a server whose
  users table already has rows records the bootstrap as done without
  importing anything, so every current member keeps access and the env var
  is ignored from then on. Anyone you removed before upgrading was
  re-imported by the old seeder on each restart and is in the table now:
  check `stamp users list` and remove them again. Adding a key to
  `AUTHORIZED_KEYS` no longer enrolls it; use `stamp invites mint`, or
  `stamp-break-glass add` as root. The `stamp-gate legacy` binding for
  `authorized_keys` file lines is gone.
- **Peer seat claims are bound to the caller** (AGT-2253). `POST
  /peer/claim-seat` and `/peer/register-extra` checked the inner payload
  signature only against the `pubkey` the payload carried, which could be
  any throwaway key, so one enrolled member could claim seats under fresh
  identities: fill both seats on any patch to lock out real reviewers, or
  hold a reviewer seat on their own PR past the author check. The server
  now refuses (401 `fingerprint_mismatch`) any payload whose `claimant_fp`
  or `pubkey` is not the key that signed the request headers, matching
  heartbeat and release-seat. `re-review-request` gets the same bind on
  `requester_fp`. Claim-seat and register-extra also require the caller to
  be allowed to see the patch repo's events, the same rule as the
  peer-events stream: owners and admins always, members only with a grant
  for the repo or its org (403 `repo_access_denied`); a body `repo` that is
  not the patch's repo is refused (400 `repo_mismatch`), and register-extra
  on an unknown patch is refused (409 `patch_not_found`) where it used to be
  recorded. **Upgrade note:** on a server with members, grant each listener
  its repos (`stamp users grant <name> --repo <org>/*`) or its claims will be
  refused; it would already receive no events without one.
- **The server's review-signing key is root-only; approvals are signed by a
  root helper.** Every boot ran `chown -R git:git /srv/git`, which handed the
  review-signing private key in `.stamp-state` to the git user, the user the
  HTTP listener, the receive hooks and `stamp-review` run as. A foothold as
  git could then copy the key and forge server-attested approvals
  indefinitely. The key is now `root:root 0600`, and the server refuses to
  boot if the key has any other owner or mode, or is a symlink.
  `stamp-review` never opens it. Instead it pipes each canonical approval
  to a new root helper, `/usr/local/sbin/stamp-sign-approval`, through one
  no-argument sudoers rule, and checks the returned signature against the
  `.pub`. The helper is not an SSH verb. It signs only a well-formed
  approval: the exact field set including `repo_id`, strict field shapes,
  its own key id, an `issued_at` within 5 minutes of now, and canonical
  bytes. It never signs arbitrary bytes, and it writes one line per
  signature to the container log. The boot `chown` now covers only the
  volume root and each `/srv/git/<name>.git` (`-R -h`, symlinks never
  followed, dot-dirs never swept). The prompts-cache deploy key and cache
  are handed to git explicitly.
  **Upgrade note:** on the first boot of the new image, a review-signing
  key (and `.pub`) that an older image left owned by the git user is
  re-owned to `root:root` automatically, and the boot log says so. Any
  other unexpected owner or mode stops the boot. Fix it with
  `chown root:root` / `chmod 600` on the key. If you think the git user may
  have been compromised before you upgraded, rotate the key, because it was
  readable until this boot. Servers without `ANTHROPIC_API_KEY` have no
  key, and nothing changes for them.

---

## 3.6.2 — 2026-10-19

`stamp pr listen` sessions get the reviewer isolation from 3.6.1
(follow-up to [#87](https://github.com/OpenThinkAi/stamp-cli/issues/87)).

### Fixed

- The peer-watch triage call and the built-in peer review no longer load
  the operator's MCP servers, user settings, hooks or `~/.claude/CLAUDE.md`,
  and run with tool search off. 3.6.1 isolated only `stamp review`
  sessions; these two `query()` calls still inherited the full Claude Code
  setup.

### Changed

- Both sessions load no setting sources, not even `project`. They run in
  the directory `stamp pr listen` was started from, not a checkout of the
  PR's repo, so a `CLAUDE.md` there belongs to some other project.

---

## 3.6.1 — 2026-10-19

Reviewer sessions are isolated from the operator's Claude Code setup, so
the structured verdict tool works again
([#87](https://github.com/OpenThinkAi/stamp-cli/issues/87)).

### Fixed

- Agent SDK reviewers no longer load user-level or project MCP servers.
  They loaded every server in the operator's Claude Code config, and with
  those present Claude Code deferred MCP tool schemas behind `ToolSearch`,
  which the reviewer tool hook denied. A growing share of reviews (about
  17% in October) then fell back to the free-text `VERDICT:` line, and
  their `submit_retro` candidates were lost. Not a 3.6.0 regression: the
  user servers leaked in all 3.x releases.
- Reviewer sessions now run with tool search off, so `submit_verdict` and
  `submit_retro` are always directly callable. The hook also allows
  `ToolSearch`, for repos whose `.claude/settings.json` turns it back on.

### Changed

- The reviewer tool hook allows MCP tools only from `stamp-verdict` and the
  reviewer's declared `mcp_servers`. Before, any `mcp__*` tool was allowed,
  which let a reviewer call tools on user-level servers it never declared.
- Reviewer sessions load only the `project` setting source. The repo's
  `CLAUDE.md` and `.claude/settings.json` still apply; user and local
  settings, and `~/.claude/CLAUDE.md`, no longer reach reviewers.

---

## 3.6.0 — 2026-10-19

Reviewers now default to `claude-sonnet-5-5` and run with extended thinking
off. No CLI, gate, verdict-cache or attestation changes.

### Upgrade note

- **Existing `~/.stamp/config.yml` pins override the new default.** stamp
  writes the defaults only when that file does not exist yet, and earlier
  versions wrote `claude-sonnet-4-6` for `security`, `standards` and
  `product`. So an existing install keeps reviewing on Sonnet 4.6 until you
  change the pins: `stamp config reviewers set <name> claude-sonnet-5-5` for
  each reviewer. stamp does not rewrite your config for you. Thinking-off
  applies to whichever model a reviewer resolves to, pinned or default.

### Changed

- Default reviewer model is now `claude-sonnet-5-5` (was `claude-sonnet-4-6`)
  for new per-user configs, `--headless`, and stamp-server
  (`SERVER_DEFAULT_MODEL` / `STAMP_REVIEWER_MODEL` default).
- Anthropic reviewer calls turn extended thinking **off**. Claude 5 models
  think adaptively when a request omits `thinking`, which made reviews slow
  and could spend the whole output budget before the verdict. stamp now
  sends each model's thinking-off value, checked against the live API:
  `between_tools` for `claude-sonnet-5-5` (it rejects `disabled`);
  `disabled` for `claude-sonnet-5`, `claude-opus-5`, `claude-haiku-5-5` and
  the 4.x/3.x models; nothing for `claude-opus-5-5` and `claude-fable-*`,
  which are adaptive-only and reject both, or for unknown ids. Covers
  trusted-mode (Agent SDK) reviews, `--headless`, server-side reviews and
  the `stamp pr listen` built-in reviewer.
- On the Agent SDK path the value travels through the Claude Code CLI's
  `CLAUDE_CODE_EXTRA_BODY` env var. The SDK's `thinking: {type: disabled}`
  is silently dropped by the CLI (2.1.296) for 5.5-generation models, and
  the request then goes out adaptive. An operator's own
  `CLAUDE_CODE_EXTRA_BODY` is kept; stamp adds `thinking` only when it is
  absent.

### Fixed

- `stamp review --model <id>` (and `--backend anthropic --model <id>`) now
  runs the Agent SDK reviewer on `<id>`. Before, the flag reached the
  backend banner and the recorded provenance, but the SDK call re-read
  `~/.stamp/config.yml`, so the review ran on the pinned model while its
  provenance named the flag's.

### Added

- `STAMP_REVIEWER_THINKING=1` restores the model's default thinking for
  every reviewer in a run (`0` forces it off). Also read by stamp-server.
- `reviewer_thinking: { <name>: true }` in `~/.stamp/config.yml` restores it
  for one reviewer.

---

## 3.5.0 — 2026-10-11

Adds the opt-in AI-attribution commit-message policy and a dependency pass
(`ink` 8, `@anthropic-ai/sdk` ^0.132.1, `claude-agent-sdk`, `actions/setup-node`).
No breaking changes; the policy is off by default.

### Changed

- Bump `@anthropic-ai/sdk` from ^0.131.0 to ^0.132.1 (AGT-1762, supersedes dependabot #80). No call-site changes.

### Added

- Opt-in AI-attribution commit-message policy (AGT-1724, #81). With
  `STAMP_FORBID_AI_ATTRIBUTION=1`, `stamp merge` refuses (before writing the
  merge commit, naming the offending SHAs and the fix) and the server
  `pre-receive` hook rejects pushes whose newly introduced commits carry
  `Claude-Session:` trailers, `Co-Authored-By: Claude`/`anthropic`,
  "Generated with Claude Code", or `claude.ai/code/session_` links. Messages
  only, never diffs; existing history never blocks. Off by default. Per-repo
  override via `commit_policy.forbid_ai_attribution` in `.stamp/config.yml`
  (`enabled`, `extra_patterns`, `disable_patterns`). The server entrypoint
  persists the toggle to `/etc/stamp/env` so it reaches the hook; enabling it
  on a deployment needs a server image with this change plus a restart. See
  the README and `server/README.md`.

### Changed

- Dependency pass (AGT-1664): `ink` 7 -> 8 (`stamp ui` now reads terminal height via `useWindowSize`, since `useStdout().stdout.rows` is no longer typed), `@anthropic-ai/claude-agent-sdk` -> ^0.3.292, `@anthropic-ai/sdk` -> ^0.131.0, `actions/setup-node` v7.0.0 -> v7.1.0 (SHA-pinned in ci.yml and publish.yml).

---

## 3.4.0 — 2026-10-08

Takes `commander` 15 and raises the Node engines floor to match. No CLI,
gate, verdict cache or attestation changes.
The changes landed on main before this release cut, in commit 3f3b14d
(merged as 7f33f7e); this release only versions them.
`npm audit --package-lock-only` at the release head reports 0 vulnerabilities.

### Breaking

- **Breaking: requires Node >= 22.12** (was >= 22.5). `commander` 15 is
  ESM-only and declares Node >=22.12, so `engines.node` is now `>=22.12.0`.
  Node 22.5–22.11 is no longer supported; upgrade to the latest Node 22.x
  (or 24) before installing 3.4.0. Shipped as a minor, not a patch, because
  of this. The docs that state the floor (README, CONTRIBUTING, AGENTS.md,
  DESIGN.md, `docs/threat-model.md`, `docs/peer-review-validation.md`, and
  the verify-attestation Action's `node-version` description) are updated.

### Dependencies

- `commander` ^15.0.0 (#74, AGT-1647). stamp defines no paired `--x`/`--no-x`
  options, so commander 15's `--no-*` default change does not apply; only
  the ESM CLI entry imports commander.
- `@types/node` stays on 22.x and the `esbuild` ^0.28.1 override stays.
  `@types/node` 26 (#71) remains declined.

---

## 3.3.2 — 2026-10-07

A non-security dependency pass (dependabot #71–#75). No CLI, gate, verdict
cache or attestation changes.
The dependency changes landed on main before this release cut, in commit
b3a7721 (merged as 9aa1dfa); this release only versions them.
`npm audit --package-lock-only` at the release head reports 0 vulnerabilities.

### Dependencies

- Version bumps (AGT-1646): `zod` ^4.6.5 (#73), `react` ^19.3.0 and
  `@types/react` ^19.3.0 (#72), `@anthropic-ai/sdk` ^0.128.0 (#75; the
  Messages call shape stamp uses is unchanged, no call-site changes), and
  `@types/node` ^22.20.5. The `esbuild` ^0.28.1 override stays.
- Declined: `@types/node` 26 (#71) — the types track the engines floor
  (Node >=22.5), so they stay on 22.x. The PR will stay open.
- Held: `commander` 15 (#74) is ESM-only and requires Node >=22.12, above
  stamp's Node >=22.5 floor. It waits for a deliberate engines bump.

---

## 3.3.1 — 2026-10-06

A security dependency pass (four transitive advisories, one critical and one
high) plus an opt-in `stamp review --prview <file>` output. The gate,
verdict cache and attestation format are unchanged.
The dependency changes landed on main before this release cut, in commit
19ab3f8 (merged as c727af3), and `--prview` in the `stamp-prview-output` merge
(8ae7c2d); this release only versions them. `npm audit --package-lock-only` at
the release head reports 0 vulnerabilities.

### Added

- `stamp review --prview <file>` also writes the review as a prview
  `prview-review/1` document (open it with `prview show <file>`): reviewer prose
  becomes findings with `source: stamp:<reviewer>`, line-anchored where the
  prose names a file and line in the diff, otherwise placed on the file's first
  hunk; anchored on the head commit, `on_submit` declares `stamp attest --from
  {file}`. The gate, verdict cache, and attestation are unchanged.

### Dependencies

- Security dependency pass (AGT-1431): transitive `proxy-addr` 2.0.8
  (GHSA-jqcg-44mw-7w3h, critical), `@modelcontextprotocol/sdk` 1.32.1
  (GHSA-6qxp-vccf-f47h, high), `@hono/node-server` 2.1.3 via the MCP SDK's own
  range (GHSA-frvp-7c67-39w9, moderate), and a flat `esbuild` `^0.28.1`
  override (GHSA-g7r4-m6w7-qqqr, low) — `tsup` 8.5.1 still pins
  `esbuild ^0.27`, which has no patched release. No direct dependency
  changes; `npm audit` reports 0 vulnerabilities.

---

## 3.3.0 — 2026-09-29

Reviewer providers become a first-class choice: OpenAI and DeepSeek join the
local and Anthropic backends, every verdict records which backend/model/endpoint
produced it, and `stamp review` takes `--backend/--model/--endpoint` flags.
`stamp bootstrap --yes` finally lets bootstrap run unattended (#66). Plus the
parallel-branch review contamination fix (#65), the half-provisioned mirror fix
(#64), and a dependency pass.

### Added

- **`stamp review --backend <kind> --model <id> --endpoint <url>`** (AGT-1139)
  — choose a reviewer's provider for one run without env vars or hand-edited
  YAML. Resolution is narrowest-wins: flag > env > `~/.stamp/config.yml` >
  default, one mechanism, not a second one. An unrecognised `--backend`, or
  `--endpoint` combined with `--backend anthropic`, is a usage error before
  any repo, config, or network access. A flag-selected endpoint moves the
  data-flow disclosure and the per-provider credential requirement exactly as
  an env-var one would, and no flag ever writes to `~/.stamp/config.yml` — the
  new `stamp config reviewers set-endpoint / clear-endpoint / set-tools /
  clear-tools` verbs are the only persistent path.

- **`STAMP_REVIEWER_MODEL` on the server** selects the model the
  `stamp-review` SSH verb runs. It was always the server default; the only
  model knob (`~/.stamp/config.yml`) applied to local/headless mode and never
  reached the server. A malformed value warns and falls back to the default.
  Documented in `server/README.md`.

- **`stamp push <target> --resync-mirror`** and a server-side `resync-mirror`
  verb re-feed branch tips through the post-receive hook, so a mirror that was
  repaired after a failed deploy-key registration catches up without waiting
  for the next real push (#64, see Fixed).

- **`stamp reviewers verify` lints persona prompts against config** (AGT-878).
  A reviewer with `enforce_reads_on_dotstamp: true` whose persona puts
  `.stamp/` out of scope is a contradiction that cost two review rounds on a
  real repo; the lint names the offending line and exits 3, the lock-drift
  convention. `--no-persona-lint` is the escape hatch for a false positive.
  Nothing about enforcement changes — the runtime Read directive and the
  post-verdict backstop stay as they were.

- **OpenAI and DeepSeek are reachable as reviewer backends.** The
  non-Anthropic reviewer path already spoke OpenAI-compatible
  `/chat/completions` with a bearer token — the only production caller never
  passed one, so the key always fell back to a `"lm-studio"` placeholder.
  That works for localhost and fails for every hosted provider. It now
  resolves a real credential, so one adapter covers a local model, OpenAI,
  and DeepSeek with no new dependency and no per-provider SDK.

  **Credentials are per provider, derived from the endpoint** — pointing a
  reviewer at DeepSeek can never send an OpenAI key, and an ambient
  `OPENAI_API_KEY` is never forwarded to an endpoint that isn't
  `api.openai.com`. Resolution order: `STAMP_<PROVIDER>_API_KEY`, then the
  vendor's own variable for that vendor's host, then `provider_keys:` in
  `~/.stamp/config.yml`. **A localhost endpoint still needs no credential at
  all.** A key never reaches `state.db`, `stamp log`, `stamp config reviewers
  show`, a config validation error, or a failure trace — and a provider that
  echoes the bearer token back in an error body has it redacted before the
  message is surfaced.

  A missing credential now fails *before* anything goes on the wire, naming
  the endpoint, the provider, and every place a key could come from; a 401
  names which source supplied the rejected key.

  Two consequences worth knowing:
  - **A hosted endpoint is off-host.** `stamp review`'s data-flow disclosure
    now asks the ENDPOINT, not the backend kind, so a reviewer pointed at
    OpenAI no longer prints "the diff stays on this host" while shipping it
    to OpenAI, and no longer bypasses `data_flow.require_confirmation`.
  - **Providers are separable in the record.** An OpenAI verdict and a
    DeepSeek verdict differ by `backend_endpoint` in `stamp log --reviews`,
    on top of AGT-1137's provenance.

- **The `local` backend is now `openai-compatible`** — accurate for a hosted
  DeepSeek endpoint, which `local` was not. **Every old name still works,
  indefinitely**: the `local:` reviewers prefix, `local_endpoint:`,
  `local_tools:`, `STAMP_REVIEWER_BACKEND=local`, `STAMP_LOCAL_MODEL`,
  `STAMP_LOCAL_ENDPOINT`, and `STAMP_LOCAL_TOOLS` all resolve exactly as
  before, and a config file is round-tripped under whichever spelling you
  wrote. The canonical spelling wins when both are set.

  Stored review rows are **not** migrated — `backend_kind` stays the literal
  `local` on rows already in the field; the rename is a read-side label, so
  `stamp log --reviews` displays `openai-compatible / <model> @ <endpoint>`.

- **Reviewer provenance on every verdict.** A review record said which
  reviewer approved a diff but not what did the reviewing — a verdict from a
  3B model on localhost and one from a frontier model were byte-identical in
  the record that unlocks `stamp merge`. Answering "is my review running on
  Qwen or Anthropic?" meant reading three source files and a server env var.

  The `reviews` table now carries the backend kind, model id, and endpoint
  behind each verdict; `stamp log --reviews` prints them on a `backend:` line
  beside `signed-by:`, `stamp log <sha>` reads them out of the signed
  attestation (so it works on a clone that never had the recording machine's
  `state.db`), and `stamp config reviewers show` reports the backend and
  endpoint each reviewer will *actually* run on rather than a bare model id.
  `stamp review` also names the backend per reviewer before it runs them.

  Two consequences worth knowing:
  - **The verdict cache no longer serves cross-backend hits.** Its key gained
    the backend/model/endpoint, so flipping `STAMP_REVIEWER_BACKEND` re-runs
    the review instead of replaying another model's opinion. That was a
    latent correctness bug the moment switching backends became easy.
  - **Rows recorded before this report `unknown`.** The migration is additive
    (three nullable columns, no defaults); pre-existing rows keep their data
    and are never back-filled with a guess. They are also cache-ineligible,
    which fails toward a fresh review.

  The attestation field is additive and optional — `CURRENT_PAYLOAD_VERSION`
  stays at 3, and a verifier on the current line still accepts attestations
  minted before it.

- **`stamp bootstrap --yes`** — declare automated-merge intent for the
  protected-branch merge bootstrap performs in step 8, the same contract as
  `stamp merge --yes` (audit H1). Without it, bootstrap could not run
  unattended at all: a CI shell or a build worker with no stdin TTY hard-fails
  at the confirmation prompt, and the only escape hatch was the process-wide
  `STAMP_REQUIRE_HUMAN_MERGE=0`, which un-gates every *other* merge in the same
  process. The flag scopes the declaration to the one merge whose content stamp
  itself just generated.

  The asymmetry that motivates it: a repo that cannot finish bootstrap keeps the
  placeholder auto-approving `example` reviewer, so refusing the merge leaves it
  **less** gated than letting it through. An operator at a terminal still gets
  the prompt — the flag is opt-in and the default is unchanged.

### Fixed

- **Reviews of parallel branches no longer contaminate each other** (#65).
  Every worktree of one clone shares `.git/stamp/state.db`, and
  delta-narrowing resolved "my prior review" as "the newest review row
  against this `base_sha`" — which, in a parallel wave, is routinely a
  *sibling* branch's row. The narrowed diff then rendered the sibling's
  additions as this branch's deletions, and reviewers correctly blocked
  on an apparent mass reversion of files the branch never touched (four
  of nine branches in one wave; one cited a file that existed at neither
  end of its own range). Three changes, all strictly tightening:
  - A prior review now has to be *provably* this branch's: an ancestor of
    the current head, or a same-branch amend (same branch name, shared
    parent). Review rows carry the branch they were run against for that
    second test; legacy rows read NULL and can only match by ancestry.
    The lookup also walks past unrelated rows instead of stopping at the
    newest one, so a sibling's review no longer masks — and costs you —
    your own branch's ratchet.
  - If a narrowed diff names any path outside `git diff <base>..<head>`,
    it is discarded and the reviewer sees the full diff, with a warning
    naming the offending paths. This also catches a legitimate case worth
    reviewing in full: a change that reverts a file back to its base
    content.
  - The verdict cache key gains `(head_sha, branch)`, so a verdict is only
    ever replayed for the exact branch and head it was minted against.
    A message-only `--amend` now re-runs the reviewer instead of replaying;
    re-running review on an unchanged head still hits the cache, which is
    the anti-treadmill property that matters.

- **A provisioned mirror can no longer be left without its deploy key** (#64).
  `stamp provision` now applies the deploy key and Ruleset *before* bootstrap
  (the step most likely to abort), verifies both exist on the mirror before
  printing success, and exits non-zero with the repair spelled out when they
  don't. The post-receive hook's `Permission denied (publickey)` message now
  names the actual repair (`stamp provision --migrate-bypass` then
  `stamp push --resync-mirror`) instead of a generic retry line.

- **`stamp init --mode attested-pr` emits the AGENTS.md for the signing model
  it actually scaffolded** (AGT-880). It deposited a local signing key and
  local reviewer prompts, then wrote the server-attested body — pointing
  contributors at a `manifest.yml` and server pubkey that were never created
  and saying no client key was needed when the local key was the whole trust
  root. The body is now chosen by inspecting the scaffold on disk, so the
  `--migrate-to-server-attested` path keeps its server text.

- **`stamp server-repos list` works against a git-shell server** (AGT-882).
  It sent a raw `ls -1 /srv/git/`, which git-shell rejects; the client now
  invokes a `list-stamp-repos` verb that the server image ships, and on
  failure points at a stale image rather than a bare exit code. Rebuild the
  server image to pick the verb up.

- **`stamp provision` surfaces the GitHub error body on `gh api` failures**
  (AGT-879, #54). `gh api` puts the cause on stdout and a terse headline on
  stderr; the failure paths kept only stderr, so "deploy keys disabled at the
  org level" reported nothing actionable. That specific 422 now also carries
  a hint pointing at the repo and org settings that fix it.

- **Delta review no longer switches itself off for non-ASCII filenames.**
  git's C-quoted paths were decoded as code points, so `café.ts` parsed as
  mojibake, never matched the real path, and every delta touching such a file
  fell back (safely, silently) to a full review. Bytes are now decoded once,
  as UTF-8.

### Dependencies

- `@anthropic-ai/claude-agent-sdk` 0.2 → 0.3, `commander` 13 → 14,
  `typescript` 5 → 7, `tsx`, and the transitive `hono`, `fast-uri`,
  `ip-address`, `express-rate-limit`, `body-parser`, `qs`, `yaml` bumps. The
  server runtime image moves from Alpine 3.21 to 3.24 (3.21 is near EOL); the
  builder stays on Node 24 LTS. `--help` output and usage errors are
  byte-identical across the commander major. `@types/node` stays on 22.x to
  match the `engines` floor.

---

## 3.2.3 — 2026-07-16

### Fixed

- **The verdict cache is now bound to the reviewed head tree** (#59).
  Cache keys were `(reviewer, diff bytes, prompt bytes)`, but reviewers
  also read the working tree through their tools — so a `git rebase`
  onto a moved base could keep the merge-base-scoped diff bytes
  identical while materially changing the tree, and `stamp review`
  replayed a stale `[cached]` verdict recorded against the pre-rebase
  content state. The cache key now includes `head^{tree}`: message-only
  amends and squashes still reuse verdicts (the anti-treadmill goal),
  while any rebase that changes tree content runs a fresh review.
  Existing cache rows predate the new `tree_sha` column and are
  cache-ineligible (fail-safe toward fresh reviews); history and audit
  rows are untouched.

---

## 3.2.2 — 2026-07-11

### Fixed

- **`stamp review` now mints the PR attestation ref itself when the gate
  opens** (AGT-696, #57). Previously only `stamp attest` wrote
  `refs/stamp/attestations/<patch-id>`, so a re-review over a corrected
  span (stale local main advanced under the branch) reopened the gate
  from cached verdicts while leaving no attestation for the new
  patch-id — the PR's verify check then failed with "no attestation
  found" until a manual `stamp attest`. Review and attest now share one
  minting core; when minting can't run (e.g. v3 envelopes without
  server-signed rows), `stamp review` and `stamp status` print the
  missing ref and the exact `stamp attest --into <branch>` recovery.
- **`stamp prune` now invalidates the verdict cache** (AGT-697, #58).
  Pruning review rows previously left the cache warm, so the next
  `stamp review` served the pruned rounds back as `[cached]` verdicts —
  including stale ratcheted findings the prune was meant to clear. A
  `verdict_cache_invalidated_before` watermark now advances whenever
  prune deletes rows; cache lookups exclude rows at/before it (history
  and audit rows are untouched, and the cache re-warms from fresh
  reviews). `--dry-run` previews the invalidation.

---

## 3.2.1 — 2026-07-11

### Changed

- **`stamp init` now scaffolds the verify workflow against the 3.2.0
  action.** `VERIFY_ACTION_REF` moved from the v1.6.1 commit to
  `795271be` (the 3.2.0 release: rich check output, collapsed setup-log
  groups, 1.11.0 default verifier), so newly-provisioned repos get the
  current action instead of a 2026-05-era pin.

---

## 3.2.0 — 2026-07-10

### Added

- **Rich CI check output for `stamp verify-pr`.** The verifier now renders
  a badge banner (` VERIFIED ` / ` FAILED `) plus box-drawing check/result
  tables with ANSI color in GitHub Actions step logs and TTYs (NO_COLOR
  honored), and appends a markdown twin (alert blockquote + table) to
  `GITHUB_STEP_SUMMARY` so the run's Summary tab shows the verdict at a
  glance. The greppable contracts are unchanged: `result: VERIFIED` /
  `result: FAILED` and the verbatim `error: <reason>` stderr line survive
  restyling, and the exit code remains the only thing CI gates on.
- **`publish.yml` now also fires on `release/**` branches**, so maintenance
  lines (e.g. the 1.x verifier that pre-v3-envelope repos pin) can ship
  patch releases without touching main. The existing version-vs-registry
  check still no-ops any push whose version is already published.

### Changed

- **`stamp/verify-attestation` action: quieter logs, newer default.** The
  npm-install and attestation-ref-fetch steps are wrapped in collapsed
  `::group::` log sections, and the default `stamp-version` moved from
  1.6.0 to 1.11.0 (same 1.x verifier line — accepts the v2 envelopes
  local-key repos produce — plus the rich check output above).

---

## 3.1.3 — 2026-05-26

### Fixed

- **`stamp pr listen --org <org>` is now matched case-insensitively.** The
  3.1.x SSE delivery path compared the subscribed org against the broadcast's
  derived org using strict equality, so a listener subscribed with a
  different case than the repo's actual org slug (e.g. `--org micromediasites`
  vs. a repo path of `MicroMediaSites/fx-tracker`) silently received no
  events. The match is now case-insensitive — orgs are lowercased canonically
  at registration and at compare time, matching the existing lowercase
  convention used elsewhere in the peer-review path.

---

## 3.1.2 — 2026-05-26

### Fixed

- **`stamp pr listen` no longer goes silently deaf after a quiet period.**
  The 3.1.x SSE transport relied on the default Node HTTPS agent socket
  behavior, which tears down idle sockets after a short timeout. The
  listener didn't install a `'timeout'` handler, override the per-socket
  idle timeout, or reconnect when the stream ended, so the underlying
  socket would silently die while the process kept reporting "subscribed
  (SSE)" — PRs broadcast during the half-open window were never
  delivered. 3.1.2 disables the per-socket idle timeout on the SSE
  request, sets TCP keepalive (30 s), wraps the listen loop in a
  reconnect-on-end retry with exponential backoff (1 s → 60 s, capped),
  and adds visible reconnect log lines so silent-deaf states surface as
  reconnect notes instead of nothing.

---

## 3.1.1 — 2026-05-26

### Developer experience

- **`npm test` now uses the `spec` reporter by default** (was `tap`). The
  prior `tap` output interleaved 4 concurrent test files' worth of per-test
  TAP lines onto stdout, which read as a flood of unrelated tests during
  interactive runs. The `spec` reporter prints one line per test with file
  context, far less noisy and easier to scan. Override via
  `TEST_REPORTER=tap npm test` for machine-parseable output (CI / scripts).
  The existing `TEST_CONCURRENCY` env override (default 4) is unchanged.

---

## 3.1.0 — 2026-05-26

This release packages two previously-merged main-branch changes into a
publishable version. The implementations were reviewed and approved at
their respective merges (see `git log` history). This release commit
itself contains only the version bump, CHANGELOG entries, and design-doc
updates — no implementation code is introduced here.

### Changed

- **`stamp pr listen` now requires a hosting Claude Code session by default.**
  The published design intended the listener as a session-hosted long-running
  command — hosted by an active interactive session, not a daemon running in a
  detached terminal. 3.0.0 allowed unattended operation, which the design
  ruled out (silent quota burn, no observability, posts under your GitHub
  identity with no presence). 3.1.0 enforces the intended model: without a
  hosting Claude Code session the listener refuses to start with exit 2 and
  tells the operator to invoke it from within Claude Code. The unattended use
  case remains available via the new opt-in `--headless` flag.

### Added

- **`stamp pr listen --headless`.** Opt-in flag for running the listener
  without a hosting Claude session. Prints a non-suppressible warning on
  every startup covering the operational trust shift (silent quota usage,
  no presence, no session-end teardown, identity-of-record). Use only with
  intent.

- **Peer-review now picks a verdict — `--approve`, `--request-changes`, or
  `--comment`.** The 3.0.0 listener's built-in review prompt explicitly told
  the model not to approve or request changes, and the gh-review post was
  hard-coded to `--comment`, so every peer review posted as COMMENTED
  regardless of content. 3.1.0 lets the reviewing model emit a verdict on
  the final line of the review body; the listener maps the verdict to the
  matching `gh pr review` flag. Defaults to `--comment` on missing/malformed
  output (safe fallback). Operators see the verdict in the listener stderr:
  `✓ posted review (verdict=approve) for PR #N`.

### Documentation

- `peer-agentic-reviews.md` design doc updated to reflect the
  session-hosted-default listener model and remove the (now-realized)
  "Claude Code as a skill or sidebar" V2-deferred item.

---

## 3.0.0 — 2026-05-25

### Fixed

- **Peer-agentic review now works end-to-end.** A chain of latent
  never-run-against-a-real-server defects was fixed and validated live on an
  Attested-PR repo: the client peer SSH verbs now carry the `stamp-` prefix the
  server's git-shell exposes; `STAMP_PEER_REVIEWS_ENABLED` is propagated to the
  SSH verbs via `/etc/stamp/env`; the WS transport was replaced by SSE
  (`GET /peer/events`) with sign-with-key auth against the enrolled-`users`
  table; a server-side poll worker bridges the broadcast (SSH-verb process) to
  the SSE-connected listeners (`peer_review_events` → fanout); and the listener
  fetches the real diff via `gh pr diff` (GitHub is the per-repo authorization
  boundary) instead of reviewing the PR body.

### Security

- **AGT-411: Enforce `STAMP_PROMPTS_DIR` production refusal.** The server now
  hard-fails at boot when `STAMP_PROMPTS_DIR` is set to a non-default path in a
  production context (`STAMP_ENV` absent or `production`). This closes the
  prompt-substitution attack vector: a platform operator with env-var access
  could previously point `STAMP_PROMPTS_DIR` at an attacker-writable directory
  and substitute reviewer prompts at review time while attestations continued to
  verify cleanly downstream. The enforcement is two-layer: (1) `entrypoint.sh`
  calls the new `server/lib/check-prompts-dir.sh` guard at boot, refusing to
  start; (2) `resolvePromptCacheRoot()` in `src/server/reviewPipeline.ts`
  hard-errors per-request in case the entrypoint guard is bypassed. To use a
  custom prompts directory in non-production environments, set both
  `STAMP_ENV=dev` (or `=test`) and `STAMP_PROMPTS_DIR_INSECURE_TEST_ONLY=1`.
  The insecure-test toggle is explicitly rejected in production (AC #3).
  Phase B deployments (`STAMP_PROMPTS_REPO_URL` set) are not affected — the
  guard is a no-op when Phase B is active.

### Removed

- **`stamp pr listen --ws` flag (peer-agentic review).** The WebSocket listen
  transport (AGT-434) is retired in favour of SSE (AGT-454), which is now the
  sole event-delivery transport. `--ws` no longer exists — scripts or agent
  loops that pass it will get commander's `unknown option` error (exit 2). The
  SSH-verb long-poll fallback for listening is also removed. **Migration:**
  drop `--ws` from `stamp pr listen` invocations and set `http_url` in
  `~/.stamp/server.yml` (the HTTP origin of the stamp-server). The legacy
  `ws_url` config key is still accepted and its `ws://`/`wss://` scheme is
  rewritten to `http://`/`https://`. The seat protocol
  (claim/heartbeat/release/re-review) is unchanged — it stays on the SSH verbs.

- **Shape 2 (mirror-mode PR) deployment topology.** `stamp init --pr-mode`
  and `--pr-mode-force`, the scaffolded `.github/workflows/stamp-mirror.yml`,
  and the `STAMP_MIRROR_KEY` org-secret flow are removed. Shape 2 is
  superseded by **Shape 4** (server-attested reviews without code transfer),
  which provides the same server-signed PR attestation without mirroring your
  source into the stamp-server. This is a breaking CLI change: `stamp init
  --pr-mode` / `--pr-mode-force` now fail with an actionable removal notice
  (exit 2, invalid-usage) naming Shape 4 and pointing at the migration guide,
  rather than commander's bare `unknown option`.

  **Migration:** move to Shape 4 (see
  [`docs/migration-1.x-to-2.x.md`](./docs/migration-1.x-to-2.x.md) →
  "Shape 2 (mirror-mode PR) — removed"), delete
  `.github/workflows/stamp-mirror.yml`, and drop the `STAMP_MIRROR_KEY`
  org secret. The `stamp/verify-attestation@v1` required check is unchanged.
  Existing signed merges continue to verify.

### Changed

- **Peer-agentic review event delivery now rides SSE (`GET /peer/events`)**
  instead of WebSocket (AGT-454). The server authenticates the stream with a
  sign-with-key header set (`x-stamp-pubkey` / `x-stamp-timestamp` /
  `x-stamp-signature`) verified against the `users` table, replacing the old
  WS nonce handshake that authenticated against an unpopulated trusted-key
  directory. The SSE notification payload is metadata-only; after claiming a
  seat the listener fetches the real diff via `gh pr diff` (the per-repo
  GitHub authorization boundary). The `ws` npm dependency is dropped.

- Documentation no longer brands the no-server / local-only path as
  "Shape 3." The capability is unchanged — `stamp review --plan` and
  `stamp review --headless` work exactly as before, and the no-server
  AGENTS.md content is unchanged; only the numbered-topology framing was
  retired for clarity.

---

## 2.2.0 — 2026-05-22

Closes the **shape-4-adoptability** project: a stamp 1.x operator can now follow the Shape 4 walkthrough in `docs/migration-1.x-to-2.x.md` literally and end up in a working server-attested-without-code-transfer setup without reading source. Three workstreams, driven by friction points from the `anglepoint-review-bot` dry-run (2026-05-21).

### Background — why this exists

2.1.0 introduced Shape 4 and 2.1.1 fixed the activation deadlock, but adoption was still painful: the documented 1-PR migration actually took 4 PRs + manual hand-edits, `.stamp/**` changes were unsignable on a fully-gated Shape 4 repo, and the migration command silently produced unrecoverable manifests in non-TTY (CI) contexts. 2.2.0 closes all three gaps in one release.

### Added

- **`stamp attest` collects admin counter-signatures** from `refs/notes/stamp-trust-anchor-sigs` and folds them into the v3 PR-attestation envelope. Previously hardcoded to `trust_anchor_signatures: []`, which made `.stamp/**` changes unsignable on Shape 4 repos. Logic extracted into the shared `src/lib/trustAnchorCollection.ts` so `stamp merge` and `stamp attest` both call the same path.
- **`stamp admin sign --mode={auto,pr,v4}` flag.** Lets the operator force the envelope mode for the signing target: `pr` (`schema_version 3`) or `v4` (`schema_version 5`). `auto` (default) detects from the target branch rule's `review_server`. See the Breaking section for the default-behavior implications.
- **`stamp init --migrate-to-server-attested --server <host:port>` produces a complete Shape 4 setup in one command.** Fetches the stamp-server's review-signing pubkey via SSH (TOFU), writes `.stamp/trusted-keys/review-server-prod.pub` + a `[server]+role_source: server` manifest entry, adds `review_server: ssh://git@<host>:<port>` to the default branch rule, scaffolds `.github/workflows/stamp-verify.yml`, appends `path_rules` with a smart-defaulted `minimum_signatures` based on admin count, deletes legacy `.stamp/reviewers/*.md` files, rewrites the `reviewers:` block to `{}` form. The combined diff passes `stamp attest --migrate-existing`'s whitelist cleanly.
- **`stamp init --admin-keys <sha256:…,…>` flag.** Comma-separated fingerprints declare which detected pubkeys gain the `[admin]` capability. Required in non-TTY contexts; allowed in TTY as an explicit alternative to the interactive prompt.
- **Migration-existing whitelist widened** to accept `D` (delete) status for paths matching `.stamp/reviewers/*.md`. Required so the Shape 4 cleanup of legacy reviewer prompts can ride in the activation envelope.

### Changed

- **`VERIFY_ACTION_REF` is now commit-SHA-pinned** to `394f6e1bbdab0e0a1b677a08ed207596a936d590` (== `v1.6.1` on `OpenThinkAi/stamp-cli`). The `.github/workflows/stamp-verify.yml` produced by `stamp init` now references the action by SHA — security reviewers no longer flag the mutable-tag pattern. The trailing comment names the human-readable version. Operators forking the action source can resolve their own SHA via `gh api repos/<fork>/git/ref/tags/<tag>`.
- **Verify-workflow helpers moved** from `src/commands/init.ts` to `src/lib/verifyWorkflow.ts` so both `stamp init` and `stamp init --migrate-to-server-attested` import from `lib` rather than a sibling command module.
- **`stamp init` summary lines** for the Shape 4 migration relabel `server fingerprint:` → `fingerprint:` and `minimum_signatures:` → `min_signatures:` to align the value column at a single offset.

### Breaking

- **`stamp init --migrate-to-server-attested` now requires a server endpoint.** Pre-2.2.0 the command produced an offline Phase-1 scaffold (comment-out only, no server connection); that intermediate flow is gone. Pass `--server <host:port>` on the CLI or persist the endpoint via `stamp server config --server <host:port>`. Automation that called the command without one will hard-error with an actionable message instead of silently producing a partial scaffold.
- **`stamp init --migrate-to-server-attested` in non-TTY without `--admin-keys` is a hard error.** Pre-2.2.0 the interactive admin-promotion prompt was silently skipped in non-TTY, leaving a manifest with zero admin-capability keys — an unsignable Shape 4 setup. Now the command refuses to proceed and names the recovery path. Defense-in-depth at write-time also refuses to serialize a manifest with zero admin-capability keys regardless of how it got there.
- **`stamp admin sign` default envelope mode is now `auto`, not `v4`.** Pre-2.2.0 the command always produced a `schema_version 5` (v4 commit-trailer) signature regardless of the repo's topology. On a Shape 4 repo (target branch rule has `review_server` set), the new `auto` default produces a `schema_version 3` (PR-mode) signature instead — and the two are not cross-compatible, because the verifier reconstructs the signing target from the envelope's own `schema_version`. Automation that calls `stamp admin sign` without a flag on a Shape 4 repo will silently switch envelope types; the command's stdout summary names the resolved mode, but exit codes don't distinguish. Pass `--mode v4` explicitly to preserve the pre-2.2.0 behavior.

### Constraints (deliberate)

- TOFU on the server pubkey fetch — the SSH transport is the trust boundary, same as the rest of stamp's server-side surface. Operators harden out-of-band by independently verifying the fingerprint; the migration walkthrough names the verification command.
- `minimum_signatures` smart-default is 1 for single-admin repos, 2 otherwise. Zero-admin is refused at write time (see Breaking above), so the previously-possible "default to 2 with warning on a zero-admin manifest" path is removed.
- Admin signing for PR-mode (`stamp admin sign --mode pr`) uses `schema_version 3` in the signing target; the v4 commit-trailer mode keeps `schema_version 5`. Sigs are not cross-compatible between modes — the verifier reconstructs the target from the envelope's own `schema_version`.

### Provenance

- WS1: merge `c455c215`
- WS2: merge `c9057672`
- WS3: merge `9c904f0c`

---

## 2.1.1 — 2026-05-21

Adds `stamp attest --migrate-existing` for the **Shape 4 migration bootstrap PR**: the one-time PR that activates Shape 4 (server-attested without code transfer) on an existing repo. AGT-398.

### Background — why this exists

2.1.0 introduced Shape 4 but assumed the migration commit would land "via stamp flow." First operator to actually try it (hivedb, Anglepoint-Inc) hit a deadlock:

- `stamp review` reads `.stamp/config.yml` from `base_sha` (security boundary — feature branch can't unilaterally point at attacker-controlled server). Base lacks `review_server` → review runs locally → no server signatures captured.
- `stamp attest` reads `.stamp/config.yml` from the working tree, sees the newly-added `review_server`, takes the v3 server-attested branch, demands server signatures that don't exist.
- v2 fallback rejected by the verifier (`MIN_ACCEPTED_PR_ATTESTATION_VERSION = 3`).
- `path_rules` `.stamp/**` `bypass_review_cycle: true` doesn't help — it bypasses the reviewer gate, but the schema-floor check is downstream.

Shape 2 dodges the same deadlock via the 1.x bridge ("Step 4 — Land the migration commit through 1.x"). Shape 4 didn't exist in 1.x, so no equivalent fallback. Every Shape 4 migration of an existing repo would hit this — 2.1.1 fixes it permanently.

### Added

- **`stamp attest --migrate-existing` flag.** Produces a v3 envelope with an empty `server_signatures` block plus a `migration_bootstrap: { activated_paths: [...] }` marker inside the operator-signed payload. Accepted by the verifier only when all of these hold: (a) the marker is present, (b) the operator signature over the payload verifies, (c) an admin-capability signature in `trust_anchor_signatures` covers the diff, (d) `path_rules` at `base_sha` covers all touched paths with `bypass_review_cycle: true`, (e) the diff matches the narrow Shape-4-activation whitelist (re-validated at verify time, not just attest time).
- **Shape-4-activation whitelist** (`src/lib/migrationBootstrap.ts`). The bootstrap path accepts ONLY: adding `review_server:` to a branch rule in `.stamp/config.yml`, optionally cleaning the `reviewers:` block from prompt-paths form to `{}` form, adding new `[server]+role_source: server` entries to `.stamp/trusted-keys/manifest.yml`, and adding new matching `*.pub` files. Touching anything else fails with a named-offender error. Operators who need broader changes land them via the normal flow after the bootstrap commit.
- **Migration doc walkthrough step.** `docs/migration-1.x-to-2.x.md` Shape 4 walkthrough explains the bootstrap PR: run `stamp attest --migrate-existing` for the FIRST PR that activates Shape 4; subsequent PRs use the normal `stamp attest --into main --push origin`.

### Constraints (deliberate)

- `MIN_ACCEPTED_PR_ATTESTATION_VERSION` stays at 3. The bootstrap envelope IS a v3 envelope; it just has an empty `server_signatures` block + a marker. No schema-floor relaxation.
- `minimum_signatures > 1` on the matched `path_rule` is refused at attest time (the bootstrap flag does a single operator-self admin sig; multi-admin envelope collection isn't supported by current tooling). Operators with `minimum_signatures: 2+` see an actionable error; workaround is to temporarily lower the rule in a prior PR.
- The bootstrap marker is part of the operator-signed bytes — not a trailer addendum. Spoofing requires forging the operator's signature.

### Provenance

- AGT-398: commits `cd0c001`, `c20c94b`, `d830c24`, `f660d0e`.

---

## 2.1.0 — 2026-05-21

Adds **Shape 4** as a documented and supported deployment topology: GitHub primary + server-attested reviews + no code transfer to stamp-server. Driven by the [shape-2-topology-correction](https://github.com/OpenThinkAi/stamp-cli/blob/main/docs/migration-1.x-to-2.x.md#shape-4--github-primary-server-attested-without-code-transfer-private-repos) project — the topology lets private/internal repos keep code on its git host while still getting server-attested verdicts. Includes a v4→v5 envelope schema bump (breaking; v4 envelopes are rejected with a clear "schema too old" error) and a config validator change that's backward-compatible for Shape 1/2 deployments but unlocks the cleaner Shape 4 config shape.

### Added

- **Shape 4 deployment shape.** New section in [`docs/migration-1.x-to-2.x.md`](docs/migration-1.x-to-2.x.md) describing GitHub primary + server-attested + no code mirror. The stamp-server reads canonical reviewer prompts from `/etc/stamp/reviewers/<name>.md` bundled into its Docker image at build time; the operator's repo never carries `.stamp/reviewers/*.md`. Trust property is identical to Shape 2 (server controls prompt bytes), but without the bare-repo dependency that forced operators to mirror their full source.
- **Server-side prompt cache.** `src/server/promptFetch.ts` replaces the bare-repo `git show base_sha:.stamp/reviewers/<name>.md` fetch with `readFileSync(${STAMP_PROMPTS_DIR:-/etc/stamp/reviewers}/<name>.md)`. The server no longer maintains a bare clone of every reviewed repo for prompt resolution.
- **Image-bundled reviewer prompts.** `server/reviewers/{security,standards,product}.md` are now part of the repo and the `server/Dockerfile` copies them into `/etc/stamp/reviewers/` at build time (mode `0644` root:root). `server/entrypoint.sh` emits a one-line stderr boot inventory of the prompt files for ops visibility. New [`server/README.md#reviewer-prompts`](server/README.md#reviewer-prompts) documents the editing/rebuild workflow.
- **Optional `reviewers.<name>.prompt`.** `src/lib/config.ts` accepts a `reviewers:` block where `prompt:` is omitted on a per-reviewer basis. In server-attested mode the omitted field is fine — the server is the canonical source. In local-only modes (`stamp review --plan`, `--headless`, or `stamp review` against a branch rule without `review_server:`), the command errors with a clear "no `prompt:` configured for reviewer X" message naming both resolution paths (add `prompt:` or add `review_server:`).

### Changed (breaking)

- **v4 envelope → v5 envelope.** `CURRENT_V4_SCHEMA_VERSION` and `MIN_ACCEPTED_V4_SCHEMA_VERSION` both bump from 4 to 5. The manifest-snapshot binding (`manifest_snapshot_sha256`) moves from per-approval (`ApprovalV4.trusted_keys_snapshot_sha256`, removed) to the outer envelope (`AttestationPayloadV4.manifest_snapshot_sha256`, signed by the operator). `verifyV4ManifestSnapshot` runs once per envelope; the per-approval check is gone. v4 envelopes are rejected by the v5 verifier with the actionable error `v4 attestation schema_version 4 is below minimum 5 — re-create the merge with a current stamp-cli build`. No live v4 envelopes exist in production (HiveDB had rolled back to operator-attested in May 2026), so the breaking bump is consequence-free for known deployments.
- **Verifier no longer recomputes `prompt_sha256` from the merge-base tree.** With Shape 4 in scope, the prompts aren't in the operator's repo — there's nothing to recompute against. The server-signed `prompt_sha256` inside each approval body is now trusted by transitivity: manifest (at `base_sha`) → server key with `server` capability → signed approval body → `prompt_sha256`. The tree-recompute was a belt-and-suspenders second-line defense, not the trust anchor; documented in `src/lib/v4Trust.ts`'s `verifyV4ApprovalSignatures` docstring with explicit "do not re-introduce without re-opening the topology decision" guidance.

### Removed

- `ApprovalV4.trusted_keys_snapshot_sha256` field (moved to outer envelope as `manifest_snapshot_sha256`).
- `defaultRepoResolver` and `fetchManifestAtBaseSha` from `src/server/promptFetch.ts` (replaced by `defaultPromptCacheResolver`).
- `STAMP_REPO_ROOT` env var on the server-attested path (replaced by `STAMP_PROMPTS_DIR`, default `/etc/stamp/reviewers`). `src/server/reviewPipeline.ts` emits a one-time stderr warning at boot if `STAMP_REPO_ROOT` is set, naming the rename and the new default.

### Migration notes for operators

- **Shape 2 (mirror) deployments**: no action required. Server-attested mode continues to work; the new validator accepts your existing `reviewers:` block with `prompt:` paths unchanged.
- **Shape 4 deployments** (GitHub primary + server-attested + no mirror): see the new `docs/migration-1.x-to-2.x.md` Shape 4 walkthrough. Re-key is NOT required — the server review-signing key persists across the upgrade.
- **Self-hosted forks of stamp-server**: rebuild the Docker image from the 2.1.0 source so `/etc/stamp/reviewers/` is populated. Without this, server-attested reviews return `no_such_file` errors on every request.

### Provenance

- AGT-370 (envelope reshape + prompt-cache resolver + verifier updates): commits `84bd1f7`, `1cb08d8`, `298c15c`, `7abd8cf`, `e3555d0`, `3e7bc69`.
- AGT-371 (Docker image prompt bundle): commits `a179c71`, `4a918bb`.
- AGT-372 (Shape 4 docs): commit `dc74d68`.
- AGT-397 (validator relax for optional `prompt:`): commits `815c9f8`, `09531b9`.

---

## 2.0.2 — 2026-05-19

Three setup-friction bug fixes surfaced from a real Anglepoint-Inc/hivedb
operator onboarding session. No protocol or trust changes.

### Fixed

- **`stamp init --dry-run` outside `--migrate-to-server-attested` now errors loudly** instead of silently no-op'ing. The flag previously only applied to the migration code path; pairing it with `--pr-mode` (or any other init shape) ignored the flag and executed the real scaffold, including remote GitHub Ruleset creation. The error message names two resolution paths: pair with the migration flag, or drop `--dry-run`.
- **1.x deprecation banner no longer fires on 2.x+ installs.** `maybePrintDeprecationNotice` now reads the installed `package.json` version and emits the bridge-release banner only when major < 2. Operators on 2.0+ stop seeing the misleading "stamp 1.x is in maintenance" line on every `stamp init` / `stamp merge`. Suppression via `STAMP_SUPPRESS_DEPRECATION=1` is unchanged.
- **`stamp init --action-source <org/repo>`** added so operators consuming a fork can scaffold `.github/workflows/stamp-verify.yml` against their fork instead of the default upstream. Default remains `OpenThinkAi/stamp-cli`; pass `--action-source Anglepoint-Inc/anglepoint-stamp-server` (or similar) to track a fork. The constant is exported as `DEFAULT_ACTION_SOURCE` from `src/commands/init.ts`.

### Known remaining setup-friction gaps (not fixed in this release)

Surfaced from the same smoke test, filed as follow-up issues:

- [#35](https://github.com/OpenThinkAi/stamp-cli/issues/35) — non-interactive `--migrate-to-server-attested` produces unusable repo (no admin keys promoted)
- [#36](https://github.com/OpenThinkAi/stamp-cli/issues/36) — `minimum_signatures: 2` default breaks single-trusted-key repos
- [#37](https://github.com/OpenThinkAi/stamp-cli/issues/37) — proposed `stamp migrate status` for batch-migration visibility

---

## 2.0.1 — 2026-05-19

Fast-follow for 2.0.0 GA: closes the Shape 2 (server-attested PR mode)
end-to-end loop by shipping the server-side production of v3
PR-attestation envelopes ([AGT-355](https://github.com/OpenThinkAi/stamp-cli/issues)).

### What changed

- **Server**: `stamp-review` SSH verb response now surfaces the
  canonical per-approval bytes + signature as
  `pr_attestation_v3_payload_b64` and `pr_attestation_v3_signature_b64`
  alongside the existing `approval` + `signature` fields. The
  `ReviewPipelineResult` docstring in
  [`src/server/reviewPipeline.ts`](./src/server/reviewPipeline.ts)
  documents the wire-format contract; the bytes are byte-identical to
  `canonicalSerializeApproval(approval)` so the client never has to
  re-canonicalize.
- **Client**: `stamp attest` now dispatches on the branch rule's
  `review_server` field — when set, folds the server-signed approval
  rows from the local DB into a v3 PR-attestation envelope and
  operator-signs the outer; when absent, continues to produce v2
  (the 1.6.0 PR-check path). The dispatch mirrors `stamp merge`'s
  v3/v4 dispatch verbatim.
- **GitHub Action**: no change. The `stamp/verify-attestation@v1`
  verifier shipped in 2.0 (AGT-338) accepts the production envelope
  directly. The 1.x-action-pin bridge-window workaround documented in
  the 2.0 migration guide is no longer needed.

### Migration

No action required for operators already on 2.0 Shape 2 (PR mode) —
upgrade `stamp-cli` on both server and dev machines to 2.0.1, drop the
`stamp-version: 1.x` pin from `.github/workflows/stamp-verify.yml` if
one was added during the bridge window, and the next `stamp review` +
`stamp attest` cycle produces a v3 envelope the Action accepts.
Forward-compatible: 2.0.1 clients work against 2.0.0 servers (the new
response fields are optional on parse); 2.0.1 servers work against
2.0.0 clients (the new fields are additive). See
[`docs/migration-1.x-to-2.x.md`](./docs/migration-1.x-to-2.x.md) for
the updated walkthrough.

---

## 2.0.0 — 2026-05-19

stamp 2.0 ships **server-attested reviews**: the LLM call moves into
stamp-server, which holds its own signing key and signs every verdict. The
operator no longer constructs both sides of "what the LLM saw" and "what
the LLM said" — a forged review now requires forging a server signature.

This is the first major version cut; it's a breaking release. Read
[`docs/migration-1.x-to-2.x.md`](./docs/migration-1.x-to-2.x.md) for the
operational walkthrough and [`docs/plans/server-attested-reviews.md`](./docs/plans/server-attested-reviews.md)
for the full design rationale.

### Why 2.0 is direct-GA

No alpha / beta / rc cuts. Milestones M3 (merge folds v4 envelope), M4
(pre-receive v4 verification + path_rules + multi-sig collection),
M5 (local-only `--plan` / `--headless`), and M6 (deprecation messaging +
release prep) all landed on `main` ahead of this cut, with the AGT-354
v4 round-trip E2E harness covering the verifier chain end-to-end (1086
tests passing at GA). The `next` dist-tag convention for future majors
is documented in [`CONTRIBUTING.md`](./CONTRIBUTING.md).

### Trust model

- **`schema_version: 4` attestation envelope** ([`src/lib/attestationV4.ts`](./src/lib/attestationV4.ts)).
  Each per-approval slot carries: server-signed verdict, prompt hash, diff
  hash, server key id, trusted-keys manifest snapshot hash, and the
  operator's outer signature. v3 envelopes remain readable for historical
  verification; v2 is rejected (the 2026-04-27 self-review-attack fix made
  v2 structurally unsafe).
- **Trust capabilities** (`admin`, `operator`, `server`) declared in
  `.stamp/trusted-keys/manifest.yml`. A single key may carry multiple
  capabilities. The manifest's canonical-JSON snapshot hash is bound into
  every attestation, enabling **lenient revocation**: revoking a key
  blocks future merges without invalidating past ones.
- **Server-signed verdicts.** Stamp-server's `stamp-review` SSH verb
  fetches the canonical reviewer prompt from its own bare repo, calls
  Anthropic, and returns a verdict signed by the server's review-signing
  key. The operator's machine never sees the prompt the server used.
- **Role-gated `.stamp/**` changes.** `path_rules` in
  `.stamp/config.yml` require `admin`-capability signatures for changes
  to trust-anchor paths. The reviewer cycle is bypassed for these paths
  (reviewers structurally can't approve their own prompt changes).
- **Trust-anchor multi-sig collection.** `stamp admin sign --pending`
  collects counter-signatures in a git notes-ref
  (`refs/notes/stamp-trust-anchor-sigs`), folded into the v4 envelope at
  merge time. Notes are mutable, keyed by commit SHA, so re-signing flows
  don't require everyone to re-sign each time a sig is added.

### New surface

- **`stamp review`** (trusted mode) calls stamp-server's SSH verb when
  `review_server` is configured; persists the signed approval.
- **`stamp review --plan`** emits a structured plan for a parent Claude
  Code session; the local-only iteration path, no attestation claim.
- **`stamp review --headless`** direct-Anthropic call from the operator's
  workstation for cron / git-hook contexts. Local-only, no attestation.
- **`stamp init --migrate-to-server-attested`** scaffolds
  `.stamp/trusted-keys/manifest.yml`, `path_rules`, and `review_server`
  config in an existing 1.x repo.
- **`stamp admin sign --pending [<sha>]`** collects admin counter-sigs
  for in-flight `.stamp/**` changes.
- **`stamp admin revoke <fingerprint>`** removes a key from the manifest.
- **`stamp admin add-key <pubkey> --capabilities <list> --name <name>`**
  adds a key. Refuses any PEM lacking `-----BEGIN PUBLIC KEY-----`
  (closes a foot-gun where a typo'd path to the private key would copy
  the private file into `.stamp/trusted-keys/`).
- **`stamp admin list-keys`** displays manifest entries.
- **PR-mode mirror workflow.** `stamp init --pr-mode` installs
  `.github/workflows/stamp-mirror.yml`; the GitHub-primary deployment
  shape (Shape 2). `stamp/verify-attestation@v1` validates v4
  attestations as a required PR check.

### Removed

- **Reviewer file-access tools.** `tools_sha256`, `mcp_sha256`, and
  `tool_calls` envelope fields are no longer produced; Phase 1 reviewers
  see only the diff. `tools` / `mcp_servers` in reviewer prompts are
  warned and ignored.
- **MCP integrations.** Linear / Notion / etc. MCP servers are not wired
  into Phase 1 reviewers. If you relied on a reviewer that reconciled
  against an external system, see the migration guide FAQ.
- **`stamp review` fall-through to local LLM.** In 1.x, missing
  `review_server` falls through to the local Claude Agent SDK; in 2.x
  it errors with a pointer to `--plan` or `--headless`.

### Migration

The 1.x → 2.x upgrade is **per-repo and additive**:

1. Upgrade stamp-server to the 2.x-capable build (`ANTHROPIC_API_KEY`
   plus the review-capability env vars).
2. Capture the server's review-signing pubkey via
   `stamp-server-pubkey --review-signing`.
3. For each repo: commit the pubkey to `.stamp/trusted-keys/`,
   `stamp init --migrate-to-server-attested`, land the migration commit
   through the existing 1.x reviewer flow. From the next commit, v4
   enforcement is live.

Past v2 / v3 attestations on already-merged commits remain verifiable
indefinitely. The bridge release (final 1.x) accepts both models
side-by-side per-repo so teams can migrate incrementally.

### Deployment shapes

Three shapes supported (pick deliberately — guarantees differ):

| Shape | Origin | Enforcement |
|---|---|---|
| **Server-gated** (Shape 1) | stamp-server you deployed | Pre-receive hook rejects unstamped pushes |
| **PR mode** (Shape 2) | GitHub | GitHub Action `stamp/verify-attestation@v1` as required check |
| **Local-only** (Shape 3) | Anywhere | None — `--plan`/`--headless` produce no attestation |

### npm dist-tags at GA

- `latest` → `2.0.0`
- `legacy-1` → `1.10.0` (final 1.x; security patches only going forward)
- `next` — unused for this cut; reserved for future major prereleases

### Carry-forwards (resolved in 2.0.1)

- **AGT-355** — server-side production of the extended PR-attestation v3+
  blob in Shape 2. Shipped in 2.0.1; see the [2.0.1 entry](#201--2026-05-19)
  above for the upgrade path.

---

## Pre-2.0 history

The 1.x line shipped via `@openthink/stamp@0.1.0` through `@openthink/stamp@1.10.0`.
Notable milestones:

- **1.6.0** — PR-check mode (third deployment shape via GitHub Actions);
  `stamp attest` keys on git patch-id; `stamp/verify-attestation@v1.6.0`
  Action.
- **1.2.0** — per-reviewer model selection via
  `~/.stamp/config.yml`.
- **1.1.0** — STAMP-RETRO stdout fences for iterative learning loops with
  `@openthink/team`.
- **0.7.2 → 1.0** — multi-user onboarding, invites, membership store,
  `stamp users` / `stamp trust` surface.

For per-release detail prior to 2.0, see `git log` and the
[`docs/ROADMAP.md`](./docs/ROADMAP.md) milestone history.
