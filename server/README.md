# stamp server

A minimal Docker image that runs a bare git server with `sshd` and the
`stamp-verify` pre-receive hook installed. Any git client with SSH access
can push to it; the hook enforces stamp-cli's verification rules on the
protected branches defined in each repo's committed `.stamp/config.yml`.

## What's in the image

- `git` + `openssh-server` + `nodejs` 24 (Alpine-based, ~200 MB)
- `/etc/stamp/pre-receive.cjs`, `/etc/stamp/post-receive.cjs` — the built hooks
- `stamp-gate` — every SSH session's forced command; serves git and the verbs listed under "SSH access model"
- `/etc/stamp/reviewers/` — canonical reviewer prompts (`security.md`, `standards.md`, `product.md`), bundled at build time from `server/reviewers/` in the repo
- `/usr/local/bin/setup-repo.sh` — bootstrap script
- `/usr/local/bin/new-stamp-repo <name>` — one-line repo provisioner
- `/usr/local/bin/resync-mirror <name> [<branch>...]` — re-run the GitHub
  mirror leg for a repo's current branch tip(s) (recovery after a failed
  mirror push; see "GitHub mirror" below)
- `/usr/local/bin/list-stamp-repos` — enumerate the live bare repos under
  `/srv/git/`, one `<name>.git` per line (backs `stamp server-repos list`;
  a verb rather than a raw `ls` because the git user's shell is `git-shell`)
- `/usr/local/sbin/stamp-break-glass` — root-only recovery CLI that adds or
  re-promotes a key in the membership DB (see [Locked out](#locked-out-break-glass))
- `/usr/local/sbin/stamp-sign-approval` — root signing helper (not an SSH
  verb). When review attestation is on (`ANTHROPIC_API_KEY` set), the
  review-signing key at `/srv/git/.stamp-state/review-signing-key.pem` is
  `root:root 0600` and the git user cannot read it. `stamp-review` signs
  each approval by piping it to `sudo -n stamp-sign-approval`, which is the
  only sudoers rule for it and takes no arguments. The helper signs only a
  well-formed, current approval under its own key, and each signature
  appears in the container log as `stamp-sign-approval: signed …`. The
  boot fails if the key has any other owner or mode. A key that an older
  image left git-owned is re-owned to `root:root` on the first boot of
  this image.
- `/usr/local/sbin/stamp-http-server` — the HTTP listener (port 8080:
  invite accept, prompts webhook, peer endpoints). Runs as the unprivileged
  `stamp-http` user with an allowlisted environment; see
  [What the HTTP listener can reach](#what-the-http-listener-can-reach)
- `/usr/local/sbin/stamp-enroll` — the invite-redemption broker (AGT-2878).
  The listener can't write `users.db`; it pipes each `/invite/accept`
  request to this broker as `git` through one no-argument sudoers rule. The
  broker takes the role from the invite alone. Not an SSH verb
- `/usr/local/sbin/stamp-workers` — the git-user background workers (prompts
  poll and webhook-triggered refresh, trash sweep). Opens no socket
- `/entrypoint.sh` — bootstraps the membership DB from `AUTHORIZED_KEYS` on
  first boot, writes the operator pub key from env, starts the HTTP listener
  and the workers, then boots sshd

## Reviewer prompts

The Docker image bundles canonical reviewer prompts at `/etc/stamp/reviewers/<name>.md`. The SSH-invoked `stamp-review` command reads them from this path at review time, computes `sha256(bytes)`, and includes that hash in the signed verdict. The hash is what gives the server its "operator controls prompt bytes" trust property — substituting a prompt at runtime would change the hash and break downstream verification.

**Path resolution.** The pipeline reads `${STAMP_PROMPTS_DIR:-/etc/stamp/reviewers}/<reviewer>.md`. The reviewer name is validated against `REVIEWER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/` before path construction (`src/server/promptFetch.ts`), so `--reviewer` cannot be used to traverse out of the configured directory.

> **`STAMP_PROMPTS_DIR` is enforced at boot (AGT-411).** Setting this var to a non-default path in production is now a hard startup failure. The server will exit non-zero with an error message when `STAMP_PROMPTS_DIR` is non-default and `STAMP_ENV` is absent or `production`. To use a custom prompts directory in a non-production environment (CI, fixture runs), you must set **both** `STAMP_ENV=dev` (or `=test`) **and** `STAMP_PROMPTS_DIR_INSECURE_TEST_ONLY=1`. Never set these on a production deployment.

**Expected permissions.** `0755` on the directory, `0644` root:root on the `*.md` files. World-readable is required so the `git-shell` user that runs `stamp-review` can read without elevation; the `chmod` is enforced by the Dockerfile at build time. Do not mount this path from a host volume in production — the trust property depends on the prompts being baked into the image, not supplied at runtime by an unprivileged actor.

**Boot inventory.** `entrypoint.sh` emits a one-line stderr inventory at startup listing which `*.md` files are present in `/etc/stamp/reviewers/` (visible via `docker logs` / Railway logs). Helpful for confirming an image variant shipped the expected prompt set without `exec`'ing into the container.

**Changing prompts.** Edit `server/reviewers/<name>.md` in your fork of this repo, then rebuild the image and redeploy. The committed source is what every container of a given image tag has — prompts are part of the image tag's identity. There is no live-edit / hot-reload path on purpose; live editing would let a server operator modify what the LLM sees AFTER an attestation was signed against a different prompt, defeating the verifier's ability to bind a verdict to a specific prompt hash.

**Adding a new reviewer.** Add `server/reviewers/<newname>.md` (the file's basename is the reviewer's name as referenced in per-repo `.stamp/config.yml`). Per-repo configs reference the reviewer by name only — there is no `prompt:` path field; the server's bundled prompt is the canonical source. Rebuild + redeploy so the image carries the new file.

**Versus the per-repo `.stamp/reviewers/` path.** In Shape 1 and Shape 2 deployments (see [`docs/migration-1.x-to-2.x.md`](../docs/migration-1.x-to-2.x.md)), reviewer prompts live in each reviewed repo under `.stamp/reviewers/<name>.md` and stamp-server fetches them from its bare clone of the repo at base_sha. In Shape 4 deployments (no code transfer), the prompts in `/etc/stamp/reviewers/` are the canonical source and the reviewed repo does NOT carry `.stamp/reviewers/*.md`. The two paths are deliberately separate file trees — operators don't mount Shape-1/2-style per-repo prompts into `/etc/stamp/reviewers/`.

## Phase B — external prompts via webhook

**Skip this section if you don't want external prompts.** Phase B is purely opt-in. If you don't set `STAMP_PROMPTS_REPO_URL`, the server keeps using the image-bundled prompts at `/etc/stamp/reviewers/` (the Phase A path documented above) with zero behavior change. Phase B layers a second prompt source on top of that fallback; nothing about Phase A's posture is removed.

### What Phase B gets you

Decouples reviewer-prompt source from the stamp-server image so you can iterate on prompts without redeploying the server. Prompts live in a separate github repo (e.g. `your-org/stamp-reviewers`); the stamp-server maintains a local cache populated automatically by a github webhook fired on every push to that repo. Per-request review latency is unchanged (server reads from local cache); freshness lag is webhook-delivery time (sub-second in normal operation).

| | Phase A (bundled) | Phase B (external repo) |
|---|---|---|
| Prompt source | `/etc/stamp/reviewers/*.md` baked into the image | Local cache at `/srv/git/.prompts-cache/` populated from a github prompts repo |
| Edit cycle | Edit `server/reviewers/<name>.md` + rebuild + redeploy | Push to the prompts repo (webhook fires; cache refreshes) |
| Latency at review time | `readFileSync` | `readFileSync` (identical — only the upstream provisioning channel differs) |
| Threat model | Operator controls prompt bytes via image build | Operator controls prompt bytes via the prompts repo + HMAC-signed webhook |
| Per-repo overrides | None | Optional `<org>/<repo>/<reviewer>.md` in the prompts repo |

The trust property carried forward from Phase A — *the server controls which prompt bytes get fed to the LLM* — extends here to: *the server controls which prompt bytes get fed to the LLM, sourced from a github repo the server operator controls.* The server's logical authority is unchanged; only the storage layer is virtualized.

### Prompts repo layout

A conventional `stamp-reviewers`-style repo looks like:

```
default/security.md
default/standards.md
default/product.md
your-org/your-repo/security.md       # optional per-repo override
your-org/your-repo/standards.md      # optional per-repo override
```

`default/<reviewer>.md` is the canonical fallback for any reviewed repo. The optional per-repo path is consulted first when the SSH verb carries `(org, repo)` context: `getPromptPath` in `src/server/prompts-cache.ts` looks for `<cacheRoot>/<org>/<repo>/<reviewer>.md`, and falls through to `<cacheRoot>/<reviewer>.md` if the override doesn't exist. Per-repo overrides are entirely optional; many deployments will only ever ship the `default/` tree.

> **Per-repo overrides need a repo grant.** The `--org`/`--repo` a client sends are chosen by the caller. The server signs the pair into the approval as `repo_id: <org>/<repo>`, and a repo that declares top-level `repo_id:` in `.stamp/config.yml` refuses approvals signed for any other id (see the main README, "Binding approvals to the repo"). Which override applies is still decided here: the server applies an override only to callers authorized for that pair: owners and admins always, members only when granted it with `stamp users grant <name> --repo <org>/<repo>` (or `<org>/*` for the whole org). A member with no grants can still review under the default prompts, but a review that names a repo with an override is refused (exit 3) rather than run under a different prompt. Once a member has any grant, they can review only the repos they are granted. See "Manage members" below.

> **Note on the `default/` prefix.** The path inside the cache is determined by `getPromptPath`'s fallback logic, which reads `<cacheRoot>/<reviewer>.md` when no per-repo override is present. The `default/` directory convention in the prompts repo therefore needs to be flattened into the cache root at populate time — see "Migrating bundled prompts" below for the recommended layout if you're seeding the repo from `server/reviewers/`.

### Webhook configuration (on the prompts repo)

On the github prompts repo, configure a webhook (Settings → Webhooks → Add webhook):

| Field | Value |
|---|---|
| Payload URL | `https://<your-stamp-server-host>/webhook/prompts` |
| Content type | `application/json` |
| Secret | Generate fresh; same value goes into `STAMP_PROMPTS_WEBHOOK_SECRET` on the server (see env-var table below). Use `openssl rand -hex 32` or equivalent. |
| SSL verification | Enable (Railway / Fly / equivalent terminate TLS at their edge proxy) |
| Events | "Just the `push` event" — no other events needed |
| Active | ✓ |

The server validates `X-Hub-Signature-256` against the request body using HMAC-SHA256 with this shared secret. A valid signature returns `202 Accepted` fast (background `git fetch` continues after the response); an invalid signature returns `401 invalid_signature` and logs the delivery ID + remote address (but never the bad signature itself). The route also coalesces deliveries within a 5-second window so burst pushes (e.g. squash-merge + tag push) don't trample each other.

### Private-repo deploy-key flow

If the prompts repo is private, the stamp-server needs SSH access via a github deploy key. The flow mirrors the existing `stamp-ensure-repo-key` posture: **operators upload the private half themselves; the server never auto-generates this key.**

1. **Generate the keypair locally** (or anywhere convenient):
   ```sh
   ssh-keygen -t ed25519 -N "" \
     -f ./prompts_repo_key \
     -C "stamp-prompts@<your-server-host>"
   ```
2. **Register the public half** as a deploy key on the prompts repo (Settings → Deploy keys → Add deploy key). **Read-only access is sufficient** — the stamp-server only ever fetches; it never pushes back.
3. **Drop the private half into the stamp-server's volume.** The default path the server checks is `/srv/git/.ssh-client-keys/prompts_repo_key`. The directory is created at boot (`server/entrypoint.sh`), owned `root:git` mode `0750`, so the git user can READ + traverse but cannot CREATE or DELETE entries. Upload the file via your platform's volume-mount mechanism (Railway: web console shell into the container; Fly: `fly ssh console`; self-hosted Docker: `docker cp`). The file itself should be mode `0600` git-owned, matching the existing `github_ed25519` mirror-push key alongside it.
4. **Leave `STAMP_PROMPTS_DEPLOY_KEY_PATH` unset** if the key is at the default path: the boot-time clone, the entrypoint's `git:git 0600` re-pin of the key, and the runtime refreshes all use the default when a key is there. Set it only if you stored the key somewhere else.

If `STAMP_PROMPTS_DEPLOY_KEY_PATH` is set but the file is missing at boot, `entrypoint.sh` aborts startup with:

```
error: STAMP_PROMPTS_DEPLOY_KEY_PATH=/srv/git/.ssh-client-keys/prompts_repo_key does not exist on the volume; provision the private SSH key (mirroring the stamp-ensure-repo-key flow) and redeploy. Never auto-generated.
```

HTTPS URLs bypass the deploy key entirely — github's TLS handles host verification and you can leave `STAMP_PROMPTS_DEPLOY_KEY_PATH` unset. Use HTTPS for public prompts repos; use SSH + a deploy key for private repos.

### Env-var reference

All Phase B configuration is via env vars on the stamp-server deployment (Railway: Settings → Variables; equivalents on other platforms):

| Var | Required | Default | Purpose |
|---|---|---|---|
| `STAMP_PROMPTS_REPO_URL` | Yes (to enable Phase B) | unset | `https://github.com/owner/name.git` or `git@github.com:owner/name.git`. Unset = stay on Phase A bundled prompts. |
| `STAMP_PROMPTS_REPO_REF` | No | `main` | Branch or tag to track on the prompts repo. |
| `STAMP_PROMPTS_ALLOWED_SIGNERS` | No (strongly recommended) | unset | OpenSSH `allowed_signers` file. When set, a fetched tip is accepted only if `git verify-commit` finds an SSH signature by a listed key; otherwise the cache keeps its last verified commit (AGT-2249). Unset logs a boot warning. |
| `STAMP_PROMPTS_WEBHOOK_SECRET` | Yes (to accept webhook deliveries) | unset | HMAC-SHA256 shared secret. Must match the github webhook config. Missing = `503 webhook_secret_unconfigured` on every delivery. |
| `STAMP_PROMPTS_DEPLOY_KEY_PATH` | Conditional | `/srv/git/.ssh-client-keys/prompts_repo_key` (used when a key is there) | Private SSH key for SSH URLs to private repos. Unset: boot and runtime refreshes use the default path if a key exists there, else no key. Path must exist at boot when set explicitly. |
| `STAMP_PROMPTS_CACHE_ROOT` | No | `/srv/git/.prompts-cache` | Directory for the local cache. The boot-time clone, `stamp-workers` and `stamp-review` all use it. It must be a dot-dir directly under `/srv/git` (on the persistent volume, so the cache survives redeploys, and never served by the SSH gate) other than the server's own `.ssh-host-keys`, `.ssh-client-keys`, `.stamp-state` and `.trash`; any other value fails the boot. |
| `STAMP_PROMPTS_POLL_INTERVAL_SEC` | No | `3600` (1 hour) | Periodic-poll backstop interval in seconds. Floor `5` (values 1–4 are clamped up with a warn line). Literal `"0"` disables polling entirely. Non-integer / negative / whitespace values fall back to the default with a warn line — see "Periodic-poll backstop" below. |
| `STAMP_PROMPTS_KNOWN_HOSTS_PATH` | No | `/etc/ssh/ssh_known_hosts` (bundled `server/github-known-hosts`) | Override for self-hosted github enterprise. Standard github.com deployments don't need this. |
| `STAMP_PROMPTS_DIR` | No (Phase A only) | `/etc/stamp/reviewers` | Phase A bundled-prompts fallback path. **IGNORED when `STAMP_PROMPTS_REPO_URL` is set** — Phase B mode reads from the cache root above. **Setting a non-default value fails the boot in production** (AGT-411). |
| `STAMP_ENV` | No | *(treated as `production` when absent)* | Deployment role. Set to `dev` or `test` only in non-production environments. When absent or set to `production`, the server treats itself as production and enforces all production-only restrictions (e.g. `STAMP_PROMPTS_DIR` override refusal). |
| `STAMP_PROMPTS_DIR_INSECURE_TEST_ONLY` | No | unset | **Test environments only.** Must be set alongside `STAMP_ENV=dev` or `STAMP_ENV=test` to permit a non-default `STAMP_PROMPTS_DIR`. Rejected in production (boot failure if set). Never configure on a production deployment. |

> **Literal-`"0"` invariant for `STAMP_PROMPTS_POLL_INTERVAL_SEC`.** Only the exact string `"0"` disables polling. `"00"`, `"000"`, `"-0"`, surrounding whitespace, and any malformed value fall back to the 3600-second default with a `warn` line in the boot log. This is deliberate: silent-disable on a fat-fingered value (e.g. `" 0"` from a copy-paste) is exactly the failure mode we want to avoid. If you mean "don't poll," type `0` with no whitespace.

### First-boot expectations

After setting the env vars and triggering a redeploy, container logs should show (in order, interleaved with sshd's own startup output):

1. **Phase A inventory** (unchanged — always logged):
   ```
   reviewer prompts available: product.md,security.md,standards.md
   ```
2. **Cache-root and deploy-key checks**: a `STAMP_PROMPTS_CACHE_ROOT` that isn't an allowed dot-dir aborts the boot with `error: STAMP_PROMPTS_CACHE_ROOT=... is not allowed`. If `STAMP_PROMPTS_DEPLOY_KEY_PATH` is set: silent on success; if the file is missing, the boot aborts with the `error: STAMP_PROMPTS_DEPLOY_KEY_PATH=... does not exist on the volume` message documented above.
3. **Cache populate pre-flight** (`prompts-cache:` prefix):
   ```
   prompts-cache: populating cache at /srv/git/.prompts-cache from git@github.com:your-org/stamp-reviewers.git@main (deploy key: /srv/git/.ssh-client-keys/prompts_repo_key)
   ```
4. **Cache ready** (after `git clone` completes — typically sub-second to a few seconds):
   ```
   prompts-cache: ready (cacheRoot=/srv/git/.prompts-cache sha=<40-hex> files=<comma-list>.md)
   ```
   The `files=` list enumerates `*.md` files directly inside `cacheRoot` — useful for confirming the prompts repo's `default/` layout matches what the lookup expects. If you see `files=<none>` here but expected files, your prompts repo probably has a `default/` directory the cache wasn't flattened into — see "Migrating bundled prompts" below.
5. **HTTP listener up** (port 8080, unchanged from Phase A):
   ```
   stamp-http-server <ts> info listening on :8080
   ```
6. **Periodic-poll worker** (when `STAMP_PROMPTS_REPO_URL` is set AND interval > 0). It runs in the `stamp-workers` process, not the listener:
   ```
   stamp-workers <ts> info prompts-poll: started (interval=3600s, url=..., ref=main, cacheRoot=/srv/git/.prompts-cache)
   stamp-workers <ts> info prompts-trigger: watching /run/stamp-http/prompts-refresh
   ```
   Or, if explicitly opted out:
   ```
   stamp-workers <ts> info prompts-poll: disabled (STAMP_PROMPTS_POLL_INTERVAL_SEC=0)
   ```

Absence of any `prompts-cache: ready` line on boot means the boot-time populate didn't run — `STAMP_PROMPTS_REPO_URL` is unset and the server is still on Phase A. Absence of any `prompts-poll: started` line on boot when `STAMP_PROMPTS_REPO_URL` IS set means the worker was gated off (interval=0) or the env-var resolution fell back to default with a warn-line first.

### Periodic-poll backstop

In addition to webhook-driven refreshes, the stamp-server runs a periodic-poll worker that calls `cloneOrFetchPromptsCache` on a configurable interval. This is a backstop for missed webhook deliveries (github can retry-then-give-up on 5xx for 24h; a network partition longer than that would otherwise strand the cache). The default interval is 3600s (one hour), tunable via `STAMP_PROMPTS_POLL_INTERVAL_SEC`.

The poll worker is a no-op unless BOTH `STAMP_PROMPTS_REPO_URL` is set AND `STAMP_PROMPTS_POLL_INTERVAL_SEC` is non-zero. Phase A deployments see no behavior change.

Production log lines (grep on `prompts-poll:`):

| Log line | Meaning |
|---|---|
| `prompts-poll: started (interval=Ns, url=..., ref=..., cacheRoot=...)` | Boot-time confirmation that the worker armed |
| `prompts-poll: disabled (STAMP_PROMPTS_POLL_INTERVAL_SEC=0)` | Explicit opt-out confirmation |
| `prompts-poll: refresh ok sha=<40-hex> at=<iso8601>` | One successful tick |
| `prompts-poll: refresh failed: <message>` | Transient failure; next tick will retry |
| `prompts-poll: skipping tick — previous refresh still in flight` | Defensive skip (e.g. a slow git fetch over a saturated link) |

The poll worker and webhook-triggered refreshes both run in the `stamp-workers` process and share its refresh state and the cache module's own coalescing — concurrent poll + webhook calls collapse to a single git fetch. The listener only verifies the webhook signature and then replaces the trigger file `/run/stamp-http/prompts-refresh`; `stamp-workers` notices it within a second and logs `webhook/prompts refresh start delivery=<id>` / `refresh ok`.

For webhook-only mode (no periodic polling, e.g. dev deploys where the hourly tick clutters logs), set `STAMP_PROMPTS_POLL_INTERVAL_SEC=0` explicitly.

### Threat model

Adapted from the project README's mitigations table:

| Threat | Mitigation |
|---|---|
| Malicious client supplies prompt bytes via SSH verb | Same as Phase A: client supplies only `--reviewer` (a name); server reads file content from its own cache. Client cannot influence file contents. |
| Attacker spoofs webhook delivery | HMAC-SHA256 validation on every request. Secret never leaves stamp-server + github webhook config. Rejected deliveries logged with delivery ID + remote address (never the bad signature itself). |
| Compromised prompts repo (e.g. github account compromise) | With `STAMP_PROMPTS_ALLOWED_SIGNERS` set, a pushed commit not signed by a listed key is refused and the last verified prompts stay in use (AGT-2249). Without it: **operator responsibility — see below**; a compromise there propagates into the LLM prompts the server uses. |
| Webhook delivery missed / delayed → stale cache | Periodic-poll backstop (default 3600s) refreshes from origin even without webhook traffic. Operator can also confirm freshness by grepping `prompts-poll: refresh ok` in logs. |
| MITM on the prompts-repo clone/fetch | HTTPS URL: github's TLS handles it. SSH URL: deploy key + `StrictHostKeyChecking=yes` against the pinned `server/github-known-hosts` file (overridable via `STAMP_PROMPTS_KNOWN_HOSTS_PATH` for self-hosted github enterprise). |
| Cache corruption / partial fetch | Atomic refresh: clone to `<cacheRoot>.tmp`, `rev-parse HEAD` to confirm, then POSIX `rename(2)` to commit. Mid-fetch failure leaves the existing `<cacheRoot>` untouched. |

**Operator responsibilities** (you own these — they are NOT mitigated by the stamp-server code):

- **Branch protection on the prompts repo's tracked branch** (typically `main`). The server fetches whatever the configured ref points to; any commit that lands there becomes the new reviewer prompts on the next refresh. Use github's branch protection rules + ruleset to require PR review + status checks on the prompts repo, the same way you protect your code repos.
- **Signed commits on the prompts repo (strongly recommended).** Set `STAMP_PROMPTS_ALLOWED_SIGNERS` to an OpenSSH `allowed_signers` file listing the keys allowed to sign prompts-repo commits (one `<principal> <key-type> <base64>` line per key, the format `git config gpg.ssh.allowedSignersFile` takes). The server then runs `git verify-commit` on every fetched tip — at boot, on each webhook and each poll — and refuses any tip that is not signed by a listed SSH key. A refused tip never reaches the cache: the server keeps serving the last verified commit and logs the refusal (a boot with no verified cache yet fails). Sign prompts commits with `git -c gpg.format=ssh -c user.signingkey=<key> commit -S`. Keep the file root-owned and read-only to the git user (e.g. baked into the image or under `/etc/stamp/`); boots without it log a warning that the prompts are trusted unverified.
- **Webhook secret rotation.** Rotate the shared secret periodically: generate a new value, update the github webhook config FIRST (github accepts both old and new during a brief overlap if you save twice in quick succession), then update `STAMP_PROMPTS_WEBHOOK_SECRET` on the server and redeploy. No special tooling — operators rotate by editing the env var + github webhook config.
- **Deploy-key custody.** The private half on the volume is recoverable by anyone who can read the volume (e.g. platform support, anyone with `docker exec` equivalent). Treat it the same way you treat `GITHUB_BOT_TOKEN`.

### Troubleshooting

**Webhook deliveries return `401 invalid_signature`.**

The HMAC over the request body didn't match the expected digest. Most common causes:

- `STAMP_PROMPTS_WEBHOOK_SECRET` on the server doesn't match the secret you typed into the github webhook config. The values are case-sensitive and whitespace-sensitive. Regenerate fresh on both sides if in doubt.
- A reverse proxy in front of the server is rewriting the body (e.g. JSON-reformat, charset translation). The HMAC is over the raw wire bytes; any transformation breaks it. Railway / Fly's default proxy is transparent and doesn't cause this.

Server log (look in container logs, grep on `webhook/prompts`):

```
stamp-http-server <ts> warn webhook/prompts delivery=<uuid> from=<remote-addr> rejected: invalid signature
```

The delivery ID matches github's webhook delivery log (Settings → Webhooks → Recent Deliveries → click into a delivery). The supplied signature is **not** logged on purpose — it has no diagnostic value and writing attacker-controlled bytes into the log stream would be a foot-gun.

**Webhook deliveries return `503 webhook_secret_unconfigured`.**

`STAMP_PROMPTS_WEBHOOK_SECRET` env var is unset on the server. Set it, redeploy. Github will retry on 5xx for ~24 hours so the missing-secret window is recoverable.

**Webhook deliveries return `503 prompts_repo_url_unconfigured`.**

HMAC validated but `STAMP_PROMPTS_REPO_URL` is unset on the server — the secret is configured but the server doesn't know what to fetch. Set the URL, redeploy.

**Cache is stale (recent prompts repo push not reflected in reviews).**

1. Check the github webhook delivery log (Settings → Webhooks → Recent Deliveries on the prompts repo). A red ✗ here means the delivery never reached the server — check the URL, the SSL cert, and the network path.
2. Check the stamp-server's container logs. A successful delivery shows `webhook/prompts refresh ok sha=<hex> at=<iso>`; a failed refresh shows `webhook/prompts refresh failed delivery=<id>: <reason>`.
3. If both look healthy, the periodic-poll line `prompts-poll: refresh ok sha=...` should appear on the next tick (default 3600s). Grep for it; the SHA there matches the prompts repo's current `HEAD` of the tracked ref.

**Manually trigger a refresh.**

Two ways:

- **From github** — Settings → Webhooks → Recent Deliveries → pick any recent delivery → "Redeliver." The server processes it the same way as the original, including the 5-second coalescing window. This is the cleanest path because it tests the full webhook chain (signature validation, route handler, cache module).
- **From the container** — `docker exec` (or platform equivalent) into the container and run a `git fetch + checkout` against the cache directly. The atomic-refresh and coalescing guarantees still hold (the cache module's lock file at `/srv/git/.prompts-cache.refresh.lock` serializes concurrent callers cross-process). Use this only for one-off debugging — operator-driven config changes should go through the github push channel so the audit trail lives in the prompts repo.

**Boot fails with `error: STAMP_PROMPTS_DEPLOY_KEY_PATH=... does not exist on the volume`.**

The env var is set but no private key file is present at the named path. Provision the file (see the "Private-repo deploy-key flow" section above). Until the file lands on the volume, the server refuses to boot — better than booting with broken prompts.

**Boot fails with `error: prompts-cache populate failed: <git error>`.**

`STAMP_PROMPTS_REPO_URL` is set but the first-boot clone failed. Common causes:

- The deploy key's public half isn't registered on the prompts repo (or was removed). Re-register it; github responds with a clear "Repository not found" via SSH that propagates into the error message.
- The configured `STAMP_PROMPTS_REPO_REF` doesn't exist on the prompts repo. Check spelling; default is `main`.
- The prompts repo URL has a typo (HTTPS vs SSH, wrong owner/name).

The error message includes the failing git command's stderr — read it carefully before assuming a config issue.

**Boot logs `WARNING: stamp-seed-users failed` after `Error: attempt to write a readonly database`, or `stamp-break-glass` fails the same way.**

The host kernel has `fs.protected_regular = 2` (Railway does; check with
`cat /proc/sys/fs/protected_regular` in the container). With it, an open
with `O_CREAT` of an existing file in a sticky, group-writable directory is
refused unless the caller owns the file or the directory, root included.
`users.db` is `git:stamp-db` in the `root:git 3771` state dir, so a root
process that opens it with sqlite's default create flag gets a read-only
connection. Images from before this fix did that; the server opens an
existing DB through a `?mode=rw` URL now, which uses no `O_CREAT`. Rebuild
and redeploy the image. Until then, SSH verbs keep working (they run as
`git`, the file's owner), but the boot seed and break-glass cannot write.
The sysctl is not namespaced, so a container cannot change it, and Docker
Desktop runs `0`, which is why local runs don't show the failure.

A root writer that dies in the middle of a write can leave a root-owned
`users.db-journal`, which the `git` user cannot roll back, so git-run
writes fail until it is gone. Running `stamp-break-glass list` as root, or
a redeploy (the boot seed), rolls it back.

### Migrating bundled prompts (Phase A → Phase B)

If you're starting from a Phase A deployment whose canonical prompts live in `server/reviewers/*.md` in your fork of this repo, seeding the Phase B prompts repo is straightforward:

1. Create the new github repo (e.g. `your-org/stamp-reviewers`). Public or private; both work.
2. Copy the existing `server/reviewers/*.md` files into the new repo. **Flatten or place at the top level**, not under `default/` — the cache module's `getPromptPath` reads `<cacheRoot>/<reviewer>.md` for the default-path lookup, NOT `<cacheRoot>/default/<reviewer>.md`. If your prompts repo uses the `default/` convention from the project README, the operator-side step is to flatten that into the cache root either via a post-receive script on the prompts-cache side or by laying the files out flat at the repo root from the start. The flat-at-root layout is simpler and is the recommended starting point.
3. Configure the webhook (above).
4. Set the env vars (above).
5. Redeploy. The first boot clones the cache; subsequent edits to the prompts repo trigger webhook refreshes.

Once the Phase B cache is populated and reviews are working against it, the `server/reviewers/*.md` files in your stamp-cli fork become dead weight — the bundled image-bake path still runs (`/etc/stamp/reviewers/` is still populated at build time) but the SSH verb's resolver consults the Phase B cache root instead. Removing the bundled files from the image is not required and there's no rush; the next major release of your fork can clean them up.

### `.stamp/config.yml` shape for Phase B

As of stamp-cli 2.1.0, the per-repo `.stamp/config.yml`'s `reviewers.<name>.prompt` field is **optional**. For Shape 4 / Phase B deployments where the prompts live on the server (either bundled or external-repo), the recommended convention is the empty-object form:

```yaml
reviewers:
  security: {}
  standards: {}
  product: {}
required_reviewers:
  - security
  - standards
```

The empty `{}` declares that the repo requires the reviewer to run but defers prompt-bytes to whatever the server has configured. This is what HiveDB and similar Shape 4 deployments use today. The legacy `prompt: .stamp/reviewers/<name>.md` form is still supported for Shape 1/2 deployments where the prompts live in the reviewed repo itself — see [`docs/migration-1.x-to-2.x.md`](../docs/migration-1.x-to-2.x.md) for the full topology comparison.

## Build locally

From the repo root (not from `server/`):

```sh
docker build -f server/Dockerfile -t stamp-server .
```

## Run locally (test)

```sh
docker run -d \
  --name stamp-server \
  -p 2222:22 \
  -v stamp-data:/srv/git \
  -e AUTHORIZED_KEYS="$(cat ~/.ssh/id_ed25519.pub)" \
  -e OPERATOR_PUB_KEY="$(cat ~/.stamp/keys/ed25519.pub)" \
  stamp-server

# create a repo
ssh -p 2222 git@localhost new-stamp-repo myproject

# clone it from your working machine
git clone ssh://git@localhost:2222/srv/git/myproject.git
```

## Deploy to Railway

1. **Push this repo to GitHub** (or fork and push your own copy).
2. **Create a new Railway project** and connect it to the repo.
3. **Configure the build**:
   - Settings → Build → Dockerfile Path: `server/Dockerfile`
   - Settings → Build → Build Context Path: leave blank (use repo root)
4. **Configure the volume**:
   - Attach a Railway volume to `/srv/git` — this persists your bare repos
     across deployments.
5. **Configure environment variables** (Settings → Variables):
   - `AUTHORIZED_KEYS` — newline-delimited list of SSH public keys for the
     first admins. Start with your own: `cat ~/.ssh/id_ed25519.pub`. **First-boot
     bootstrap only:** on a server whose membership DB is empty, these are
     imported as `role=admin`, once. After that the env var is never read
     again: adding a key to it does not enroll anyone, and removing one does
     not revoke anyone. Manage members with `stamp invites` / `stamp users` —
     see "Onboarding teammates" below.
   - `OPERATOR_PUB_KEY` — the stamp-cli public key that will be seeded as
     the initial trusted signer in each new repo: `cat ~/.stamp/keys/ed25519.pub`.
   - `STAMP_PUBLIC_URL` — required for the invite flow. Set to the
     externally-reachable HTTPS URL of the HTTP listener that Railway
     assigns (Settings → Networking → Public Networking → HTTP, pointing
     at container port `8080`). Example: `https://stamp-cli-production.up.railway.app`.
     `stamp invites mint` bakes this into share URLs; without it, mint
     refuses with a clear error.
   - `GITHUB_BOT_TOKEN` — **optional**. Posts the `stamp/verified` commit
     statuses on a GitHub mirror (see "GitHub mirror" below); mirror pushes
     use the per-repo deploy key. Use a fine-grained PAT (or GitHub App
     installation token) scoped to the mirror repo(s) with *Commit statuses:
     read and write* and an expiry; add `contents: write` only for the HTTPS
     push fallback (no deploy key registered).
   - `STAMP_REVIEWER_MODEL` — **optional** (default `claude-sonnet-5-5`, the
     same id headless mode uses). Anthropic model id the `stamp-review` verb
     sends for every reviewer on this server — e.g. `claude-opus-5` to
     review with a stronger model than the implementers. One value for the
     whole server (per-reviewer choice is a `~/.stamp/config.yml` local-mode
     knob, not a server one). An id that fails the config shape check is
     ignored with a `warning:` line and the default is used, so a typo never
     takes reviews down. Changing it invalidates nothing — the verdict cache
     is keyed on (reviewer, diff, prompt), so a cached verdict from the old
     model is still served for an identical diff+prompt.
   - `STAMP_REVIEWER_THINKING` — **optional** (default off). Server-side
     reviews send the model's thinking-off value (`between_tools` for
     `claude-sonnet-5-5`, `disabled` for models that accept it, nothing for
     adaptive-only models such as `claude-opus-5-5`). Set `1` to send
     nothing and let the model think by its own default. See the README's
     "Extended thinking" section.
   - `MAX_DIFF_BYTES` — **optional** (default `5000000`). Largest diff, in
     bytes, the `stamp-review` verb accepts; a bigger one exits 4. A
     non-positive or non-integer value falls back to the default, and
     `stamp-review` writes a `warning:` line to its stderr saying so, as it
     does for a bad `STAMP_REVIEWER_MODEL`.
   - `REVIEW_TIMEOUT_MS` — **optional** (default `300000`). Per-review
     timeout on the Anthropic call. A bad value falls back to the default
     with the same `warning:` line.

   These reviewer settings, like the API key and the rate caps, reach the
   SSH-invoked `stamp-review` through `/etc/stamp/env`, which the entrypoint
   writes at boot (sshd strips the container env from SSH sessions). A
   value containing a newline is not written (a `warning:` line says so) and
   the verb uses its default. Change one by redeploying the container.
   - `MAX_REVIEWS_PER_HOUR` — **optional** (default `30`). Per-caller
     token-bucket cap on the `stamp-review` SSH verb (AGT-420), bounding
     the Anthropic spend any one enrolled member can drive. `admin`/`owner`
     get 5× this. A bad value falls back to the default (never crashes
     boot). Over-cap calls exit 5 so clients back off.
   - `MAX_INVITES_PER_HOUR` — **optional** (default `10`). Per-admin
     token-bucket cap on `stamp invites mint` (AGT-420), bounding a
     compromised admin key's ability to flood invites.
   - `STAMP_TRASH_TTL_DAYS` — **optional** (default `30`). Soft-deleted bare
     repos in `/srv/git/.trash/` are auto-purged once older than this (AGT-423)
     by a sweep in `stamp-workers` — so a repo "deleted" to erase committed PII
     doesn't linger forever. On-demand purge: `stamp server-repos purge
     --older-than <N>d` (`0d` = all). A bad value falls back to the default.
   - `STAMP_TRASH_SWEEP_INTERVAL_SEC` — **optional** (default `21600`, i.e.
     6h). How often the `stamp-workers` trash sweep runs; `0` disables it (rely on
     the on-demand purge instead).
   - `STAMP_PEER_EVENT_RETENTION_DAYS` — **optional** (default `30`). Peer
     review events and patches in `listener.db` older than this are deleted by
     the hourly retention sweep in `stamp-workers` (AGT-2249). Independently,
     an event's PR content (title, body, changed paths, signing key and
     signature) is dropped from its row an hour after it was broadcast — it
     is only needed until the listener has delivered it. `0` keeps the rows
     forever (content is still dropped). A bad value falls back to the
     default.
   - `STAMP_SERVER_VERDICT_RETENTION_DAYS` — **optional** (default `30`).
     Cached server-side verdicts — including the reviewer prose, which quotes
     the reviewed diff — older than this are deleted by the same sweep. The
     table is only a cache: an expired entry costs one re-review of an
     identical diff. `0` keeps them forever.
6. **Expose port 22** via Railway's TCP proxy:
   - Settings → Networking → Public Networking → TCP Proxy → create one
     pointing at container port 22. Railway gives you a public host +
     high-numbered port (e.g. `ssh.railway.app:12345`).
7. **Expose port 8080** via Railway's HTTP service:
   - Settings → Networking → Public Networking → HTTP → create one
     pointing at container port 8080. Railway terminates TLS at its edge
     and gives you an `https://*.up.railway.app` URL. Plug that into
     `STAMP_PUBLIC_URL`. This is where invitees POST their pubkeys when
     they run `stamp invites accept`.
8. **Point a domain at it (optional)**:
   - CNAME your domain at Railway's TCP proxy host. Note you'll still
     connect on the assigned high port; SSH doesn't do the Host header
     trick HTTP does.

### Connecting from your laptop

Point the `stamp` CLI at your server (writes `~/.stamp/server.yml`):

```sh
stamp server config ssh.railway.app:12345
```

Optionally also pin the SSH host in `~/.ssh/config` so plain
`ssh ssh.railway.app` and `git clone ssh://ssh.railway.app/...` use
the right key:

```sh
cat >> ~/.ssh/config <<EOF
Host ssh.railway.app
  Port 12345
  User git
  IdentityFile ~/.ssh/id_ed25519
EOF

# Provision a new repo
ssh ssh.railway.app new-stamp-repo myproject

# Clone it
git clone ssh://ssh.railway.app/srv/git/myproject.git
```

## Daily workflow

Once a repo exists on the server, stamp-cli handles everything from your
laptop — the server just enforces the hook on pushes.

```sh
git clone ssh://stamp/srv/git/myproject.git
cd myproject
stamp init                          # creates .git/stamp/state.db + keypair
# ...hack on a feature branch...
stamp review --diff main..HEAD      # reviewers give verdicts
stamp status --diff main..HEAD      # gate check
git checkout main
stamp merge my-feature --into main  # signed merge commit
stamp push main                     # hook verifies, main advances
```

## GitHub mirror (optional)

After a successful stamped push lands on the server, a **post-receive hook**
can automatically mirror the ref to a GitHub repo. The stamp server stays
source-of-truth; GitHub becomes a read-only public mirror that deploy
pipelines (Actions, Vercel, Netlify, etc.) can integrate with natively.

### Per-repo config

Commit `.stamp/mirror.yml` at the repo root declaring the GitHub destination:

```yaml
github:
  repo: your-user/your-repo       # GitHub "owner/repo" of the mirror destination
  branches:
    - main
    - "release/*"                  # glob patterns; literal names match exactly
  tags:                            # optional — mirror tags to GitHub too
    - "v*"                         # glob patterns (or `true` for all tags)
```

Only branches and tags whose names match an entry are mirrored — `branches:`
takes the same `*` / `?` glob grammar as `tags:`, so a literal `main` matches
just that branch and `release/*` catches every branch under that prefix.
Other refs are pushed to your stamp server but not to GitHub. The `tags:`
field is optional — when absent or empty, no tags are mirrored (the
pre-0.7.8 behavior).

Tag mirroring exists for repos that publish on tag push (npm `on: push: tags`,
Cargo, PyPI, etc.). Gate those publish jobs on a protected GitHub
environment (required reviewers or a deployment-branch rule) so a tag
pushed straight to the mirror with a leaked mirror credential can't
publish on its own. Without it, `git push origin v1.0.0` lands on the stamp
server but the GitHub action never fires; the workaround was a parallel
`git push github v1.0.0` that bypasses the stamp gate.

### Server-side credentials

The push transport is, in order: the per-repo SSH deploy key that `stamp
provision` registers (the default), the legacy shared deploy key, and only
then HTTPS with `GITHUB_BOT_TOKEN`. With a deploy key in place the token only
posts `stamp/verified` statuses, so scope it to that: a fine-grained PAT (or
GitHub App installation token) limited to the mirror repo(s) with *Commit
statuses: read and write* and an expiry you rotate on. For the HTTPS
fallback it additionally needs `contents: write` on the target repo; the
post-receive hook reads it from `/etc/stamp/env` (written by the entrypoint,
`root:git 0640`; it also holds `ANTHROPIC_API_KEY`) and constructs:

```
https://x-access-token:$GITHUB_BOT_TOKEN@github.com/<owner>/<repo>.git
```

to push the ref.

### GitHub-side protection (recommended)

On the GitHub mirror repo, restrict pushes to `main` — and to every
other branch `mirror.yml` mirrors, e.g. `release/*` — so only your
designated mirror identity (the user/App that owns `GITHUB_BOT_TOKEN`)
can update them. A mirrored branch the ruleset doesn't target can be
pushed to directly, skipping the stamp gate. This ensures the only way
a commit lands on GitHub's `main` is via a verified push through your
stamp server.
Humans with repo access can still fork/PR via GitHub's standard flow,
but those PRs cannot merge — the ruleset blocks everyone except the
bypass actor.

GitHub is phasing out the legacy "Branch protection rules" UI in favor
of **Rulesets** (Settings → Rules → Rulesets). Many newer accounts only
see the Ruleset surface now.

See [`docs/github-ruleset-setup.md`](../docs/github-ruleset-setup.md)
for the full walkthrough (UI + CLI paths, the same-PAT-owner-bypass
footgun, and the machine-user pattern that fixes it). The repo also
ships [`docs/github-ruleset-template.json`](../docs/github-ruleset-template.json)
— a sanitized config you edit (set the bypass actor's numeric ID, and
match its target branches to your `mirror.yml`) and import via
`gh api -X POST /repos/<owner>/<repo>/rulesets --input ...`.

### Behaviors

- Mirror failures do **not** block the stamped push — the stamp main push
  already succeeded by the time post-receive runs. Mirror failures are
  logged to stderr (visible to the client via git's `remote:` prefix).
- A failed mirror leaves GitHub out-of-sync until the next successful push
  or a manual retry. Not data-loss, just staleness. To catch the mirror up
  without waiting for the next real push, run
  `ssh git@<host> resync-mirror <name> [<branch>...]` (or, from a local
  checkout, `stamp push <branch> --resync-mirror`) — it re-feeds the
  current branch tip(s) through the same post-receive hook a push would
  have run. With no branch argument it resyncs the repo's default branch.
- First push to a fresh GitHub repo requires the GitHub repo to already
  exist (create it empty on github.com first).

## Onboarding teammates

The server tracks membership in a sqlite database
(`/srv/git/.stamp-state/users.db`; the path is fixed, and setting
`STAMP_SERVER_DB_PATH` to anything else stops the boot) that's populated
and managed entirely through the `stamp` CLI. Three roles:

| Role     | What it can do                                                       |
|----------|----------------------------------------------------------------------|
| `owner`  | Full control — invite anyone, promote/demote/remove anyone           |
| `admin`  | Invite members, manage members. Cannot create or modify admins/owners |
| `member` | Push/pull/merge on the repos it may use (below; subject to per-repo trust). No user or repo management |

Repo management — `new-stamp-repo`, `delete-stamp-repo` (soft delete and
`--purge`), `restore-stamp-repo`, `purge-trash`, the trash listing
(`stamp server-repos list --trash`) and `resync-mirror` — needs `owner`
or `admin`. A `member` is refused with exit 3 (see
[SSH access model](#ssh-access-model)).

**Which repos a member can use.** Server bare repos have no owner of their
own, so the rule reuses the repo grants (`stamp users grant <name> --repo
<org>/<repo>` or `<org>/*`), matched against the GitHub repo each server
repo mirrors to (`github.repo` in `.stamp/mirror.yml` on its default
branch):

- A member with **no grants** can clone and push every live repo, the same
  single-tenant behaviour as before. `stamp users grants` shows who is
  unscoped.
- A member with **any grant** can clone and push only the repos whose
  `mirror.yml` maps to one of its grants. A repo with no `mirror.yml`
  `github.repo` is closed to scoped members; `list-stamp-repos` is too,
  since it would name repos they can't use.

The trade-off: unscoped is the default so existing single-team servers
keep working on upgrade. To isolate teams, give every member at least one
grant. The mapping lives on the repo's protected default branch, so it only
changes through a reviewed, signed merge.

**SSH access** is gated by membership in this DB (via sshd's
`AuthorizedKeysCommand`). **Signing trust** for a stamp-gated repo is
separate: each repo's `.stamp/trusted-keys/` directory lists whose
stamp-signed merges that repo accepts. The two planes are decoupled —
`stamp users …` covers server access; `stamp trust grant …` covers
per-repo signing trust.

### First-boot bootstrap (admin → owner)

`AUTHORIZED_KEYS` entries are imported on first boot as `role=admin` — only
into an empty membership DB, and only once. The server records that the
bootstrap happened (a marker row in `users.db`) and never imports from the
env var again, so a user you remove stays removed across restarts even if
their key is still listed there. To get a real `owner` you self-promote
once, while no owners exist yet:

```sh
# As the operator whose SSH key is in AUTHORIZED_KEYS:
stamp users promote <your-short-name> --to owner
```

This works exactly once — the server allows admin self-promotion to
owner only when the owner count is zero. After that, owner promotion is
owner-gated like everything else. `<your-short-name>` is the seeded
name, `user-<first 8 hex of your key's hash>` (`stamp users list` shows it).

### Invite a teammate

**Admin/owner side** — mint a single-use invite (15-minute TTL):

```sh
stamp invites mint alice --role member        # or --role admin (owner only)
```

Output is a `stamp+invite://<host>/<token>` URL. Share it via whatever
secure channel you and your teammate trust. The README's recommendation
is [`magic-wormhole`](https://github.com/magic-wormhole/magic-wormhole),
which lets you transport the URL one-shot via a short, easily-spoken
code:

```sh
wormhole send --text "stamp+invite://stamp.example.com/<token>"
# tells you the code, e.g. "7-crossover-clockwork"
# the teammate runs: wormhole receive 7-crossover-clockwork
```

Any other one-shot secure channel works equally well — Signal DM,
1Password share, in-person paste from a laptop. Don't use Slack/email
without considering whether persistent logs are acceptable in your
threat model.

**Teammate side** — redeem the invite:

```sh
# Generate keys if you don't already have them.
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519 -C "<your-handle>@<your-host>"
stamp keys generate                            # generates ~/.stamp/keys/ed25519

# Redeem.
stamp invites accept "stamp+invite://stamp.example.com/<token>"
```

The TUI auto-detects `~/.ssh/id_ed25519.pub` and `~/.stamp/keys/ed25519.pub`,
shows the fingerprints, and asks for confirmation before POSTing to the
server. Result: an enrolled `member` row in the membership DB. Your
teammate can now `git clone`, push, pull from the server.

If they don't have a stamp signing keypair yet, the accept TUI tells
them. They can still clone and push, but without an enrolled stamp key
the server refuses their `stamp pr open` broadcasts and the trust-grant
step below has nothing to pick up; they fix it by accepting a new invite
with `--stamp-pubkey <path>` once the key exists.

**Sanity check:**

```sh
stamp users list
```

Should show the new teammate alongside everyone else.

### Grant signing trust per-repo

SSH access doesn't grant merge authority — that requires the new
operator's stamp signing pubkey to live in each target repo's
`.stamp/trusted-keys/`. Adding a trusted signer is itself stamp-gated,
so the change goes through the usual review cycle.

```sh
cd <stamp-gated-repo>
stamp trust grant alice
# Creates a `stamp-trust/alice` branch + commit with alice's signing
# pubkey under .stamp/trusted-keys/alice.pub. The command prints
# copy-pasteable next steps:
stamp review --diff main..stamp-trust/alice
git checkout main
stamp merge stamp-trust/alice --into main
stamp push main
```

This asymmetry is deliberate: a compromised admin account can enroll a
new member at the server level, but cannot widen any repo's signing
trust without going through the gate. The first trusted-key for any new
operator is always landed by an existing one.

### Manage members

```sh
stamp users list                          # everyone enrolled, sorted by role
stamp users promote <name> --to admin     # owner only
stamp users promote <name> --to owner     # owner only
stamp users demote <name> --to member     # owner only; refuses if it'd zero out ownership
stamp users remove <name>                 # admin removes members; owner removes anyone
stamp users grant <name> --repo acme/prod # admin/owner: allow a member to review acme/prod
stamp users grant <name> --repo acme/*    # ... or every repo in the acme org
stamp users revoke <name> --repo acme/prod
stamp users grants <name>                 # admins: anyone; members: themselves
```

Repo grants scope members only; owners and admins can review any repo.
A member with no grants can review under the default prompts but never
under a per-repo prompt override. A member with one or more grants can
review only the granted `<org>/<repo>` pairs, and per-repo overrides
apply to them for those pairs. Org and repo names are case-insensitive.

`stamp users` reads/writes the sqlite directly via SSH; no env-var
shuffle, no service restart. `stamp users remove` takes effect on the next
connection: the membership DB is the only source of SSH access (sshd reads
no `authorized_keys` file), and a restart never re-adds a removed user.

### Locked out (break-glass)

Because the membership DB is the only way in, losing every admin/owner key
— or a missing, empty or unreadable `users.db` — means nobody can connect
over SSH. Recover from a root shell inside the container, through your
platform rather than SSH:

```sh
railway ssh                       # or: docker exec -it <container> sh
# paste your SSH public key into a file, then:
stamp-break-glass add --role owner /tmp/me.pub
stamp-break-glass list            # id, role, source, fingerprint, name
```

`stamp-break-glass add [--role admin|owner] <pubkey-file | ->` adds each key
that isn't enrolled (`source=manual`) and sets the role of one that is
(default `admin`). It never removes anyone. It re-pins `users.db` to
`git:stamp-db 0640` afterwards. The binary is `root:root 0700` in
`/usr/local/sbin`, refuses any uid but 0, and is not an SSH verb, so it
can't be reached as `git`.

## Where user data lives

What the server keeps about members and their code, and who else gets it:

| Where | What | Kept until |
| --- | --- | --- |
| `/srv/git/.stamp-state/users.db` | members: SSH key (comment stripped), stamp signing key, short name, role, last seen; invites; repo grants; names freed by removed or renamed members | a member's row: `stamp users remove` / `prune-idle`. Removing a key from `AUTHORIZED_KEYS` does not remove it (boot warns) |
| `/srv/git/.stamp-state/listener/listener.db` | `stamp pr open` broadcasts (title, body, paths, URL), seat claims | title/body/paths dropped after an hour; rows after 30 days (`STAMP_PEER_EVENT_RETENTION_DAYS`) |
| `users.db` verdict cache | cached server-side verdict prose | 30 days (`STAMP_SERVER_VERDICT_RETENTION_DAYS`) |
| `/srv/git/<name>.git`, `/srv/git/.trash/` | repository content | live repos: until deleted; trash: `STAMP_TRASH_TTL_DAYS` (default 30) or `--purge` |
| container log stream | invite accepts (short name), webhook deliveries, rejected-request addresses, signing audit lines | your platform's log retention |
| Anthropic (sub-processor) | the diff, PR title and changed paths of each server-side review | Anthropic's API retention terms |
| GitHub mirror (sub-processor) | mirrored branches and tags, `stamp/verified` statuses | until you delete or rewrite the mirror |
| your backups of `/srv/git` | everything above | your backup retention (see below) |

**Server-side review sends diffs to Anthropic.** When `ANTHROPIC_API_KEY`
is set, the `stamp-review` verb sends each reviewed diff to the Anthropic
API under the operator's account. Diffs are repository content and can
carry whatever was committed, personal data included. `stamp invites accept`
tells new members this before they enroll; a repo that must not leave your
infrastructure should not use a `review_server`.

**Deleting a repo does not reach copies outside the server.** `--purge`
and the trash sweep remove `/srv/git` copies only; `delete-stamp-repo
--purge` names the GitHub mirror that still holds the history. To erase
committed data, also delete or rewrite the mirror and let backups that
contain it age out.

## Backup

The entire state is in the Railway volume at `/srv/git/`. Back it up by
copying that directory periodically; a freshly-provisioned container
pointed at the same volume will pick up exactly where it left off.

Give backups a retention window and keep it no longer than you need:
every backup holds `users.db` and every repo, trashed ones included, so a
purge is only complete once the backups taken before it expire. Matching
`STAMP_TRASH_TTL_DAYS` (30 days by default) keeps the two in step.

## AI-attribution policy

Opt-in (off by default): the `pre-receive` hook can reject pushes whose
newly introduced commits carry AI-agent attribution in their **messages**
(`Claude-Session:` trailers, `Co-Authored-By: Claude …`, "Generated with
Claude Code", `claude.ai/code/session_…` links). Diffs are never scanned,
and commits already on the server never block a push. Patterns, the
per-repo `commit_policy` override, and the matching `stamp merge` check
are documented in the main
[README](../README.md#forbidding-ai-agent-attribution-in-commit-messages-opt-in).

To enable it server-wide:

1. Run a server image built from a stamp-cli version that includes the
   policy (the hook code and the entrypoint line that persists the toggle
   both ship in the image).
2. Set `STAMP_FORBID_AI_ATTRIBUTION=1` as a container env var (Railway:
   service → Variables).
3. Redeploy / restart the container. The toggle must reach the hook
   through `/etc/stamp/env`: sshd strips container env from push
   sessions, so `entrypoint.sh` persists the var there at boot
   (`write_env_var STAMP_FORBID_AI_ATTRIBUTION`) and the hook reads it
   back. Changing the variable therefore always needs a restart.

To check it's live, push a throwaway commit with a `Claude-Session: x`
trailer to an existing branch; the push should be refused with
`commit message policy: AI-agent attribution is not allowed`. A repo can
opt out (or extend the patterns) by committing
`commit_policy.forbid_ai_attribution` to its `.stamp/config.yml`; the hook
reads that block from the branch's pre-push tip.

Agents merging locally see the same refusal earlier if their shell also
exports `STAMP_FORBID_AI_ATTRIBUTION=1`; without it, `stamp merge`
succeeds and the server rejects the push instead.

## Upgrading the server to this release

This release (the October 2026 hardening) changes who can reach what on the
server. Most of it converts itself on the first boot of the new image; the
steps below are the parts that need you.

**Order.** This is the one place the upgrade order is written down; the
CHANGELOG and the main README link here.

1. **Redeploy the server image**, so approvals carry `repo_id`.
2. **Upgrade every operator's stamp CLI**, so `stamp review` sends the
   declared id and `stamp merge` checks it. An older CLI keeps working
   against the new server until step 4.
3. **CI:** point `stamp/verify-attestation`'s `stamp-version` at the new
   release (the server's hook was upgraded in step 1).
4. **Only then declare `repo_id`** in repos that don't have it yet (see
   the main README, "Binding approvals to the repo"): land `repo_id:` in
   `.stamp/config.yml` as an admin-signed `.stamp/` change, and re-run
   `stamp review` on open branches, because approvals minted before step 1
   carry no `repo_id` and are refused once it is declared.

Declaring `repo_id` before step 1 blocks every merge; before step 3, CI
does not enforce it.

**What converts itself on first boot** (check the boot log):

- `users.db` becomes the only source of SSH access. sshd reads no
  `authorized_keys` file, and `AUTHORIZED_KEYS` only seeds an empty
  membership DB, once. A server that already has members records the seed
  as done and ignores the variable from then on.
- The review-signing key is re-owned to `root:root 0600` and approvals are
  signed by the root helper `stamp-sign-approval` (see "What's in the
  image"). Any other unexpected owner or mode stops the boot.
- The HTTP listener runs as the `stamp-http` user with an allowlisted
  environment, and background jobs move to `stamp-workers` (see "What the
  HTTP listener can reach" below). `.stamp-state`, `users.db`, `/srv/git`
  and the repos get new owners and modes.
- The listener loses write access to `users.db`; the peer-review tables move
  to `.stamp-state/listener/listener.db` and invite tokens are stored hashed
  (AGT-2878, see "Upgrading to this layout").
- Every repo's hooks are re-installed without following symlinks, and
  `core.hooksPath` / `include.path` / `includeIf.*.path` are stripped from
  repo and git-user config. A key that can't be removed stops the boot
  (see the troubleshooting entry in `docs/troubleshooting.md`).
- `sftp` and other SSH subsystems are gone; every session goes through
  `stamp-gate`.

**What you do after the first boot:**

1. **Re-check `stamp users list`.** The old image re-imported every
   `AUTHORIZED_KEYS` key as admin on each restart, so anyone you removed
   before upgrading whose key is still in that variable is back. Remove
   them again with `stamp users remove`. They stay removed now.
2. **Enroll new people with invites.** Adding a key to `AUTHORIZED_KEYS`
   no longer enrolls it. Use `stamp invites mint`. If you are locked out,
   use `stamp-break-glass` from a root shell ("Locked out (break-glass)").
3. **Grant members their repos** (`stamp users grant <name> --repo
   <org>/*`) on servers with members who listen for peer reviews or use
   per-repo overrides. A member with any grant can then reach only the
   granted repos. Without a grant a member's
   `stamp pr listen` gets a 403 and its seat claims are refused, and
   reviews of a repo that has a per-repo prompt override are refused.
   Owners and admins need nothing.
4. **Members who want to `stamp pr open`** need an enrolled stamp signing
   key. Accounts seeded from `AUTHORIZED_KEYS` have none; they re-enroll
   through an invite.
5. **Optional settings:**
   - `STAMP_PROMPTS_ALLOWED_SIGNERS` (Phase B): accept only prompts-repo
     commits signed by listed keys. Boots without it warn.
   - `STAMP_PEER_EVENT_RETENTION_DAYS` and
     `STAMP_SERVER_VERDICT_RETENTION_DAYS`: how long peer events and cached
     server-side verdict prose are kept (default 30 days, `0` keeps).
   - A new variable that the HTTP listener or workers must read has to be
     added to `server/lib/allowlisted-env.sh`, or it won't reach them.
6. **Tell peer listeners** that each repo must opt in before they review
   it: land `data_flow: { peer_review_endpoints: [api.anthropic.com] }`
   (or the listener's gateway host) in the repo's `.stamp/config.yml`, and
   run `git remote set-head origin --auto` in each mapped clone. Until then
   every event is skipped.
7. **Tooling that reads `/srv/git` directly** as a user other than `git`
   or root stops working; run it as `git` or root.

**Clients.** Interactive `ssh git@<host>` logins are refused, clone URLs
must name `/srv/git/<name>.git`, and to clone a trashed repo you restore it
first. Protected branches and protected tags can no longer be deleted by
push; delete a protected tag on the server if you really mean it.

## Updating the hooks

When stamp-cli releases new hook code, redeploy the container — the builder
stage recompiles and the fresh hook bundle lands at `/etc/stamp/pre-receive.cjs`
and `/etc/stamp/post-receive.cjs`. On container restart, `entrypoint.sh`
automatically walks `/srv/git/*.git/hooks/` and replaces each repo's
`pre-receive` + `post-receive` with the fresh bundle from `/etc/stamp/`
(`root:root`, mode `0755`). No manual step required — Railway's auto-deploy
on push triggers the restart, and the refresh runs before sshd or any other
git-user process starts.

The repos (hooks directory included) are owned by the git user, so the
refresh treats everything inside them as untrusted: a symlinked repo path is
skipped, a symlinked or non-directory `hooks/` is replaced with a real
directory, and each hook is staged in a root-only directory and renamed into
place — a symlink or hard link at `hooks/pre-receive` is replaced, never
written through, and root never `chown`s or `chmod`s the final path
(AGT-2261). The same pass also strips `core.hooksPath`, `include.path` and
`includeIf.<cond>.path` from each repo's own `config` and from the git
user's global config (`~git/.gitconfig`, `~git/.config/git/config`),
editing them as the git user, never as root, and logs a warning per key removed: any of them could
point git at a hook directory other than `hooks/` and skip the stamp
pre-receive (AGT-2249). A key that cannot be removed fails the boot. The
logic lives in `server/lib/refresh-repo-hooks.sh`.

**Break-glass manual refresh** (useful if you need to push a hook update
without restarting the container, or you're debugging):

The git account uses `git-shell` and does not accept interactive commands,
so the previous `ssh git@<host> '<pipeline>'` form no longer works. Use
your platform's web console / container exec instead — Railway's
in-dashboard shell, `fly ssh console`, `docker exec`, etc.:

```sh
# Inside the container, as root — the same symlink-safe routine boot runs:
sh -c '. /lib/refresh-repo-hooks.sh && _refresh_repo_hooks'
```

Do not hand-roll this with `cp` + `chown` + `chmod` into `hooks/`: those
follow a symlink the git user may have planted there. The boot-time run is
the strongest form (no git-user process can race it); a live run still
never writes through a link, but a concurrent git session could in
principle swap `hooks/` between the check and the rename, so prefer a
restart when you can.

## SSH access model

The `git` account is configured with `git-shell` rather than `bash`.
Authenticated pushers can:

- `git push` / `git fetch` / `git clone` (via the built-in
  `git-receive-pack`, `git-upload-pack`, `git-upload-archive` commands)
- `ssh git@<host> new-stamp-repo <name> [...]` (owner/admin)
- `ssh git@<host> delete-stamp-repo <name> [--purge]` (owner/admin)
- `ssh git@<host> restore-stamp-repo <name> [--from <trash-entry>] [--as <new-name>]` (owner/admin)
- `ssh git@<host> purge-trash [--older-than <N>d]` (owner/admin)
- `ssh git@<host> list-trash` (owner/admin)
- `ssh git@<host> list-stamp-repos` (owner/admin, or a member with no repo grants)
- `ssh git@<host> resync-mirror <name> [<branch>...]` (owner/admin)
- `ssh git@<host> stamp-server-pubkey [<owner>/<repo> | --review-signing | --capabilities]`:
  the mirror deploy key for a repo, the review-signing public key, or one
  JSON line of what this image supports (`{"approval_repo_id":true}` today;
  older images refuse the flag). `stamp provision`, `stamp bootstrap` and
  `stamp init --migrate-to-server-attested` use `--capabilities` to decide
  whether to declare `repo_id`
- the verbs the stamp CLI calls for you: `stamp-review` (server-side
  review), `stamp-users` (`stamp users …`), `stamp-mint-invite`
  (`stamp invites mint`) and `stamp-pr-opened` (`stamp pr open`; needs your
  enrolled stamp signing key)

…but cannot get an interactive shell, run arbitrary commands, or read
the per-deployment env file (`/etc/stamp/env`, which holds the GitHub
mirror token and is owned `root:git` mode 0640). The wrapper scripts are
symlinked under `/home/git/git-shell-commands/` at image build time.

Every SSH user runs as the one Unix user `git`, so file permissions can't
tell roles apart. The verbs marked owner/admin resolve the caller from
sshd's `SSH_USER_AUTH` against the membership DB before they touch
`/srv/git`: the shell verbs call the `stamp-require-role` helper, and
`purge-trash` checks in-process. A `member` gets exit 3 and nothing is
changed. Repos have no per-repo owner yet, so an admin can manage every
repo on the server.

### The session gate

git-shell's `git-upload-pack` / `git-receive-pack` accept any path the
`git` user can read, so on their own they would serve other teams' repos,
the soft-deleted repos in `/srv/git/.trash` and the prompts cache. Every
SSH session therefore runs a forced command. The `AuthorizedKeysCommand`
resolver prints each enrolled key as

```
command="stamp-gate <user-id>",restrict ssh-ed25519 AAAA...
```

and sshd reads no other key source (`AuthorizedKeysFile none`), so sshd
runs `stamp-gate` whatever the client asked for. `restrict` also turns off
pty allocation and all forwarding for the key. The gate:

1. resolves the caller from `SSH_USER_AUTH` against the membership DB
   (and checks it is the user the line was issued for). A key that isn't
   enrolled is refused;
2. parses the client's command (`SSH_ORIGINAL_COMMAND`) with git-shell's
   own quoting rules and refuses anything that isn't a git transport verb
   or an installed stamp verb;
3. serves git verbs only for live repos, `/srv/git/<name>.git`
   (`/srv/git/<name>` is accepted). Dot-dirs (`.trash`, `.prompts-cache`,
   `.stamp-state`, ...), nested or relative paths, `~` and `..` are refused
   **for every role**. An admin who needs a trashed repo restores it first;
4. applies the member repo rule above to git verbs, and the
   `list-stamp-repos` rule;
5. re-quotes the command and hands it to `git-shell -c`, so what runs is
   exactly what was checked.

Exit codes: 1 no or unenrolled identity, 2 refused command or path, 3
denied by role or grants, or no such repo (a scoped member gets the same
refusal for both, so the gate never confirms which repo names exist).
Refusals list the commands the gate serves. Interactive logins (`ssh git@<host>` with no
command) are refused.

`git-shell` only constrains what runs as the login shell. sshd features
negotiated outside the shell are switched off separately in
`server/Dockerfile`:

- **Forwarding** (TCP, agent, StreamLocal, X11, tunnels) is disabled.
- **No `authorized_keys` files.** `AuthorizedKeysFile none` sits in the
  prepended (first-match) hardening block, so the membership DB, through
  `AuthorizedKeysCommand`, is the only source of SSH access. A key that is
  only in `/home/git/.ssh/authorized_keys` is refused, and the entrypoint
  deletes any such file an older image left behind. The image build fails
  if the first `AuthorizedKeysFile` directive is anything else.
- **Subsystems are removed.** Alpine's stock `sshd_config` ships
  `Subsystem sftp internal-sftp`, and sshd runs a subsystem directly,
  without going through the login shell. With that line left in, any
  enrolled key (any role) could open an sftp session as `git`. From there
  it could write into the bare repos, skipping pre-receive and the review
  gate, and into the membership DB. The image build deletes every
  `Subsystem` line and fails if one survives. So `sftp git@<host>` and
  `ssh -s git@<host> sftp` get "subsystem request failed", and
  `scripts/docker-boot-smoke.sh` checks this on every boot-relevant merge.

For container-level diagnostics — log inspection, manual hook refresh,
disk usage — use your platform's web console or `<platform> exec`.

## What the HTTP listener can reach

Port 8080 is the most exposed surface in the container: it is public on
Railway and takes unauthenticated invite-accept and webhook traffic. So the
listener (`stamp-http-server`) gets as little as the image can give it.

**Who it runs as.** The system user `stamp-http`: no password, no login
shell, home `/var/empty`. It is not `git` and not in the `git` group. Its
only supplementary group is `stamp-db`, which it shares with `git`, and
which gives it read access to `users.db` and read/write access to the
listener DB. Its one sudo rule runs the enrollment broker `stamp-enroll` as
`git`, with no arguments (see "Invite accept" below).

**What environment it gets.** The entrypoint starts it from `env -i`, not
`su -p`, so it inherits none of the container env. It receives `PATH`,
`HOME=/var/empty` and, if set, exactly these (from
`server/lib/allowlisted-env.sh`):

| Variable | Why |
|---|---|
| `STAMP_HTTP_PORT` | listening port |
| `STAMP_SERVER_DB_PATH` | passed through, but only the default `/srv/git/.stamp-state/users.db` is accepted; any other value stops the boot |
| `STAMP_PROMPTS_WEBHOOK_SECRET` | verifies the webhook HMAC (the one secret it holds) |
| `STAMP_PROMPTS_REFRESH_TRIGGER` | set by the entrypoint; where to hand off a verified webhook |
| `STAMP_PEER_REVIEWS_ENABLED`, `STAMP_PEER_EVENTS_POLL_INTERVAL_SEC`, `SEAT_TTL_SECONDS`, `CLAIM_SEAT_RATE_CAP`, `REGISTER_EXTRA_RATE_CAP` | peer-review endpoints |

`GITHUB_BOT_TOKEN`, `ANTHROPIC_API_KEY`, `AUTHORIZED_KEYS`,
`OPERATOR_PUB_KEY`, `STAMP_PROMPTS_REPO_URL` (it can carry credentials) and
every platform variable stay out of its environment.

**What it can and cannot touch.**

| Path | Listener access |
|---|---|
| `/srv/git/.stamp-state/users.db` (`git:stamp-db 0640`) | read only: it authenticates peer requests against the users table and repo grants |
| `/srv/git/.stamp-state/` (`root:git 3771`) | traverse only: it can't create, rename or delete anything there, so it can't plant a sqlite journal for `git` to replay |
| `/srv/git/.stamp-state/listener/listener.db` (`root:stamp-db 0660`, dir `root:stamp-db 0750`) | read + write: peer patches, seats, events, its own rate limits. Nothing in it grants access |
| `sudo -u git stamp-enroll` | runs the enrollment broker, no arguments; the broker decides what gets written |
| `/srv/git/.stamp-state/review-signing-key.pem` (`root:root 0600`) | none; it can read the `.pub` |
| `/run/stamp-http/` (its own) | writes the prompts refresh trigger |
| `/srv/git` (`git:git 1751`) | traverse only, can't list |
| bare repos, `.trash` (`o-rwx`), `.prompts-cache` (`git:git 0750`) | none |
| `/srv/git/.ssh-client-keys/` (mirror and prompts deploy keys, `root:git 0750`) | none |
| `/etc/stamp/env` (`root:git 0640`, bot token + API key) | none |
| `/proc/<pid>/environ` of sshd, hooks, workers | none (other uids) |
| `sudo stamp-sign-approval` / `stamp-ensure-repo-key` | none; those rules are `git`'s only |

**Invite accept.** `POST /invite/accept` is the one listener endpoint that
creates a user, and the listener can't write `users.db`. It checks the
request's shape and pipes the token, SSH key, short name and optional stamp
key to `stamp-enroll` (`sudo -n -u git /usr/local/sbin/stamp-enroll`, one
no-argument sudoers rule). The broker runs as `git`, refuses unknown
fields, re-validates every field, and in one transaction checks that the
invite exists, hasn't expired and hasn't been used. It takes the new
user's role and inviter from the invite row only. At the public endpoint a client-sent `role` is
dropped (the invite's role applies). A request that reaches the broker
naming a role (`role` is its one optional extra field) must name exactly
the invite's role, or it is refused with `invite_role_mismatch` and the
invite stays unused. No invite grants `owner`. Invite tokens are stored as
`sha256:` hashes, so reading `users.db` gives no token that can be redeemed.
The client experience is unchanged: same request, same responses.

What a listener compromise still gets: the webhook secret, read access to
the membership DB (members' public keys, short names, roles, grants,
cached review verdicts), read/write on the peer-review board, the ability
to ask `stamp-workers` for a prompts refresh, and the broker. Through the
broker it can enroll only what an unused invite token grants. It sees a
token only when someone redeems one through it, and then it could swap in
its own key for that invitee's. It cannot add, promote or edit a user row
by itself (AGT-2878; before, it could write any row, role included). If you
suspect a listener compromise, rotate the webhook secret, check
`stamp users list` for invite-sourced rows you don't recognise, and revoke
unused invites. It no longer gets the GitHub token, the Anthropic key, the
deploy keys, the repos, or the `git` user.

**The workers.** The prompts poll and webhook-triggered refresh (they need
the prompts deploy key and the git-owned cache) and the trash sweep (it
deletes git-owned trashed repos) moved out of the listener into
`stamp-workers`, which runs as `git` with umask 027, opens no socket, and
gets its own allowlist: `STAMP_SERVER_DB_PATH`, the retention variables
`STAMP_PEER_EVENT_RETENTION_DAYS` / `STAMP_SERVER_VERDICT_RETENTION_DAYS`,
`STAMP_PROMPTS_REPO_URL`, `_REPO_REF`, `_ALLOWED_SIGNERS`, `_CACHE_ROOT`,
`_DEPLOY_KEY_PATH`, `_POLL_INTERVAL_SEC`, `_REFRESH_TRIGGER`,
`GIT_SSH_KNOWN_HOSTS` (set from `STAMP_PROMPTS_KNOWN_HOSTS_PATH`),
`STAMP_TRASH_DIR`, `STAMP_TRASH_TTL_DAYS` and
`STAMP_TRASH_SWEEP_INTERVAL_SEC` (`server/lib/allowlisted-env.sh`). It has no bot token or API key
either. The boot-time `stamp-prompts-cache-bootstrap` runs with the same
allowlist.

**Adding a knob.** A new env var the listener or workers read must be added
to its allowlist in `server/lib/allowlisted-env.sh`, or it silently does
nothing in the image. `tests/allowlistedEnvShell.test.ts` fails when the
source reads a variable that neither list carries. It scans a fixed list of
files for `process.env["X"]`, `process.env.X` and the two env-helper call
shapes, so add a new module the listener or workers import to that list, and
read env in one of those shapes.

The SSH verbs are the other half. sshd strips the container env from SSH
sessions, so a variable `stamp-review` (or the signing helper it runs)
reads must be persisted to `/etc/stamp/env` with `write_env_var` in
`server/entrypoint.sh`. `tests/serverEnvFileCoverage.test.ts` walks the
verb's import closure and fails on any variable that is neither written
there nor listed in the test as deliberately not passed, with the reason.

### Upgrading to this layout

The first boot of this image converts an existing volume in place; no
operator step is needed:

- AGT-2878: `.stamp-state` becomes `root:git 3771`, `users.db`
  `git:stamp-db 0640` (any leftover `-journal`/`-wal`/`-shm` `git:git 0640`),
  and the new `.stamp-state/listener/` (`root:stamp-db 0750`) holds
  `listener.db` (`root:stamp-db 0660`). `stamp-seed-users` moves the
  `peer_review_patches` and `peer_review_events` tables, rows included, from
  `users.db` to `listener.db` and drops them from `users.db`. It also
  rewrites any pending invite token to its `sha256:` hash. All of it is
  idempotent and logged once (`moved ... from users.db to listener.db`). In-flight
  peer-review seats survive the move. Claim-seat and register-extra rate
  buckets start fresh. Peer HTTP requests no longer refresh a member's
  `last_seen_at`, so `stamp users prune-idle` counts SSH activity only.
- (AGT-2264, earlier) `.stamp-state` was `root:stamp-db 3770` and `users.db`
  group `stamp-db`, writable by the listener.
- `/srv/git` becomes `1751`; every existing bare repo, `.trash` and the
  prompts cache lose their "other" bits. New and restored repos are created
  that way.
- The listener log prefix stays `stamp-http-server`; prompts-poll,
  prompts-trigger and trash-sweep lines now come from `stamp-workers`.

If you run your own tooling as a non-`git` user that reads repos directly
from the volume, it now needs to run as `git` or root.

## Container runtime — runs as root (accepted trade-off)

The stamp server container runs as root in-container. `server/Dockerfile`
deliberately does not include a `USER` directive. This is an accepted
trade-off, not an oversight.

### Why root is load-bearing

Two parts of startup require root and don't have a straightforward
in-image workaround under current orchestration:

1. **sshd binds privileged port 22.** Operators connect via `ssh
   git@<host>` on a Railway TCP proxy fronting container port 22. Binding
   any port below 1024 requires `CAP_NET_BIND_SERVICE`, which in practice
   means sshd starts as root.
2. **`entrypoint.sh` manages permissions on persistent state before any
   service starts.** Each boot it `chown`s the volume root and each
   `/srv/git/<name>.git` to the git user (the volume comes up root-owned
   on platform mounts; symlinks are never followed and dot-dirs are left
   alone), keeps `.stamp-state` at `root:git` with the review-signing
   key `root:root 0600` (refusing to boot otherwise), generates/pins SSH
   host keys to `root:root` mode `0600` in `/srv/git/.ssh-host-keys/`,
   writes `/etc/stamp/operator.pub` as `root:root` mode `0444`, writes
   `/etc/stamp/env` (which holds `GITHUB_BOT_TOKEN`) as `root:git` mode
   `0640`, and refreshes every per-repo hook to `root:root` mode `0755`
   without following symlinks planted in the git-owned repo.
   Several of these objects must remain unwritable by the git user
   (which runs the SSH session and the hook process), so whatever sets
   them up has to outrank that user.

Both apply on every boot — not one-time setup that could happen in a
privileged init followed by a `USER git` drop.

### What this means in practice

Authenticated SSH users are constrained to the `git` account with
`git-shell` (see "SSH access model" above) — they cannot get an
interactive shell, run arbitrary commands, or read `/etc/stamp/env`. The
hardening in place (sticky bit on `/srv/git`, root-owned per-repo hooks,
mode `0640 root:git` on the env file, root-owned `.ssh-host-keys/`) is
defense in depth against the **git user**, not against in-container
root. The hooks and SSH verbs run as `git` and the HTTP listener as
`stamp-http`; what runs as root is sshd, the entrypoint, and the
sudo-reached helpers `stamp-sign-approval` and `stamp-ensure-repo-key`
(plus `stamp-break-glass`, from a root shell only). A future sshd RCE, a
bug in one of those, or a compromised Alpine package would run with full
root in the container —
including read access to `GITHUB_BOT_TOKEN`, every bare repo, and the
persistent host keys.

This is the trade-off being accepted.

### Deferred alternative

If the trade-off is ever re-evaluated, the path forward is:

1. Run sshd on an unprivileged port inside the container (e.g. `2222`).
2. Have the platform's TCP proxy front the public port — Railway TCP
   proxy 22→2222, equivalent on Fly/Docker/etc.
3. After `entrypoint.sh` finishes its privileged setup (chowns, host-key
   generation, env-file writes, hook refresh), drop to the git user —
   either via `gosu` / `su-exec` at the end of the entrypoint, or by
   structuring the entrypoint as a privileged setup phase that re-execs
   sshd under a `USER git` directive.

This is more invasive than the current shape and not currently warranted
— it couples the public-port binding to a platform proxy hop and
requires operator host config to follow. Documented so a future operator
who decides the threat model has changed has a starting point.

### Provenance

This posture was reviewed in the May 2026 audit pass — finding **L4** in
`oaudit-may-2-2026-rerun-3.md`, against repo HEAD `8e77f2f`. (The audit
doc lives in the operator's local audit archive outside this repo, not
in the repo tree; commit `8e77f2f` is the audited HEAD on `main`.) The
auditor's pragmatic recommendation was option (a): accept the trade-off
and document it. This section is that documentation; the deferred
alternative above mirrors the auditor's option (b).
