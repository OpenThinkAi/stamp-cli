/**
 * Membership sqlite for the stamp server.
 *
 * Two files on the persistent volume (AGT-2878 split them):
 *
 * users.db (/srv/git/.stamp-state/users.db) — authorization state. The
 * public stamp-http listener can READ it but never write it. Holds:
 *   - users: SSH pubkey → role (owner/admin/member), optional stamp signing
 *     pubkey, source provenance (env / bootstrap / invite / manual)
 *   - invites: single-use, time-bounded tokens an admin mints to onboard
 *     a teammate (phase 2). Redeemed only by the git-run enrollment broker
 *     (stamp-enroll, src/lib/enrollment.ts), never by the listener.
 *   - rate_limits, server_verdicts, user_repo_grants, retired_short_names
 *   - server_meta: one-shot server state, e.g. the AUTHORIZED_KEYS
 *     bootstrap marker (AGT-2260)
 *
 * listener.db (/srv/git/.stamp-state/listener/listener.db) — the state the
 * listener writes. Nothing in it grants access to anything. Holds:
 *   - peer_review_patches: one row per broadcast PR (AGT-427)
 *   - peer_review_events: append-only event log for peer-agentic reviews
 *     (AGT-427)
 *   - rate_limits: the listener's own buckets (claim-seat, register-extra)
 *
 * Two access modes:
 *   - Writable (boot-time seed, admin operations): opens the DB read/write,
 *     ensures schema, tightens perms on the file and parent dir.
 *   - Read-only (sshd's AuthorizedKeysCommand): opens with readOnly:true so
 *     the resolver process holds no write fd; lets us run the resolver as
 *     an unprivileged user against a root:git 0640 DB without enabling
 *     WAL-mode sidecars.
 *
 * Roles and invite roles are CHECK-constrained in the schema so a future
 * code-level bug introducing a typo'd role string fails at insert rather
 * than silently corrupting authorization data.
 */

import { chmodSync, existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { ensureDir } from "./paths.js";

export type Role = "owner" | "admin" | "member";
export type UserSource = "env" | "bootstrap" | "invite" | "manual";
export type InviteRole = "admin" | "member";

export interface UserRow {
  id: number;
  short_name: string;
  ssh_pubkey: string;
  ssh_fp: string;
  stamp_pubkey: string | null;
  role: Role;
  source: UserSource;
  invited_by: number | null;
  created_at: number;
  last_seen_at: number | null;
}

export interface InviteRow {
  token: string;
  role: InviteRole;
  invited_by: number;
  created_at: number;
  expires_at: number;
  consumed_at: number | null;
  consumed_by: number | null;
}

/** Default on-server path. Tests pass an explicit `path` instead. */
export const DEFAULT_SERVER_DB_PATH = "/srv/git/.stamp-state/users.db";

/**
 * Resolve the effective DB path. Precedence:
 *   1. Explicit `opts.path` (tests, future config)
 *   2. STAMP_SERVER_DB_PATH env var (CLI-spawning tests). Not a way to
 *      relocate the DB in the server image: the entrypoint refuses any
 *      value but the default, because the SSH side never receives it
 *      (AGT-2238).
 *   3. DEFAULT_SERVER_DB_PATH (production)
 */
export function resolveServerDbPath(explicit?: string): string {
  if (explicit) return explicit;
  const envPath = process.env["STAMP_SERVER_DB_PATH"];
  if (envPath && envPath.length > 0) return envPath;
  return DEFAULT_SERVER_DB_PATH;
}

/** Default on-server path of the listener DB (AGT-2878). */
export const DEFAULT_LISTENER_DB_PATH = "/srv/git/.stamp-state/listener/listener.db";

/**
 * Resolve the listener DB path. Precedence:
 *   1. Explicit path (tests)
 *   2. Next to a test-relocated users.db: `<dir of STAMP_SERVER_DB_PATH>/
 *      listener/listener.db`, so a test that points STAMP_SERVER_DB_PATH at
 *      a temp dir gets a matching listener DB without extra wiring
 *   3. DEFAULT_LISTENER_DB_PATH (production; the entrypoint refuses any
 *      STAMP_SERVER_DB_PATH other than the default, so 2 resolves to 3)
 * There is deliberately no env override of its own: every process that
 * opens it (listener, workers, SSH verbs) must agree on one file.
 */
export function resolveListenerDbPath(explicit?: string): string {
  if (explicit) return explicit;
  const serverEnv = process.env["STAMP_SERVER_DB_PATH"];
  if (serverEnv && serverEnv.length > 0) return listenerDbPathFor(serverEnv);
  return DEFAULT_LISTENER_DB_PATH;
}

/** The listener DB that sits beside a given users.db:
 *  `<dir>/listener/listener.db`. */
export function listenerDbPathFor(serverDbPath: string): string {
  return join(dirname(serverDbPath), "listener", "listener.db");
}

/**
 * What to hand `new DatabaseSync()` for a writable open.
 *
 * An existing file is opened through a `file:` URL with `?mode=rw`, which
 * drops SQLITE_OPEN_CREATE, so sqlite opens the file without O_CREAT. That
 * matters on hosts with `fs.protected_regular = 2` (Railway's kernel): there
 * the kernel refuses an O_CREAT open of an existing file in a sticky,
 * group-writable directory when the caller owns neither the file nor the
 * directory — root included. users.db is git:stamp-db in the root:git 3771
 * state dir, so root-run writers (stamp-seed-users at boot,
 * stamp-break-glass) got EACCES, sqlite fell back to a read-only
 * connection, and every write threw "attempt to write a readonly
 * database". Without O_CREAT the open is an ordinary O_RDWR, which root's
 * DAC override permits.
 *
 * A file that doesn't exist yet keeps the plain path (sqlite creates it).
 * If the file vanishes between the check and the open, the URL open fails
 * loudly ("unable to open database file") instead of creating a new one.
 * `fs.protected_regular` is not namespaced, so containers on hosts where it
 * is 0 (Docker Desktop) never hit the bug; tests/serverDb.test.ts asserts
 * this function's shape instead.
 */
export function writableOpenTarget(path: string): string | URL {
  if (!existsSync(path)) return path;
  const url = pathToFileURL(path);
  url.search = "?mode=rw";
  return url;
}

export interface OpenListenerDbOpts {
  /** Override the on-disk location. */
  path?: string;
  /** Open read-only; skips schema init. */
  readOnly?: boolean;
}

/**
 * Open the listener DB (AGT-2878). Both the stamp-http listener and git-run
 * processes (stamp-pr-opened, stamp-workers) open it; it holds no
 * authorization state.
 *
 * journal_mode=MEMORY on every connection: on the server the listener/
 * directory is root-owned and writable by nobody else, so no process —
 * least of all a compromised listener — can create a file in it. That
 * rules out a planted `listener.db-journal` (a hot journal the next writer
 * would replay, or a symlink a git-run writer would write through). With
 * the rollback journal kept in memory, sqlite never needs to create one.
 * The cost: a crash in the middle of a write can leave listener.db
 * damaged. It holds only the peer-review board, so that is acceptable.
 * A connection that forgot the pragma would fail to create its journal
 * (EACCES) rather than write anywhere unexpected.
 *
 * Writable opens of an existing file use writableOpenTarget like
 * openServerDb. listener/ is not sticky, so fs.protected_regular never
 * applies here; it is for consistency, so no writer opens with O_CREAT.
 *
 * trusted_schema=OFF: the listener can write this file, so the git-run
 * side treats its schema as untrusted. Never ATTACH users.db to a
 * connection that has listener.db open (or the reverse): a trigger planted
 * in listener.db could then write authorization state.
 */
export function openListenerDb(opts: OpenListenerDbOpts = {}): DatabaseSync {
  const path = resolveListenerDbPath(opts.path);
  const readOnly = opts.readOnly ?? false;
  // Tests and dev only: on the server the entrypoint has created the
  // directory (root:stamp-db 0750) and the file before any service starts.
  if (!readOnly && !existsSync(dirname(path))) {
    ensureDir(dirname(path), 0o750);
  }
  const db = new DatabaseSync(readOnly ? path : writableOpenTarget(path), { readOnly });
  db.exec("PRAGMA busy_timeout = 5000");
  db.exec("PRAGMA trusted_schema = OFF");
  if (!readOnly) {
    db.exec("PRAGMA journal_mode = MEMORY");
    initListenerSchema(db);
  }
  return db;
}

export interface OpenServerDbOpts {
  /** Override the on-disk location. Required for tests. */
  path?: string;
  /** Open read-only. Skips schema init, skips chmod, and constructs the
   *  DatabaseSync with readOnly:true. Used by the AuthorizedKeysCommand
   *  resolver. */
  readOnly?: boolean;
  /** Skip filesystem-perm tightening of the DB file + parent dir. The
   *  on-server boot path wants tightening; tests on tmpfs do not. */
  skipChmod?: boolean;
}

export function openServerDb(opts: OpenServerDbOpts = {}): DatabaseSync {
  const path = resolveServerDbPath(opts.path);
  const readOnly = opts.readOnly ?? false;

  if (!readOnly) {
    const dir = dirname(path);
    ensureDir(dir, 0o3771);
    if (!opts.skipChmod) {
      // 0o3771 = setgid (2) + sticky (1) + rwx owner + rwx group + x other.
      // Matches the chmod entrypoint.sh sets (root:git, AGT-2878):
      //   - group rwx: the git user creates sqlite's `-journal` sidecar in
      //     this dir on every transaction. Without create access sqlite
      //     silently demotes the connection to read-only and every UPDATE
      //     throws "attempt to write a readonly database".
      //   - other x only: the stamp-http listener traverses to read
      //     users.db (via the stamp-db group on the file) and to reach
      //     listener/, but can create, rename or delete nothing here — so
      //     it can't plant a hot journal for the next writer to replay.
      //   - sticky (1): git can't rename or delete files here it doesn't
      //     own (the root-owned review-signing key).
      //   - setgid (2): files created here inherit the dir's group.
      // We must mirror the bits here (not just rely on entrypoint.sh)
      // because seed-users.ts opens the DB writable (no skipChmod) as root
      // at boot; a plain chmod here would strip what entrypoint just set.
      // ensureDir no-ops on an existing directory, so this explicit chmod
      // is what re-applies the mode on a redeploy.
      chmodSync(dir, 0o3771);
    }
  }

  // Writable opens of an existing users.db go through a `?mode=rw` URL (no
  // O_CREAT): see writableOpenTarget. Every writer, root-run ones included
  // (stamp-seed-users, stamp-break-glass), comes through here.
  const db = new DatabaseSync(readOnly ? path : writableOpenTarget(path), { readOnly });

  // Each SSH verb is its own process with its own connection to the same DB
  // file. busy_timeout makes a concurrent BEGIN IMMEDIATE (e.g. the AGT-420
  // rate-limit transaction) WAIT for the write lock instead of failing fast
  // with SQLITE_BUSY — the held region is microseconds, so writers serialize
  // cleanly under contention rather than erroring out.
  db.exec("PRAGMA busy_timeout = 5000");

  if (!readOnly) {
    db.exec("PRAGMA foreign_keys = ON");
    // Rollback journal in DELETE mode (sqlite's default, pinned so a file
    // someone switched to WAL comes back): the `-journal` sidecar exists
    // only while a transaction is open and is unlinked at commit, so a
    // root-run writer leaves no root-owned file behind for the git user.
    // WAL would leave root-owned -wal/-shm files git could not write. A
    // root writer that crashes mid-transaction does leave a root-owned hot
    // journal git cannot roll back (git writes then fail); the next root
    // open (the boot seed, or `stamp-break-glass list`) rolls it back, and
    // entrypoint.sh re-owns any sidecar to git after the seed.
    db.exec("PRAGMA journal_mode = DELETE");
    initSchema(db);
    if (!opts.skipChmod && existsSync(path)) {
      // git:stamp-db 0640 (AGT-2878; root:stamp-db 0660 before). git
      // writes it; the stamp-http listener (stamp-db group) can only read
      // it. Chown is entrypoint.sh's (and stamp-break-glass's) job; we
      // only set the mode bits.
      //
      // Callers running as the git user (mint-invite, the SSH verbs,
      // stamp-enroll) pass skipChmod:true — entrypoint.sh has already
      // pinned the perms by the time they run.
      chmodSync(path, 0o640);
    }
  }

  return db;
}

function initSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      short_name    TEXT NOT NULL UNIQUE,
      ssh_pubkey    TEXT NOT NULL,
      ssh_fp        TEXT NOT NULL UNIQUE,
      stamp_pubkey  TEXT,
      role          TEXT NOT NULL CHECK (role IN ('owner','admin','member')),
      source        TEXT NOT NULL DEFAULT 'invite' CHECK (source IN ('env','bootstrap','invite','manual')),
      invited_by    INTEGER REFERENCES users(id),
      created_at    INTEGER NOT NULL,
      last_seen_at  INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_users_ssh_fp ON users(ssh_fp);

    CREATE TABLE IF NOT EXISTS invites (
      token         TEXT PRIMARY KEY,
      role          TEXT NOT NULL CHECK (role IN ('admin','member')),
      invited_by    INTEGER NOT NULL REFERENCES users(id),
      created_at    INTEGER NOT NULL,
      expires_at    INTEGER NOT NULL,
      consumed_at   INTEGER,
      consumed_by   INTEGER REFERENCES users(id)
    );

    CREATE INDEX IF NOT EXISTS idx_invites_expires ON invites(expires_at);

    -- AGT-420: per-(caller, action) token-bucket rate-limit state. Lazy
    -- refill (computed on read), so no cron is needed. Brand-new table;
    -- additive, never ALTERed here.
    CREATE TABLE IF NOT EXISTS rate_limits (
      subject_id  INTEGER NOT NULL,
      action      TEXT NOT NULL,
      tokens      REAL NOT NULL,
      updated_at  INTEGER NOT NULL,
      PRIMARY KEY (subject_id, action)
    );

    -- AGT-420: server-side verdict cache, symmetric to the client's local
    -- reviews cache (lib/db.ts findCachedVerdict). Keyed on the same triple
    -- (reviewer, diff_sha256, prompt_sha256); one row per key (upserted).
    CREATE TABLE IF NOT EXISTS server_verdicts (
      reviewer      TEXT NOT NULL,
      diff_sha256   TEXT NOT NULL,
      prompt_sha256 TEXT NOT NULL,
      verdict       TEXT NOT NULL,
      prose         TEXT NOT NULL,
      created_at    INTEGER NOT NULL,
      PRIMARY KEY (reviewer, diff_sha256, prompt_sha256)
    );

    -- AGT-2252: per-user repo authorization. A member may only have a
    -- per-repo prompt override applied to their review (and, once any
    -- grant exists for them, may only request reviews) for the
    -- <org>/<repo> pairs granted here. repo = '*' grants the whole org.
    -- org/repo are stored lowercased (GitHub slugs are case-insensitive).
    -- Owners/admins are the server operators and are never scoped.
    -- Brand-new table; additive, never ALTERed here.
    CREATE TABLE IF NOT EXISTS user_repo_grants (
      user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      org         TEXT NOT NULL,
      repo        TEXT NOT NULL,
      granted_by  INTEGER,
      created_at  INTEGER NOT NULL,
      PRIMARY KEY (user_id, org, repo)
    );

    -- AGT-2260: small key/value store for one-shot server state. Holds
    -- the AUTHORIZED_KEYS bootstrap marker (ENV_SEED_MARKER) so the env
    -- var seeds the users table once, on first boot, and never resurrects
    -- a user an operator later removed. Brand-new table; additive.
    -- AGT-2270: short_names freed by \`stamp users remove\`, \`prune-idle\`
    -- or a rename. \`stamp trust grant <name>\` resolves a name to a key,
    -- so a member must not be able to take over a name someone else was
    -- known by; owners/admins may still assign one explicitly. user_id is
    -- the last holder (who may take it back). Brand-new table; additive.
    CREATE TABLE IF NOT EXISTS retired_short_names (
      short_name  TEXT PRIMARY KEY,
      user_id     INTEGER NOT NULL,
      retired_at  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS server_meta (
      key         TEXT PRIMARY KEY,
      value       TEXT NOT NULL,
      updated_at  INTEGER NOT NULL
    );
  `);
}

/**
 * listener.db schema (AGT-2878): the peer-review board and the listener's
 * own rate-limit buckets. These tables lived in users.db before; boot-time
 * migrateListenerTables() moves existing rows over.
 */
function initListenerSchema(db: DatabaseSync): void {
  db.exec(`
    -- AGT-427: peer-agentic review patches. One row per broadcast PR.
    -- seat_N_holder is the fingerprint of the agent that claimed the seat;
    -- seat_N_claimed_at is the unix-second timestamp of the last heartbeat
    -- (or original claim), used by the seat-TTL sweep (future ticket).
    CREATE TABLE IF NOT EXISTS peer_review_patches (
      patch_id          TEXT PRIMARY KEY,
      requested_by_fp   TEXT NOT NULL,
      base_sha          TEXT NOT NULL,
      head_sha          TEXT NOT NULL,
      repo              TEXT NOT NULL,
      broadcast_at      INTEGER NOT NULL,
      seat_1_holder     TEXT,
      seat_2_holder     TEXT,
      seat_1_claimed_at INTEGER,
      seat_2_claimed_at INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_pr_patches_repo
      ON peer_review_patches(repo);

    -- AGT-427: append-only event log for peer-agentic review lifecycle.
    -- payload is the full event JSON, needed only until the listener's
    -- poll worker has delivered it. AGT-2249: the stamp-workers retention
    -- sweep (sweepServerRetention) drops the PR content (title, body,
    -- paths_changed, pubkey, signature) from rows older than an hour and
    -- deletes rows past STAMP_PEER_EVENT_RETENTION_DAYS.
    CREATE TABLE IF NOT EXISTS peer_review_events (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      patch_id    TEXT NOT NULL,
      event_type  TEXT NOT NULL,
      actor_fp    TEXT NOT NULL,
      occurred_at INTEGER NOT NULL,
      payload     TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_pr_events_patch_id
      ON peer_review_events(patch_id);


    -- The listener's own token buckets (claim-seat, register-extra). Same
    -- shape as users.db's rate_limits; kept apart so the listener never
    -- needs write access to users.db.
    CREATE TABLE IF NOT EXISTS rate_limits (
      subject_id  INTEGER NOT NULL,
      action      TEXT NOT NULL,
      tokens      REAL NOT NULL,
      updated_at  INTEGER NOT NULL,
      PRIMARY KEY (subject_id, action)
    );
  `);
  ensurePrUrlColumn(db);
}

/** AGT-431: additive boot-safe column — pr_url on peer_review_patches.
 *  SQLite lacks ADD COLUMN IF NOT EXISTS, so guard with PRAGMA table_info.
 *  Pre-existing rows keep NULL pr_url; new pr-opened broadcasts populate it. */
function ensurePrUrlColumn(db: DatabaseSync): void {
  const cols = db.prepare("PRAGMA table_info(peer_review_patches)").all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === "pr_url")) {
    db.exec("ALTER TABLE peer_review_patches ADD COLUMN pr_url TEXT");
  }
}

/** Tables that moved from users.db to listener.db (AGT-2878). */
const LISTENER_TABLES = ["peer_review_patches", "peer_review_events"] as const;

/** The peer tables still inside users.db (pre-AGT-2878 layout); empty once
 *  migrateListenerTables has run. */
export function legacyListenerTables(serverDb: DatabaseSync): string[] {
  return (serverDb
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${LISTENER_TABLES.map(() => "?").join(",")})`,
    )
    .all(...LISTENER_TABLES) as Array<{ name: string }>).map((r) => r.name);
}

export interface ListenerMigrationResult {
  /** Rows copied per table (0 when nothing was left to move). */
  copied: Record<string, number>;
  /** Tables dropped from users.db. */
  dropped: string[];
}

/**
 * Move the peer-review tables out of users.db into listener.db (AGT-2878).
 * Run once per boot by stamp-seed-users, as root, before any service
 * starts. Idempotent: the tables' presence in users.db is the only marker.
 * Rows are copied with their primary keys (INSERT OR IGNORE), the
 * listener.db write commits, and only then are the tables dropped from
 * users.db — a crash between the two re-copies on the next boot without
 * duplicating anything.
 *
 * Rows are read through the users.db connection and written through the
 * listener.db one. The two files are never ATTACHed to one connection.
 */
export function migrateListenerTables(
  serverDb: DatabaseSync,
  listenerDb: DatabaseSync,
): ListenerMigrationResult {
  const result: ListenerMigrationResult = { copied: {}, dropped: [] };
  const present = legacyListenerTables(serverDb);
  if (present.length === 0) return result;

  listenerDb.exec("BEGIN IMMEDIATE");
  try {
    for (const table of LISTENER_TABLES) {
      if (!present.includes(table)) continue;
      const srcCols = (serverDb.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map((c) => c.name);
      const dstCols = new Set(
        (listenerDb.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map((c) => c.name),
      );
      const cols = srcCols.filter((c) => dstCols.has(c));
      const quoted = cols.map((c) => `"${c.replace(/"/g, '""')}"`).join(", ");
      const insert = listenerDb.prepare(
        `INSERT OR IGNORE INTO ${table} (${quoted}) VALUES (${cols.map(() => "?").join(", ")})`,
      );
      let n = 0;
      for (const row of serverDb.prepare(`SELECT ${quoted} FROM ${table}`).iterate() as Iterable<Record<string, unknown>>) {
        insert.run(...cols.map((c) => row[c] as string | number | null));
        n += 1;
      }
      result.copied[table] = n;
    }
    listenerDb.exec("COMMIT");
  } catch (err) {
    try { listenerDb.exec("ROLLBACK"); } catch { /* no active txn */ }
    throw err;
  }

  serverDb.exec("BEGIN IMMEDIATE");
  try {
    for (const table of present) {
      serverDb.exec(`DROP TABLE IF EXISTS ${table}`);
      result.dropped.push(table);
    }
    serverDb.exec("COMMIT");
  } catch (err) {
    try { serverDb.exec("ROLLBACK"); } catch { /* no active txn */ }
    throw err;
  }
  return result;
}

// ─── Peer-review patch helpers (AGT-427) ────────────────────────────

export interface PeerReviewPatchRow {
  patch_id: string;
  requested_by_fp: string;
  base_sha: string;
  head_sha: string;
  repo: string;
  broadcast_at: number;
  /** PR URL stored at broadcast time (AGT-431). NULL for rows predating AGT-431. */
  pr_url: string | null;
  seat_1_holder: string | null;
  seat_2_holder: string | null;
  seat_1_claimed_at: number | null;
  seat_2_claimed_at: number | null;
}

export interface InsertPatchInput {
  patch_id: string;
  requested_by_fp: string;
  base_sha: string;
  head_sha: string;
  repo: string;
  /** PR URL to persist alongside the patch row (AGT-431). */
  pr_url?: string | null;
  broadcast_at?: number;
}

/** Insert a new peer-review patch row. Throws on duplicate patch_id. */
export function insertPatch(
  db: DatabaseSync,
  input: InsertPatchInput,
  now: number = Date.now(),
): void {
  db.prepare(
    `INSERT INTO peer_review_patches
       (patch_id, requested_by_fp, base_sha, head_sha, repo, broadcast_at, pr_url)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    input.patch_id,
    input.requested_by_fp,
    input.base_sha,
    input.head_sha,
    input.repo,
    input.broadcast_at ?? Math.floor(now / 1000),
    input.pr_url ?? null,
  );
}

/** Fetch a patch row by patch_id. Returns null when not found. */
export function findPatch(
  db: DatabaseSync,
  patch_id: string,
): PeerReviewPatchRow | null {
  const row = db
    .prepare(
      `SELECT patch_id, requested_by_fp, base_sha, head_sha, repo,
              broadcast_at, pr_url, seat_1_holder, seat_2_holder,
              seat_1_claimed_at, seat_2_claimed_at
       FROM peer_review_patches WHERE patch_id = ?`,
    )
    .get(patch_id) as PeerReviewPatchRow | undefined;
  return row
    ? {
        patch_id: row.patch_id,
        requested_by_fp: row.requested_by_fp,
        base_sha: row.base_sha,
        head_sha: row.head_sha,
        repo: row.repo,
        broadcast_at: row.broadcast_at,
        pr_url: row.pr_url ?? null,
        seat_1_holder: row.seat_1_holder ?? null,
        seat_2_holder: row.seat_2_holder ?? null,
        seat_1_claimed_at: row.seat_1_claimed_at ?? null,
        seat_2_claimed_at: row.seat_2_claimed_at ?? null,
      }
    : null;
}

// ─── Peer-review event query helpers (peer-events poll worker) ───────

/**
 * Shape of a raw row returned by `findPeerReviewEventsAfter`.
 * `payload` is the raw JSON string; callers parse it.
 */
export interface PeerReviewEventRow {
  id: number;
  patch_id: string;
  event_type: string;
  actor_fp: string;
  occurred_at: number;
  payload: string;
  /** `repo` field extracted from the peer_review_patches join. */
  repo: string;
}

/**
 * Fetch up to `limit` peer_review_events rows with `id > afterId`, ordered
 * by id ascending. The `repo` field is joined from peer_review_patches so the
 * poll worker can filter by org without re-querying. Returns an empty array
 * when there are no new events. Safe to call from a read-only DB connection.
 */
export function findPeerReviewEventsAfter(
  db: DatabaseSync,
  afterId: number,
  limit: number = 500,
): PeerReviewEventRow[] {
  const rows = db.prepare(`
    SELECT e.id, e.patch_id, e.event_type, e.actor_fp, e.occurred_at, e.payload,
           p.repo
    FROM peer_review_events e
    JOIN peer_review_patches p ON p.patch_id = e.patch_id
    WHERE e.id > ?
    ORDER BY e.id ASC
    LIMIT ?
  `).all(afterId, limit) as unknown as PeerReviewEventRow[];
  // node:sqlite returns null-prototype rows; rebuild as plain objects.
  return rows.map((r) => ({
    id: r.id,
    patch_id: r.patch_id,
    event_type: r.event_type,
    actor_fp: r.actor_fp,
    occurred_at: r.occurred_at,
    payload: r.payload,
    repo: r.repo,
  }));
}

/**
 * Return the current MAX(id) from peer_review_events, or 0 when the table
 * is empty. Used by the poll worker to initialize its cursor so it does not
 * replay history that existed before the worker started.
 */
export function maxPeerReviewEventId(db: DatabaseSync): number {
  const row = db.prepare(
    `SELECT COALESCE(MAX(id), 0) AS max_id FROM peer_review_events`,
  ).get() as { max_id: number };
  return row.max_id;
}

/** Append a row to the peer_review_events table. */
export function appendEvent(
  db: DatabaseSync,
  patch_id: string,
  event_type: string,
  actor_fp: string,
  payload: object,
  now: number = Date.now(),
): void {
  db.prepare(
    `INSERT INTO peer_review_events (patch_id, event_type, actor_fp, occurred_at, payload)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(
    patch_id,
    event_type,
    actor_fp,
    Math.floor(now / 1000),
    JSON.stringify(payload),
  );
}

export type ClaimSeatError =
  | { ok: false; error: "patch_not_found" }
  | { ok: false; error: "author_cannot_claim_own_pr" }
  | { ok: false; error: "already_holds_other_seat" }
  | { ok: false; error: "seats_full" };

export type ClaimSeatResult =
  | ClaimSeatError
  | { ok: true; seat: 1 | 2 };

/**
 * Atomically claim a seat on a peer-review patch (AGT-427).
 *
 * Runs entirely inside a BEGIN IMMEDIATE transaction (the write lock is
 * acquired at the SELECT) so concurrent callers from different SSH-verb
 * processes serialize rather than racing past the seat-count check.
 * Caller must NOT already be inside a transaction.
 *
 * Rejection conditions (in evaluation order):
 *   1. patch not found → patch_not_found
 *   2. claimant fp === requested_by_fp → author_cannot_claim_own_pr
 *   3. claimant fp already holds the OTHER seat → already_holds_other_seat
 *   4. both seats occupied → seats_full
 *   5. success → returns { ok: true, seat: 1 | 2 }
 */
export function claimSeatTx(
  db: DatabaseSync,
  patch_id: string,
  claimant_fp: string,
  now: number = Date.now(),
): ClaimSeatResult {
  db.exec("BEGIN IMMEDIATE");
  try {
    const row = db
      .prepare(
        `SELECT requested_by_fp, seat_1_holder, seat_2_holder
         FROM peer_review_patches WHERE patch_id = ?`,
      )
      .get(patch_id) as
      | { requested_by_fp: string; seat_1_holder: string | null; seat_2_holder: string | null }
      | undefined;

    if (!row) {
      db.exec("ROLLBACK");
      return { ok: false, error: "patch_not_found" };
    }

    if (claimant_fp === row.requested_by_fp) {
      db.exec("ROLLBACK");
      return { ok: false, error: "author_cannot_claim_own_pr" };
    }

    const s1 = row.seat_1_holder ?? null;
    const s2 = row.seat_2_holder ?? null;

    // Self-collision: already holds the other seat
    if ((s1 === claimant_fp) || (s2 === claimant_fp)) {
      db.exec("ROLLBACK");
      return { ok: false, error: "already_holds_other_seat" };
    }

    const nowSec = Math.floor(now / 1000);

    if (!s1) {
      db.prepare(
        `UPDATE peer_review_patches
         SET seat_1_holder = ?, seat_1_claimed_at = ?
         WHERE patch_id = ?`,
      ).run(claimant_fp, nowSec, patch_id);
      db.exec("COMMIT");
      return { ok: true, seat: 1 };
    }

    if (!s2) {
      db.prepare(
        `UPDATE peer_review_patches
         SET seat_2_holder = ?, seat_2_claimed_at = ?
         WHERE patch_id = ?`,
      ).run(claimant_fp, nowSec, patch_id);
      db.exec("COMMIT");
      return { ok: true, seat: 2 };
    }

    db.exec("ROLLBACK");
    return { ok: false, error: "seats_full" };
  } catch (err) {
    try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
    throw err;
  }
}

/** Release a held seat (clear the column). Returns true when a seat was
 *  cleared; false when the claimant holds no seat on this patch. */
export function releaseSeat(
  db: DatabaseSync,
  patch_id: string,
  claimant_fp: string,
): boolean {
  // No transaction needed: each SSH-verb process is the sole writer for this
  // patch when it reaches release (seats serialize on claim, not release).
  const row = db
    .prepare(
      `SELECT seat_1_holder, seat_2_holder FROM peer_review_patches WHERE patch_id = ?`,
    )
    .get(patch_id) as
    | { seat_1_holder: string | null; seat_2_holder: string | null }
    | undefined;

  if (!row) return false;

  if (row.seat_1_holder === claimant_fp) {
    db.prepare(
      `UPDATE peer_review_patches SET seat_1_holder = NULL, seat_1_claimed_at = NULL WHERE patch_id = ?`,
    ).run(patch_id);
    return true;
  }

  if (row.seat_2_holder === claimant_fp) {
    db.prepare(
      `UPDATE peer_review_patches SET seat_2_holder = NULL, seat_2_claimed_at = NULL WHERE patch_id = ?`,
    ).run(patch_id);
    return true;
  }

  return false;
}

/** Refresh the seat_N_claimed_at timestamp for a heartbeat. Returns the
 *  seat number (1 or 2) that was refreshed; null when the claimant holds
 *  no seat on this patch (404 case). */
export function touchHeartbeat(
  db: DatabaseSync,
  patch_id: string,
  claimant_fp: string,
  now: number = Date.now(),
): 1 | 2 | null {
  const row = db
    .prepare(
      `SELECT seat_1_holder, seat_2_holder FROM peer_review_patches WHERE patch_id = ?`,
    )
    .get(patch_id) as
    | { seat_1_holder: string | null; seat_2_holder: string | null }
    | undefined;

  if (!row) return null;

  const nowSec = Math.floor(now / 1000);

  if (row.seat_1_holder === claimant_fp) {
    db.prepare(
      `UPDATE peer_review_patches SET seat_1_claimed_at = ? WHERE patch_id = ?`,
    ).run(nowSec, patch_id);
    return 1;
  }

  if (row.seat_2_holder === claimant_fp) {
    db.prepare(
      `UPDATE peer_review_patches SET seat_2_claimed_at = ? WHERE patch_id = ?`,
    ).run(nowSec, patch_id);
    return 2;
  }

  return null;
}

/**
 * Sweep expired seats from `peer_review_patches` (AGT-454, G3).
 *
 * Clears `seat_N_holder` / `seat_N_claimed_at` for any seat whose last
 * heartbeat timestamp is older than `ttlSeconds` seconds. This bounds
 * seat-squat attacks where a member claims both seats and never releases
 * them — the TTL ensures they are freed automatically.
 *
 * Safe to run at any cadence; skips seats that are already NULL.
 * Returns the number of individual seat columns cleared (0–2× patches swept).
 *
 * `now` is injectable for deterministic tests.
 */
export function sweepExpiredSeats(
  db: DatabaseSync,
  ttlSeconds: number,
  now: number = Date.now(),
): number {
  const cutoffSec = Math.floor(now / 1000) - ttlSeconds;
  let cleared = 0;

  // Clear seat_1_holder on rows where seat 1 is held but the heartbeat expired.
  const r1 = db.prepare(
    `UPDATE peer_review_patches
     SET seat_1_holder = NULL, seat_1_claimed_at = NULL
     WHERE seat_1_holder IS NOT NULL
       AND seat_1_claimed_at IS NOT NULL
       AND seat_1_claimed_at < ?`,
  ).run(cutoffSec) as { changes: number };
  cleared += r1.changes;

  // Clear seat_2_holder on rows where seat 2 is held but the heartbeat expired.
  const r2 = db.prepare(
    `UPDATE peer_review_patches
     SET seat_2_holder = NULL, seat_2_claimed_at = NULL
     WHERE seat_2_holder IS NOT NULL
       AND seat_2_claimed_at IS NOT NULL
       AND seat_2_claimed_at < ?`,
  ).run(cutoffSec) as { changes: number };
  cleared += r2.changes;

  return cleared;
}

/**
 * Token-bucket rate limit keyed on `(subjectId, action)` (AGT-420). Lazy
 * refill: tokens accrue at `capPerHour/3600` per second since the last
 * touch, capped at `capPerHour`. Consumes one token and returns true when
 * allowed, false when the bucket is empty. Always persists the recomputed
 * tokens + timestamp so the accounting is correct across calls. `now` is
 * injectable for deterministic tests.
 */
export function checkAndConsumeToken(
  db: DatabaseSync,
  subjectId: number,
  action: string,
  capPerHour: number,
  now: number = Date.now(),
): boolean {
  const nowSec = Math.floor(now / 1000);
  // The read-modify-write MUST be atomic: each SSH verb is its own process
  // with its own connection, so without a transaction two concurrent callers
  // can both SELECT tokens=1, both decide allowed, and both write 0 — letting
  // a flood exceed the cap by ~1 per racing pair (the exact spend-amplification
  // this bounds). BEGIN IMMEDIATE takes the write lock at the SELECT, so
  // concurrent callers serialize (busy_timeout makes them wait, not error).
  // Caller must NOT already be inside a transaction. AGT-420 security review.
  db.exec("BEGIN IMMEDIATE");
  try {
    const row = db
      .prepare(
        `SELECT tokens, updated_at FROM rate_limits WHERE subject_id = ? AND action = ?`,
      )
      .get(subjectId, action) as
      | { tokens: number; updated_at: number }
      | undefined;

    let tokens: number;
    if (!row) {
      tokens = capPerHour; // first call for this subject/action: full bucket
    } else {
      const elapsed = Math.max(0, nowSec - row.updated_at);
      tokens = Math.min(capPerHour, row.tokens + elapsed * (capPerHour / 3600));
    }

    const allowed = tokens >= 1;
    if (allowed) tokens -= 1;

    db.prepare(
      `INSERT INTO rate_limits (subject_id, action, tokens, updated_at)
         VALUES (?, ?, ?, ?)
       ON CONFLICT(subject_id, action)
         DO UPDATE SET tokens = excluded.tokens, updated_at = excluded.updated_at`,
    ).run(subjectId, action, tokens, nowSec);

    db.exec("COMMIT");
    return allowed;
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      // already rolled back / no active txn — nothing to do
    }
    throw err;
  }
}

export interface CachedServerVerdict {
  verdict: string;
  prose: string;
}

// ─── AGT-2249: server-side retention (peer events, verdict prose) ────

/**
 * Event payload keys that carry PR content (or bulky signing material) and
 * are only needed until the poll worker has pushed the event to connected
 * listeners. Everything else in a payload is routing metadata (repo,
 * patch_id, SHAs, fingerprints, pr_url, seat) and is kept for audit.
 */
export const PEER_EVENT_CONTENT_KEYS = [
  "title",
  "body",
  "paths_changed",
  "pubkey",
  "signature",
] as const;

/** Events older than this lose their content keys. The poll worker
 *  delivers within seconds and never replays history (its cursor starts at
 *  MAX(id)), so an hour is generous. */
export const PEER_EVENT_CONTENT_TTL_SEC = 3600;

export const PEER_EVENT_RETENTION_DAYS_DEFAULT = 30;
export const SERVER_VERDICT_RETENTION_DAYS_DEFAULT = 30;

/**
 * Resolve a retention period in days from `envName`. Unset/empty → the
 * default; the literal `"0"` → keep forever (null); anything that isn't a
 * non-negative integer → the default (a typo never silently disables the
 * sweep).
 */
export function resolveRetentionDays(envName: string, fallback: number): number | null {
  const raw = process.env[envName]?.trim();
  if (!raw || !/^\d+$/.test(raw)) return fallback;
  const n = Number(raw);
  return n === 0 ? null : n;
}

export interface ServerRetentionPolicy {
  /** Delete peer events + patches older than this many days; null = keep. */
  peerEventRetentionDays: number | null;
  /** Delete cached server verdicts (and their prose) older than this; null = keep. */
  verdictRetentionDays: number | null;
}

export function resolveServerRetentionPolicy(): ServerRetentionPolicy {
  return {
    peerEventRetentionDays: resolveRetentionDays(
      "STAMP_PEER_EVENT_RETENTION_DAYS",
      PEER_EVENT_RETENTION_DAYS_DEFAULT,
    ),
    verdictRetentionDays: resolveRetentionDays(
      "STAMP_SERVER_VERDICT_RETENTION_DAYS",
      SERVER_VERDICT_RETENTION_DAYS_DEFAULT,
    ),
  };
}

export interface ServerRetentionResult {
  eventsScrubbed: number;
  eventsDeleted: number;
  patchesDeleted: number;
  verdictsDeleted: number;
}

/**
 * One retention pass (AGT-2249; folds AGT-2255 and AGT-2258). Since
 * AGT-2878 the peer tables live in listener.db and the verdict cache in
 * users.db, so the pass is two transactions, one per file:
 *   1. peer_review_events older than PEER_EVENT_CONTENT_TTL_SEC have their
 *      PR content keys removed from `payload` (routing fields stay).
 *   2. peer_review_events and peer_review_patches older than the event
 *      retention are deleted.
 *   3. server_verdicts older than the verdict retention are deleted. The
 *      table is a cache: a deleted row costs one re-review, never a gate.
 * `now` (ms) is injectable for tests.
 */
export function sweepServerRetention(
  serverDb: DatabaseSync,
  listenerDb: DatabaseSync,
  policy: ServerRetentionPolicy,
  now: number = Date.now(),
): ServerRetentionResult {
  const peer = sweepPeerEventRetention(listenerDb, policy, now);
  const verdicts = sweepVerdictRetention(serverDb, policy, now);
  return { ...peer, verdictsDeleted: verdicts };
}

/** Steps 1–2 of sweepServerRetention, against listener.db. */
export function sweepPeerEventRetention(
  db: DatabaseSync,
  policy: ServerRetentionPolicy,
  now: number = Date.now(),
): Omit<ServerRetentionResult, "verdictsDeleted"> {
  const nowSec = Math.floor(now / 1000);
  const result = { eventsScrubbed: 0, eventsDeleted: 0, patchesDeleted: 0 };

  db.exec("BEGIN IMMEDIATE");
  try {
    if (policy.peerEventRetentionDays !== null) {
      const cutoff = nowSec - policy.peerEventRetentionDays * 86400;
      result.eventsDeleted = (
        db.prepare(`DELETE FROM peer_review_events WHERE occurred_at < ?`).run(cutoff) as {
          changes: number;
        }
      ).changes;
      result.patchesDeleted = (
        db.prepare(
          `DELETE FROM peer_review_patches
            WHERE broadcast_at < ?
              AND NOT EXISTS (SELECT 1 FROM peer_review_events e
                               WHERE e.patch_id = peer_review_patches.patch_id)`,
        ).run(cutoff) as { changes: number }
      ).changes;
    }

    const scrubCutoff = nowSec - PEER_EVENT_CONTENT_TTL_SEC;
    const rows = db
      .prepare(`SELECT id, payload FROM peer_review_events WHERE occurred_at < ?`)
      .all(scrubCutoff) as unknown as Array<{ id: number; payload: string }>;
    const update = db.prepare(`UPDATE peer_review_events SET payload = ? WHERE id = ?`);
    for (const row of rows) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(row.payload);
      } catch {
        update.run("{}", row.id);
        result.eventsScrubbed += 1;
        continue;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
      const obj = parsed as Record<string, unknown>;
      if (!PEER_EVENT_CONTENT_KEYS.some((k) => k in obj)) continue;
      for (const k of PEER_EVENT_CONTENT_KEYS) delete obj[k];
      update.run(JSON.stringify(obj), row.id);
      result.eventsScrubbed += 1;
    }
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
  return result;
}

/** Step 3 of sweepServerRetention, against users.db. Returns rows deleted. */
export function sweepVerdictRetention(
  db: DatabaseSync,
  policy: ServerRetentionPolicy,
  now: number = Date.now(),
): number {
  if (policy.verdictRetentionDays === null) return 0;
  const cutoff = Math.floor(now / 1000) - policy.verdictRetentionDays * 86400;
  return (
    db.prepare(`DELETE FROM server_verdicts WHERE created_at < ?`).run(cutoff) as {
      changes: number;
    }
  ).changes;
}

/** Look up a cached server verdict for an identical (reviewer, diff, prompt)
 * triple (AGT-420). Mirrors lib/db.ts findCachedVerdict. */
export function findCachedServerVerdict(
  db: DatabaseSync,
  reviewer: string,
  diff_sha256: string,
  prompt_sha256: string,
): CachedServerVerdict | null {
  const row = db
    .prepare(
      `SELECT verdict, prose FROM server_verdicts
        WHERE reviewer = ? AND diff_sha256 = ? AND prompt_sha256 = ?`,
    )
    .get(reviewer, diff_sha256, prompt_sha256) as
    | CachedServerVerdict
    | undefined;
  // Reconstruct as a plain object — node:sqlite `.get()` returns a
  // null-prototype row, which trips deepStrictEqual and is awkward for
  // callers. Return a clean { verdict, prose } or null.
  return row ? { verdict: row.verdict, prose: row.prose } : null;
}

/** Persist a server verdict for future cache hits (AGT-420). Upsert: the
 * latest successful evaluation for a triple wins. Callers MUST NOT record
 * an API-error-path verdict — only a real model response. */
export function recordServerVerdict(
  db: DatabaseSync,
  reviewer: string,
  diff_sha256: string,
  prompt_sha256: string,
  verdict: string,
  prose: string,
): void {
  db.prepare(
    `INSERT INTO server_verdicts (reviewer, diff_sha256, prompt_sha256, verdict, prose, created_at)
       VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(reviewer, diff_sha256, prompt_sha256)
       DO UPDATE SET verdict = excluded.verdict, prose = excluded.prose, created_at = excluded.created_at`,
  ).run(
    reviewer,
    diff_sha256,
    prompt_sha256,
    verdict,
    prose,
    Math.floor(Date.now() / 1000),
  );
}

/** Defensive positive-int env reader: bad/absent value → default, never
 * throws (a typo must not crash the boot/request path — AGT-420). */
function positiveIntEnv(name: string, def: number): number {
  const raw = process.env[name];
  if (!raw) return def;
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : def;
}

/** Per-hour review cap by role (AGT-420). `member` (broadly granted by
 * single-use invite — the spend-amplification blast radius) uses
 * MAX_REVIEWS_PER_HOUR (default 30); admin/owner get 5× headroom so the
 * operator isn't throttled while a compromised elevated key stays bounded. */
export function resolveReviewRateCap(role: Role): number {
  const base = positiveIntEnv("MAX_REVIEWS_PER_HOUR", 30);
  return role === "member" ? base : base * 5;
}

/** Per-admin invite cap (AGT-420). MAX_INVITES_PER_HOUR, default 10. */
export function resolveInviteRateCap(): number {
  return positiveIntEnv("MAX_INVITES_PER_HOUR", 10);
}

export interface InsertUserInput {
  short_name: string;
  ssh_pubkey: string;
  ssh_fp: string;
  stamp_pubkey?: string | null;
  role: Role;
  source: UserSource;
  invited_by?: number | null;
}

/** Insert a user. Throws if short_name or ssh_fp collide. */
export function insertUser(db: DatabaseSync, input: InsertUserInput): number {
  const stmt = db.prepare(
    `INSERT INTO users (short_name, ssh_pubkey, ssh_fp, stamp_pubkey, role, source, invited_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const result = stmt.run(
    input.short_name,
    input.ssh_pubkey,
    input.ssh_fp,
    input.stamp_pubkey ?? null,
    input.role,
    input.source,
    input.invited_by ?? null,
    Math.floor(Date.now() / 1000),
  );
  return Number(result.lastInsertRowid);
}

/**
 * Idempotent insert keyed on ssh_fp. Returns the row id (newly-inserted or
 * pre-existing) and a `created` flag. Does NOT mutate role/short_name of an
 * existing row, so a manual admin demotion in the DB is never silently
 * re-promoted by a re-import of the same key.
 *
 * If the caller's proposed short_name collides with an existing row that
 * has a DIFFERENT fingerprint, this throws. The seed-users entrypoint
 * handles that by appending a numeric suffix.
 */
export function upsertUserByFingerprint(
  db: DatabaseSync,
  input: InsertUserInput,
): { id: number; created: boolean } {
  const existing = findUserBySshFingerprint(db, input.ssh_fp);
  if (existing) return { id: existing.id, created: false };
  const id = insertUser(db, input);
  return { id, created: true };
}

export function findUserBySshFingerprint(
  db: DatabaseSync,
  ssh_fp: string,
): UserRow | null {
  const stmt = db.prepare(
    `SELECT id, short_name, ssh_pubkey, ssh_fp, stamp_pubkey, role, source,
            invited_by, created_at, last_seen_at
     FROM users WHERE ssh_fp = ?`,
  );
  const row = stmt.get(ssh_fp) as UserRow | undefined;
  return row ?? null;
}

/**
 * Look up an enrolled user by their stamp (Ed25519) public key in SPKI PEM
 * form. Used by the SSE `/peer/events` authorization step: a key that signed a
 * valid challenge is only authorized if it belongs to an enrolled user.
 *
 * PEM whitespace is normalized on both sides of the compare so that a key sent
 * with CRLF line endings, a trailing newline, or no trailing newline still
 * matches the canonical form stored at enrollment time. The base64 body is
 * what carries the identity; surrounding whitespace is not significant.
 */
export function findUserByStampPubkey(
  db: DatabaseSync,
  stamp_pubkey_pem: string,
): UserRow | null {
  const target = normalizePemWhitespace(stamp_pubkey_pem);
  if (!target) return null;
  const stmt = db.prepare(
    `SELECT id, short_name, ssh_pubkey, ssh_fp, stamp_pubkey, role, source,
            invited_by, created_at, last_seen_at
     FROM users WHERE stamp_pubkey IS NOT NULL`,
  );
  const rows = stmt.all() as unknown as UserRow[];
  for (const row of rows) {
    if (row.stamp_pubkey && normalizePemWhitespace(row.stamp_pubkey) === target) {
      return row;
    }
  }
  return null;
}

/** Collapse PEM whitespace (CRLF→LF, strip blank lines, trim) for comparison. */
function normalizePemWhitespace(pem: string): string {
  return pem
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .join("\n");
}

export function findUserByShortName(
  db: DatabaseSync,
  short_name: string,
): UserRow | null {
  const stmt = db.prepare(
    `SELECT id, short_name, ssh_pubkey, ssh_fp, stamp_pubkey, role, source,
            invited_by, created_at, last_seen_at
     FROM users WHERE short_name = ?`,
  );
  const row = stmt.get(short_name) as UserRow | undefined;
  return row ?? null;
}

/** Look up a user by primary key (null when the row no longer exists). */
export function findUserById(db: DatabaseSync, id: number): UserRow | null {
  const row = db
    .prepare(
      `SELECT id, short_name, ssh_pubkey, ssh_fp, stamp_pubkey, role, source,
              invited_by, created_at, last_seen_at
       FROM users WHERE id = ?`,
    )
    .get(id) as UserRow | undefined;
  return row ?? null;
}

export function listUsers(db: DatabaseSync): UserRow[] {
  const stmt = db.prepare(
    `SELECT id, short_name, ssh_pubkey, ssh_fp, stamp_pubkey, role, source,
            invited_by, created_at, last_seen_at
     FROM users
     ORDER BY id`,
  );
  return stmt.all() as unknown as UserRow[];
}

export function countByRole(db: DatabaseSync, role: Role): number {
  const stmt = db.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = ?`);
  const row = stmt.get(role) as { n: number };
  return row.n;
}

/**
 * Stamp `users.last_seen_at` (unix seconds) for a user on every
 * authenticated invocation (AGT-422). The column already existed in the
 * schema but was never written; this is the writer. `now` is injectable for
 * tests. Call from the writable verb paths (stamp-review / mint-invite /
 * users-cli) — NOT the read-only per-handshake AuthorizedKeysCommand
 * resolver, which fires far more often and opens the DB read-only.
 */
export function touchLastSeen(
  db: DatabaseSync,
  userId: number,
  now: number = Date.now(),
): void {
  db.prepare(`UPDATE users SET last_seen_at = ? WHERE id = ?`).run(
    Math.floor(now / 1000),
    userId,
  );
}

/**
 * Generate a short_name that doesn't collide with any existing row. If
 * `desired` is free, returns it; otherwise appends `-2`, `-3`, ... until
 * a free slot is found. Used by the env-sync path where the proposed
 * short_name is derived from the SSH key's comment (often "user@host"),
 * which can collide if two keys share the same comment.
 */
export function suggestUniqueShortName(
  db: DatabaseSync,
  desired: string,
): string {
  if (!findUserByShortName(db, desired)) return desired;
  for (let i = 2; i < 10000; i++) {
    const candidate = `${desired}-${i}`;
    if (!findUserByShortName(db, candidate)) return candidate;
  }
  throw new Error(
    `could not find a unique short_name for "${desired}" after 10000 attempts`,
  );
}

// ─── Server meta (AGT-2260) ─────────────────────────────────────────

/**
 * server_meta key recording that AUTHORIZED_KEYS has bootstrapped this
 * server. Once set, stamp-seed-users never imports from the env var again,
 * so a key an operator removed with `stamp users remove` stays removed
 * across reboots even if it is still listed in AUTHORIZED_KEYS.
 */
export const ENV_SEED_MARKER = "authorized_keys_bootstrapped";

export function getServerMeta(db: DatabaseSync, key: string): string | null {
  const row = db.prepare(`SELECT value FROM server_meta WHERE key = ?`).get(key) as
    | { value: string }
    | undefined;
  return row ? row.value : null;
}

export function setServerMeta(db: DatabaseSync, key: string, value: string): void {
  db.prepare(
    `INSERT INTO server_meta (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
  ).run(key, value, Math.floor(Date.now() / 1000));
}

export function countUsers(db: DatabaseSync): number {
  const row = db.prepare(`SELECT COUNT(*) AS n FROM users`).get() as { n: number };
  return row.n;
}

/**
 * Record that `shortName` was freed by user `userId` (removed, pruned or
 * renamed). AGT-2270: see the retired_short_names table.
 */
export function retireShortName(
  db: DatabaseSync,
  shortName: string,
  userId: number,
  now: number = Date.now(),
): void {
  db.prepare(
    `INSERT INTO retired_short_names (short_name, user_id, retired_at) VALUES (?, ?, ?)
     ON CONFLICT(short_name) DO UPDATE SET user_id = excluded.user_id, retired_at = excluded.retired_at`,
  ).run(shortName, userId, Math.floor(now / 1000));
}

/** The user id that last held a retired `shortName`, or null if it never was. */
export function retiredShortNameHolder(db: DatabaseSync, shortName: string): number | null {
  const row = db
    .prepare(`SELECT user_id FROM retired_short_names WHERE short_name = ?`)
    .get(shortName) as { user_id: number } | undefined;
  return row ? row.user_id : null;
}
