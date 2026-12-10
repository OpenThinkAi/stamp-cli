/**
 * AGT-2878: the public stamp-http listener has no write access to users.db.
 *
 *   - The enrollment broker (stamp-enroll) refuses a forged redemption that
 *     asks for owner or for any role other than the invite's, leaves the
 *     invite unconsumed, and refuses fields a forger might hope the insert
 *     picks up (invited_by, source, ...).
 *   - A normal /invite/accept still enrolls the invitee with the invited
 *     role, end to end through the listener and the broker subprocess —
 *     with users.db and its directory read-only to the listener process
 *     (the broker stands in for the git user by lifting the write bit only
 *     for its own run).
 *   - Invite tokens are stored hashed; the boot migration hashes legacy
 *     plaintext rows and moves the peer tables out of users.db, idempotently.
 *
 * The file-permission half (users.db git:stamp-db 0640 in a root:git 3771
 * dir, the one sudoers rule) is asserted in the image by
 * scripts/docker-boot-smoke.sh, which runs these as the real stamp-http user.
 */

import { strict as assert } from "node:assert";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { request, type Server } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, it } from "node:test";

import { runEnroll } from "../src/lib/enrollment.ts";
import { findInvite, hashInviteToken, hashLegacyInviteTokens, mintInvite } from "../src/lib/invites.ts";
import {
  countUsers,
  findPatch,
  findUserByShortName,
  insertUser,
  listenerDbPathFor,
  migrateListenerTables,
  openListenerDb,
  openServerDb,
} from "../src/lib/serverDb.ts";
import { startServer } from "../src/server/http-server.ts";

const INVITEE_SSH_LINE =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO0fHPCBttt9fiLYtDixe2+eGATWUa+BiRi7V5B7Bc7b new@laptop";
const ENROLL_TS = fileURLToPath(new URL("../src/server/enroll.ts", import.meta.url));

interface Fx {
  dir: string;
  dbPath: string;
  adminId: number;
}

function makeFx(): Fx {
  const dir = mkdtempSync(path.join(os.tmpdir(), "stamp-2878-"));
  const dbPath = path.join(dir, "users.db");
  const db = openServerDb({ path: dbPath, skipChmod: true });
  try {
    const adminId = insertUser(db, {
      short_name: "alice",
      ssh_pubkey: "ssh-ed25519 AAAAseed alice@host",
      ssh_fp: "SHA256:admin-fp",
      role: "owner",
      source: "env",
    });
    return { dir, dbPath, adminId };
  } finally {
    db.close();
  }
}

function mint(fx: Fx, role: "admin" | "member"): string {
  const db = openServerDb({ path: fx.dbPath, skipChmod: true });
  try {
    return mintInvite(db, { role, invited_by: fx.adminId }).token;
  } finally {
    db.close();
  }
}

function broker(fx: Fx, request: Record<string, unknown>): { code: number; outcome: { status: number; body: Record<string, unknown> } | null } {
  let out = "";
  const code = runEnroll({
    stdin: Buffer.from(JSON.stringify(request)),
    openDb: () => openServerDb({ path: fx.dbPath, skipChmod: true }),
    out: (s) => (out += s),
    err: () => {},
  });
  return { code, outcome: out ? JSON.parse(out) : null };
}

function withDb<T>(fx: Fx, fn: (db: DatabaseSync) => T): T {
  const db = openServerDb({ path: fx.dbPath, readOnly: true });
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

describe("stamp-enroll broker: forged redemptions are refused (AGT-2878)", () => {
  let fx: Fx;
  beforeEach(() => {
    fx = makeFx();
  });
  afterEach(() => rmSync(fx.dir, { recursive: true, force: true }));

  it("refuses role=owner on a member invite and leaves the invite unconsumed", () => {
    const token = mint(fx, "member");
    const r = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "mallory", role: "owner" });
    assert.equal(r.code, 0);
    assert.equal(r.outcome?.status, 403);
    assert.equal(r.outcome?.body.error, "invite_role_mismatch");
    withDb(fx, (db) => {
      assert.equal(countUsers(db), 1);
      assert.equal(findInvite(db, token)?.consumed_at, null);
    });
  });

  it("refuses role=owner on an admin invite too (no invite grants owner)", () => {
    const token = mint(fx, "admin");
    const r = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "mallory", role: "owner" });
    assert.equal(r.outcome?.status, 403);
    withDb(fx, (db) => assert.equal(findUserByShortName(db, "mallory"), null));
  });

  it("refuses role=admin on a member invite, unconsumed; the honest request then enrolls a member", () => {
    const token = mint(fx, "member");
    const forged = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "mallory", role: "admin" });
    assert.equal(forged.outcome?.status, 403);
    assert.equal(forged.outcome?.body.error, "invite_role_mismatch");
    withDb(fx, (db) => assert.equal(findInvite(db, token)?.consumed_at, null));

    const honest = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "bob" });
    assert.equal(honest.outcome?.status, 200);
    assert.equal(honest.outcome?.body.role, "member");
    withDb(fx, (db) => assert.equal(findUserByShortName(db, "bob")?.role, "member"));
  });

  for (const field of ["invited_by", "source", "user_id", "ssh_fp"]) {
    it(`refuses an unknown field (${field}) before touching the invite`, () => {
      const token = mint(fx, "member");
      const r = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "mallory", [field]: 1 });
      assert.equal(r.outcome?.status, 400);
      assert.equal(r.outcome?.body.error, `request_unknown_field: ${field}`);
      withDb(fx, (db) => assert.equal(findInvite(db, token)?.consumed_at, null));
    });
  }

  it("enrolls an admin invite as admin when the request asserts role=admin", () => {
    const token = mint(fx, "admin");
    const r = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "carol", role: "admin" });
    assert.equal(r.outcome?.status, 200);
    assert.equal(r.outcome?.body.role, "admin");
    withDb(fx, (db) => {
      const u = findUserByShortName(db, "carol");
      assert.equal(u?.role, "admin");
      assert.equal(u?.source, "invite");
      assert.equal(u?.invited_by, fx.adminId);
    });
  });

  it("refuses a forged token, an expired one and a reused one", () => {
    assert.equal(broker(fx, { token: "x".repeat(43), ssh_pubkey: INVITEE_SSH_LINE, short_name: "m" }).outcome?.status, 404);
    const token = mint(fx, "member");
    assert.equal(broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "bob" }).outcome?.status, 200);
    const again = broker(fx, { token, ssh_pubkey: INVITEE_SSH_LINE.replace("O0fH", "O0fI"), short_name: "bob2" });
    assert.equal(again.outcome?.status, 410);
    const db = openServerDb({ path: fx.dbPath, skipChmod: true });
    let stale: string;
    try {
      stale = mintInvite(db, { role: "admin", invited_by: fx.adminId, now: 1000, ttl_seconds: 1 }).token;
    } finally {
      db.close();
    }
    assert.equal(broker(fx, { token: stale, ssh_pubkey: INVITEE_SSH_LINE, short_name: "late" }).outcome?.status, 410);
  });

  it("refuses non-JSON and oversized requests without opening the DB", () => {
    let opened = false;
    let out = "";
    const io = {
      openDb: () => {
        opened = true;
        return openServerDb({ path: fx.dbPath, skipChmod: true });
      },
      out: (s: string) => (out += s),
      err: () => {},
    };
    assert.equal(runEnroll({ ...io, stdin: Buffer.from("not json") }), 0);
    assert.equal(JSON.parse(out).status, 400);
    out = "";
    assert.equal(runEnroll({ ...io, stdin: Buffer.alloc(17 * 1024, 0x20) }), 0);
    assert.equal(JSON.parse(out).status, 413);
    assert.equal(opened, false);
  });
});

describe("invite tokens at rest (AGT-2878)", () => {
  let fx: Fx;
  beforeEach(() => {
    fx = makeFx();
  });
  afterEach(() => rmSync(fx.dir, { recursive: true, force: true }));

  it("stores only the sha256 of a minted token", () => {
    const token = mint(fx, "admin");
    withDb(fx, (db) => {
      const rows = db.prepare("SELECT token FROM invites").all() as Array<{ token: string }>;
      assert.deepEqual(rows.map((r) => r.token), [hashInviteToken(token)]);
      assert.ok(!rows.some((r) => r.token === token));
    });
  });

  it("hashes legacy plaintext rows once; the plaintext token still redeems", () => {
    const db = openServerDb({ path: fx.dbPath, skipChmod: true });
    try {
      const n = Math.floor(Date.now() / 1000);
      db.prepare(
        "INSERT INTO invites(token, role, invited_by, created_at, expires_at) VALUES (?, 'member', ?, ?, ?)",
      ).run("legacy-plaintext-token", fx.adminId, n, n + 900);
      assert.equal(hashLegacyInviteTokens(db), 1);
      assert.equal(hashLegacyInviteTokens(db), 0);
    } finally {
      db.close();
    }
    const r = broker(fx, { token: "legacy-plaintext-token", ssh_pubkey: INVITEE_SSH_LINE, short_name: "old" });
    assert.equal(r.outcome?.status, 200);
  });
});

describe("boot migration: peer tables leave users.db (AGT-2878)", () => {
  it("moves rows to listener.db, drops the tables, and is idempotent", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "stamp-2878-mig-"));
    try {
      const dbPath = path.join(dir, "users.db");
      openServerDb({ path: dbPath, skipChmod: true }).close();
      // Recreate the pre-AGT-2878 layout: peer tables inside users.db.
      const legacy = new DatabaseSync(dbPath);
      legacy.exec(`
        CREATE TABLE peer_review_patches (patch_id TEXT PRIMARY KEY, requested_by_fp TEXT NOT NULL,
          base_sha TEXT NOT NULL, head_sha TEXT NOT NULL, repo TEXT NOT NULL, broadcast_at INTEGER NOT NULL,
          seat_1_holder TEXT, seat_2_holder TEXT, seat_1_claimed_at INTEGER, seat_2_claimed_at INTEGER, pr_url TEXT);
        CREATE TABLE peer_review_events (id INTEGER PRIMARY KEY AUTOINCREMENT, patch_id TEXT NOT NULL,
          event_type TEXT NOT NULL, actor_fp TEXT NOT NULL, occurred_at INTEGER NOT NULL, payload TEXT NOT NULL);
        INSERT INTO peer_review_patches VALUES ('p1','fp-a','${"0".repeat(40)}','${"1".repeat(40)}','acme/w',100,'fp-b',NULL,100,NULL,'https://github.com/acme/w/pull/1');
        INSERT INTO peer_review_events (id, patch_id, event_type, actor_fp, occurred_at, payload) VALUES (7,'p1','pr-opened','fp-a',100,'{}');
      `);
      legacy.close();

      const run = () => {
        const s = openServerDb({ path: dbPath, skipChmod: true });
        const l = openListenerDb({ path: listenerDbPathFor(dbPath) });
        try {
          return migrateListenerTables(s, l);
        } finally {
          l.close();
          s.close();
        }
      };
      const first = run();
      assert.deepEqual(first.dropped.sort(), ["peer_review_events", "peer_review_patches"]);
      assert.equal(first.copied["peer_review_patches"], 1);
      assert.equal(first.copied["peer_review_events"], 1);
      assert.deepEqual(run(), { copied: {}, dropped: [] });

      const s = new DatabaseSync(dbPath, { readOnly: true });
      const left = s.prepare("SELECT name FROM sqlite_master WHERE name LIKE 'peer_review%'").all();
      s.close();
      assert.equal(left.length, 0);
      const l = openListenerDb({ path: listenerDbPathFor(dbPath) });
      try {
        const p = findPatch(l, "p1");
        assert.equal(p?.seat_1_holder, "fp-b");
        assert.equal(p?.pr_url, "https://github.com/acme/w/pull/1");
        const ev = l.prepare("SELECT id FROM peer_review_events").all() as Array<{ id: number }>;
        assert.deepEqual(ev.map((e) => e.id), [7]);
      } finally {
        l.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("/invite/accept through the listener with users.db read-only to it (AGT-2878)", () => {
  let fx: Fx;
  let server: Server;
  let port: number;
  const saved: Record<string, string | undefined> = {};

  beforeEach(async () => {
    fx = makeFx();
    // listener.db must exist before the directory is closed.
    openListenerDb({ path: listenerDbPathFor(fx.dbPath) }).close();
    for (const k of ["STAMP_SERVER_DB_PATH", "STAMP_ENROLL_ARGV"]) saved[k] = process.env[k];
    process.env["STAMP_SERVER_DB_PATH"] = fx.dbPath;
    // The broker stands in for the git user: it lifts the write bit for its
    // own run only. The listener process itself never has it.
    process.env["STAMP_ENROLL_ARGV"] = JSON.stringify([
      "/bin/sh",
      "-c",
      'chmod u+w "$1" "$2"; "$3" --import tsx "$4"; rc=$?; chmod a-w "$1" "$2"; exit $rc',
      "sh",
      fx.dbPath,
      fx.dir,
      process.execPath,
      ENROLL_TS,
    ]);
    chmodSync(fx.dbPath, 0o444);
    chmodSync(fx.dir, 0o555);
    server = startServer(0);
    await new Promise<void>((resolve) => server.once("listening", () => resolve()));
    port = (server.address() as { port: number }).port;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    chmodSync(fx.dir, 0o755);
    chmodSync(fx.dbPath, 0o644);
    rmSync(fx.dir, { recursive: true, force: true });
  });

  function mintRo(role: "admin" | "member"): string {
    chmodSync(fx.dir, 0o755);
    chmodSync(fx.dbPath, 0o644);
    try {
      return mint(fx, role);
    } finally {
      chmodSync(fx.dbPath, 0o444);
      chmodSync(fx.dir, 0o555);
    }
  }

  function post(body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
    return new Promise((resolve, reject) => {
      const payload = JSON.stringify(body);
      const req = request(
        { host: "127.0.0.1", port, path: "/invite/accept", method: "POST", headers: { "content-type": "application/json" } },
        (res) => {
          let data = "";
          res.on("data", (c) => (data += c));
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(data) }));
        },
      );
      req.on("error", reject);
      req.end(payload);
    });
  }

  it("enrolls a member invite as member", async () => {
    const token = mintRo("member");
    const r = await post({ token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "newbie" });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.role, "member");
    withDb(fx, (db) => {
      const u = findUserByShortName(db, "newbie");
      assert.equal(u?.role, "member");
      assert.equal(u?.invited_by, fx.adminId);
    });
  });

  it("enrolls an admin invite as admin", async () => {
    const token = mintRo("admin");
    const r = await post({ token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "deputy" });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.role, "admin");
  });

  it("ignores a role the client puts in the body: still the invited role", async () => {
    const token = mintRo("member");
    const r = await post({ token, ssh_pubkey: INVITEE_SSH_LINE, short_name: "sneaky", role: "owner" });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.role, "member");
    withDb(fx, (db) => assert.equal(findUserByShortName(db, "sneaky")?.role, "member"));
  });

  it("maps broker refusals to the old status codes", async () => {
    const r = await post({ token: "y".repeat(43), ssh_pubkey: INVITEE_SSH_LINE, short_name: "nobody" });
    assert.equal(r.status, 404);
    assert.equal(r.body.error, "invite_not_found");
  });
});
