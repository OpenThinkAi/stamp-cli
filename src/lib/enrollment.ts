/**
 * Invite redemption (AGT-2878).
 *
 * POST /invite/accept arrives at the public stamp-http listener, but the
 * listener has no write access to users.db — the users table is the only
 * source of SSH access, and a process that can write it can pick its own
 * role. So the listener validates the request shape and hands it to the
 * enrollment broker, `stamp-enroll`: a separate process that runs as the git
 * user (through one no-argument sudoers rule), reads one JSON request on
 * stdin, and is the only code path that turns an invite into a user row.
 *
 * The broker trusts nothing in the request beyond what the invitee is
 * entitled to choose (their key, their name). It re-validates every field,
 * refuses unknown fields, takes the role ONLY from the invite row (an
 * optional `role` in the request must equal it or the request is refused
 * and the invite left unconsumed), and enforces the invite's existence,
 * expiry and single use inside one transaction. A compromised listener can
 * therefore enroll only what a valid, unconsumed invite token already
 * grants — never a role above it.
 */

import { spawn } from "node:child_process";
import type { DatabaseSync } from "node:sqlite";
import { consumeInviteToken, markInviteConsumer } from "./invites.js";
import { insertUser, retiredShortNameHolder, type InviteRole } from "./serverDb.js";
import { parseSshPubkey, sshPubkeyBody } from "./sshKeys.js";

export const SHORT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
// Stamp signing pubkeys are PEM-wrapped SPKI. Loose shape check here
// (anchored so trailing/leading garbage doesn't slip in); the real
// validation happens at trust-grant time when the key is consumed.
export const STAMP_PUBKEY_PEM_RE =
  /^\s*-----BEGIN PUBLIC KEY-----[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----\s*$/;

/** Largest request the broker reads from stdin. The listener's own body cap
 *  is 16 KiB; a request is a subset of that body. */
export const ENROLL_REQUEST_MAX_BYTES = 16 * 1024;

export interface AcceptBody {
  token?: unknown;
  ssh_pubkey?: unknown;
  stamp_pubkey?: unknown;
  short_name?: unknown;
}

export interface ValidatedAccept {
  token: string;
  ssh_pubkey: string;
  ssh_fp: string;
  short_name: string;
  stamp_pubkey: string | null;
}

export type ValidateResult =
  | { ok: true; data: ValidatedAccept }
  | { ok: false; status: number; error: string };

/** Shape-check an accept body. Used by the listener (to answer bad requests
 *  without spawning the broker) and again by the broker (which trusts
 *  nothing the listener sends). */
export function validateAcceptBody(body: AcceptBody): ValidateResult {
  if (typeof body.token !== "string" || body.token.length === 0) {
    return { ok: false, status: 400, error: "token_required" };
  }
  // Bound the token length to defeat anyone passing a 16KB-shaped token
  // as a side-channel timing probe. Real tokens are 43 chars (32 bytes
  // base64url no padding).
  if (body.token.length > 128) {
    return { ok: false, status: 400, error: "token_malformed" };
  }
  if (typeof body.ssh_pubkey !== "string" || body.ssh_pubkey.length === 0) {
    return { ok: false, status: 400, error: "ssh_pubkey_required" };
  }
  if (typeof body.short_name !== "string" || !SHORT_NAME_RE.test(body.short_name)) {
    return { ok: false, status: 400, error: "short_name_malformed" };
  }
  let parsed;
  try {
    parsed = parseSshPubkey(body.ssh_pubkey);
  } catch (e) {
    return {
      ok: false,
      status: 400,
      error: `ssh_pubkey_invalid: ${(e as Error).message}`,
    };
  }

  let stamp_pubkey: string | null = null;
  if (body.stamp_pubkey !== undefined && body.stamp_pubkey !== null) {
    if (typeof body.stamp_pubkey !== "string") {
      return { ok: false, status: 400, error: "stamp_pubkey_malformed" };
    }
    if (!STAMP_PUBKEY_PEM_RE.test(body.stamp_pubkey)) {
      return { ok: false, status: 400, error: "stamp_pubkey_not_pem" };
    }
    stamp_pubkey = body.stamp_pubkey;
  }

  return {
    ok: true,
    data: {
      token: body.token,
      // AGT-2249: store the comment-stripped key, like the AUTHORIZED_KEYS
      // seed path (AGT-422). The comment is conventionally user@host (PII)
      // and sshd matches on the blob, not the comment.
      ssh_pubkey: sshPubkeyBody(parsed),
      ssh_fp: parsed.fingerprint,
      short_name: body.short_name,
      stamp_pubkey,
    },
  };
}

export interface EnrollOutcome {
  status: number;
  body: Record<string, unknown>;
}

/** Keys a broker request may carry. Anything else is refused outright. */
const REQUEST_KEYS = new Set(["token", "ssh_pubkey", "short_name", "stamp_pubkey", "role"]);
const INVITE_ROLES: readonly InviteRole[] = ["admin", "member"];

/**
 * Parse and validate one broker request (the JSON the listener pipes to
 * stamp-enroll). Unknown keys — `invited_by`, `source`, `user_id`, anything
 * a forger might hope the insert picks up — are refused. `role`, when
 * present, is only an assertion that the invite grants exactly that role;
 * it never chooses the role.
 */
export function parseEnrollRequest(
  raw: string,
):
  | { ok: true; data: ValidatedAccept; expectRole: InviteRole | undefined }
  | { ok: false; outcome: EnrollOutcome } {
  const refuse = (status: number, error: string) =>
    ({ ok: false, outcome: { status, body: { ok: false, error } } }) as const;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return refuse(400, "request_not_json");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return refuse(400, "request_not_object");
  }
  const obj = parsed as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (!REQUEST_KEYS.has(k)) return refuse(400, `request_unknown_field: ${k.slice(0, 64)}`);
  }
  let expectRole: InviteRole | undefined;
  if (obj["role"] !== undefined) {
    const r = obj["role"];
    if (typeof r !== "string" || !(INVITE_ROLES as readonly string[]).includes(r)) {
      // "owner" lands here: no invite can grant it.
      return refuse(403, "invite_role_mismatch");
    }
    expectRole = r as InviteRole;
  }
  const v = validateAcceptBody(obj as AcceptBody);
  if (!v.ok) return refuse(v.status, v.error);
  return { ok: true, data: v.data, expectRole };
}

/**
 * Redeem an invite against users.db: check the name isn't retired, consume
 * the token (existence, expiry, single use, and `expectRole` when given —
 * one BEGIN IMMEDIATE transaction), then insert the user with the INVITE'S
 * role and inviter. Runs only in the broker (git user) and in tests.
 */
export function redeemInvite(
  db: DatabaseSync,
  data: ValidatedAccept,
  expectRole?: InviteRole,
): EnrollOutcome {
  // AGT-2270: a name a removed or renamed member used to hold is
  // reserved (see retired_short_names), checked before the token is
  // consumed so the invitee can retry with another name.
  if (retiredShortNameHolder(db, data.short_name) !== null) {
    return { status: 409, body: { ok: false, error: "short_name_retired" } };
  }
  const consumed = consumeInviteToken(db, data.token, undefined, expectRole);
  if (!consumed.ok) {
    const statusByReason: Record<typeof consumed.reason, number> = {
      not_found: 404,
      expired: 410,
      already_consumed: 410,
      role_mismatch: 403,
    };
    return {
      status: statusByReason[consumed.reason],
      body: { ok: false, error: `invite_${consumed.reason}` },
    };
  }

  // The consume above committed its own transaction; a failure on the
  // user insert below leaves the token consumed but no user row
  // created. We treat that as "operator must mint a new invite"
  // rather than rolling back — preserves the single-use property
  // against retry storms. UNIQUE-constraint collisions on
  // short_name / ssh_fp are operator/input errors (the invitee picked
  // a name already taken, or is trying to enroll a key already in the
  // table); other failures are propagated as internal_error upstream.
  let user_id: number;
  try {
    user_id = insertUser(db, {
      short_name: data.short_name,
      ssh_pubkey: data.ssh_pubkey,
      ssh_fp: data.ssh_fp,
      stamp_pubkey: data.stamp_pubkey,
      role: consumed.row.role,
      source: "invite",
      invited_by: consumed.row.invited_by,
    });
  } catch (e) {
    const msg = (e as Error).message;
    if (msg.includes("users.ssh_fp")) {
      return { status: 409, body: { ok: false, error: "ssh_pubkey_already_registered" } };
    }
    if (msg.includes("users.short_name")) {
      return { status: 409, body: { ok: false, error: "short_name_taken" } };
    }
    throw e;
  }

  markInviteConsumer(db, data.token, user_id);

  return {
    status: 200,
    body: { ok: true, user_id, role: consumed.row.role, short_name: data.short_name },
  };
}

// ─── Listener side: calling the broker ──────────────────────────────

/** Production argv: the broker as the git user via the one sudoers rule
 *  (`-n`: never prompt; fail instead). */
export const DEFAULT_ENROLL_ARGV: readonly string[] = [
  "sudo",
  "-n",
  "-u",
  "git",
  "/usr/local/sbin/stamp-enroll",
];

export class EnrollBrokerError extends Error {}

/**
 * Test/dev seam: `STAMP_ENROLL_ARGV` = a JSON array of strings, the full
 * argv to run instead of `sudo -n -u git /usr/local/sbin/stamp-enroll`
 * (e.g. `["node","--import","tsx","src/server/enroll.ts"]` in tests, where
 * there is no sudo). Not a privilege boundary: the listener's environment
 * is an explicit allowlist that does not include it, and whatever command
 * it names runs as the listener's own user.
 */
export function resolveEnrollArgv(): string[] {
  const raw = process.env["STAMP_ENROLL_ARGV"];
  if (!raw) return [...DEFAULT_ENROLL_ARGV];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new EnrollBrokerError("STAMP_ENROLL_ARGV is not a JSON array of strings");
  }
  if (
    !Array.isArray(parsed) ||
    parsed.length === 0 ||
    !parsed.every((x) => typeof x === "string" && x.length > 0)
  ) {
    throw new EnrollBrokerError("STAMP_ENROLL_ARGV is not a non-empty JSON array of strings");
  }
  return parsed as string[];
}

/** Bound on one broker run (sudo + node start + one transaction). */
const ENROLL_BROKER_TIMEOUT_MS = 30_000;
/** The broker answers with one small JSON object. */
const ENROLL_BROKER_MAX_STDOUT = 16 * 1024;

/**
 * Run the broker once: the request JSON on stdin, an `EnrollOutcome` JSON
 * on stdout. A non-zero exit, timeout, oversized or malformed answer is an
 * `EnrollBrokerError` (the listener answers 500).
 */
export function runEnrollBroker(
  argv: readonly string[],
  request: Record<string, unknown>,
): Promise<EnrollOutcome> {
  return new Promise((resolve, reject) => {
    const child = spawn(argv[0]!, argv.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
    const out: Buffer[] = [];
    const errOut: Buffer[] = [];
    let outBytes = 0;
    let settled = false;
    const done = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      done(() => reject(new EnrollBrokerError("enrollment broker timed out")));
    }, ENROLL_BROKER_TIMEOUT_MS);
    child.stdout.on("data", (c: Buffer) => {
      outBytes += c.length;
      if (outBytes > ENROLL_BROKER_MAX_STDOUT) {
        child.kill("SIGKILL");
        done(() => reject(new EnrollBrokerError("enrollment broker answer too large")));
        return;
      }
      out.push(c);
    });
    child.stderr.on("data", (c: Buffer) => {
      if (errOut.length < 64) errOut.push(c);
    });
    child.on("error", (e) =>
      done(() => reject(new EnrollBrokerError(`enrollment broker failed to start: ${e.message}`))),
    );
    child.on("close", (code) =>
      done(() => {
        const stderr = Buffer.concat(errOut).toString("utf8").trim().slice(0, 500);
        if (code !== 0) {
          reject(new EnrollBrokerError(`enrollment broker exited ${code}${stderr ? `: ${stderr}` : ""}`));
          return;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(Buffer.concat(out).toString("utf8"));
        } catch {
          reject(new EnrollBrokerError("enrollment broker answer is not JSON"));
          return;
        }
        const o = parsed as Partial<EnrollOutcome> | null;
        if (
          !o ||
          typeof o !== "object" ||
          typeof o.status !== "number" ||
          !o.body ||
          typeof o.body !== "object"
        ) {
          reject(new EnrollBrokerError("enrollment broker answer is malformed"));
          return;
        }
        resolve({ status: o.status, body: o.body });
      }),
    );
    child.stdin.on("error", () => {
      /* broker exited before reading; reported by "close" */
    });
    child.stdin.end(JSON.stringify(request));
  });
}

// ─── Broker side ────────────────────────────────────────────────────

export interface RunEnrollIo {
  /** The request bytes read from stdin (at most ENROLL_REQUEST_MAX_BYTES+1). */
  stdin: Buffer;
  /** Opens users.db read/write. The bin passes openServerDb; tests a path. */
  openDb: () => DatabaseSync;
  out: (s: string) => void;
  err: (s: string) => void;
}

/**
 * The broker's whole job: one request in, one outcome out. Exit 0 with an
 * outcome JSON for every answered request (including refusals); exit 1 only
 * when it could not answer (the listener then reports internal_error).
 */
export function runEnroll(io: RunEnrollIo): number {
  let outcome: EnrollOutcome;
  if (io.stdin.length > ENROLL_REQUEST_MAX_BYTES) {
    outcome = { status: 413, body: { ok: false, error: "body_too_large" } };
  } else {
    const req = parseEnrollRequest(io.stdin.toString("utf8"));
    if (!req.ok) {
      outcome = req.outcome;
    } else {
      let db: DatabaseSync;
      try {
        db = io.openDb();
      } catch (e) {
        io.err(`stamp-enroll: cannot open the membership DB: ${(e as Error).message}\n`);
        return 1;
      }
      try {
        outcome = redeemInvite(db, req.data, req.expectRole);
      } catch (e) {
        io.err(`stamp-enroll: ${(e as Error).message}\n`);
        return 1;
      } finally {
        db.close();
      }
    }
  }
  io.out(JSON.stringify(outcome));
  return 0;
}
