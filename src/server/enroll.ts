/**
 * `stamp-enroll` — the invite-redemption broker (AGT-2878).
 *
 * Installed root:root 0755 at /usr/local/sbin/stamp-enroll and reachable by
 * the stamp-http listener ONLY through the sudoers rule
 * `stamp-http ALL=(git) NOPASSWD: /usr/local/sbin/stamp-enroll ""`
 * (as the git user, no arguments). It is NOT a git-shell verb: not
 * symlinked into git-shell-commands and not on stamp-gate's allowlist, so it
 * cannot be reached over SSH.
 *
 * The listener pipes one JSON request in (token, ssh_pubkey, short_name,
 * optional stamp_pubkey) and gets `{status, body}` back. This process is
 * the only one that turns an invite into a users.db row, and it takes the
 * role from the invite alone — see src/lib/enrollment.ts.
 *
 * DB path: under sudo the caller's environment is reset (env_reset, no
 * SETENV tag), so the listener cannot point this at another file; it always
 * opens /srv/git/.stamp-state/users.db. (Tests run it directly, without
 * sudo, with STAMP_SERVER_DB_PATH set.)
 */

import { readSync } from "node:fs";

import { ENROLL_REQUEST_MAX_BYTES, runEnroll } from "../lib/enrollment.js";
import { openServerDb } from "../lib/serverDb.js";

/** Backing word for the EAGAIN back-off; allocated once, not per wait. */
const WAIT_CELL = new Int32Array(new SharedArrayBuffer(4));

/** Read stdin, but never more than cap+1 bytes (the +1 lets the broker
 *  report "too large" instead of silently truncating). */
function readBoundedStdin(cap: number): Buffer {
  const chunks: Buffer[] = [];
  let total = 0;
  const buf = Buffer.alloc(1024);
  for (;;) {
    let n: number;
    try {
      n = readSync(0, buf, 0, buf.length, null);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EAGAIN") {
        Atomics.wait(WAIT_CELL, 0, 0, 10);
        continue;
      }
      if (code === "EOF") break;
      throw err;
    }
    if (n === 0) break;
    chunks.push(Buffer.from(buf.subarray(0, n)));
    total += n;
    if (total > cap) break;
  }
  return Buffer.concat(chunks);
}

process.exitCode = runEnroll({
  stdin: readBoundedStdin(ENROLL_REQUEST_MAX_BYTES),
  // skipChmod: runs as git; entrypoint.sh owns the boot-time perms.
  openDb: () => openServerDb({ skipChmod: true }),
  out: (s) => process.stdout.write(s),
  err: (s) => process.stderr.write(s),
});
