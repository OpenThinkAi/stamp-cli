/**
 * `stamp-break-glass` entry point (AGT-2260). See src/lib/breakGlass.ts.
 *
 * Installed root:root 0700 at /usr/local/sbin/stamp-break-glass; run it
 * from a root shell in the container (`railway ssh`, `docker exec`).
 * After a write it re-pins users.db to git:stamp-db 0640 (AGT-2878; the
 * same pin entrypoint.sh applies) — the git-run SSH helpers must keep
 * writing it and the stamp-http listener reading it, and a DB this CLI
 * created from scratch would otherwise be root-only and lock everyone out.
 */

import { chmodSync, chownSync, existsSync, readFileSync } from "node:fs";
import { runBreakGlass } from "../lib/breakGlass.js";
import { resolveServerDbPath } from "../lib/serverDb.js";

const code = runBreakGlass(process.argv.slice(2), {
  uid: process.getuid ? process.getuid() : -1,
  readStdin: () => readFileSync(0, "utf8"),
  out: (s) => process.stdout.write(s),
  err: (s) => process.stderr.write(s),
});

if (code === 0) {
  const dbPath = resolveServerDbPath();
  const gitUid = idFromDb("/etc/passwd", "git");
  const stampDbGid = idFromDb("/etc/group", "stamp-db");
  if (existsSync(dbPath)) {
    if (gitUid !== null && stampDbGid !== null) {
      chownSync(dbPath, gitUid, stampDbGid);
      chmodSync(dbPath, 0o640);
    } else {
      process.stderr.write(
        "stamp-break-glass: warning: no git user or stamp-db group here; users.db was NOT re-pinned to git:stamp-db 0640\n",
      );
    }
  }
}
process.exit(code);

/** Numeric id of `name` in an /etc/passwd- or /etc/group-shaped file
 *  (third field), or null when the file or entry is missing (off-container). */
function idFromDb(file: string, name: string): number | null {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return null;
  }
  for (const line of text.split("\n")) {
    const f = line.split(":");
    if (f[0] === name && f[2] !== undefined && /^\d+$/.test(f[2])) return Number(f[2]);
  }
  return null;
}
