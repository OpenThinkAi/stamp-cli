import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";

if (!process.env.STAMP_PEER_WATCH_LOG) {
  process.env.STAMP_PEER_WATCH_LOG = join(tmpdir(), `stamp-test-peer-watch-${process.pid}.log`);
}

// AGT-2878: the listener redeems invites through the stamp-enroll broker
// (`sudo -n -u git /usr/local/sbin/stamp-enroll` on the server). Tests have
// no sudo and no git user, so run the broker source directly; it inherits
// STAMP_SERVER_DB_PATH from the test's environment.
if (!process.env.STAMP_ENROLL_ARGV) {
  process.env.STAMP_ENROLL_ARGV = JSON.stringify([
    process.execPath,
    "--import",
    "tsx",
    fileURLToPath(new URL("../src/server/enroll.ts", import.meta.url)),
  ]);
}
