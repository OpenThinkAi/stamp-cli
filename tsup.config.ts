import { defineConfig } from "tsup";

// Two builds:
//  - CLI: ESM, matches "type": "module" in package.json
//  - Hook: CJS, because the installed hook lives in bare repos that have
//    no package.json nearby; Node would otherwise treat .js files there as
//    CommonJS and reject the ESM `import` syntax.
export default defineConfig([
  {
    entry: { index: "src/index.ts" },
    format: ["esm"],
    target: "node22",
    clean: true,
    sourcemap: true,
    shims: false,
    // Splitting ON so dynamic imports (e.g. the `stamp ui` command's lazy
    // import of ink/react via await import()) produce separate chunks. Keeps
    // the hot-path bundle small for non-ui commands.
    splitting: true,
    banner: { js: "#!/usr/bin/env node" },
    // CLI keeps yaml/commander as runtime deps (npm install provides them).
    // Bundling yaml here triggers tsup's "Dynamic require of 'process' is not
    // supported" error in ESM mode.
  },
  {
    entry: {
      "hooks/pre-receive": "src/hooks/pre-receive.ts",
      "hooks/post-receive": "src/hooks/post-receive.ts",
      // Server-side standalone scripts. Same CJS shape as the hooks for
      // the same reason: they run in /usr/local/{bin,sbin} on the server
      // image with no package.json nearby, so Node would otherwise treat
      // .js files there as CommonJS and reject ESM import syntax.
      "server/authorized-keys": "src/server/authorized-keys.ts",
      "server/seed-users": "src/server/seed-users.ts",
      "server/mint-invite": "src/server/mint-invite.ts",
      "server/start-http-server": "src/server/start-http-server.ts",
      // Git-user background workers split out of the listener (AGT-2264):
      // prompts poll + webhook-trigger refresh, trash sweep. No socket.
      "server/start-workers": "src/server/start-workers.ts",
      "server/users-cli": "src/server/users-cli.ts",
      "server/bootstrap-review-key": "src/server/bootstrap-review-key.ts",
      "server/stamp-review": "src/server/stamp-review.ts",
      // On-demand trash-purge SSH verb (AGT-423). `git@host purge-trash
      // --older-than <N>d`; wrapped by `stamp server-repos purge`.
      "server/purge-trash": "src/server/purge-trash.ts",
      // Role gate the shell repo verbs (new/delete/restore-stamp-repo)
      // call before touching /srv/git (AGT-2259). A helper, not a verb.
      "server/require-role": "src/server/require-role.ts",
      // SSH session gate decision helper (AGT-2265), called by the
      // stamp-gate forced command. A helper, not a verb.
      "server/gate-check": "src/server/gate-check.ts",
      // Root-only recovery CLI (AGT-2260): enrolls / re-promotes a key in
      // users.db from a root shell in the container. NOT a verb.
      "server/break-glass": "src/server/break-glass.ts",
      // Root signing helper (AGT-2263): the git user's stamp-review pipes
      // a canonical approval to it via one sudoers rule and gets the
      // signature back; the review key stays root:root 0600. NOT a verb.
      "server/sign-approval": "src/server/sign-approval.ts",
      // Invite-redemption broker (AGT-2878): the stamp-http listener pipes
      // an /invite/accept request to it as the git user via one sudoers
      // rule; the only writer of invite-created users.db rows. NOT a verb.
      "server/enroll": "src/server/enroll.ts",
      // Boot-time prompts-cache populator. Invoked by entrypoint.sh as
      // root, after stamp-bootstrap-review-key and before the HTTP
      // server / sshd launch. No-op when STAMP_PROMPTS_REPO_URL is
      // unset (Phase A bundled-prompts path); clones/fetches the
      // external prompts repo into /srv/git/.prompts-cache otherwise.
      "server/prompts-cache-bootstrap": "src/server/prompts-cache-bootstrap.ts",
      // Peer-agentic review SSH verbs (AGT-427 / AGT-453). Only
      // stamp-pr-opened remains — the six seat-protocol verbs (subscribe,
      // claim-seat, heartbeat, release-seat, re-review-request,
      // register-extra) were migrated to HTTP POST endpoints in AGT-453.
      "server/pr-opened": "src/server/pr-opened.ts",
    },
    format: ["cjs"],
    target: "node22",
    clean: false, // don't wipe the ESM build
    sourcemap: true,
    shims: false,
    splitting: false,
    banner: { js: "#!/usr/bin/env node" },
    // Bundle runtime deps the server-image .cjs scripts need at execution
    // time. The Docker runtime stage copies just the built .cjs files to
    // /usr/local/{bin,sbin}/ — no package.json or node_modules sit next to
    // them, so any require() that resolves to a node_modules package fails
    // with "Cannot find module 'X'". `noExternal` instructs tsup to inline
    // the listed packages (plus their transitive deps) into the bundle so
    // the .cjs is fully self-contained.
    //
    //   - yaml: parsed in hooks (pre-receive reads .stamp/config.yml)
    //     and several server scripts.
    //   - @anthropic-ai/sdk: invoked by stamp-review for server-attested
    //     verdicts (AGT-330). Discovered missing during the HiveDB Shape 2
    //     smoke test — `Cannot find module '@anthropic-ai/sdk'` from
    //     /usr/local/bin/stamp-review on the deployed Railway image.
    //
    // CLI (ESM) build above intentionally leaves these external — the CLI
    // ships via npm install so node_modules is present alongside dist/.
    noExternal: ["yaml", "@anthropic-ai/sdk"],
    outExtension: () => ({ js: ".cjs" }),
  },
]);
