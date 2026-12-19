# Post-Quantum Secret Broker for AI Agents

<img width="800" height="373" alt="635378240390220512_9b2638fb3e" src="https://github.com/user-attachments/assets/256ed0e1-c4cc-4b93-b342-756554a873ae" />


A local, pure-Rust secret broker that enables AI coding agents such as Claude Code and Codex to execute authenticated CLI commands without directly accessing sensitive credentials.

Built with post-quantum cryptography and steganography, pvault is designed to keep secrets out of the agent’s context, environment, and conversation history.

Built-in presets for gh, wrangler, aws, psql and stripe. Any other CLI (for example glab) runs as an explicitly pinned custom executable with its own argument rules.

> **Interactive diagram:** open [docs/pvault-how-it-works.html](docs/pvault-how-it-works.html) in any browser (zero build, no server needed).

---

## Why

`.gitignore` keeps `.env` out of git, not out of an agent's context window or logs. And even a simple "inject env from a vault" wrapper isn't enough if a prompt-injected agent can run `gh auth token`, pass `--hostname evil.example`, or run `DROP TABLE`.

`pvault` runs agents with **zero tokens in `env`** and places thin `argv[0]` shims (`~/.pvault/shims/<tool> -> ~/.pvault/bin/pvault`) first on `PATH`:

1. The agent calls a normal CLI (`gh pr list`, `psql -c "SELECT ..."`, etc.).
2. The shim forwards the request over an exec-only Unix socket (`agent.sock`) to the local daemon `pvaultd`.
3. `pvaultd` verifies the **ML-DSA-87 signed policy** against the signer key held in the decrypted vault body, verifies the tool's **SHA-256 binary hash** (with `O_NOFOLLOW`), and checks argument/endpoint rules.
4. For allowed commands, `pvaultd` spawns the pinned binary in an isolated ephemeral `HOME` by default (Mode H tools may set `home = "inherit"`), injects the secret only into that child process's `env`, and runs stdout/stderr through an exact **streaming scrubber** (redacting raw, base64, hex, JSON-escaped, and percent-encoded matches).
5. Sensitive commands (`pr merge --admin`, `deploy`, `delete`, `api`, mutating SQL) pause and wait for explicit human confirmation via `pvault watch`, `pvault approve <ID>`, or a least-privilege remote approver such as the Telegram bridge (`pvault-tg`) or the macOS menu bar app (`PvaultMenuBar.app`).
6. Every allow, deny, approval, and admin action is recorded in a tamper-evident **BLAKE3 MAC-chained audit log** with periodic **ML-DSA-87 checkpoints**. Without a witness off the host, deleting or truncating the tail of the log while the daemon is stopped is not detected.

---

## Quickstart (Linux & macOS)

Requires Rust **1.88+** (pure Rust, zero C dependencies — `CC=/bin/false` builds cleanly).

```bash
# 1. Build the release binary
cargo build --release -p pentimento-agent-vault

# 2. Initialize ~/.pvault (prompts for master password on /dev/tty)
./target/release/pentimento-agent-vault init
export PATH="$HOME/.pvault/bin:$PATH"
# Optional: persist ~/.pvault/bin on PATH in your shell profiles (symlink-safe, removable via `pvault shell-hook remove`)
pvault shell-hook install

# 3. Unlock the vault (auto-starts pvaultd; default TTL 8h)
pvault unlock --ttl 4h

# 4. Run 20 security & hygiene checks
pvault doctor

# 5. Store a secret (hidden TTY prompt, or pipe with --stdin)
pvault secret set github-token

# 6. Pin a tool with a built-in preset (gh | wrangler | aws | psql | stripe)
pvault tool add gh \
  --exec "$(command -v gh)" \
  --preset gh \
  --env GH_TOKEN=secret:github-token \
  --workspace "$HOME/src/**"

# 7. Create ~/.pvault/shims/<tool> symlinks
pvault shims sync

# 8. Launch your agent with stripped token env vars and shims on PATH
pvault agent-launch -- claude
```

In a second terminal, watch and resolve approval prompts interactively:

```bash
pvault watch
```

---

## Security Architecture

- **Three-socket separation:** `admin.sock` (peer-verified + mutual BLAKE3 challenge-response over latched `K_auth`, exponential backoff; raw password never crosses the socket), exec-only `agent.sock` (protocol violations audited and dropped), and least-privilege `approver.sock` (ML-DSA-87 challenge-response + per-decision signed resolutions; cannot unlock, read secrets, or edit policy).
- **Hardened daemon memory & process:** unlocked keys live in page-aligned `mlock`ed memory zeroized on `lock`/exit; `PR_SET_DUMPABLE=0` / `PT_DENY_ATTACH`, `RLIMIT_CORE=0`, `umask 077`, refuses `LD_*` and active tracers (`TracerPid != 0`).
- **Signed policies & anti-rollback:** `~/.pvault/policy.toml` and project `.pvault.toml` require valid ML-DSA-87 `.sig` files verified against the in-vault signer key with monotonic counters and registered-project anti-stripping.
- **Built-in presets:** `gh`, `wrangler`, `aws`, `psql` (enforcing `libpq >= 16`, `PGREQUIREAUTH=scram-sha-256`, `PGSSLMODE=verify-full`, `PGSSLROOTCERT=system`), and `stripe`, plus custom tools and pinned script interpreters (`--interpreter`).
- **Post-quantum cryptography (pure Rust):**
  - Vault file (`PNAV`): hybrid `Argon2id` + `ML-KEM-1024` + `XChaCha20-Poly1305`.
  - Policy & audit checkpoint signatures: `ML-DSA-87`.
  - Sealed Inbox (`PNAI`): write-only secret delivery to `vault.pub` (`ML-KEM-1024`) without unlocking the daemon; explicit digest-bound `pvault inbox accept`.
- **Steganographic PNG backups (`pvault backup --stego`):** seals `vault.pv`, `vault.pub`, `signer.ppk`, `policy.toml`, and `policy.toml.sig` into ordinary PNG images (stripping EXIF) in single-cover password, **Shamir M-of-N** (`--threshold`), or **ML-KEM-1024** (`--recipient`) mode.

### Threat Model Honesty: Mode H vs Mode C

- **Mode H (host, same UID):** prevents accidental secret exposure in `.env`, agent `env`, and transcripts, and gates risky commands. It is **not** a hard security boundary against a prompt-injected agent with shell access running under your own UID. `pvault doctor` states this upfront.
- **Mode C (container / sandbox):** configure `[[agent_sockets]]` in `~/.pvault/policy.toml` and mount **only** `~/.pvault/run/sockets/<name>:/run/pvault` into the container. The agent process cannot reach `admin.sock`, `approver.sock`, `vault.pv`, the global policy (`policy.toml`, `policy.toml.sig`), or host `/proc`. Brokered tools still run **on the host** under your UID. What Mode C enforces is argv and path-token checks (file arguments must resolve inside the workspace), a cleaned child env and an isolated `HOME`. It is **not** an OS-level sandbox: a tool can still read a host file or directory named inside another file or config (such as `pages_build_output_dir` in `wrangler.toml`, or `.git/config`), a symlink inside a directory argument, or a file argument swapped for a symlink after the check. On an agent socket pvault also refuses tools with `home = "inherit"`, `wrangler deploy` / `publish` / `dev` / `versions upload` / `pages dev`, and `aws cloudformation package`. Run those on the host — first reviewing the build command in whichever Wrangler config is loaded (`wrangler.json`, `wrangler.jsonc`, `wrangler.toml`, or `.wrangler/deploy/config.json`) because the container agent can edit them and approving `deploy`/`dev`/`versions upload` runs that command with your token, and checking local artifact paths in the CloudFormation template before running `aws cloudformation package` (which is not approval-gated on the host).

---

## Remote approvals

Approvals no longer need the master password on the daemon host. `pvaultd` listens on a third Unix socket, `~/.pvault/run/approver.sock` (mode `0600`, same-UID peers only, no network port). An **approver** is an ML-DSA-87 key listed under `[[approvers]]` in the signed global policy. On that socket it can only `status`, list and watch pending approvals, and sign approve/deny decisions. It cannot unlock, lock or stop the daemon, read secrets, or change policy. Each decision signature covers the approval id, both session nonces and a digest of the exact details shown, so it cannot be replayed or attached to different details. Re-signing the policy closes every approver stream at once, and locking the vault ends them too. The audit log and `pvault watch` record who resolved each approval (`by approver:<name>`).

```bash
# Key pair: <prefix>.ppk (public, 0644) + <prefix>.psk (password-encrypted, 0600),
# or <prefix>.seed (raw, 0600) with --no-password for headless clients.
pvault approver keygen --out ~/keys/laptop

# Register it (re-signs policy.toml). --notify-only: may watch, never resolve.
# --tools gh,glab: sees and resolves only those tools.
pvault approver add laptop --pubkey ~/keys/laptop.ppk --tools gh
pvault approver list          # name, fingerprint, notify_only, tools (* = all)
pvault approver rm laptop

# Public key from a raw 64-hex seed on stdin (needs no vault or daemon)
pvault approver pubkey-from-seed < seed.hex > laptop.ppk
```

`pvault approver-client` runs the reusable approver engine and speaks NDJSON: one event per stdout line (`state`, `status`, `snapshot`, `requested`, `resolved`, `result`, `error`) and one command per stdin line (`{"cmd":"approve","id":"K7Q2M9XD"}`, `deny`, `reconnect`). It reconnects with backoff, polls while the vault is locked, and refuses to approve details the daemon had to truncate (deny still works). It exits `0` when stdin closes.

```bash
# On the daemon host
pvault approver-client --name laptop --key ~/keys/laptop.seed

# From another machine: the engine runs locally and reaches the server through
# `ssh -T -o BatchMode=yes … <host> pvault approver-stdio`, a frame relay that never
# parses or logs message bodies. The key never leaves this machine.
pvault approver-client --name laptop --ssh me@server --key ~/keys/laptop.psk
# --remote-bin <path> if pvault is not on the remote PATH; --init-seed-stdin reads the
# key as the first stdin line {"cmd":"init","seed_hex":"<64 hex>"} instead of --key.
```

**Where to keep approver keys.** `pvault doctor` warns about any approver with `notify_only = false` and no `tools` list.

| Deployment | Key stored on the daemon host (e.g. a chat bot bridge) | Key kept off-host (e.g. a laptop over `--ssh`) |
|---|---|---|
| Mode H (default) | watch only: policy `notify_only = true` (a same-UID agent can read the key and approve itself) | approve |
| Mode C | approve, scoped with `tools` | approve |

**Approval timeout.** The default `approval_timeout_secs` is now **180 s** (was 60 s), and the allowed range is `5..=1800`. A policy that omits the setting gets 180 s after upgrading.

**Downgrades.**
- An older `pvaultd` rejects a policy that has `[[approvers]]` or a timeout above 600 s. It fails closed: every exec is denied. Remove those entries and re-sign before downgrading.
- An older `pvault audit verify` rejects audit lines that carry the new `approver` field. Verify with the new binary.

### Telegram bridge (`pvault-tg`)

`pvault-tg` posts each pending approval to a private Telegram chat with your bot. In `approve` mode the card has **✅ Approve** / **❌ Deny** buttons. It is a separate crate (`telegram/`) that runs on the daemon host, connects to the local `approver.sock` in-process, and talks to the Bot API over HTTPS. `pvaultd` itself still has no network code.

#### 1. Install & setup

```bash
# Install ~/.cargo/bin/pvault-tg (this is the path expected by the systemd unit)
cargo install --path telegram --locked

# If pvaultd was already running from an older build, restart it so approver.sock is bound:
pvault daemon --stop && pvault unlock

# 1. Create a bot with @BotFather and note its token.
#    Find your *personal* numeric Telegram user ID (e.g. via @userinfobot) —
#    do NOT use the bot's own ID from the token prefix.
#    Open a private chat with your new bot and press Start so it can message you.

# 2. Create config dir (0700), approver key pair, and config.toml (0600).
#    Default is --mode notify-only (cards only, no buttons).
#    Pass --mode approve for ✅ Approve / ❌ Deny buttons, and --encrypted for a .psk key.
pvault-tg init --user-id <YOUR_PERSONAL_USER_ID> --mode approve
# (or: pvault-tg init --user-id <YOUR_PERSONAL_USER_ID>   # notify-only)

# 3. Register the approver in the signed policy (matches the command printed by `init`):
#    With approve buttons (optionally scope to specific tools with --tools gh,glab):
pvault approver add telegram --pubkey ~/.config/pvault-tg/telegram.ppk
#    Or watch-only (daemon refuses approve/deny even if the bridge is in approve mode):
# pvault approver add telegram --pubkey ~/.config/pvault-tg/telegram.ppk --notify-only

# 4. Save the bot token with 0600 permissions (paste token, then Ctrl-D so it stays out of shell history),
#    or set PVAULT_TG_BOT_TOKEN in the service environment instead:
(umask 077; cat > ~/.config/pvault-tg/bot.token) && chmod 600 ~/.config/pvault-tg/bot.token

# 5. Verify config, file modes, key, bot token (getMe + checks user ID != bot ID), and daemon auth:
pvault-tg check
```

Expected output from `pvault-tg check`:

```text
ok config
ok bot_token
ok key (fingerprint XXXX-XXXX-...)
ok telegram (@your_bot)
ok daemon (authenticated as telegram)
```

You can do a quick foreground test first with `pvault-tg run` (send `/status` to your bot, trigger an approval-gated tool, then stop with `Ctrl-C`).

#### 2. Run in the background (`systemd --user`)

The unit file [`docs/systemd/pvault-tg.service`](docs/systemd/pvault-tg.service) runs `%h/.cargo/bin/pvault-tg run` with `UMask=0077`, `NoNewPrivileges=yes`, and automatic restart (`Restart=always`, `RestartSec=5`).

```bash
# Install and enable the user service
install -Dm644 docs/systemd/pvault-tg.service ~/.config/systemd/user/pvault-tg.service
systemctl --user daemon-reload
systemctl --user enable --now pvault-tg

# Keep the user service running after SSH logout and across reboots (headless servers)
loginctl enable-linger "$USER"

# Verify it is active and watch logs (logs never contain the token, key, or argv)
systemctl --user status pvault-tg
journalctl --user -u pvault-tg -f
```

Common operations:
- **After editing `config.toml` or `bot.token`:** `pvault-tg check && systemctl --user restart pvault-tg`
- **After upgrading from source:** `cargo install --path telegram --locked --force && systemctl --user restart pvault-tg`
- **Stop / disable:** `systemctl --user disable --now pvault-tg`

#### 3. Configuration (`~/.config/pvault-tg/config.toml`)

`$XDG_CONFIG_HOME` is honoured; `--config <PATH>` overrides:

```toml
allowed_user_id = 123456789     # the only user (and private chat) the bot answers
approver_name = "telegram"
key_file = "/home/me/.config/pvault-tg/telegram.seed"     # .seed or .psk
# key_password_file = "/home/me/.config/pvault-tg/key.pass"  # only for a .psk
bot_token_file = "/home/me/.config/pvault-tg/bot.token"   # unless PVAULT_TG_BOT_TOKEN is set
mode = "notify-only"            # or "approve"
notify_lock_events = false      # post 🔒 vault locked / 🔓 vault unlocked
```

The config, `.seed`, password file and token file must be regular files (not symlinks), owned by you, with no group or other permissions. For a `.psk`, `pvault-tg run` reads the password from `key_password_file` or `PVAULT_APPROVER_KEY_PASSWORD` (the unit's commented `EnvironmentFile=` line) and never prompts.

How it behaves:
- Updates from any other user, or from a group chat, are dropped without a reply. Updates queued while the bridge was down are discarded at startup, so old buttons never act late.
- Each card shows every detail the decision signs: tool, exec, each argv token, cwd, workspace, socket, peer, matched rule, secret *names* and config digests. A card the daemon truncated, or one too long for Telegram, offers **Deny** only. Approve those locally with `pvault approve <ID>`.
- A tap is refused, and a fresh card is sent, if the message text, formatting or buttons no longer match what the bridge sent (for example after edits made with a stolen bot token). Every tap is answered once: `✅ approved`, `❌ denied`, `⚠️ not pending`, or `⏳ sent` if the daemon has not answered within 10 s.
- When an approval is resolved anywhere (Telegram, `pvault watch`, timeout, vault lock), every message for it is edited to the final status and its buttons are removed.
- Chat commands: `/status` (engine state, vault TTL, pending count, approver, effective mode), `/pending` (re-send every open card), `/start` (help).
- If the config says `approve` but the policy entry is `notify_only = true`, the bridge acts as notify-only and logs a warning.

**Which mode.** In Mode H (agents run as your UID on this host) an agent can read the bridge's key and approve itself. Use `mode = "notify-only"` there and register the approver with `--notify-only` (`notify_only = true`); the daemon enforces it whatever the bridge does. In Mode C (agents in containers that cannot reach the daemon or bridge key files), use `mode = "approve"` and limit it with `--tools`, e.g. `pvault approver add telegram --pubkey … --tools gh`.

**Privacy.** Telegram's servers see every card: argv, cwd, workspace and secret names, never secret values. Bot chats are not end-to-end encrypted. Keep sensitive tools off Telegram with `tools`. Treat the bot token as a credential: if it leaks, revoke it in @BotFather (`/revoke`) and update `bot.token`. Enable two-step verification on your Telegram account, because anyone holding it can tap Approve in `approve` mode.

### macOS menu bar app (`PvaultMenuBar.app`)

`macos/` contains a native SwiftUI/AppKit menu bar app (macOS 13+, Xcode 15 / Swift 5.9+) that keeps the ML-DSA-87 approver seed in your Mac's login Keychain and drives a bundled `Contents/MacOS/pvault approver-client --ssh …` over NDJSON. Swift never parses the vault protocol, computes `view_digest`, or signs decisions itself — the bundled Rust `pvault` binary handles SSH relay framing and ML-DSA-87 signing locally on your Mac, and the private seed never touches disk or the remote Linux host.

#### 1. Build on macOS

```bash
# Optional: create-dev-cert.sh makes a self-signed 'pvault-mac-dev'
# code-signing identity in login.keychain-db. Run it one time. With this
# identity, the designated requirement of the app and the notification
# permission stay the same across rebuilds.
# The identity does not stop the Keychain prompt. For code that does not have
# a signature from an Apple-issued certificate, macOS attaches Keychain access
# to the cdhash of the build. After each rebuild, click "Retry" in the app,
# then click "Always Allow". The key stays the same.
# If macOS shows an access prompt for the signing key during the first
# codesign run, click "Always Allow".
bash macos/scripts/create-dev-cert.sh

# Build and atomically install into /Applications/PvaultMenuBar.app
# (verifies bundle, rolls back on failure, and removes the macos/build/ duplicate from LaunchServices)
bash macos/scripts/install-app.sh

# Or build only into macos/build/PvaultMenuBar.app:
# (signs with $SIGN_IDENTITY, else 'pvault-mac-dev' if present, else ad-hoc '-')
# bash macos/scripts/build-app.sh
#
# Or package a compressed DMG with an /Applications drag-and-drop link:
# bash macos/scripts/package-dmg.sh

# Launch the installed menu bar app
open /Applications/PvaultMenuBar.app
```

**Signed release for other Macs.** `release-mac.sh` builds the app with a "Developer ID Application" certificate (hardened runtime, secure timestamp), notarizes and staples the app, then packages, signs, notarizes and staples the DMG. It fails unless Gatekeeper accepts both as "Notarized Developer ID". Before the first run, store notarization credentials in the Keychain once (the command prompts for an app-specific password from account.apple.com):

```bash
xcrun notarytool store-credentials pvault-notary --apple-id <Apple ID> --team-id <Team ID>

# SIGN_IDENTITY defaults to the only Developer ID Application identity in the
# keychain; NOTARY_PROFILE defaults to pvault-notary; NOTARY_TIMEOUT (default
# 2h) limits each wait. The first notarizations for a new team can take hours.
bash macos/scripts/release-mac.sh
# → macos/build/PvaultMenuBar-<version>-macos.dmg and .dmg.sha256
# --skip-notarize: sign only (Gatekeeper on other Macs then blocks the app)
```

The build is arm64 only. With a Developer ID signature the Keychain ties access to the team, not to each build: after you install the first Developer ID build, macOS asks for Keychain access once more ("Always Allow"), and later releases don't ask again.

#### 2. Configure & register key

1. On first launch the app generates a 32-byte seed in `login.keychain-db` (`com.pentimento.pvault-mac` / `approver-seed`) and opens **Onboarding** with its fingerprint, armored `.ppk`, and a ready-to-copy command.
2. Open **Settings** and configure:
   - `sshTarget` — SSH host/alias with non-interactive key auth (`BatchMode=yes`), e.g. `me@devbox`
   - `remoteBin` — path to `pvault` on the daemon host (default `pvault`, e.g. `~/.pvault/bin/pvault`)
   - `approverName` — name matching `^[a-z0-9][a-z0-9_-]{0,63}$` (default `macbook`)
   - Optional: **Require Touch ID to Approve** and **Launch at Login**
3. Register the shown public key on your daemon host (the Onboarding tab displays the exact snippet):

```bash
pvault approver add macbook --pubkey - <<'EOF'
-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----
...
-----END PENTIMENTO SIGNING PUBLIC KEY-----
EOF
```

#### 3. Behavior & Touch ID

- **Banners (no blind Approve):** macOS notifications show only the tool, leading subcommand tokens (no flags, env, or secret names), approval ID, `cwd` basename, and remaining time. Action buttons are **Inspect & Approve** (opens the popover directly on that card so you see every signed field before approving) and **Deny** (one-tap deny). In `notify_only` sessions, banner action buttons and popover Approve/Deny buttons are hidden.
- **Full signed view:** the card shows the full command on one line (tokens other than plain ASCII words are single-quoted), `cwd`, and any `config_digests` entry with a `CHANGED` badge; every other signed field (`exec`, rule, `workspace`, `socket`, `peer`, secret *names*, unchanged `config_digests`) is one click away under **Details**. All fields are rendered literally without Markdown parsing. If the daemon truncated any field (`…(+N bytes)`), **Approve** is disabled and you can either **Deny** or approve locally with `pvault approve <ID>`.
- **Touch ID:** when enabled in Settings, clicking **Approve** requires biometric authentication (`LAContext`, biometrics only — never falls back to the Mac account password; if Touch ID is unavailable, Approve is refused until you disable the setting). **Deny** never requires Touch ID.
- **Sleep / lock resilience:** wakes trigger an immediate reconnect; if the login Keychain is locked on a background restart, the app pauses without overwriting the key and automatically resumes on screen unlock (`com.apple.screenIsUnlocked`).

#### 4. Limitations

- No App Sandbox (the app spawns `ssh` and reads `~/.ssh`). Local builds are self-signed or ad hoc and not notarized; only `release-mac.sh` builds are Developer ID signed and notarized.
- The approver seed lives only in the file-based login Keychain (not iCloud / Data Protection Keychain).
- While explicit seed and init-line byte buffers are overwritten with zeros (`memset_s`), transient Swift `Data` / `[UInt8]` copies from Security APIs cannot be guaranteed wiped in memory.
- Keeping the approver key on your Mac raises the bar against prompt-injected agents on the Linux host, but **Mode H is still not a hard boundary** against full same-UID compromise on the daemon host (see `pvault doctor`; Mode C is stronger but not an OS-level sandbox, see above).

### Editing tool rules from the Mac

The **Rules…** button in the menu bar popover (next to Quit) opens a window that edits the per-tool rules of the signed global policy on the SSH host and signs the result with the vault master password. It needs only a valid `sshTarget` and `remoteBin`, not a registered approver key.

**What is editable.** For tools that already exist in `policy.toml`: the 12 `args` keys (`allow_prefixes`, `approve_prefixes`, `deny_prefixes`, `deny_options`, `deny_tokens`, `approve_tokens`, `approve_tokens_ci`, `sole_options`, `leading_options`, `path_exempt_prefixes`, `max_extra_positionals`, `deny_shell_meta`) plus `approve_all`, `allow_git_workspace`, `home`, `stdin`, `workspaces`, `pass_env` and `env`. Not editable: `exec`, `sha256`, `interpreter` / `interpreter_sha256`, `preset`, `mode`, `[settings]`, `[[agent_sockets]]`, `[[approvers]]`, project manifests, and adding, removing or rehashing tools (use `pvault tool …` on the host). Edits are line-wise, so comments and the layout of untouched lines stay as they are.

- Prefix rows are ordered token lists; pasting `git push --force` into a prefix field splits on ASCII whitespace, like `--allow "git push"` of `pvault tool`.
- Preset entries are shown read-only and labelled "from preset `<p>`". While an explicit `allow_prefixes` or `leading_options` list is empty, the tool inherits the preset's list ("inheriting N preset entries"); adding the first entry copies the preset entries into the draft first, because a non-empty list replaces the preset's. `stdin` is locked off for presets with `force_stdin_false` (e.g. `psql`).
- Env rows are `secret:<name>` (picked from the vault's **secret names**, or typed with "Other…"; an unknown name fails with `secret_missing` until the secret exists) or `literal:<value>` (stored in plain text in `policy.toml`).
- The Effective panel shows the merged rules computed by `pvault policy-check`, an offline advisory evaluator bundled in the app (no vault, no network). The daemon's validation stays authoritative.
- **Review & Sign…** shows the daemon-rendered diff and warnings and the new `version`. Drafts live only in memory, per tool; closing the window with drafts asks before discarding them, and quitting discards them.

**Host prerequisites.** Upgrade `pvault` on the host and restart `pvaultd`, so `pvault policy-stdio` exists and the daemon knows the policy-edit messages; otherwise the window says "upgrade pvault on the host" (or "restart the daemon on the host" for a stale daemon binary). The Mac runs the bundled `pvault policy-client`, which spawns `ssh -T … <host> pvault policy-stdio`. On the host, `policy-stdio` is a frame relay to `admin.sock` that never parses message bodies. The vault must be unlocked on the host.

**Password handling.** The master password is typed once per editor session into a secure text field (paste with ⌘V works) and kept in RAM only, in a zeroed-on-wipe buffer: never in the Keychain, `UserDefaults`, files, logs, the pasteboard, process arguments or the environment, and it never crosses SSH (the helper proves knowledge of it with a MAC; the daemon never sees it). The cache has a 10-minute absolute TTL (use does not extend it) and is wiped on sleep, screen lock, **Lock**, a wrong password, turning Touch ID off, an SSH target or `remoteBin` change, closing the window and quitting; each wipe also stops a running helper and closes any open review (drafts are kept, except on a host change). AppKit may keep transient copies of the typed text that the app cannot zero. With **Require Touch ID (approve, read and sign rules)** enabled, every policy read, every preview and the final **Sign** each need Touch ID, even with a warm password cache; if Touch ID is unavailable the operation is refused, without a password fallback.

**KDF pin.** On first use per SSH target, the app pins the host vault's KDF salt and id (trust on first use). If they change, a sheet explains that this is expected after `pvault passwd` on the host and offers Cancel or Trust & Retry; a downgrade from the paranoid to the vault KDF gets a stronger warning. **Settings → Forget host KDF pins** clears all pins.

**Signing and concurrency.** Signing a new policy cancels every pending approval, as `pvault policy sign` does, so agents must retry; the review sheet shows how many are pending. The signing session expires 300 s after the helper authenticates (Sign is disabled; "Re-run preview" starts a new one). If the policy changed on the host since it was loaded (`policy_conflict`), nothing is written and the window reloads; drafts of tools whose rules did not change on the host are kept, the others are dropped with a notice.

**Threat model.** Mode H rules apply: an agent running as your UID on the host can replace or watch the `policy-stdio` relay. It then sees the policy text (already readable on disk) and the vault's **secret names** (never secret values), and it can drop or delay traffic. It cannot learn the password, escalate the session beyond `read` / `preview` / `commit` of the global policy, or alter or replay messages (they are MAC'd end to end between the helper and `pvaultd`), so the daemon only signs bytes the Mac built and you reviewed. Full same-UID compromise of `pvaultd` itself stays out of scope, as above.

### Vault control and audit from the Mac

A **Vault** strip in the menu bar popover (between the connection line and the tabs) shows the vault status on the SSH host and controls it. Like **Rules…**, it needs only a valid `sshTarget` and `remoteBin`, not a registered approver key. Each action runs the bundled `pvault ctl-client` once, which spawns `ssh -T … <host> pvault ctl-stdio` (a frame relay to `admin.sock` on the host).

- **Unlock…** (15 min, 1 hour or 8 hours; 8 hours matches `pvault unlock`) unlocks a locked vault with the master password.
- **+TTL** ("Keep unlocked 15 min / 1 hour / 8 hours") sets how long an unlocked vault stays unlocked, clamped by the host's session cap.

### Write-only Secrets Manager from the Mac (`Secrets…`)

The **Secrets…** button in the popover footer (next to **Rules…** and **Audit…**) opens a write-only secrets manager backed by the same `pvault ctl-client` helper (`admin.sock` over `ssh … pvault ctl-stdio`):

- **Strictly write-only:** stored secret values are never returned by the daemon or displayed in the GUI. The list shows metadata only (`name`, `tag`, `rotations`, `multiline`, relative `updated_unix`, and advisory global-policy tool references). Clicking a secret name copies only its safe reference `secret:<name>`.
- **Post-quantum E2E sealing (`PNAI` v2 / v1):**
  - When the vault is **unlocked**, `ctl-client` verifies the host's ML-KEM-1024 public key (`vault.pub`) against the MAC'd `secret_list` reply and optional `--ek-pin`, seals the value locally into a domain-separated `PNAI` v2 envelope bound to `create` or `rotate`, and submits `secret_put` so a Mode H SSH relay never sees the plaintext secret.
  - When the vault is **locked**, you can still submit secrets to the **Sealed Inbox** (`PNAI` v1, mandatory `--ek-pin`) using the host's pinned `vault.pub`; once unlocked, pending inbox items appear in the Secrets window with `NEW` / `OVERWRITES` / `CORRUPT` / `EK_MISMATCH` badges, local-origin tags (**From this Mac** vs **External / unverified**), and revision-bound **Accept** / **Reject**.
- **Hardened inputs & live sync:** smart paste strips trailing newlines in single-line mode and switches to a hardened multiline editor (undo disabled, substitutions/spellcheck/Writing Tools off, raw text kept out of `NSTextView.textStorage` and clipboard/Services/drag/Accessibility blocked while masked) on internal newlines. Changes sync secret names into an already-open **Rules…** window without losing unsaved tool drafts. **Settings → Forget host pins** clears KDF pins, vault EK pins, and local inbox drop receipts.
- **Lock** locks the vault at once.
- **Forget** wipes the cached password in RAM and deletes the saved Login Keychain entry for the current host (the vault is not locked). The status line ("Password cached · N min left" or "Touch ID password saved") and its **Forget** button show whenever a password is cached or saved.
- **Details** lists the last status: mlock, KDF, weak-password flag, signer fingerprint, policy generation, `pvaultd` pid and the time it was fetched, marked "(authenticated)" when it came from a MAC'd session op and "(unauthenticated)" otherwise. The status refreshes when the popover opens (at most every 10 s), after every action and on ⟳; while the approver stream is connected, its live locked/TTL values take precedence.
- **Audit…** (next to **Rules…**) opens a read-only window over the host's audit log, with filters, search and **Verify Chain**.

**Lock** needs only a confirmation, never the password or Touch ID. The confirmation says how many pending approvals it cancels; locking cancels every pending approval, cuts agents off at once and wipes the cached password on this Mac before the request is sent. Because a plain lock request is not authenticated, the result is shown as "(unauthenticated)"; if the request fails or times out the strip says in red that the vault may still be unlocked.

**The Unlock trade-off (Mode H).** **Unlock** sends `ROOT`, the key derived from your password, through the host relay, the same trust as typing the password into `ssh <host> pvault unlock`. A same-UID adversary on the host that replaces or watches the relay can capture `ROOT`, which opens `vault.pv`: every secret value, the policy signing key (`signer_seed`) and the audit MAC key (`audit_mac_key`). `pvault passwd` re-keys the vault but does **not** rotate `signer_seed`, `audit_mac_key` or existing secrets, and a control or Rules session opened before it keeps working until the vault is locked: after a suspected compromise, run `pvault passwd`, then **Lock**, then rotate the secrets and re-create the vault. With a cached password, Unlock asks for an explicit confirmation before sending `ROOT`; if the live approver stream says the vault is unlocked while the relay says it is locked, the confirmation and the password prompt lead with a warning that the relay may be forging "locked". If the vault turns out to be already unlocked, no `ROOT` is sent and the strip suggests **+TTL**.

**+TTL and Audit never send `ROOT` or `K_auth`.** They authenticate a session with a MAC derived from the password on the Mac; the password and the keys derived from it never cross SSH, and a relay that has not captured `ROOT` can drop or delay these requests but not read keys or forge replies.

**Touch ID.** With **Require Touch ID (approve, vault control, audit and rules)** enabled, **Unlock**, **+TTL**, reading the audit log and **Verify Chain** each need Touch ID, even with a cached password; if Touch ID is unavailable the action is refused before any password prompt, without a password fallback. **Lock**, status refresh, **Forget** and **Deny** never need Touch ID. Cancelling Touch ID keeps the cached password and starts nothing.

When **Remember vault password in Keychain for Touch ID** is also enabled (on by default while **Require Touch ID** is on), a vault password that succeeds against the host daemon is saved per SSH target in this Mac's local file-based Login Keychain (`kSecAttrSynchronizable = false`, never synced to iCloud). Subsequent UI actions (**Unlock…**, **+TTL**, **Rules…**, **Audit…**) authenticate with Touch ID first and then load the password from Login Keychain without re-typing it, even after sleep, screen lock, **Lock**, or restarting the app. CLI tools and agents on the Linux host are unaffected. Turning off either Touch ID setting, clicking **Forget** / **Forget Password** / **Forget Saved Password**, or an authentication error (`auth_failed` / `wrong_password_or_tampered`) deletes the Keychain entry.

**Shared password cache.** Rules, Unlock, +TTL and Audit share one RAM password cache with a 10-minute absolute TTL (use does not extend it). RAM-only wipes leave any Touch ID Login Keychain entry intact; explicit forget, wrong password, and disabling Touch ID delete both RAM and Keychain:

| Trigger | Reason |
|---|---|
| 10 minutes after the password was entered | TTL |
| The Mac goes to sleep | sleep |
| The screen locks | screen lock |
| Popover **Lock** (confirmed) | vault locked |
| Popover **Forget** or Rules **Forget Password** | forget |
| A wrong password (`auth_failed` or `wrong_password_or_tampered`) | wrong password |
| **Require Touch ID** turned off | Touch ID disabled |
| `sshTarget` or `remoteBin` changes | host changed |
| The **last** open Rules or Audit window closes | window closed |
| Quitting the app | quit |

Every wipe also stops a running helper, except an in-flight **Lock** (which carries no secret).

**Shared KDF pin.** Rules, vault control and Audit share one trust-on-first-use KDF pin per SSH target (**Settings → Forget host KDF pins** clears them). The pin is saved only after a MAC'd session op succeeds (`ready{session}`, as in +TTL, Audit or Rules, or an "already unlocked" reply), **never after Unlock**, because a relay that captured `ROOT` could forge the unlock reply. A host that was only ever unlocked from the Mac therefore stays unpinned until the first +TTL, Audit or Rules action, and the Unlock prompt says "Host KDF is not yet pinned". On a mismatch the KDF sheet offers Cancel or Trust & Retry; on Unlock, Trust & Retry applies to that attempt only and does not overwrite the stored pin, unless the vault turns out to be already unlocked (that reply is MAC'd, so the pin is saved as for +TTL).

**Host setup.** Upgrade `pvault` on the host, restart `pvaultd`, and rebuild the app (`macos/scripts/build-app.sh`) so the bundled helper matches. Unlock, +TTL and Audit run `pvault ctl-stdio` over SSH, which refuses a daemon running an older binary ("restart pvaultd on the host"). Lock and status refresh run `pvault ctl-stdio --control-only`, so an older daemon still allows **Lock** and status. A host `pvault` without `ctl-stdio` gives "upgrade pvault on the host"; a stopped daemon gives "pvaultd is not running".

**Audit viewer.** The **Audit…** window is read-only: it shows the newest audit lines (control and bidi characters are escaped; nothing is written back) and says when the reply size limit cut the list. Lines are unverified until **Verify Chain** runs; Verify Chain attests the whole chain on the host at the time of verification (not only the listed lines), assuming the relay never captured `ROOT` through an earlier Unlock.

---

## Development & Verification

```bash
# Run full agent-vault test suite (unit + integration)
cargo test -p pentimento-agent-vault --features insecure-test-kdf

# Run core crate tests
cargo test -p pentimento-core --all-features

# Run Telegram bridge tests
cargo test -p pvault-tg

# Run macOS NDJSON decoding & validator tests (on macOS 13+ with Swift 5.9+)
swift test --package-path macos

# Release-only backup (Argon2id vault/paranoid) & <10ms unlocked write tests
cargo test -p pentimento-agent-vault --release --features insecure-test-kdf --test backup_cli
cargo test -p pentimento-agent-vault --release --lib vault::format::tests::unlocked_write_under_10ms

# Lint, format & Zero-C proof
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p pvault-tg --all-targets -- -D warnings
cargo fmt --all -- --check
CC=/bin/false cargo build -p pentimento-agent-vault
```

## Inspiration

Highly inspired by [1905/go-pentimento](https://github.com/1905/go-pentimento) — an image steganography demo combining undetectable embedding, encryption, and error correction.

## License

Dual-licensed under **MIT OR Apache-2.0**.
