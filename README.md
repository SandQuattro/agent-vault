# Highly Secure Post-Quantum Steganography-based Agent Vault (`pvault`)

<img width="800" height="373" alt="635378240390220512_9b2638fb3e" src="https://github.com/user-attachments/assets/256ed0e1-c4cc-4b93-b342-756554a873ae" />


A local, pure-Rust, post-quantum encrypted secret broker that lets AI coding agents (Claude Code, Codex, etc.) run real CLIs (`gh`, `wrangler`, `aws`, `psql`, `stripe`, `glab`, or pinned custom tools) **without ever exposing secret values** to the agent, its environment, or its transcripts.

> **Interactive diagram:** open [docs/pvault-how-it-works.html](docs/pvault-how-it-works.html) in any browser (zero build, no server needed).

---

## Why

`.gitignore` keeps `.env` out of git, not out of an agent's context window or logs. And even a simple "inject env from a vault" wrapper isn't enough if a prompt-injected agent can run `gh auth token`, pass `--hostname evil.example`, or run `DROP TABLE`.

`pvault` runs agents with **zero tokens in `env`** and places thin `argv[0]` shims (`~/.pvault/shims/<tool> -> ~/.pvault/bin/pvault`) first on `PATH`:

1. The agent calls a normal CLI (`gh pr list`, `psql -c "SELECT ..."`, etc.).
2. The shim forwards the request over an exec-only Unix socket (`agent.sock`) to the local daemon `pvaultd`.
3. `pvaultd` verifies the **ML-DSA-87 signed policy** against the signer key held in the decrypted vault body, verifies the tool's **SHA-256 binary hash** (with `O_NOFOLLOW`), and checks argument/endpoint rules.
4. For allowed commands, `pvaultd` spawns the pinned binary in an isolated ephemeral `HOME`, injects the secret only into that child process's `env`, and runs stdout/stderr through an exact **streaming scrubber** (redacting raw, base64, hex, JSON-escaped, and percent-encoded matches).
5. Sensitive commands (`pr merge`, `deploy`, `delete`, `api`, mutating SQL) pause and wait for explicit human confirmation via `pvault watch` or `pvault approve <ID>` (with optional desktop notifications).
6. Every allow, deny, approval, and admin action is recorded in a tamper-evident **BLAKE3 MAC-chained audit log** with periodic **ML-DSA-87 checkpoints**.

---

## Quickstart (Linux & macOS)

Requires Rust **1.88+** (pure Rust, zero C dependencies — `CC=/bin/false` builds cleanly).

```bash
# 1. Build the release binary
cargo build --release -p pentimento-agent-vault

# 2. Initialize ~/.pvault (prompts for master password on /dev/tty)
./target/release/pentimento-agent-vault init
export PATH="$HOME/.pvault/bin:$PATH"

# 3. Unlock the vault (auto-starts pvaultd; default TTL 8h)
pvault unlock --ttl 4h

# 4. Run 18 security & hygiene checks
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

- **Dual-socket separation:** `admin.sock` (peer-verified + mutual BLAKE3 challenge-response over latched `K_auth`, exponential backoff; raw password never crosses the socket) vs. exec-only `agent.sock` (protocol violations audited and dropped).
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
- **Mode C (container / sandbox):** configure `[[agent_sockets]]` in `~/.pvault/policy.toml` and mount **only** `~/.pvault/run/sockets/<name>:/run/pvault` into the container. The agent cannot reach `admin.sock`, `vault.pv`, host `/proc`, or files outside the mapped workspace.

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

---

## Development & Verification

```bash
# Run full agent-vault test suite (unit + integration)
cargo test -p pentimento-agent-vault --features insecure-test-kdf

# Run core crate tests
cargo test -p pentimento-core --all-features

# Release-only backup (Argon2id vault/paranoid) & <10ms unlocked write tests
cargo test -p pentimento-agent-vault --release --features insecure-test-kdf --test backup_cli
cargo test -p pentimento-agent-vault --release --lib vault::format::tests::unlocked_write_under_10ms

# Lint, format & Zero-C proof
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
CC=/bin/false cargo build -p pentimento-agent-vault
```

## Inspiration

Highly inspired by [1905/go-pentimento](https://github.com/1905/go-pentimento) — an image steganography demo combining undetectable embedding, encryption, and error correction.

## License

Dual-licensed under **MIT OR Apache-2.0**.
