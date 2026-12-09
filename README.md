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

# 4. Run 17 security & hygiene checks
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
