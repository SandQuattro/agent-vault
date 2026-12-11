# Mac Daemon Control (Vault Status, Lock/Unlock, TTL, Audit Viewer)

**Date:** 2026-12-11
**Status:** done

The user wants to manage the remote `pvaultd` daemon from `PvaultMenuBar.app` on macOS: inspect vault status, lock and unlock the vault remotely, extend the unlock TTL, and inspect/verify the audit log (`audit tail` + `audit verify`) in a dedicated Audit window.

Confirmed decisions from brainstorm:
- **Remote `unlock` security model:** Included with an honest Mode H trade-off — `ROOT` (derived on Mac after KDF pin check + Argon2id) crosses `ssh … pvault ctl-stdio` to `pvaultd` via a scoped unlock message (equivalent trust to `ssh host pvault unlock`), while all unlocked control operations (`extend_ttl`, `audit_tail`, `audit_verify`) use MAC-authenticated scoped sessions so `ROOT` and `K_auth` never leave the Mac. Neither path ever sets `AdminConn::authenticated = true` or exposes `secret_*`/`passwd_rewrap`/`policy_sign`.
- **Scope & UI placement:** Quick Vault controls (`Status`, `Unlock…`, `+TTL`, `Lock`) directly in `PopoverView` + a dedicated native `NSWindow` (**Audit…** button next to **Rules…**) for viewing recent audit entries (searchable/filterable) and running `audit verify`.
- **Lock, `PasswordCache` & Touch ID:** `Lock` requires no password or Touch ID — just a short confirmation prompt to prevent accidental clicks — and immediately wipes `PasswordCache`. `PasswordCache` (10-min absolute RAM TTL, `SeedBuffer`) is shared across Unlock, +TTL, Audit, and Rules…; closing one window wipes it only when no Rules/Audit window remains open. When `requireTouchID` is enabled, Touch ID (biometrics only, checked before password prompt) gates Unlock, Extend TTL, and Audit load/verify.
