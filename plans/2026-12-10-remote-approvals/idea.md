# Remote Approvals (`Approver` Role, Telegram Bridge & macOS Menu Bar App)

**Date:** 2026-12-10
**Status:** done

When working from a Mac (e.g. T3 Code client) against agents running on a remote headless Linux server, `pvault`'s approval UX breaks down: local desktop notifications (`notify-send` / `osascript`) silently fail on headless Linux, keeping an SSH `pvault watch` terminal open is painful, and the 60s timeout expires before the operator notices.

We want a shared least-privilege `Role::Approver` foundation in `pvaultd` (ML-DSA-87 authenticated, zero network/HTTP/C deps in `vault/`), followed by two independent clients:
1. **Stage 1 (`vault/`):** `Role::Approver`, `approver.sock`, signed `[[approvers]]` policy entries, per-decision ML-DSA-87 signing, `pvault approver` CLI, `approver-stdio` SSH bridge, and `approver-client` NDJSON engine.
2. **Stage 2 (`telegram/` → `pvault-tg`):** Telegram bot sidecar with inline Approve/Deny buttons, `notify-only` mode, live sync across clients, and `systemd --user` service.
3. **Stage 3 (`macos/` → `PvaultMenuBar.app`):** Native macOS menu bar app with `UNUserNotificationCenter` Approve/Deny banners, Login Keychain seed storage, and optional Touch ID gating.
