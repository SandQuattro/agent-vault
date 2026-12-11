# macOS Policy Editor (Per-Tool Rules in PvaultMenuBar)

**Date:** 2026-12-10
**Status:** done

## Raw Idea
Add a per-tool vault policy editor to the macOS menu bar app (`PvaultMenuBar.app`) so the operator can inspect and edit tool rules (`allow_prefixes`, `approve_prefixes`, `deny_prefixes`, `deny_options`, `deny_tokens`, `workspaces`, `env`, etc.) directly from the Mac UI instead of hand-editing `~/.pvault/policy.toml` and running `pvault policy sign` over SSH.

## Why Now
Remote approvals (P1 daemon, P2 Telegram, P3 macOS app) are merged into `main` (`6471e2e`) and working end-to-end. As agents hit approval prompts daily, tuning per-tool rules (promoting a safe subcommand from `approve` to `allow`, adding a workspace or deny option) is the next highest-friction workflow.

## Confirmed Scope & Decisions (from Brainstorm)
1. **Authorization model:** On-demand `Role::Admin` authentication with the vault master password (never expanding `approver.sock` / `Role::Approver` — invariant I2 preserved). Both reading the verified policy into the editor and signing/committing edits require admin authentication.
2. **Master password & Touch ID handling:** The vault master password is NEVER stored on disk or in Keychain on Mac. It is entered once per editor session and held only in an explicitly zeroized RAM buffer (`SeedBuffer`-style) with a ~10-minute TTL, immediately wiped on Mac sleep (`willSleepNotification`), screen lock (`com.apple.screenIsLocked`), explicit Lock button, or app quit. When `requireTouchID` is enabled in Settings, every read and every save/sign is gated by Touch ID (`LAContext`, biometrics only, no password fallback) without re-typing the master password while the RAM buffer is warm.
3. **Editing scope (v1):** Edit rules of **existing** configured tools in global `~/.pvault/policy.toml`:
   - `args`: `allow_prefixes`, `approve_prefixes`, `deny_prefixes`, `deny_options`, `deny_tokens`, `approve_tokens`, `approve_tokens_ci`, `sole_options`, `leading_options`, `path_exempt_prefixes`, `max_extra_positionals`, `deny_shell_meta`
   - Tool settings: `approve_all`, `allow_git_workspace`, `workspaces`, `home`, `stdin`, `pass_env`, `env` (`secret:<name>` / `literal:<val>`)
   - Read-only display of effective built-in preset rules (when `preset` is set, e.g. `gh`, `psql`) alongside the tool's overrides so the operator clearly sees what comes from the preset vs `[tools.X.args]`.
   - **"Promote from Approval Card" shortcut:** directly from an incoming `ApprovalCard`, click to open the Rules Editor pre-selected on that tool with a one-click helper to add the request's leading `argv` prefix to `allow_prefixes`, `approve_prefixes`, or `deny_prefixes` (still going through full diff preview + Admin sign/commit!).
   - Out of v1 scope: adding/removing/rehashing tools (binary SHA-256 pinning), editing `[settings]`, `[[agent_sockets]]`, `[[approvers]]`, or project `.pvault.toml` manifests.
4. **UI placement:** Dedicated native macOS `NSWindow` (sidebar listing configured tools on the left + structured per-tool rule editor on the right), opened via a "Rules…" button in `PopoverView` or "Edit Rule…" on `ApprovalCard`. Never loses unsaved edits when clicking away (unlike the transient popover). Shows daemon-computed `PolicySignPreview` (diff + warnings) before final confirmation.
5. **Hard invariants preserved:** `pentimento-core` and `pentimento-agent-vault` stay 100% offline, zero-HTTP, zero-TLS, zero-C (`CC=/bin/false`), `default-members = ["core", "vault"]`. Signed-policy anti-rollback and exact line/comment preservation for untouched sections of `policy.toml` must be respected.
