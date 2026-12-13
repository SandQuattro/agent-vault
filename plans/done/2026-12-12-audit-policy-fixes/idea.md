# Audit policy fixes

**Date:** 2026-12-12
**Status:** done

The security audit (`docs/security-audit-2026-12-11.md`, revision 2) found ways
for a prompt-injected agent to run its own code with a brokered secret, or to
read host files, through the built-in presets. The owner asked to fix the
findings now.

First-guess scope: the fixes that need only policy and preset changes.

- V-12: `wrangler pages dev -- <command>` runs a command with the token, with
  no approval, in both modes.
- V-03: on a Mode C socket, `wrangler deploy` and friends run workspace code on
  the host.
- V-01 (part 1): Mode C accepts `home = "inherit"` and `aws cloudformation
  package`; the README promises more than the code enforces.
- V-02: a pinned `exec` or `interpreter` inside a Mode C workspace gives no
  guarantee.
- V-05, V-06, V-11, V-04 (docs only): small fixes and wording.

Not in this feature: the child sandbox (Landlock) and an off-host audit
witness. Each gets its own feature directory.
