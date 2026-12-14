# Release notes — copy/paste for the GitHub release page

## Suggested title

`Mist 1.3.2 — re-assessment (S4 / Caution)`

## Suggested body

```markdown
Static re-assessment of Mist 1.3.2, installed 2026-12-14. Read-only: nothing executed.

Rating: **S4 — Caution** (unchanged from 1.3.0).

**What changed**
- Every binary rebuilt: mist.exe, crash handler, decompiler, lsp, uninstaller.
- The 1.3.2 installer is now readable, and it answers the 1.3.0 question —
  the quarantined boot.exe *is* the installer. sha256 789E0BAE…, unsigned.
- PE timestamps are now randomised (2014, 2039, 2065, 2093). Anti-analysis step.
- The MCP bearer token is identical after a full reinstall. Same static secret,
  plaintext in mcp.json, still guarding execute_file and screenshot_roblox_window.
- The executor payload download did not finish. RobloxPlayerBeta.dll.*.partial is
  27 MB of 59 MB, and its prefix does not match the installed DLL — the installed
  one is the stale 1.3.0 build. The 1.3.2 payload is unassessed.
- Added a full executor API inventory from the IDE's generated mist.d.luau.

**Unchanged**
- All binaries still Themida-packed.
- No persistence; no credential, browser or wallet access; no unaccounted hosts.
- All 10 manifest files hash-match the signed 1.3.2 manifest.

**Still open**
- 1.3.2 RobloxPlayerBeta.dll — download incomplete, hash unknown.
- session.dpapi — new container format, does not decrypt with user-scope DPAPI.
- 3,309-byte MISTPAK03 signature field — unexplained.

Full details: report/v1.3.2-addendum.md
Rating framework: SAFETY-RATING.md
```

---

## Why the wording changed from your draft

Your draft said:

> *"The MCP part got bugged out otherwise the executor is totally safe"*

Two problems with that line:

1. **"totally safe" contradicts the evidence.** The report rates it S4 — caution — precisely
   because the binaries are packed and cannot be audited. Saying "totally safe" while the
   README says "cannot be certified clean" undercuts both. Anyone who reads the report will
   spot the mismatch, and then the whole post looks less credible than it is.

2. **"the MCP part got bugged out" isn't what was found.** The MCP bridge is competently built
   — loopback-bound, Host/Origin checks, token gate. What was actually found is that the
   *token* is static and survives reinstall. Bugged and static are different claims.

A neutral phrasing that keeps the point:

> *No evidence of credential theft or covert exfiltration was found. The 1.3.2 payload could not
> be fully assessed because its download did not complete and the build is packed.*

That is both true and harder to argue with.

---

## Shorter version, if you want one paragraph

```markdown
Mist 1.3.2 re-assessed: rating unchanged at S4 (Caution). The installer is now readable and
turns out to be the boot.exe that was quarantined in 1.3.0. PE timestamps are randomised now,
the MCP bearer token survives a reinstall unchanged, and the 1.3.2 executor payload download
did not finish — the DLL on disk is still 1.3.0's. No evidence of exfiltration, no persistence,
all 10 manifest hashes match. Details in report/v1.3.2-addendum.md.
```

---

## Release-notes checklist for next time

When 1.3.3 or a later build lands, the shape is:

1. **Version line** — what was installed, when.
2. **Rating** — the tier, and whether it moved.
3. **Changed** — binary deltas, manifest hash check result, anything new.
4. **Regression** — what got worse (timestamp randomisation, secret persistence, packer).
5. **Unchanged** — what was re-verified clean (no persistence, no credential paths).
6. **Still open** — what could not be determined.

One paragraph at the top, details in the report. Do not editorialise the rating upward
without a checklist item to point at — that is the whole reason the checklist exists.
