# Changelog

All notable changes to this assessment, newest first.

---

## 1.3.2 — 2026-12-14

Re-assessment of the installed 1.3.2 tree. Rating unchanged: **S4 — Caution**.

### Added
- **`report/v1.3.2-addendum.md`** — full re-analysis of the 1.3.2 install.
- **Stage-0 identified.** The quarantined `boot.exe` from 1.3.0 is the installer itself —
  `InternalName: boot.exe`, `OriginalFilename: boot.exe`, `ProductVersion: 1.3.2.0`. It is
  readable in 1.3.2 (sha256 `789E0BAE…`), closing the largest unknown from the 1.3.0 review.
- **Observed the runtime download in flight.** `RobloxPlayerBeta.dll.dca4ee085f32fbf8.partial`
  — 27,180,682 bytes, MZ header, 45.8% of the target. Its prefix hashes to `4a9f9f0e…`,
  which is **not** the installed DLL's prefix (`673ccb04…`). 1.3.2 ships a different payload.
- **Full executor API inventory** from the IDE's generated `mist.d.luau` (655 lines): ~300
  globals across HTTP, filesystem, clipboard, input synthesis, introspection, engine toggles.
  Ordinary executor surface; no credential, browser or wallet paths.
- **Telemetry heartbeat characterised** from `emulator_diag.log`: 261-byte `beat-push` on
  exponential backoff (generation 1 → 128), 1.3–1.4 KB records payloads, all status 0.

### Changed
- **All 10 manifest files hash-match** the 1.3.2 `installed.mistinstall` — integrity check
  passes, as in 1.3.0.
- **Every binary rebuilt:** `mist.exe` 24,487,952 → 24,119,312; `MistCrashHandler.exe`
  6,116,368 → 6,056,976; `MistDecompiler.exe` 8,131,092 → 7,694,868; `lsp.exe` same size,
  new hash; runtime dir ID `7c902d21…` → `50b60578…`; uninstaller 5,102,608 → 5,534,736.
- **1.3.2 installer is readable** where 1.3.0's was blocked; the uninstaller is a copy of it.

### Regression
- **PE timestamps randomised** across every binary — 2014, 2039, 2065, 2093. 1.3.0 carried
  sane 2026-12-12 stamps. Deliberate anti-analysis; removes one correlation point.
- **MCP bearer token unchanged after a full reinstall.** The same static 64-hex secret still
  sits in plaintext in `mcp.json`, still guarding `execute_file` and `screenshot_roblox_window`.
  `telemetry.dpapi`'s `clientId` and `credential` also survived — expected for an install ID,
  not for an RCE token.
- **Executor payload never finished downloading** on this machine; the installed
  `RobloxPlayerBeta.dll` is the stale 1.3.0 build (`58577DD2…`). The 1.3.2 payload is unassessed.
- Defender hit `Uninstall Mist.exe` with the same `Ravartar!rfn` heuristic (ThreatID
  `2147965211`); the 1.3.2 installer was not flagged.

### Unchanged
- Everything still Themida/WinLicense packed — blank section names, entropy 7.94–7.99.
- `Mist-Module-*.dll` still `78E093C0…`; the three vendored Roblox files still byte-identical
  to the official client.
- No persistence — Run/RunOnce, Startup folders, scheduled tasks all clean.
- No evidence of credential access, input capture, or unaccounted network destinations.
- `launcher.pak` (`MISTPAK03`) still carries the 3,309-byte unexplained signature; new
  `accountId` and `challengeId`, same `discordId` and `hwidHash`.

### Known unknowns
- The 1.3.2 `RobloxPlayerBeta.dll` — download incomplete, hash unknown.
- `session.dpapi` — new container version (576 bytes), does not decrypt with user-scope DPAPI.
- The 3,309-byte `MISTPAK03` signature field.

---

## 1.3.0 — 2026-12-14

Initial assessment. **S4 — Caution.**

### Added
- Safety rating framework — five tiers (S1 Safe → S5 Unsafe) plus a 17-check scoring sheet
  in `SAFETY-RATING.md`.
- Static analysis of the 1.3.0 tree: provenance (not pasted), backdoor review (no evidence),
  risk surface (Themida pack, unpinned runtime downloads, plaintext-token MCP bridge).
- Evidence set: `hashes.txt`, `pe-summary.json`, `strings-triage.txt`, seven read-only scripts.
- Redaction pass (`sanitize.py`) — per-machine paths, account IDs and local secrets stripped.

### Findings
- **Not pasted.** Own container formats (`MISTPAK02/03`), own update descriptor
  (`mist-install-v1`), own telemetry crypto, own device-binding scheme, 70 bespoke MCP tools,
  properly attributed third-party OSS. Zero shared markers with five peer executors.
- **No evidence of covert exfiltration.** No credential paths, no input hooks, no persistence,
  no unaccounted hosts.
- **But not certifiable.** Every security-relevant binary Themida-packed; the two binaries
  that execute inside the game process (`RobloxPlayerBeta.dll`, `Mist-Module-*.dll`) are not
  in the signed manifest.
- `boot.exe` quarantined by Defender before analysis; installer unreadable.
