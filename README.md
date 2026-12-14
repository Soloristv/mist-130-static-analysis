# Mist — static security assessment

A read-only analysis of the Windows desktop app **Mist** (`getmist.lol`), a Roblox script
executor/"IDE" distributed as `Mist_<version>_x64-setup.exe`. Covers **1.3.0** and **1.3.2**.

Two questions were asked and two answers are given:

> **Is it pasted?** — no, it is a genuinely authored product.
> **Is it ratted?** — no evidence of covert exfiltration, but it cannot be certified clean.

| | |
| --- | --- |
| **Product** | Mist (`getmist.lol`) — versions **1.3.0** and **1.3.2** |
| **Kind** | Windows desktop Roblox executor / script IDE, Tauri 2 + Rust + React |
| **Artifacts studied** | `Mist_1.3.0_x64-setup.exe` (5,102,608 bytes), `Mist_1.3.2_x64-setup.exe` (5,534,736 bytes), both installed trees |
| **Method** | Static only. Nothing executed. No network service contacted. |
| **Analyst** | Independent, unaffiliated |
| **Date** | 2026-12-14 |

**Latest: [1.3.2 addendum](report/v1.3.2-addendum.md)** — re-assessment of the 1.3.2 install.
Rating unchanged (S4). See [CHANGELOG.md](CHANGELOG.md) for the delta and [RELEASE.md](RELEASE.md)
for release notes.

---

## Safety rating

> ### **S4 — CAUTION**
> Behaves as declared, but the build is opaque and the integrity chain has gaps.
> **Do not use on a primary machine.** If it must run, isolate it.

| Tier | Label | Meaning |
| --- | --- | --- |
| S1 | **Safe** | Fully inspectable. Behaviour matches claims. No excess capability. |
| S2 | **Low risk** | Minor gaps (unsigned, telemetry) but the core is auditable. |
| S3 | **Conditional** | Declared behaviour only, but the build is opaque *or* integrity has gaps. |
| S4 | **Caution** | Concrete local risk: excessive capability, unverified downloads, or a blocked audit chain. |
| S5 | **Unsafe** | Evidence of unwanted behaviour — credential access, persistence, covert network activity. |

Mist lands on **S4** for three independent reasons, each scored in
[SAFETY-RATING.md](SAFETY-RATING.md):

1. Every security-relevant binary is Themida/WinLicense-packed. The audit chain ends at a shell.
2. The two binaries that do the actual work are **not** hash-pinned by the signed manifest — they are downloaded at runtime.
3. A loopback agent bridge exposes `execute_file`, `screenshot_roblox_window` and `import_accounts_file` behind a **static bearer token stored in plaintext**.

None of those is evidence of malice. All three are real risk.

### What 1.3.2 changed

| | |
| --- | --- |
| ↑ | Installer now readable; identified as the `boot.exe` quarantined in 1.3.0. sha256 `789E0BAE…` |
| ↑ | Runtime download caught in flight — `RobloxPlayerBeta.dll.*.partial`, 27 MB of 59 MB |
| ↓ | PE timestamps randomised (2014, 2039, 2065, 2093) |
| ↓ | MCP bearer token **identical after a full reinstall** |
| ↓ | 1.3.2 executor payload never finished downloading — the installed DLL is still 1.3.0's |

The full breakdown is in [report/v1.3.2-addendum.md](report/v1.3.2-addendum.md).

---

## 1. What the target is

A Tauri 2 desktop app: Rust backend, React/Monaco frontend, a bundled Luau language server
(`luau-lsp` 1.70.1) and formatter (StyLua 2.6.0), a decompiler built on `luau-lifter` 2.7.0,
a multi-account launcher, a crash handler in its own process, and an MCP server exposing
70 tools to an external agent.

It is, functionally, a **Roblox client replacement**: it copies an official Roblox version
directory wholesale and swaps the client module for its own.

```
official Roblox version dir  →  copied into <LOCALAPPDATA>\Mist\Internal\roblox\version-<id>\
  RobloxPlayerBeta.dll       →  renamed to RobloxPlayerBeta.dll.bak  (untouched original)
  RobloxPlayerBeta.dll       →  replaced with Mist's own 59,383,312-byte build, export `run`
  Mist-Module-<hash16>.dll   →  added, 9,414,672 bytes, export `qADEsxG`
```

The original DLL exports `run`; Mist's replacement exports `run`. The game's loader calls the
export it expects, and Mist supplies it. No injection into a protected process is required — the
process loads the payload itself. That is the "emulation" mechanism, and it is a legitimate
technique, not a trick specific to this product.

---

## 2. Method and scope

Everything below comes from artifacts already on disk. Nothing from the sample was executed.

**What was read:** the installed application tree (3,108 files) — PE headers, sections, import
and export directories, carved strings, on-disk container formats, DPAPI blobs belonging to the
current user, configuration files, logs, and WebView2 cache metadata.

**What was not read:** `Mist_1.3.0_x64-setup.exe` and the bundled uninstaller. Both are blocked
at the filesystem layer by Microsoft Defender (`ERROR_VIRUS_INFECTED`); no hash or Authenticode
check is even possible. `Internal\bin\boot.exe`, the stage-0 bootstrapper, was quarantined before
analysis and is gone from disk.

**What was not done:** no dynamic analysis, no unpacking, no debugging, no network capture.

The analysis scripts are in [`evidence/scripts/`](evidence/scripts) and are read-only.

---

## 3. Question one — is it pasted?

**No.** It is a purpose-built product.

| Evidence | Detail |
| --- | --- |
| Own container format | `MISTPAK02`/`MISTPAK03` — homegrown JWS-style envelope: magic, version tag, length-prefixed base64url payload, detached signature. No prior art. |
| Own update descriptor | `mist-install-v1` — pipe-delimited `file=path\|size\|sha256\|kind\|url`. Not Tauri's updater, not Squirrel, not Velopack. |
| Own telemetry crypto | Sealed-box to a vendor X25519 key, per-install `clientId`, key rotation via `keyId`, endpoint `tel.getmist.lol/v1/events`. |
| Own device binding | `hwidHash` in a custom composite form `m3.<hex>.-.<hex>.<hex>`, plus `accountId`, `discordId`, `challengeId`, server-signed. |
| Own tool surface | 70 bespoke MCP tools, including nine `remote_spy_*` and full instance introspection. |
| OSS attributed | `luau-lifter` MIT notice preserved and naming its authors; `luau-lsp` and StyLua ship with licences intact and are sha256-pinned. Rebranders strip this. |
| No overlap with peers | Zero shared markers against five other executors on the same machine, in either direction. |

The decisive point is the Roblox payload itself. The copied client directory is **byte-identical**
to the official one:

| File | sha256 (prefix) | Official |
| --- | --- | --- |
| `RobloxPlayerBeta.exe` | `1d4f73353f256752…` | identical |
| `RobloxCrashHandler.exe` | `ca3bdde40af67e9a…` | identical |
| `RobloxPlayerBeta.dll.bak` | `cbd42b85e4ca5ef3…` | identical |

`AppSettings.xml` is stock, `COPYRIGHT.txt` is Roblox's own third-party notice file. A code thief
does not ship vendor binaries byte-for-byte — a platform user downloads them.

---

## 4. Question two — is it ratted?

**No evidence of covert exfiltration. It cannot be certified clean.**

### What is declared and observed

| Datum | Where it goes | Scope |
| --- | --- | --- |
| `accountId`, `discordId`, `hwidHash`, `challengeId` | vendor, via signed `launcher.pak` | licence enforcement |
| `clientId` (random, per-install) | `tel.getmist.lol` | telemetry, sealed to vendor key |
| Crash records | vendor, via a separate process and named pipe | crash reporting |

### What was checked and not found

No credential-store paths, no wallet paths, no keyboard hooks, no clipboard access, no
`CurrentVersion\Run` / `RunOnce` / Startup / scheduled-task / Winlogon writes, and no network host
anywhere in the artifacts other than `getmist.lol` infrastructure.

The persistence checks were run on the live registry and filesystem after the app had been used:
Run keys hold only OneDrive and FluidWin; both Startup folders hold only `desktop.ini`; there are
no Mist scheduled tasks; no firewall rules; no `.lnk` remains.

### Why that is not the same as "clean"

Every security-relevant binary in 1.3.0 is packed:

| Binary | Size | State |
| --- | --- | --- |
| `mist.exe` | 24,487,952 | Themida — blank section names, entropy 7.982 |
| `MistCrashHandler.exe` | 6,116,368 | Themida |
| `MistDecompiler.exe` | 8,131,092 | Themida |
| `RobloxPlayerBeta.dll` | 59,383,312 | Themida |
| `Mist-Module-*.dll` | 9,414,672 | Themida |

A Themida image is a decryptor stub around an encrypted payload. Only 3,321 usable strings
survive in `mist.exe`, almost all CRT noise, and every meaningful import is resolved at runtime.
No static read of that file can tell you what it does.

This is a **regression**. The previous 1.0.8 build was unpacked: readable Rust crate names
(`mist_ide_lib`, `mist-server`), recoverable frontend strings, an inspectable decompiler. 1.3.0
closed that door on every binary at once.

Anti-tamper is the obvious motive — this is a cat-and-mouse market where the client module is
the product. Concealment is the other possible motive. The artifacts cannot distinguish them.

---

## 5. The risks that are actually real

### 5.1 An unverifiable install chain

`Internal\updates\installed.mistinstall` is a signed manifest: `mist-install-v1`, version 1.3.0,
10 files, each with size, sha256 and a URL under `api.getmist.lol/api/app/files/1.3.0/`.

All ten local files match their pinned hashes. So the tree is exactly what the vendor published —
nothing was tampered with locally after install. But:

- `RobloxPlayerBeta.dll` (59 MB) is **not** in the manifest.
- `Mist-Module-*.dll` (9.4 MB) is **not** in the manifest.

The two binaries that execute inside the game process are downloaded at runtime with no locally
pinned hash to check them against. The updater's only identity is an Ed25519 signature; every
binary is unsigned (no Authenticode, no signer on any file).

### 5.2 The MCP bridge

`mcp.json` ships in the app root, plaintext:

```json
{
  "token": "<64 hex>",
  "autostart": false,
  "permissions": {},
  "compact_results": true
}
```

The host is competently built: loopback-bound, `Host` header must be `127.0.0.1:<port>`
(`FORBIDDEN_HOST`), any `Origin` header is rejected (`FORBIDDEN_ORIGIN`, which defeats
DNS-rebinding and browser drive-bys), token gate otherwise.

The capability behind that token is total: `execute`, `execute_file`, `screenshot_roblox_window`,
`click_gui_button`, `import_accounts_file`, `launch_accounts`, and nine `remote_spy_*` tools.
`autostart: false` keeps it shut by default. But the token is static and sits in a plaintext file
that any process running as the same user can read, alongside a port that same user can reach.

That is a **local privilege surface**, not a remote backdoor. The loopback binding genuinely
prevents outside access. It still means: turn the bridge on and the machine becomes a remotely
scriptable Roblox client.

### 5.3 Defender's verdict

```
ThreatID 2147965211   Trojan:Win32/Ravartar!rfn   (IsActive = True)
  file: ...\Internal\bin\boot.exe
  file: ...\Mist_1.3.0_x64-setup.exe
```

`Ravartar!rfn` is the generic heuristic bucket for Themida-packed, unsigned game tooling. It is a
packing-detector hit, not a behavioural finding. It does mean the installer and the stage-0 loader
were never inspected by anyone on this machine.

---

## 6. What remains unknown

1. `boot.exe` — the stage-0 bootstrapper. Quarantined, never read. The root of the launch chain is blank.
2. `Mist-Module-*.dll` — runs inside the game process with full user rights. No static view.
3. `RobloxPlayerBeta.dll` — same, and unmanifested.
4. Installer behaviour — never executed or read.
5. The 3,309-byte signature in `MISTPAK03` — far too large for a detached Ed25519 signature; likely carries a certificate chain or key blob. Unexplained.
6. `ipc.dpapi` (5,318 bytes) — contents beyond the telemetry envelope were not decoded.

None of these gaps is evidence of wrongdoing. They are the cost of shipping packed binaries.

---

## 7. Recommendations

For anyone who already has this installed:

1. **Rotate.** If an account was used under 1.3.0, sign out of all sessions and change the password.
2. **Blank the MCP token** if the agent bridge is unused — delete `mcp.json` or empty the `token` field.
3. **Firewall it.** Allow only `api.getmist.lol` and `tel.getmist.lol` outbound for `mist.exe` and the game process; anything else is then visible immediately.
4. **Recover `boot.exe`** from quarantine with admin rights and hash it against the 1.0.8 baseline.
5. **Isolate.** A VM or a dedicated Windows user, not a primary profile with active accounts.

For the vendor, if this reaches them: pinning hashes for the two runtime-downloaded binaries in the
signed manifest, and signing with Authenticode, would move the rating to S3 on their own merits
without revealing anything about the packed code.

---

## 8. Reproduce

```bash
pip install pefile

# structural + string extraction for every target
python evidence/scripts/scan_targets.py

# exports, imports, string categorisation -> evidence/strings-triage.txt
python evidence/scripts/report.py

# cross-product marker check against peer executables
python evidence/scripts/compare.py
python evidence/scripts/crosscheck.py
```

Hashes for every artifact referenced here are in [`evidence/hashes.txt`](evidence/hashes.txt);
raw PE summaries are in [`evidence/pe-summary.json`](evidence/pe-summary.json).

---

## 9. Disclosure

Published as independent technical analysis on a locally installed copy of commercially
distributed software, for the benefit of users deciding whether to run it.

Nothing here is a claim of illegality. The findings are: **the product is original work**, and
**its 1.3.0 build cannot be audited, so its safety cannot be certified**. The rating reflects that
gap, not an accusation.

Per-machine identifiers, account IDs and local secrets were stripped before publication by
`sanitize.py`. Binary hashes are retained — they describe vendor artifacts, not the analyser's
machine.

*Licensed CC BY 4.0 for the text, MIT for the scripts.*
