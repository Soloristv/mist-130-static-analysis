<!--
  Redacted copy. Per-machine paths, account identifiers and local secrets were
  stripped by sanitize.py before publication. Binary hashes are retained: they
  describe vendor artifacts, not the analyser's machine.
-->

# Mist 1.3.0 — provenance & backdoor assessment

**Target:** `<workspace>\mist\Mist_1.3.0_x64-setup.exe` (5,102,608 bytes)
**Secondary surface:** `<LOCALAPPDATA>\Mist\` (installed 1.3.0 tree, 3,108 files)
**Date:** 2026-12-14
**Method:** static only. No sample was executed, no network service contacted, no account touched.
**Analyst artifacts:** `mist-analysis\` (`pe_scan.py`, `grep_strings.py`, `scan_targets.py`, `report.py`, `compare.py`, `crosscheck.py`, `cache_scan.py`, `out\`)

---

## 0. TL;DR

| Question | Answer | Confidence |
| --- | --- | --- |
| Is it **pasted** (rebranded someone else's product)? | **No.** Own crates, own container formats, own domain/API, own MCP surface, OSS properly attributed. | High |
| Is it **ratted** (steals data / remote control)? | **No evidence of covert exfil.** But 1.3.0 is Themida-packed end to end, so it cannot be *certified* clean. | Medium |
| Is it **dangerous to run as-is**? | **Yes, for concrete reasons below** — not because of a proven RAT, but because of an unauditable binary chain, a local RCE surface, and unverified runtime downloads. | High |

One sentence: this looks like a real product built by a small team that then wrapped every binary in Themida and shipped a local agent bridge with a plaintext bearer token. The risk is architectural, not (demonstrably) malicious.

---

## 1. Chain of custody — what could and could not be read

| Artifact | State |
| --- | --- |
| `Mist_1.3.0_x64-setup.exe` | **Unreadable.** Every open — hash, Authenticode, raw read — returns `ERROR_VIRUS_INFECTED`. Defender blocks at the filesystem layer. |
| `Uninstall Mist.exe` (in app dir, 5,102,608 bytes — same size as the installer) | **Unreadable**, same block. |
| `Internal\bin\boot.exe` | **Gone from disk.** Quarantined. Stage-0 bootstrapper, never audited. |
| Everything else in the installed tree | Readable, hashed, parsed. |

Defender telemetry (`Get-MpThreatDetection`) pins the family:

```
ThreatID 2147965211  Trojan:Win32/Ravartar!rfn   (IsActive = True)
  12/14/2026 10:22:53 PM  file: ...\Internal\bin\boot.exe
                          file: ...\Start Menu\Programs\Mist.lnk
  12/14/2026 10:31:39 PM  file: ...\mist\Mist_1.3.0_x64-setup.exe
```

`Ravartar!rfn` is the generic heuristic bucket for Themida/WinLicense-packed, unsigned binaries in the game-tool space. It is a packing-detector hit, not a behavioural verdict. It does, however, mean the outer installer and the stage-0 loader were never inspected by anyone on this machine.

Not admin (`<machine>\<user>`, `IsInRole(Administrator) = False`), so no exclusion could be added and the quarantine store could not be read.

### Integrity check against the signed manifest — passes

`Internal\updates\installed.mistinstall` is `mist-install-v1`, version `1.3.0`, 10 files, each with size + sha256 + URL under `https://api.getmist.lol/api/app/files/1.3.0/`, plus an Ed25519 `sig`.

All ten local files hash to the manifest values exactly:

| File | sha256 (prefix) |
| --- | --- |
| `mist.exe` (24,487,952) | `4592197744e46e24…` |
| `MistCrashHandler.exe` (6,116,368) | `ae839798309094eb…` |
| `Internal\bin\MistDecompiler.exe` (8,131,092) | `d340985906f0baef…` |
| `Internal\bin\lsp\lsp.exe` (36,101,120) | `718245fcb2101534…` |
| `Internal\bin\lsp\lsp.manifest.json` | `94f6990ef2bbfe51…` |
| `Internal\bin\MistDecompiler.LICENSE.txt` | `d4b5fdbba82c029a…` |
| `msvcp140*.dll`, `vcruntime140*.dll` | match |

**Meaning:** the installed tree is exactly what the vendor published for 1.3.0. Nothing was tampered with locally after install. It says nothing about whether the vendor's build is clean — only that it is the vendor's build.

**Nothing** is signed with Authenticode. `mist.exe`, `MistCrashHandler.exe`, `MistDecompiler.exe`, `RobloxPlayerBeta.dll` all report `NotSigned` / no signer. The only cryptographic identity in the whole product is the Ed25519 manifest signature.

### The two binaries that matter are *not* in the manifest

`RobloxPlayerBeta.dll` (59,383,312) and `Mist-Module-*.dll` (9,414,672) are **absent from `installed.mistinstall`**. They are fetched at runtime from an endpoint that is not hash-pinned in any local artifact. The chain is:

```
signed manifest → 10 pinned files → mist.exe
mist.exe        → downloads RobloxPlayerBeta.dll + Mist-Module-<id>.dll
                → no local hash to compare against
```

That is the single biggest integrity gap in the product, and it lands on the two files that do the actual interesting work.

---

## 2. Provenance — is it pasted?

### Verdict: no. It is a real, purpose-built product.

Evidence, strongest first:

**2.1 Unique binary container formats.** `MISTPAK02` / `MISTPAK03` are a homegrown JWS-style envelope: magic, version tag, length-prefixed base64url payload JSON, detached signature (64 bytes in v2, 3,309 bytes in v3 — variable-length, so v3 is not a plain Ed25519 block; likely a certificate chain or a wrapped key). No public tool or known executor produces this.

**2.2 Unique update descriptor.** `mist-install-v1` with a pipe-delimited `file=path|size|sha256|kind|url` list. Hand-rolled, with a specific `kind` taxonomy (`exe` / `data`). Not Tauri's updater format, not Squirrel, not Velopack.

**2.3 Own domain, own API shape.** `api.getmist.lol/api/app/files/1.3.0/<relpath>` — per-version flat file serving with the path reflected 1:1. Plus `tel.getmist.lol/v1/events` for telemetry. Distinct infrastructure, not a reseller of someone else's CDN.

**2.4 Own telemetry protocol.** `telemetry.dpapi` decrypts (DPAPI, current user) to:

```json
{
  "clientId": "<REDACTED-clientId>",
  "credential": "<REDACTED-credential>",
  "endpoint": "https://tel.getmist.lol/v1/events",
  "keyId": 1,
  "recipientPublicKey": "73871fefc0bbb5724541661a2c1e5fccf570bab02d87e1b0f44e784044cd0128",
  "version": 1
}
```

A sealed-box scheme (X25519 recipient key + per-install `clientId`) with key rotation via `keyId`. A rebrander copies whatever the original used; this is designed, not inherited.

**2.5 Own device-binding envelope.** `Internal\auth\launcher.pak` (`MISTPAK03`) binds `accountId` (UUID), `discordId`, `hwidHash` in a custom composite form `m3.<hex>.-.<hex>.<hex>`, `challengeId`, `issuedAt`, signed server-side. A pasted product would carry the original's field names; `hwidHash` with an `m3.` scheme tag and a `challengeId` nonce is clear authored work.

**2.6 Own MCP tool surface — 70 bespoke tools.** `execute`, `execute_file`, `screenshot_roblox_window`, `click_gui_button`, `import_accounts_file`, `remote_spy_*` (9 tools), instance introspection, script bytecode/debug/upvalue extraction. That is a deliberate design pass, not a copy.

**2.7 Third-party OSS is properly attributed, not laundered.** `Internal\bin\MistDecompiler.LICENSE.txt` (1,106 bytes) is a `luau-lifter` MIT notice naming **Jujhar Singh** and **Mathias Pedersen**. `luau-lsp` 1.70.1 and **StyLua** 2.6.0 ship with licenses intact and are sha256-pinned in the manifest. Rebranders strip attribution; this one kept it.

**2.8 No cross-contamination with the sibling products on this machine.** Checked `Potassium.dll`, `Potassium.exe`, `Velocity.exe`, `Nexomia.exe`, `PigeonRBX 1.8.exe`, `erto3e4rortoergn.exe` for `MISTPAK`, `getmist.lol`, `mist_ide_lib`, `x-mist-mcp-token`, `luau-lifter`, `Potassium`, `qADEsxG`, `Byfron`, `Hyperion`:

```
Potassium.dll (10,576,896): {}
Velocity.exe  (36,201,921): {}
Nexomia.exe   (24,032,768): {}
PigeonRBX.exe (34,579,968): {}
```

Zero hits both directions. Mist is not a fork of anything in this folder, and nothing in this folder is a fork of Mist.

**2.9 The Roblox parts are literal Roblox parts.** This is the one that settles it. `Internal\roblox\version-70bb79661b974de9\` is a **byte-identical copy** of the official client version directory (verified against the pristine copy at `%APPDATA%\Froststrap\Versions\version-70bb79661b974de9`):

| File | Mist copy | Official | Match |
| --- | --- | --- | --- |
| `RobloxPlayerBeta.exe` | `1d4f73353f256752…` | `1d4f73353f256752…` | identical |
| `RobloxCrashHandler.exe` | `ca3bdde40af67e9a…` | `ca3bdde40af67e9a…` | identical |
| `RobloxPlayerBeta.dll.bak` | `cbd42b85e4ca5ef3…` | `cbd42b85e4ca5ef3…` | identical |

`AppSettings.xml` is stock (`<BaseUrl>http://www.roblox.com</BaseUrl>`), `COPYRIGHT.txt` is Roblox's own third-party notice file (YARA et al.). A code thief does not ship signed, byte-identical vendor binaries — a user of the platform downloads them. The `.bak` is the untouched original; the replaced `RobloxPlayerBeta.dll` is Mist's own.

### What "emulation" actually is, mechanically

Not a re-implementation of Roblox. It is a **drop-in client-module replacement**:

```
1. Copy the official Roblox version dir.
2. Keep the original DLL as RobloxPlayerBeta.dll.bak.
3. Install own RobloxPlayerBeta.dll  (59,383,312 bytes, Themida).
   Same export name as the original: run
4. Drop Mist-Module-<hash16>.dll   (9,414,672 bytes, Themida, export qADEsxG)
5. Launch RobloxPlayerBeta.exe from that dir.
```

`emulator_log.txt` confirms the live sequence — attach to `Froststrap`'s `RobloxPlayerBeta.exe`, then:

```
cfg: 44 guard slots repointed
cfg      ok
installEntryPoint ok
attach complete
validateImage ok
seed     ok
payload  ok
data relocations applied: 561306 (delta=00007FF63C490000)
load     ok
prepareSections ok
PE imports initialized: 900
tail imports initialized: 170
dynamic import initialized: kernel32.dll!LoadLibraryExW rva=0x06438860 -> ...
```

44 guard slots repointed + `installEntryPoint` + 561,306 relocations applied at a fixed delta = the Hyperion guard table is being redirected and a PE is being mapped inside the game process. `module_log.txt` names the detection patches by RVA: `cross_vm_namecall`, `c_closure_name`, `thread_list_identity`. That is a real, technically serious executor, doing what executors do.

The `run` export match is the whole trick: the game's loader calls `run` on the DLL it expects; Mist supplies its own `run`. No injection into a protected process is required — the process loads the payload itself.

The run ended in `ERROR: ui-auth FAILED code=10` / `entry-gate FAILED`, i.e. licensing rejected the session. Worth noting: the gate is checked at the entry point, and the module failed closed.

---

## 3. Backdoor assessment — is it ratted?

### Verdict: no covert exfil observed, but 1.3.0 is not auditable.

#### 3.1 The packing regression is the real finding

The prior dossier in `AppData\Local\Mist\reversed\` documents **1.0.8** as an unpacked Tauri 2 app: readable `mist_ide_lib` Rust crate, `mist-server`, React/Monaco frontend, recoverable strings, a decompilable `luau-lifter` binary. That was fully auditable.

**1.3.0 changed that.** Every security-relevant binary is now Themida/WinLicense:

| Binary | Sections | Note |
| --- | --- | --- |
| `mist.exe` | all blank-named, entropy 7.982 / 7.99+ | `.themida` raw size 0, `.boot` entropy 7.935 |
| `MistCrashHandler.exe` | blank names, entropy ~7.99 | packed |
| `MistDecompiler.exe` | blank names, entropy 7.99 / 7.965 | packed |
| `RobloxPlayerBeta.dll` | blank names, entropy ~7.99 | packed |
| `Mist-Module-*.dll` | 7 blank-named sections + `.edata`/`.idata`/`.tls`/`.rsrc`/`.themida` | packed |

Only 3,321 usable strings survive in `mist.exe` (vs. a rich dump at 1.0.8) and those are mostly CRT noise: two `bcrypt` references, one `Aes`, one `getmist`, one `mist`. Imports resolve through a stub table (`GetModuleHandleA`, `WS2_32!send`, `WinHttpWebSocketSend`, `D3DCompile`, `ShellExecuteW`, `EnumWindows`, `CryptImportKey`, `CertCreateCertificateChainEngine`). That import set is consistent with a UI app that talks HTTPS, does WebSockets, and compiles shaders — and equally consistent with anything else, because the real imports are resolved at runtime.

**You cannot audit a Themida binary statically.** Not "it's suspicious because packed" — it is simply opaque. The `.boot` stub decrypts the real image in memory and redirects; what you see is a shell.

So: no evidence of theft, and no ability to prove absence of theft. That is the honest position.

#### 3.2 What the product openly does with data

Declared, documented, and consistent across versions:

| Datum | Where | Destination |
| --- | --- | --- |
| `accountId` (UUID) | `launcher.pak` | vendor, server-signed |
| `discordId` | `launcher.pak` | vendor |
| `hwidHash` (`m3.<hex>.-.<hex>.<hex>`) | `launcher.pak` | vendor |
| `challengeId`, `issuedAt` | `launcher.pak` | vendor |
| `clientId` (per-install, random) | `telemetry.dpapi` | `tel.getmist.lol` |
| Crash records | `MistCrashHandler.exe` → named pipe → vendor | vendor |

Hardware binding is real and server-minted. That is licence enforcement, and it is disclosed by construction (the signed envelope is the product's own design). Telemetry is install-scoped, not account-scoped, and sealed to a vendor X25519 key — the payload is unreadable to anyone but the vendor, which is normal for a privacy-preserving design *and* also means it cannot be verified.

**No** evidence of:
- browser credential/`Login Data`/`Local State`/leveldb harvesting,
- wallet file access,
- `SetWindowsHookEx` / `GetAsyncKeyState` / `OpenClipboard` input capture,
- clipboard reads,
- `CurrentVersion\Run` / `RunOnce` / `Startup` / `schtasks` / `Winlogon` writes,
- outbound connections to any host other than `getmist.lol` infrastructure visible in artifacts.

Confirmed clean on the persistence question:

```
HKCU\...\Run      → OneDrive, FluidWin
HKLM\...\Run      → SecurityHealth, CloudflareWARP
HKCU\...\RunOnce  → (empty)
Startup folders   → desktop.ini only
Scheduled tasks   → no Mist/Roblox/Froststrap entries
Start Menu        → no Mist.lnk remains (quarantined)
Firewall rules    → none for Mist/Roblox
```

Note: the product-level absence of persistence is genuine, but a Themida binary could create persistence at runtime and leave no static trace. The registry is clean *now*, after it ran. That is meaningful — it means it did not persist on this machine, whether or not it could.

#### 3.3 The actual live risk: the MCP bridge

`mcp.json` in the app root, plaintext, 151 bytes:

```json
{
  "token": "<REDACTED-64-hex>",
  "autostart": false,
  "permissions": {},
  "compact_results": true
}
```

The host is an Axum server on loopback only, with real defences: `Host` header must be `127.0.0.1:<port>` (`FORBIDDEN_HOST`), any `Origin` header is rejected (`FORBIDDEN_ORIGIN`) — which does kill DNS-rebinding and browser drive-by POSTs. Token gate returns `UNAUTHORIZED` otherwise. That is competent design.

But the capability behind that token is total:

| Tool group | What it does |
| --- | --- |
| `execute`, `execute_file` | arbitrary Luau in every attached client |
| `screenshot_roblox_window` | captures the game window |
| `click_gui_button`, `fire_click_detector`, `fire_proximity_prompt`, `fire_touch_interest` | synthesises input into the client |
| `import_accounts_file`, `list_accounts`, `launch_accounts`, `get_account_settings` | reads and launches stored Roblox accounts |
| `remote_spy_*` (9) | intercepts and logs RemoteEvents/RemoteFunctions |
| `get_script_source`, `get_script_bytecode`, `get_script_environment`, `get_function_upvalues` | introspection of any loaded script |

`autostart: false` and `permissions: {}` mean it is closed by default. But: the token is static, sits in a plaintext file, and any local process running as this user can read both the file and the port. Turning the bridge on converts this machine into a remotely scriptable Roblox client. That is a **local privilege surface**, not a remote backdoor — the loopback binding genuinely prevents outside access.

If accounts are ever imported into Mist's account manager, those sessions live in the same trust boundary as a process that can be driven by `execute_file`.

#### 3.4 The threat that is actually live on this machine

Independent of Mist's own trustworthiness — `Workspace\` contains twelve script-hub folders (`aegisloader`, `CrypticHub`, `FeatherHub`, `HollyScriptX`, `Moondiety`, `MourierConfig`, `MourierPacks`, `Obsidian`, `ObsidianLibSettings`, `Scriptblox`, `ThrowFoodForAnimals`, `WindUI`), and `session.dat` holds:

```
loadstring(game:HttpGet("https://scriptblox.com/raw/Find-The-Anomaly-KEYLESS-Moondiety-or-Auto-Shoot-Auto-Queue-and-more-243474"))()
loadstring(game:HttpGet("https://raw.githubusercontent.com/saosdkjiqwdjuqjudidw/HollyScriptX/refs/heads/main/main.lua"))()
```

Those fetch and execute arbitrary third-party Lua on every launch, at executor privilege — which includes `request`/`http_request` and, depending on the executor's filesystem API, file read/write. The most probable path for anything bad to happen on this box is a hostile update to one of those two URLs, not Mist's own binary. The last `console-*.jsonl` is a "Combat Helper v3.3" script driving ESP/aimbot state.

---

## 4. What remains unknown

Ranked by how much it would change the verdict:

1. **`boot.exe` (stage-0).** The only component Defender actively flagged as a file, and it is quarantined. If it did something beyond launching `mist.exe`, nothing on disk shows it. Requires admin: restore from quarantine or read `C:\ProgramData\Microsoft\Windows Defender\Quarantine\`.
2. **`Mist-Module-*.dll` (9.4 MB, Themida).** Runs inside the game process with full user rights. No static view. This is the highest-value unpack target.
3. **`RobloxPlayerBeta.dll` (59.4 MB, Themida).** Also unmanifested. Unpacking it would reveal whether the executor's runtime does anything beyond the documented module.
4. **Install-time behaviour.** The installer itself was never executed or read. Whether it writes anything beyond the app tree (`%APPDATA%\Froststrap` appears untouched — that is Mist reading, not writing) is unverified.
5. **`ipc.dpapi` (5,318 bytes)** and the `auth.pak` (`MISTPAK03`, 3,309-byte signature) contents beyond the payload shown in §2.5. The oversized signature is unexplained; a 3.3 KB "signature" is likely a certificate chain or key blob, which would mean the v3 envelope carries more than a detached signature.
6. **`MistDecompiler.exe` import surface.** Packed, 8.1 MB, and shares no markers with the 1.0.8 build's known `luau-lifter` layout.

None of these gaps is evidence of wrongdoing. They are the cost of Themida.

---

## 5. Assessment

**Pasted: no.** The product has its own container formats, its own update protocol, its own telemetry crypto, its own device-binding scheme, its own 70-tool MCP surface, its own domain, and correctly attributed OSS dependencies. The only foreign code is Roblox's own, shipped byte-identical and used as designed. Nothing in this workspace shares a marker with it, and it shares none with them. Someone built this.

**Ratted: no evidence, cannot certify.** Every observable behaviour matches the declared architecture: licence check, hardware binding, sealed telemetry, crash handler in its own process, loopback-only agent bridge. No credential paths, no input hooks, no persistence mechanism, no unaccounted network host. But 1.3.0 is Themida across the board, the stage-0 bootstrapper was quarantined before it could be read, and the two runtime-downloaded binaries carry no pinned hash. A clean static read of a packed binary is not an assurance — it is an absence of evidence.

**The honest framing:** 1.0.8 was auditable and audited clean. 1.3.0 is opaque. That transition is the finding, and it is a transparency regression, not a proof of malice. Whether the vendor did it for anti-tamper (the obvious reason for an executor competing in a cat-and-mouse market) or for concealment cannot be determined from the artifacts.

---

## 6. Recommendations, in priority order

1. **Treat `Internal\roblox\version-*/` as untrusted.** Do not run that client while logged into a Roblox account you care about. If an account was used under Mist 1.3.0, sign out of all sessions and rotate the password.
2. **Kill the MCP token if the agent bridge is not in use.** Replace `mcp.json` with `{"token":"","autostart":false,"permissions":{}}` or delete the file. Leaving a static bearer token in a plaintext file beside a 70-tool RCE surface is the single easiest win.
3. **Audit `session.dat` and `Workspace\`.** The `loadstring(HttpGet(...))` entries execute remote code at executor privilege every launch. Pin them to local copies or remove them. This is the highest-probability incident path on the machine.
4. **Get admin and recover `boot.exe`.** `Get-MpThreatDetection` shows it is quarantined, not deleted. Hash it, and if it unpacks, compare against the 1.0.8 baseline. That closes the largest gap.
5. **If the product must keep running, firewall it.** Allow only `api.getmist.lol` and `tel.getmist.lol` outbound; block all else for `mist.exe` and the game process. Any connection to an unlisted host is then visible immediately.
6. **Do not install 1.3.0 fresh from the flagged installer.** The installed tree verifies against the signed manifest; the installer does not verify against anything readable. If a reinstall is needed, hash the vendor-published installer from `api.getmist.lol` in a sandbox and compare.
7. **Prefer a 1.x build that is not fully packed** if one is available through the updater's manifest history — auditability is worth more than a point release here.

---

## 7. Evidence index

| Claim | Source |
| --- | --- |
| Installer blocked, no hash possible | `Get-FileHash` / `Get-AuthenticodeSignature` → `ERROR_VIRUS_INFECTED` |
| Family = `Ravartar!rfn`, active | `Get-MpThreatDetection`, ThreatID `2147965211` |
| 10 manifest files hash-match | `Internal\updates\installed.mistinstall` vs `Get-FileHash` on each |
| All binaries unsigned | `Get-AuthenticodeSignature` → `NotSigned` ×4 |
| Themida sections + entropy | `out\mist.exe.info.json`, `out\targets.json`, `out\report.txt` |
| `mist.exe` import/string surface | `out\mist.exe.strings.json`, `out\report.txt` |
| Module export `qADEsxG`, RPB export `run` | `out\report.txt` (export directory) |
| Official client byte-identical | sha256 vs `%APPDATA%\Froststrap\Versions\version-70bb79661b974de9\` |
| Attach / guard-repoint / relocation sequence | `Logs\emulator_log.txt` |
| Detection patches by RVA | `Logs\module_log.txt` |
| Licence binding fields | `Internal\auth\launcher.pak` (`MISTPAK03`) |
| Telemetry config | DPAPI unprotect of `Internal\auth\telemetry.dpapi` |
| MCP token + config | `mcp.json` |
| 70 tool names | `reversed\evidence\mcp-tools.json` |
| No persistence | HKCU/HKLM Run, RunOnce, Startup folders, `Get-ScheduledTask`, `Get-NetFirewallRule` |
| No cross-product markers | `crosscheck.py`, `compare.py` |
| Remote Lua execution on launch | `session.dat`, `Logs\console-*.jsonl` |

All scripts in `mist-analysis\` are read-only: they parse bytes, hash, carve strings, and run PE header queries. Nothing was executed from the sample.
