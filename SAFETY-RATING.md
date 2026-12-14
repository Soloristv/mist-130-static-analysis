# Safety rating framework

A five-tier scale for shipped binaries, plus the checklist used to place Mist 1.3.0 on it.
The point is to separate **"this code does something bad"** from **"I cannot see what this code
does"** — they are different failures and deserve different labels.

---

## The tiers

| Tier | Label | One-line rule | What to do |
| --- | --- | --- | --- |
| **S1** | Safe | Source or fully unpacked binary, behaviour matches claims, no capability beyond scope. | Normal use. |
| **S2** | Low risk | Core is auditable. Gaps are cosmetic — unsigned, telemetry, a single opaque helper. | Normal use with awareness. |
| **S3** | Conditional | Declared behaviour matches, but the build is opaque **and** nothing independent confirms it. | Isolate. Sandbox or secondary profile. |
| **S4** | Caution | Opaque **plus** at least one concrete gap: unverified downloads, excess capability, static secrets guarding powerful interfaces. | Do not use on a primary machine. |
| **S5** | Unsafe | Evidence of unwanted behaviour — credential access, unauthorised persistence, covert network activity, tampering. | Remove. |

### The three rules that decide it

1. **S5 requires evidence, not absence of evidence.** Packed, unsigned and flagged by an AV
   heuristic is not S5.
2. **Opaqueness alone caps you at S3.** A packed binary with a clean, pinned, signed chain and
   no excess capability is *unaudited*, not *unsafe*.
3. **Any concrete gap on top of opaqueness pushes to S4.** Unpinned code that executes, static
   secrets guarding RCE, or capability that exceeds what the product claims — one of them is enough.

---

## Checklist — Mist 1.3.0

`PASS` = verified good · `FAIL` = verified gap · `?` = could not be determined

### A. Provenance — is this its own work?

| # | Check | Result | Evidence |
| --- | --- | --- | --- |
| A1 | Unique artifacts (own formats, protocols, endpoints) | PASS | `MISTPAK02/03`, `mist-install-v1`, `tel.getmist.lol/v1/events`, 70 bespoke MCP tools |
| A2 | Third-party code attributed, not laundered | PASS | `luau-lifter` MIT notice preserved; `luau-lsp` + StyLua licences intact, sha256-pinned |
| A3 | No shared markers with peer products | PASS | Zero hits across five other executors, both directions |
| A4 | Foreign payloads are legitimate and unmodified | PASS | Roblox client files byte-identical to official (`1d4f7335…`, `ca3bdde4…`, `cbd42b85…`) |

*Four for four. This is not a pasted product.*

### B. Integrity and supply chain

| # | Check | Result | Evidence |
| --- | --- | --- | --- |
| B1 | Installed files match a signed manifest | PASS | all 10 files in `installed.mistinstall` hash-match |
| B2 | Every executing binary is hash-pinned by that manifest | **FAIL** | `RobloxPlayerBeta.dll` (59 MB) and `Mist-Module-*.dll` (9.4 MB) are absent — fetched at runtime |
| B3 | Binaries carry an Authenticode signature | **FAIL** | `mist.exe`, `MistCrashHandler.exe`, `MistDecompiler.exe`, `RobloxPlayerBeta.dll` all `NotSigned` |
| B4 | Updater verifies before replacing code | PASS | Ed25519 manifest signature; per-file sha256 comparison |

### C. Capability and data handling

| # | Check | Result | Evidence |
| --- | --- | --- | --- |
| C1 | No credential-store, wallet or browser-profile access | PASS | no such path strings in any artifact |
| C2 | No input capture, clipboard reads or screen scraping outside scope | PASS | no `SetWindowsHookEx` / `GetAsyncKeyState` / `OpenClipboard` / `BitBlt` |
| C3 | No unauthorised persistence | PASS | Run/RunOnce clean, Startup empty, no tasks, no firewall rules, no `.lnk` |
| C4 | Network destinations limited to declared vendor infrastructure | PASS | `api.getmist.lol`, `tel.getmist.lol` only |
| C5 | Full-disk / account-file access outside declared scope | **FAIL** | `import_accounts_file`, `launch_accounts`, `list_accounts` read stored Roblox sessions by design |
| C6 | Powerful interfaces gated by a non-static secret | **FAIL** | 64-hex bearer token in plaintext `mcp.json`, guarding `execute_file` and `screenshot_roblox_window` |

`C5` is *declared*, not hidden — it is what an account manager is for. It counts as a gap because
the capability exceeds the product's primary function, and because it sits behind `C6`.

### D. Auditability

| # | Check | Result | Evidence |
| --- | --- | --- | --- |
| D1 | Security-relevant binaries are statically inspectable | **FAIL** | Themida/WinLicense on all five; blank section names; entropy 7.96–7.99; 3,321 residual strings in `mist.exe` |
| D2 | Stage-0 loader is available for review | **FAIL** | `boot.exe` quarantined by Defender before analysis |
| D3 | Prior major version was auditable | PASS | 1.0.8 unpacked — readable Rust crates, frontend, decompiler — i.e. a regression, not a permanent posture |

---

## Scoring

| Domain | Pass | Fail | Unknown |
| --- | --- | --- | --- |
| A. Provenance | 4 | 0 | 0 |
| B. Integrity | 2 | 2 | 0 |
| C. Capability | 4 | 2 | 0 |
| D. Auditability | 1 | 2 | 0 |
| **Total** | **11** | **6** | **0** |

Applying the rules:

- No rule-1 trigger → not S5.
- Six verified gaps, including two **FAIL**s that are exactly the rule-3 shape (unpinned code
  that executes; a static secret guarding RCE) → not S3, not S2.
- Zero S1/S2 properties survive the auditability domain.

> ### Verdict: **S4 — Caution**

---

## What would move the rating

**To S3** — either of these alone would do it:

- Pin sha256 for `RobloxPlayerBeta.dll` and `Mist-Module-*.dll` in the signed
  `installed.mistinstall` before download, and verify on load.
- Make the MCP token per-session, rotate it on launch, and remove the account tools from the
  bridge surface.

Both are cheap. Neither requires unpacking Themida. That is what makes S4 a *choice* by the
vendor rather than a constraint imposed on them.

**To S2** — add Authenticode signing.

**To S1** — ship an unpacked build, or publish reproducibility hashes for the unpacked image.

**To S5** — evidence of credential exfiltration, unauthorised persistence, or connections outside
`getmist.lol`. None was found.

---

## Using this framework elsewhere

Copy the checklist, swap the evidence column, keep the rules. The failure mode this framework
exists to prevent is scoring a packed binary as S5 because it *feels* suspicious — which is the
same error, inverted, as scoring it S1 because nothing was found. **"Not verified" is its own
category, and it has its own tier.**
