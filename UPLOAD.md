# How to publish this

Three ways to get this on GitHub, in order of how much it's worth to you. **Option A is the one
you want** — a repo keeps the folder structure, renders the Markdown, and gives the post its own URL.

`git` is installed on this machine (`C:\Program Files\Git\cmd\git.exe`, v2.56.0).
`gh` is **not** installed, so every path below uses the website + plain `git`.

---

## Before you publish — one minute of checking

The report has already been sanitised by `sanitize.py`, but verify it yourself:

```powershell
cd "$env:USERPROFILE\Downloads\def-not\mist-github"

# should print nothing:
Select-String -Path .\README.md,.\report\full-report.md,.\evidence\hashes.txt `
  -Pattern $env:USERNAME,'DESKTOP-','ghp_','github_pat_'

# should print four-plus lines, all placeholders:
Select-String -Path .\report\full-report.md -Pattern '<REDACTED-'
```

If the first one returns lines, run `python sanitize.py` again and re-check before committing. A
leaked token or HWID hash in a public repo is permanent — GitHub forks and search caches survive
deletion.

---

## Option A — a public repository (recommended)

### A1. Create the repo

1. Go to <https://github.com/new>.
2. **Repository name:** `mist-130-static-analysis`.
3. **Description:** `Static security assessment of Mist 1.3.0 — Roblox executor. Provenance and backdoor review.`
4. **Visibility:** Public.
5. **Do not** tick "Add a README file", "Add .gitignore" or "Choose a license" — the folder already
   has all three and a tick would create a merge conflict on first push.
6. Click **Create repository**.

You'll land on a page showing the push commands. Ignore them, use A2.

### A2. Push the folder

```powershell
cd "$env:USERPROFILE\Downloads\def-not\mist-github"

git init -b main
git add .
git status                      # sanity check: review what's about to be committed
git commit -m "Mist 1.3.0 static security assessment"

# replace YOURNAME with your GitHub username:
git remote add origin https://github.com/YOURNAME/mist-130-static-analysis.git
git push -u origin main
```

**Authentication:** GitHub will not accept your account password for `git push`. When it prompts:

- A browser window opens → sign in → authorise. That's GitHub's credential manager and it works fine.
- If you get a username/password prompt instead, use a **personal access token** as the password:
  <https://github.com/settings/tokens> → *Generate new token (classic)* → tick `repo` → copy the
  `ghp_…` string → paste it as the password. The token is shown once; save it.

### A3. Confirm

Open `https://github.com/YOURNAME/mist-130-static-analysis`.

- The README should render with the **S4 — Caution** box visible near the top.
- `report/full-report.md` should open as readable Markdown.
- `evidence/` should contain the JSON and scripts.

### A4. Make it findable (optional, 2 minutes)

On the repo page, click the ⚙️ next to **About**:

- **Description:** same as A1.
- **Topics:** `security` `reverse-engineering` `static-analysis` `roblox` `malware-analysis` `pe-analysis`
- **Website:** leave blank.

Then, if you want it to be the thing people land on when they check your profile,
*Profile → Customize your pins → pin the repo*.

---

## Option B — a Gist (fastest, single file)

Use this if you only want the writeup online, not the evidence tree.

1. Go to <https://gist.github.com>.
2. **Filename:** `mist-130-static-analysis.md`.
3. **Content:** paste the whole of `README.md`, then below it paste `report/full-report.md`.
4. **Description:** `Static security assessment of Mist 1.3.0 — Roblox executor. S4 / Caution.`
5. Choose **Create public gist**.

Downside: no folder structure, no `evidence/`, and the relative links in the README will not resolve.

---

## Option C — post it as an issue on an existing repo

If you want to file this against a specific project — the vendor's tracker, a community list, a
"is X safe" thread — you post the **body**, not the folder.

1. Open the target repo → **Issues** → **New issue**.
2. **Title:** `Security assessment: Mist 1.3.0 — S4 (Caution), unverifiable install chain`
3. **Body:** paste `README.md`. Delete the relative links (`SAFETY-RATING.md`, `evidence/…`) or
   convert them to absolute URLs pointing at your repo from Option A. Broken links in an issue
   undercut the whole thing.
4. Attach `report/full-report.md` by dragging the file into the comment box — GitHub uploads it and
   inserts a link.
5. If the repo has an issue template that asks for steps/repro, put the *Reproduce* section from
   the README there.

Keep the tone of the body non-accusatory. It already is: every claim is either a measured fact or
an explicit statement of what could not be determined. Don't add editorial on top.

---

## What's in the folder

```
mist-github/
├── README.md                  ← the post. This is what people read.
├── SAFETY-RATING.md           ← the S1–S5 tiers + the 17-check scoring sheet
├── CHANGELOG.md               ← assessment history, newest first
├── RELEASE.md                 ← release-note text, ready to paste
├── UPLOAD.md                  ← this file (delete before publishing if you like)
├── LICENSE                    ← MIT (scripts) / CC BY 4.0 (text)
├── .gitignore
├── sanitize.py                ← re-run after any edit to the source report
├── secrets.txt                ← gitignored; holds the literals sanitize.py scrubs
├── report/
│   ├── full-report.md         ← the 1.3.0 deep version, redacted
│   └── v1.3.2-addendum.md     ← the 1.3.2 re-assessment
└── evidence/
    ├── hashes.txt             ← every artifact hash, both versions
    ├── pe-summary.json        ← raw PE section/entropy dump
    ├── strings-triage.txt     ← exports, imports, categorised strings
    └── scripts/               ← the seven read-only analysis scripts
```

---

## After you publish

- **Corrections.** If the vendor responds with something that changes the picture — a pinned
  manifest, a signature, an unpacked build — update `SAFETY-RATING.md` and bump the rating. A
  rating that can move upward is more credible than one that can't.
- **Don't argue in the issue.** If someone disputes a finding, point at the evidence file and let
  it stand. Everything here is reproducible from public Roblox binaries plus the installer.
- **Version-stamp it.** The assessment is for **1.3.0** only. If a 1.4.0 ships, it's a new
  assessment, not an edit.

---

## Quick reference

| Task | Command |
| --- | --- |
| Check for leaks | `Select-String -Path .\*.md -Pattern $env:USERNAME,'DESKTOP-'` |
| Rebuild the redacted report | `python sanitize.py` |
| See what will be committed | `git status` |
| Fix a bad commit message | `git commit --amend -m "new message"` |
| Add a file later | `git add .` then `git commit -m "update"` then `git push` |
| Open the repo in a browser | `Start-Process https://github.com/YOURNAME/mist-130-static-analysis` |
