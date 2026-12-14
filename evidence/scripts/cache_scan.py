"""
WebView2 cache triage.

The Tauri shell renders its UI in WebView2, so the disk cache holds whatever the frontend
fetched. Carving URLs and Tauri markers out of the cache entries is a cheap way to see
which hosts the UI actually talks to, independent of the binary's string table.

Result for Mist 1.3.0: the large entries are WebP/PNG assets. No URL or IPC host markers
survived in the cache, so this produced no network evidence either way.

    python cache_scan.py
"""

import os
import re
from pathlib import Path

LOCALAPPDATA = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
ROOT = (
    LOCALAPPDATA
    / "lol.getmist.ide"
    / "EBWebView"
    / "Default"
    / "Cache"
    / "Cache_Data"
)
OUT = Path(__file__).parent / "out" / "cache"

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
HOST_RE = re.compile(
    rb"(?:tauri\.localhost|ipc\.localhost|mist\.localhost|asset\.localhost|"
    rb"getmist\.lol|api\.getmist\.lol)"
)


def main() -> None:
    if not ROOT.exists():
        raise SystemExit(f"cache not found: {ROOT}")

    OUT.mkdir(parents=True, exist_ok=True)
    rows = []

    for f in sorted(ROOT.glob("f_*"), key=lambda p: -p.stat().st_size):
        b = f.read_bytes()
        urls = sorted({m.group().decode("latin-1") for m in URL_RE.finditer(b)})
        hosts = sorted({m.group().decode("latin-1") for m in HOST_RE.finditer(b)})
        looks_like_js = (
            b"__TAURI_INTERNALS__" in b or b"function " in b[:400] or b"import{" in b[:200]
        )
        rows.append((f.name, len(b), len(urls), hosts[:4], looks_like_js, urls[:3]))

        if len(urls) > 3 or looks_like_js:
            (OUT / (f.name + ".strings.txt")).write_text(
                "\n".join(urls[:400]) + "\n---\n" + "\n".join(hosts)
            )

    for name, size, n_urls, hosts, js, sample in rows[:40]:
        print(name, size, "urls", n_urls, "hosts", hosts, "js", js, sample)


if __name__ == "__main__":
    main()
