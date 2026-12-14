"""Pattern sweep over a strings JSON produced by pe_scan.carve_strings."""
import json
import re
import sys

CATS = {
    "url": r"https?://[^\s\"'<>]{4,120}",
    "sock": r"\bwss?://[^\s\"'<>]{4,120}",
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "discord": r"(discord(?:app)?\.(?:com|gg)|webhook|/api/v\d+/|dapi)",
    "telegram": r"(t\.me/|api\.telegram\.org|telegram)",
    "cred_paths": r"(Login Data|Local State|leveldb|os_crypt|Cookies|wallet|MetaMask|Exodus|Electron|User Data|Default\\\\Network)",
    "inject": r"(WriteProcessMemory|CreateRemoteThread|NtCreateThread|VirtualAllocEx|QueueUserAPC|SetThreadContext|ReadProcessMemory|OpenProcess|NtMapViewOfSection|ManualMap|LoadLibrary[AW]?|GetProcAddress)",
    "input": r"(SetWindowsHookEx|GetAsyncKeyState|GetKeyState|keybd_event|SendInput|BitBlt|GetDC|clipboard|OpenClipboard|GetClipboardData)",
    "persist": r"(CurrentVersion\\Run|schtasks|Startup|Start Menu|TaskScheduler|RunOnce|Winlogon|Services\\\\|shell:startup)",
    "antidebug": r"(IsDebuggerPresent|CheckRemoteDebugger|NtQueryInformationProcess|OutputDebugString|PEB|BeingDebugged|Themida|WinLicense|VMProtect|UPX|Enigma|VMP)",
    "buildpath": r"([A-Za-z]:\\\\?Users\\\\[^\\\"]+|/home/[a-z0-9_-]+/|\.cargo\\\\registry|\\\\(src|target)\\\\)",
    "identity": r"(getmist|getmist\.lol|mist\.gg|\.mist\b|Mist)",
    "net_api": r"(WinHttp|winhttp|InternetOpen|HttpSendRequest|curl|schannel|TcpStream|tokio|hyper|reqwest)",
    "crypto": r"(bcrypt|CryptEncrypt|CryptProtectData|DPAPI|X25519|Ed25519|AES|ChaCha|sha256)",
}


def main(path, cats=None, min_len=6, max_hits=40):
    rows = json.load(open(path, encoding="utf-8")) if path.endswith(".json") else None
    if rows is None:
        return
    for name, pat in CATS.items():
        if cats and name not in cats:
            continue
        rx = re.compile(pat, re.I)
        hits = {}
        for r in rows:
            s = r["s"]
            if len(s) < min_len:
                continue
            for m in rx.finditer(s):
                key = m.group(0)[:160]
                hits.setdefault(key, 0)
                hits[key] += 1
        if hits:
            print(f"\n## {name} ({len(hits)} unique)")
            for k, v in sorted(hits.items(), key=lambda kv: -kv[1])[:max_hits]:
                print(f"  {v:4d}  {k}")


if __name__ == "__main__":
    main(sys.argv[1])
