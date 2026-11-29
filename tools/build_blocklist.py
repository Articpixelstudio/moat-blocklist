#!/usr/bin/env python3
"""Builds the Moat blocklist.

Merges the core list, the sources in sources.json and manual additions, removes allow-listed
domains, and writes:
  out/gambling.bin   sorted 64-bit FNV-1a hashes (little endian) that the app loads directly
  out/gambling.txt   the same domains as plain text (for auditing)
  out/manifest.json  version, count, sha256 and per-source counts

Usage: python3 tools/build_blocklist.py --out out [--offline] [--previous prev_manifest.json]
"""
import argparse, hashlib, json, os, re, struct, sys, urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}$")
IPV4 = re.compile(r"^\d+\.\d+\.\d+\.\d+$")

# Never block these (and their subdomains), even if a source contains them by mistake.
NEVER = [
    "apple.com", "icloud.com", "google.com", "googleapis.com", "gstatic.com", "microsoft.com",
    "live.com", "github.com", "githubusercontent.com", "cloudflare.com", "amazonaws.com",
    "akamaihd.net", "facebook.com", "youtube.com", "whatsapp.com", "wikipedia.org",
    "paypal.com", "anthropic.com",
]


def fnv(s: str) -> int:
    """FNV-1a 64 bit over ASCII bytes, returned as a signed int64 (same as Dart, Kotlin, Swift)."""
    h = 0xCBF29CE484222325
    for c in s.encode("ascii"):
        h ^= c
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h - (1 << 64) if h >= (1 << 63) else h


def parse(text: str):
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        d = line.split()[-1].lower().rstrip(".")
        if IPV4.match(d) or not DOMAIN.match(d):
            continue
        yield d


def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return list(parse(f.read()))


def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "moat-blocklist-builder/1"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read(200 * 1024 * 1024).decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out")
    ap.add_argument("--offline", action="store_true", help="skip downloads, use only data/*.txt")
    ap.add_argument("--previous", help="previous manifest.json; refuse to publish if the list shrank a lot")
    ap.add_argument("--min-count", type=int, default=5000)
    a = ap.parse_args()

    allow = NEVER + read_lines(os.path.join(DATA, "allow.txt"))
    allowed = lambda d: any(d == x or d.endswith("." + x) for x in allow)

    sources, report = {}, []
    sources["core"] = read_lines(os.path.join(DATA, "core.txt"))
    sources["extra"] = read_lines(os.path.join(DATA, "extra.txt"))
    if not a.offline:
        with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as f:
            for s in json.load(f)["sources"]:
                try:
                    sources[s["name"]] = list(parse(download(s["url"])))
                except Exception as e:  # a failing source must not break the build
                    print(f"WARNING: source {s['name']} failed: {e}", file=sys.stderr)

    domains = set()
    for name, items in sources.items():
        kept = [d for d in items if not allowed(d)]
        domains.update(kept)
        report.append({"name": name, "domains": len(kept)})
        print(f"{name}: {len(kept)} domains")

    count = len(domains)
    if count < a.min_count:
        sys.exit(f"ERROR: only {count} domains (min {a.min_count}); refusing to publish")
    if a.previous and os.path.exists(a.previous):
        try:
            prev = json.load(open(a.previous))["count"]
            if count < prev * 0.7:
                sys.exit(f"ERROR: list shrank from {prev} to {count}; refusing to publish")
        except (ValueError, KeyError):
            pass

    hashes = sorted({fnv(d) for d in domains})
    blob = b"".join(struct.pack("<q", h) for h in hashes)
    os.makedirs(a.out, exist_ok=True)
    open(os.path.join(a.out, "gambling.bin"), "wb").write(blob)
    open(os.path.join(a.out, "gambling.txt"), "w").write("\n".join(sorted(domains)) + "\n")
    manifest = {
        "version": datetime.now(timezone.utc).strftime("%Y.%m.%d.%H%M"),
        "count": len(hashes),
        "bin": "gambling.bin",
        "sha256": hashlib.sha256(blob).hexdigest(),
        "sources": report,
    }
    json.dump(manifest, open(os.path.join(a.out, "manifest.json"), "w"), indent=2)
    print(f"OK: {len(hashes)} hashes, version {manifest['version']}")


if __name__ == "__main__":
    main()
