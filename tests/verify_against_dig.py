#!/usr/bin/env python3
"""Compare mini-dns answers with dig, the reference implementation from BIND.

dig is used only as an oracle here; the resolver never calls it. Each case asks
both tools the same question and compares the answers as sets, so record order
does not matter.

usage: python3 tests/verify_against_dig.py [path-to-mini-dns]
"""
import json
import shutil
import subprocess
import sys

BIN = sys.argv[1] if len(sys.argv) > 1 else "./mini-dns"

CASES = [
    ("example.com", "A"),
    ("example.com", "AAAA"),
    ("example.org", "A"),
    ("www.github.com", "CNAME"),
    ("gmail.com", "MX"),
    ("google.com", "TXT"),
    ("com", "NS"),
    ("example.com", "SOA"),
    ("wikipedia.org", "A"),
    ("bbc.co.uk", "A"),
    ("ietf.org", "AAAA"),
    ("archive.org", "NS"),
    ("kernel.org", "A"),
    ("rust-lang.org", "A"),
    ("python.org", "A"),
    ("cloudflare.com", "AAAA"),
    ("stackoverflow.com", "A"),
    ("no-such-name-4f9c2a.example.com", "A"),
]


def mine(name, rtype):
    out = subprocess.run([BIN, "resolve", name, rtype, "--json"],
                         capture_output=True, text=True, timeout=60)
    return json.loads(out.stdout or "{}")


def from_dig(name, rtype):
    out = subprocess.run(["dig", "+short", "+time=5", "+tries=2", name, rtype],
                         capture_output=True, text=True, timeout=60).stdout
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def normalise(name, rtype, data, dig_lines):
    """Turn both answers into comparable sets of strings."""
    recs = data.get("records") or []
    ours, theirs = set(), set()
    for rr in recs:
        if rr["type"] != rtype:
            continue
        if rtype == "SOA":
            parts = rr["data"].split()
            ours.add((parts[0].rstrip("."), parts[1].rstrip(".")))
        elif rtype == "MX":
            parts = rr["data"].split()
            ours.add((parts[0], parts[-1].rstrip(".")))
        else:
            ours.add(rr["data"].rstrip("."))
    for ln in dig_lines:
        if rtype == "SOA":
            parts = ln.split()
            if len(parts) >= 2:
                theirs.add((parts[0].rstrip("."), parts[1].rstrip(".")))
        elif rtype == "MX":
            parts = ln.split()
            if len(parts) == 2:
                theirs.add((parts[0], parts[-1].rstrip(".")))
        else:
            theirs.add(ln.rstrip("."))
    return ours, theirs


def main():
    if not shutil.which("dig"):
        print("dig is not installed, cannot compare")
        return 2
    passed = failed = 0
    for name, rtype in CASES:
        data = mine(name, rtype)
        dig_lines = from_dig(name, rtype)
        ours, theirs = normalise(name, rtype, data, dig_lines)
        err = data.get("error", "")
        if err and not theirs:
            passed += 1
            print(f"OK    {name:32} {rtype:6} both report nothing ({err.split(':')[-1].strip()})")
            continue
        if ours and ours == theirs:
            passed += 1
            print(f"OK    {name:32} {rtype:6} {len(ours)} record(s)")
        else:
            failed += 1
            print(f"FAIL  {name:32} {rtype:6}")
            print(f"      mini-dns: {sorted(ours)}")
            print(f"      dig:      {sorted(theirs)}")
    print(f"\npassed {passed}, failed {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
