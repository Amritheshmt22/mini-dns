#!/usr/bin/env python3
"""Capture real DNS responses from live servers and save the raw bytes.

The Go tests decode these replies. Keeping the real bytes means the decoder is tested
against what real servers actually send, not against what our own encoder
happens to produce. This script builds its queries with its own few lines of
struct packing, so it does not share code with the Go resolver either.

usage: python3 testdata/capture.py
"""
import os
import random
import socket
import struct

HERE = os.path.dirname(os.path.abspath(__file__))

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}


def build_query(name, rtype):
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", TYPES[rtype], 1)


def ask(server, name, rtype, timeout=5):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    query = build_query(name, rtype)
    sock.sendto(query, (server, 53))
    data, _ = sock.recvfrom(4096)
    return query, data


def save_all(captures):
    """Write every reply into one text file as hex.

    Hex rather than raw bytes, so the fixtures survive being stored and
    reviewed as text; the bytes themselves are exactly what the servers sent.
    """
    path = os.path.join(HERE, "fixtures.hex")
    with open(path, "w") as f:
        f.write("# DNS replies captured from live servers. One line per reply:\n")
        f.write("# <name> <hex bytes>. Regenerate with python3 testdata/capture.py\n")
        for name, data in captures:
            f.write(f"{name} {data.hex()}\n")
    print(f"wrote fixtures.hex with {len(captures)} replies")


CAPTURES = [
    ("example_com_a.bin", "8.8.8.8", "example.com", "A"),
    ("gmail_com_mx.bin", "8.8.8.8", "gmail.com", "MX"),
    ("com_ns.bin", "8.8.8.8", "com", "NS"),
    ("example_com_soa.bin", "8.8.8.8", "example.com", "SOA"),
    ("www_github_com_cname.bin", "8.8.8.8", "www.github.com", "CNAME"),
    ("negative_soa.bin", "8.8.8.8", "no-such-name-4f9c2a.example.com", "A"),
    ("nxdomain.bin", "199.43.135.53", "no-such-name-4f9c2a.example.com", "A"),
    ("google_com_txt_truncated.bin", "8.8.8.8", "google.com", "TXT"),
    ("root_referral.bin", "198.41.0.4", "example.com", "A"),
]

captured = []
for filename, server, name, rtype in CAPTURES:
    _, response = ask(server, name, rtype)
    captured.append((filename.removesuffix(".bin"), response))
save_all(captured)
