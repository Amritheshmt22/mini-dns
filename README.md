# mini-dns

A recursive DNS resolver written from scratch in Go, using only the standard
library. It speaks the DNS wire format itself and walks the delegation tree from
the root servers down to the server that owns the name, the same way a real
resolver does. No `net.Resolver`, no `miekg/dns`, no system calls to a resolver.

The point of the project is the part most people never see: how a name like
`www.bbc.co.uk` becomes an IP address. Nothing is asked of a recursive server;
this program starts at a root server and follows referrals until it reaches the
authority that answers.

```
$ ./mini-dns trace www.bbc.co.uk A
;; mini-dns www.bbc.co.uk. A
;; 12 queries in 395ms
;; delegation chain
;;   1. 198.41.0.4      .           referral  delegated uk. to 213.248.216.1, 213.248.220.1, ... (8 server(s))
;;   2. 213.248.216.1   uk.         referral  delegated bbc.co.uk. to 198.51.44.9, 198.51.45.9, ... (4 server(s))
;;   3. 198.51.44.9     bbc.co.uk.  cname     www.bbc.co.uk. is an alias for www.bbc.co.uk.pri.bbc.co.uk.
;;   4. 198.41.0.4      .           referral  delegated uk. to 213.248.216.1, 213.248.220.1, ... (8 server(s))
;;   5. 213.248.216.1   uk.         referral  delegated bbc.co.uk. to 198.51.44.9, 198.51.45.9, ... (4 server(s))
;;   6. 198.51.44.9     bbc.co.uk.  cname     www.bbc.co.uk.pri.bbc.co.uk. is an alias for bbc.map.fastly.net.
;;   7. 198.41.0.4      .           referral  delegated net. to 192.55.83.30, 192.52.178.30, ... (13 server(s))
;;   8. 192.55.83.30    net.        referral  delegated fastly.net. to 23.235.32.32, 104.156.80.32, ... (4 server(s))
;;   9. 23.235.32.32    fastly.net. answer    1 A record(s)
;; answer
www.bbc.co.uk.                28800  IN  CNAME  www.bbc.co.uk.pri.bbc.co.uk
www.bbc.co.uk.pri.bbc.co.uk.    300  IN  CNAME  bbc.map.fastly.net
bbc.map.fastly.net.              60  IN  A      146.75.40.81
```

## What it does

* **Parses and builds DNS messages.** Header, question, and the answer,
  authority and additional sections, with the name compression every real
  server uses. Record types: A, AAAA, NS, CNAME, SOA, PTR, MX, TXT. Other types
  are kept as raw bytes instead of being rejected.
* **Resolves names iteratively.** Starts from a root server, reads the referral
  out of the authority section, follows it down the tree, and answers from the
  zone that owns the name. Handles CNAME chains, delegations without glue, and
  the case where a name server has to be looked up before it can be asked.
* **Retries over TCP when a reply is truncated.** A plain UDP reply is limited
  to 512 bytes, so big answers arrive with the TC bit set; the resolver re-asks
  over TCP with the two byte length prefix DNS uses there.
* **Caches answers with their TTLs**, including negative answers (NXDOMAIN and
  "name exists but has no records of this type"), whose lifetime comes from the
  SOA minimum of the zone that answered.
* **Falls back across servers.** If one root or name server is slow, refuses, or
  sends a reply that does not match the query id, the next one is tried.

## How it works

The wire format (`dnsmsg.go`) is a sequence of length-prefixed labels ending in
a zero byte. To save space a name can end in a **compression pointer**: two
bytes whose top two bits are set and whose low 14 bits are an offset back into
the message. Decoding has to follow those pointers, and it has to refuse to
follow one that points forward or in a loop, or a hostile message could hang the
parser. Writing uses compression too, keyed by the remaining name suffix, which
is what lets thirteen name server records fit in a 512 byte reply.

Resolution (`resolver.go`) is a loop over servers:

1. Ask the current server for `name` `type` with the recursion bit off.
2. If the answer section holds records for the name, that is the answer.
3. If it holds a CNAME for the name, remember it and start again at the root
   with the target name. If the same message already carries the target's
   records, use them and save the trip.
4. If the reply is NXDOMAIN, the name does not exist. If it is NOERROR with an
   SOA in the authority section, the name exists but has no records of that
   type. Both are cached for the SOA minimum.
5. Otherwise the authority section holds NS records for a zone that is a suffix
   of the name: that is a referral. The additional section usually carries the
   glue addresses of those name servers. When it does not, the name server names
   are resolved first, which is a recursive call with a depth limit.
6. Go to step 1 with the new servers.

A `seen` set of zone and server sets stops a broken delegation from looping, and
the number of steps is capped.

## Key files

| file | what is in it |
| --- | --- |
| `dnsmsg.go` | message types, the parser, the packer, name compression |
| `resolver.go` | the iterative walk, referrals, CNAMEs, TCP fallback, negative answers |
| `cache.go` | TTL cache with positive and negative entries |
| `main.go` | command line: `resolve`, `trace`, `stub` |
| `dnsmsg_test.go` | decoding real captured replies, round trips, malformed messages |
| `resolver_test.go` | a fake three server zone tree, plus live lookups |
| `cache_test.go` | hits, TTL countdown, expiry, negative entries, eviction |
| `testdata/capture.py` | captures real replies from live servers into `fixtures.hex` |
| `testdata/fixtures.hex` | nine real replies, stored as hex so they survive as text |
| `tests/verify_against_dig.py` | compares answers with `dig` |
| `tests/run_tests.sh` | runs everything |

## How to run

```sh
go build -o mini-dns .

./mini-dns resolve example.com          # A records, iteratively from the roots
./mini-dns resolve gmail.com MX         # any supported type
./mini-dns trace www.bbc.co.uk          # print every hop of the delegation
./mini-dns stub 8.8.8.8 example.com     # let a recursive server do the work
./mini-dns resolve example.com --json   # machine readable, with the hop list
./mini-dns resolve example.com --no-cache
./mini-dns resolve doesnotexist.example.com ; echo "exit $?"
```

Tests:

```sh
go test ./...              # everything, including lookups against the real internet
go test -short ./...       # skip the live lookups
sh tests/run_tests.sh      # unit tests, then the comparison against dig
```

## What the tests check

34 Go tests, in three groups.

**Real captured replies.** `testdata/capture.py` sends its own queries with a
few lines of `struct` packing and saves the raw replies from live servers into
`testdata/fixtures.hex`, one hex line per reply so the bytes survive as text. The
Go tests decode those bytes, so the decoder is tested against what real servers
actually send, not against what this program's own encoder happens to produce. The fixtures cover an A answer, an MX answer, the
thirteen `com` name servers (where twelve targets are compression pointers), an
SOA, a CNAME whose target is a pointer, a truncated reply, a root referral, an
NXDOMAIN, and a NOERROR-with-SOA negative answer.

**A fake zone tree with no internet.** `resolver_test.go` runs three name
servers on three loopback addresses on the same port, so a delegation really
does hand the resolver a different server: a root, a `test.` TLD that delegates
`example.test.` to a name server in a sibling zone (so there is **no glue**),
and the authoritative server. The tests check that the glueless delegation is
resolved by looking the name server up first, that a CNAME is followed, that
NXDOMAIN and NODATA are told apart, that a truncated UDP reply is retried over
TCP, and that a second lookup and a repeated negative answer are served from the
cache without touching the network.

**Live lookups** (`go test -short` skips them): `example.com` A, `gmail.com` MX,
and a name that must not exist.

**Comparison with dig.** `tests/verify_against_dig.py` asks `dig` (BIND's
reference implementation) and this resolver the same question for 18 names and
types and compares the answers as sets. All 18 match, including `bbc.co.uk`,
`google.com TXT` (which is over 512 bytes and therefore goes over TCP),
`com NS`, `archive.org NS`, `gmail.com MX`, an IPv6 answer, and a name that
should not exist.

```
$ python3 tests/verify_against_dig.py ./mini-dns
OK    example.com                      A      2 record(s)
OK    example.com                      AAAA   2 record(s)
...
OK    no-such-name-4f9c2a.example.com  A      both report nothing (name does not exist)
passed 18, failed 0
```

Typical timings from one run, one lookup per name, nothing cached:

| name | time | queries |
| --- | --- | --- |
| python.org | 30 ms | 3 |
| example.com | 46 ms | 4 |
| stackoverflow.com | 46 ms | 4 |
| google.com | 53 ms | 4 |
| wikipedia.org | 86 ms | 3 |
| bbc.co.uk | 174 ms | 4 |

## Bugs this project found

**Reading the flags out of the wrong bytes.** The first version of the parser
read the header by taking a `uint16` at the start of the buffer, then set the id
from `b[0:2]` as well. The flags live at `b[2:4]`, so the response code and the
truncated bit were being read out of the transaction id. Since the id is random,
about one lookup in sixteen came back as "name does not exist" for a name that
plainly existed, and about one in thirty-two took a pointless TCP retry. Every
single-query test passed; the bug only showed up when the same lookup was
repeated ten times and the answer changed. `gmail.com MX` answered five records
nine times out of ten. After the fix it answered five records ten times out of
ten, and `google.com TXT` answered fourteen records every time instead of
between five and fourteen, because a truncated reply was being trusted whenever
the random id happened to look like an untruncated one.

**Trusting a truncated reply.** The related lesson: a reply with the TC bit set
has an answer section that is incomplete by design. Anything that reads it
without checking that bit will silently return half an answer, which is worse
than an error.

**Step numbers in a CNAME chain.** Following a CNAME starts a second walk from
the roots, and each walk numbered its own hops, so a trace of `www.bbc.co.uk`
showed 1, 2, 3, 1, 2, 3, 1, 2, 3. The hops are now renumbered as one chain after
the lookup finishes.

## What this does not do

* **No EDNS0.** Every query is plain 512 byte UDP. That is why so many answers
  arrive truncated and go over TCP. EDNS0 would advertise a bigger buffer and
  cut the TCP round trips.
* **No DNSSEC.** Signatures are not checked, so nothing here defends against a
  forged answer.
* **IPv4 transport only.** Glue AAAA records are parsed but not used to reach a
  name server, so an IPv6-only zone cannot be resolved.
* **No zero-configuration stub mode for the operating system.** `stub` asks one
  server to recurse; there is no local listening service.
* **No prefetching and no shared cache between processes.** The cache lives in
  memory for the life of the process.

## What I learned

The wire format is small enough to hold in your head, and the interesting part
is not the bytes: it is the delegation. A resolver is a search over a tree whose
edges are given to you by the servers you have already asked, and every edge can
be missing (no glue), wrong (a referral that loops), or too big to read in one
packet (truncation). All three are normal, not exceptional, and each needs its
own path.

The other lesson was about testing. A conformance suite and a reference
implementation (`dig`) found things my own tests could not, and a single run
proves very little when a value in the code is random: the flags bug was a
one-in-sixteen event, invisible until the same lookup was repeated. Real
captured replies, a fake tree that can produce the awkward delegations on
demand, and repeated runs against dig each caught something different.

## AI assistance

This project was built with an AI assistant (Claude, through Instinct) doing the
implementation, the tests and the README, working from a request for a small
project in a language I am learning. The design choices, the code and the
mistakes are described honestly above, including the bugs the assistant wrote
and then found. Read it as assisted work, not as hand-written code.
