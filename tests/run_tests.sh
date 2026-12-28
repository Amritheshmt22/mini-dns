#!/bin/sh
# Build, run the Go tests, then compare answers with dig.
set -e
cd "$(dirname "$0")/.."
echo "== building"
go build -o mini-dns .
echo
echo "== go test"
go test -count=1 ./...
echo
echo "== comparison with dig"
python3 tests/verify_against_dig.py ./mini-dns
echo
echo "all checks passed"
