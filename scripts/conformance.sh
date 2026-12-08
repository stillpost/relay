#!/usr/bin/env sh
# Regenerates both SPT/1 fixture files, then has each implementation verify
# both (product plan §10 Phase 0 exit gate). Expects the protocol
# repository checked out beside this one.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
(cd "$root/../protocol" && cargo run -q --bin spt-vectors "$root/testvectors/rust_vectors.json")
(cd "$root" && go run ./cmd/spt-fixturegen -out "$root/testvectors/go_vectors.json")
# Keep both repositories' committed copies of both fixture files in step:
# each implementation's fresh output becomes the committed copy for both.
cp "$root/testvectors/go_vectors.json" "$root/../protocol/testvectors/go_vectors.json"
cp "$root/testvectors/rust_vectors.json" "$root/../protocol/testvectors/rust_vectors.json"
(cd "$root" && go test -count=1 ./internal/conformance)
(cd "$root/../protocol" && cargo test -q --test conformance)
echo "SPT/1 cross-implementation conformance: PASS"
