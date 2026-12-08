#!/bin/sh
# Renders the landing site from the protocol submodule into the paths
# internal/landing embeds. Used by local builds, CI, and the Dockerfile —
# the rendered output is never committed anywhere.
#
# Usage: scripts/build-landing.sh   (run from anywhere in the relay repo)
# Requires the ssg binary (github.com/isworking/ssg v1.0.1): found via SSG,
# the PATH, or Go's bin dir — and installed with `go install` as a last
# resort, so a fresh CI runner or Docker stage needs no manual setup.
set -e
cd "$(dirname "$0")/.."

if [ -z "${SSG:-}" ]; then
	if command -v ssg >/dev/null 2>&1; then
		SSG="$(command -v ssg)"
	elif [ -x "$(go env GOPATH 2>/dev/null)/bin/ssg" ]; then
		SSG="$(go env GOPATH)/bin/ssg"
	elif [ -x "$HOME/go/bin/ssg" ]; then
		SSG="$HOME/go/bin/ssg"
	elif command -v go >/dev/null 2>&1; then
		go install github.com/isworking/ssg@v1.0.1
		SSG="$(go env GOPATH)/bin/ssg"
	fi
fi
export SSG

if [ ! -d protocol/landing ]; then
	echo "build-landing: the protocol submodule is missing; run git submodule update --init" >&2
	exit 1
fi

(cd protocol && scripts/build-landing.sh "$PWD/../internal/landing/spec")
cp protocol/landing/index.html internal/landing/index.html
cp protocol/landing/og.png internal/landing/og.png
echo "build-landing: rendered into internal/landing/"
