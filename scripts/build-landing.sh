#!/bin/sh
# Renders the landing site from the protocol submodule into the paths
# internal/landing embeds. Used by local builds, CI, and the Dockerfile —
# the rendered output is never committed anywhere.
#
# Usage: scripts/build-landing.sh   (run from anywhere in the relay repo)
# Requires the ssg binary (github.com/isworking/ssg v1.0.1); set SSG=... to
# override.
set -e
cd "$(dirname "$0")/.."

if [ ! -d protocol/landing ]; then
	echo "build-landing: the protocol submodule is missing; run git submodule update --init" >&2
	exit 1
fi

(cd protocol && scripts/build-landing.sh "$PWD/../internal/landing/spec")
cp protocol/landing/index.html internal/landing/index.html
cp protocol/landing/og.png internal/landing/og.png
echo "build-landing: rendered into internal/landing/"
