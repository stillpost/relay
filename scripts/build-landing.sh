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
	else
		# No local ssg: fetch the pinned release binary, checksum-verified.
		case "$(uname -s)-$(uname -m)" in
			Linux-x86_64) plat=linux-x64; sum=52715d9b6ecdbcaa16e1fc021e3f619e520bbaca7c5db27665daa0424c12b321; sumcmd=sha256sum ;;
			Darwin-arm64) plat=macos-arm64; sum=ee2ff84e41f8f90e6649ee43dd80c3d11e38724e4a0e30d4dc51fa62a735a18f; sumcmd="shasum -a 256" ;;
			*) echo "build-landing: no prebuilt ssg for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
		esac
		cache="$HOME/.cache/stillpost/ssg-v1.0.1"
		if [ ! -x "$cache/ssg" ]; then
			mkdir -p "$cache"
			curl -fsSL -o "$cache/ssg" "https://github.com/isworking/ssg/releases/download/v1.0.1/ssg-v1.0.1-$plat"
			chmod +x "$cache/ssg"
			$sumcmd -c - <<CHECK
$sum  $cache/ssg
CHECK
		fi
		SSG="$cache/ssg"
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
