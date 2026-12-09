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
			Linux-x86_64) plat=linux-x64; sum=b15293d1187e6a6e77bef6938916789a5557ec500655e73b82e16b4fcc186b93; sumcmd=sha256sum ;;
			Linux-aarch64) plat=linux-arm64; sum=91626a0b59d95c8e9d17454f64b8dbe2399b8f4a1b27898320d4b82a70b19acd; sumcmd=sha256sum ;;
			Darwin-arm64) plat=macos-arm64; sum=e22af52ee9f9ebdfcca0bf55acf28fa1451711a29e216ea7a73ac52e33f1eeb5; sumcmd="shasum -a 256" ;;
			*) echo "build-landing: no prebuilt ssg for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
		esac
		cache="$HOME/.cache/stillpost/ssg-v1.0.2"
		if [ ! -x "$cache/ssg" ]; then
			mkdir -p "$cache"
			curl -fsSL -o "$cache/ssg" "https://github.com/isworking/ssg/releases/download/v1.0.2/ssg-v1.0.2-$plat"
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
