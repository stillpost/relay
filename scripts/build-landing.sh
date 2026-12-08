#!/bin/sh
# Regenerates the published specification on stillpost.dev from the protocol
# repository — the single source of truth — and rebuilds the landing site
# into the directory the relay embeds (internal/landing/spec).
#
# Usage: scripts/build-landing.sh [path-to-SPECIFICATION.md]
#   (default: ../protocol/SPECIFICATION.md relative to the relay checkout)
# Requires the ssg binary (github.com/isworking/ssg); set SSG=... to override.
set -e
cd "$(dirname "$0")/.."

SPEC="${1:-../protocol/SPECIFICATION.md}"
SSG="${SSG:-$HOME/.local/bin/ssg}"

if [ ! -f "$SPEC" ]; then
	echo "build-landing: specification not found at $SPEC" >&2
	exit 1
fi
if [ ! -x "$SSG" ]; then
	echo "build-landing: ssg not found at $SSG (set SSG=/path/to/ssg)" >&2
	exit 1
fi

# The specs arrive as pages under /spec/v1/ and /spec/v1.1/. Frontmatter
# first, body verbatim.
mkdir -p internal/landing/site/v1 internal/landing/site/v1.1
{
	printf '%s\n' '---' 'title: "Stillpost Protocol — SPT/1 Specification"' 'section: "Protocol specification"' '---' ''
	cat "$SPEC"
} > internal/landing/site/v1/index.md

SPEC11="$(dirname "$SPEC")/SPECIFICATION-1.1.md"
if [ -f "$SPEC11" ]; then
	{
		printf '%s\n' '---' 'title: "Stillpost Protocol — SPT/1.1 Specification"' 'section: "Protocol specification"' '---' ''
		cat "$SPEC11"
	} > internal/landing/site/v1.1/index.md
else
	rm -rf internal/landing/site/v1.1
fi

# Reproducible build: same input, byte-identical output.
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct -- "$SPEC" 2>/dev/null || date +%s)"

(cd internal/landing/site && "$SSG" .)
echo "build-landing: regenerated internal/landing/spec from $SPEC"
