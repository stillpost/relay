#!/bin/sh
# Lints every non-merge commit in a git revision range, e.g.
#   scripts/lint-commits.sh origin/main..HEAD
# Exits non-zero if any commit message breaks the rules in lint-commit-msg.sh.
set -eu

range=${1:?usage: lint-commits.sh <revision-range>}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
bad=0
for c in $(git rev-list --no-merges "$range"); do
  git log -1 --format=%B "$c" > "$tmp"
  if ! "$here/lint-commit-msg.sh" "$tmp" 2> "$tmp.err"; then
    printf '%s %s\n' "$(git log -1 --format='%h' "$c")" "$(git log -1 --format=%s "$c")" >&2
    sed 's/^/  /' "$tmp.err" >&2
    bad=$((bad + 1))
  fi
  rm -f "$tmp.err"
done
if [ "$bad" -ne 0 ]; then
  printf '%s commit(s) break the commit message rules\n' "$bad" >&2
  exit 1
fi
echo "all commit messages in $range are fine"
