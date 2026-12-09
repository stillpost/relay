#!/bin/sh
# Lints one commit message file against the repository's rules:
#   - Conventional Commits subject: type(scope)?: description
#   - subject at most 100 characters, no trailing full stop
#   - a blank line between the subject and any body
#   - a "Signed-off-by: Name <email>" trailer (git commit -s)
#   - no "Co-authored-by" trailers
# Used by .githooks/commit-msg (local) and scripts/lint-commits.sh (CI).
set -eu

msg_file=${1:?usage: lint-commit-msg.sh <message-file>}
msg=$(grep -v '^#' "$msg_file" || true)
subject=$(printf '%s\n' "$msg" | sed -n '1p')
fail=0
err() { printf 'commit message: %s\n' "$1" >&2; fail=1; }

case "$subject" in
  "Merge "*) exit 0 ;;
esac

types='feat|fix|docs|chore|refactor|test|ci|build|perf|style|spec|revert'
if ! printf '%s\n' "$subject" | grep -Eq "^($types)(\([a-z0-9._/,-]+\))?!?: [^ ].*"; then
  err "subject must look like 'type(scope): description' with type one of: $(printf '%s' "$types" | tr '|' ' ')"
fi
if [ "$(printf '%s' "$subject" | wc -c | tr -d ' ')" -gt 100 ]; then
  err "subject is longer than 100 characters"
fi
case "$subject" in
  *.) err "subject must not end with a full stop" ;;
esac
second=$(printf '%s\n' "$msg" | sed -n '2p')
if [ -n "$second" ]; then
  err "leave a blank line between the subject and the body"
fi
if ! printf '%s\n' "$msg" | grep -Eq '^Signed-off-by: .+ <.+>$'; then
  err "missing 'Signed-off-by:' trailer (commit with git commit -s)"
fi
if printf '%s\n' "$msg" | grep -Eiq '^co-authored-by:'; then
  err "remove the 'Co-authored-by' trailer"
fi

if [ "$fail" -ne 0 ]; then
  printf 'first line was: %s\n' "$subject" >&2
  exit 1
fi
