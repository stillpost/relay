#!/bin/sh
# Reminds the operator to re-sign this home's canary, and NEVER signs it.
#
# A canary is the operator's statement that nothing has been compelled.
# If a timer signed it, a coerced home would keep looking healthy, which
# is exactly what the canary exists to make visible. So this script only
# asks the running relay how old the canary is (`canary-age`, which
# signs nothing) and notifies when it is due.
#
# Use it from cron or a scheduler, e.g. every 12 hours:
#   0 */12 * * *  /path/to/deploy/canary-reminder.sh
#
# Environment:
#   PAMP_CANARY_APP        the Fly app (default stillpost-relay)
#   PAMP_CANARY_MAX_HOURS  the age that counts as due (default 36; the
#                          client refuses a canary older than 48 h)
#
# Exits 0 when the canary is fresh, 1 when it is due (or cannot be read),
# so a scheduler can also act on the status.

set -u
APP=${PAMP_CANARY_APP:-stillpost-relay}
MAX=${PAMP_CANARY_MAX_HOURS:-36}

out=$(fly ssh console -a "$APP" -C "sh -c 'PAMP_STORE=/data/pamp.db PAMP_CANARY_MAX_HOURS=$MAX /stillpost-relay canary-age'" 2>&1) || true
printf '%s\n' "$out"

if ! printf '%s' "$out" | grep -q "the canary is due"; then
  exit 0
fi

msg="PAMP canary on $APP is due: sign it by hand (stillpost-relay canary), from the operator, not a timer"
case "$(uname)" in
  Darwin)
    osascript -e "display notification \"$msg\" with title \"PAMP canary\"" >/dev/null 2>&1 || true
    ;;
  *)
    if command -v notify-send >/dev/null 2>&1; then
      notify-send "PAMP canary" "$msg" || true
    else
      printf '%s\n' "$msg"
    fi
    ;;
esac
exit 1
