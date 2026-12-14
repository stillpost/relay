#!/bin/bash
# Runs the Stillpost relay as one machine: the legacy Go relay (SPT/1,
# SPT/1.1, TURN, the landing site) on loopback, and stillpost-relay on
# the public port in front of it, serving PAMP at /pamp/v1/* and
# forwarding every other path to the legacy relay.
#
# Arguments are the legacy relay's flags (fly.toml [processes]). If
# either relay exits, the other is stopped and the machine exits, so
# Fly restarts both together.
set -u

/stillpost-server -data /data -addr 127.0.0.1:8444 -capabilities 1,2,3 "$@" &
legacy=$!

# PAMP state lives beside the legacy relay's on the /data volume.
PAMP_STORE=/data/pamp.db \
STILLPOST_LEGACY_UPSTREAM=http://127.0.0.1:8444 \
  /stillpost-relay 0.0.0.0:8443 &
front=$!

trap 'kill -TERM "$legacy" "$front" 2>/dev/null' TERM INT

wait -n
status=$?
kill -TERM "$legacy" "$front" 2>/dev/null
wait
exit "$status"
