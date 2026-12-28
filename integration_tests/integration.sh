#!/bin/bash

# Run pktvisor-reader ($1) with the arguments after "--", and check that it exits 0 and that
# its stdout starts with a JSON object. The summary's values are not checked here (see the unit tests).

if [ $# -lt 3 ] || [ "$2" != "--" ]; then
  echo "usage: integration.sh PKTVISOR_READER -- PKTVISOR_READER_ARGS..." >&2
  exit 1
fi
PKTVISORREADER=$1
shift 2

tmpfile=$(mktemp "${TMPDIR:-/tmp}/pktvisor-ftest.XXXXXX") || exit 1
trap 'rm -f "$tmpfile"' EXIT

echo "--- running: $PKTVISORREADER $* ---"
"$PKTVISORREADER" "$@" >"$tmpfile"
status=$?
if [ $status -ne 0 ]; then
  echo "pktvisor-reader failure: exit status $status"
  exit $status
fi
if [ "$(head -c 1 "$tmpfile")" != "{" ]; then
  echo "pktvisor-reader failure: stdout does not start with a JSON object. It starts with:"
  head -c 200 "$tmpfile"
  echo
  exit 1
fi
echo "pktvisor-reader success"
