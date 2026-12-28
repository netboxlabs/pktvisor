#!/bin/bash

# Run pktvisor-reader ($1) with the arguments after "--", and check that it exits 0, that its stdout
# starts with a JSON object, and that its stdout contains the text of each --expect. The summary's
# values are not checked here (see the unit tests).

usage() {
  echo "usage: integration.sh PKTVISOR_READER [--expect TEXT]... -- PKTVISOR_READER_ARGS..." >&2
  exit 1
}

[ $# -ge 1 ] || usage
PKTVISORREADER=$1
shift
expects=()
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
  if [ "$1" = "--expect" ] && [ $# -ge 2 ] && [ -n "$2" ]; then
    expects+=("$2")
    shift 2
  else
    usage
  fi
done
# "--" and at least one argument for pktvisor-reader
[ $# -ge 2 ] || usage
shift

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
for text in ${expects[@]+"${expects[@]}"}; do
  if ! grep -qF -- "$text" "$tmpfile"; then
    echo "pktvisor-reader failure: stdout does not contain: $text"
    exit 1
  fi
done
echo "pktvisor-reader success"
