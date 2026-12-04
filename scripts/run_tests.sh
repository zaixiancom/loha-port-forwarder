#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"

fail() {
    echo "run_tests.sh: $*" >&2
    exit 1
}

# The only switch is --l1. Refuse anything else instead of ignoring it, so a
# caller that asks for a mode this checkout lacks fails rather than getting the
# default run.
mode=l0
if [ "$#" -eq 1 ] && [ "$1" = "--l1" ]; then
    mode=l1
elif [ "$#" -ne 0 ]; then
    [ "$1" != "--l1" ] || shift
    echo "run_tests.sh: unsupported argument: $1" >&2
    exit 2
fi

# Every run gets its own private TMPDIR under /tmp, removed on every exit path.
RUN_TMP=$(mktemp -d /tmp/loha-tests.XXXXXXXX) || fail "cannot create a private directory under /tmp"
case "$RUN_TMP" in
    /tmp/loha-tests.*) ;;
    *) fail "mktemp returned an unexpected path: $RUN_TMP" ;;
esac
child=
trap 'rm -rf -- "$RUN_TMP"' EXIT
on_signal() {
    if [ -n "$child" ]; then
        kill -TERM "$child" 2>/dev/null || :
        wait "$child" 2>/dev/null || :
    fi
    exit "$1"
}
trap 'on_signal 129' HUP
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

export TMPDIR="$RUN_TMP"
resolved=$(python3 -I -c 'import tempfile; print(tempfile.gettempdir())') || fail "cannot query tempfile.gettempdir()"
[ "$resolved" = "$RUN_TMP" ] || fail "tempfile.gettempdir() resolved to $resolved, not $RUN_TMP"

root_before=$(ls -A "$ROOT_DIR")

# Run in the background so a trapped signal interrupts wait and stops the tests.
# An asynchronous command gets stdin from /dev/null and ignores SIGINT; stdin is
# handed back through fd 3, and SIGINT reaches the tests as TERM via on_signal.
exec 3<&0
if [ "$mode" = l1 ]; then
    python3 "$ROOT_DIR/tests/l1/harness.py" "$ROOT_DIR/tests/l1" "$RUN_TMP/l1-ran" 0<&3 3<&- &
else
    python3 -m unittest discover -s "$ROOT_DIR/tests" -p "test_*.py" 0<&3 3<&- &
fi
child=$!
status=0
wait "$child" || status=$?
child=

root_after=$(ls -A "$ROOT_DIR")
if [ "$root_before" != "$root_after" ]; then
    echo "run_tests.sh: the test run added or removed entries in $ROOT_DIR:" >&2
    printf '%s\n' "$root_before" >"$RUN_TMP/root-before"
    printf '%s\n' "$root_after" | diff "$RUN_TMP/root-before" - >&2 || :
    [ "$status" -ne 0 ] || status=1
fi
# The marker is the last line and only follows a passing L1 run; a caller that
# sees exit 0 without it is talking to a checkout that does not know --l1.
if [ "$mode" = l1 ] && [ "$status" -eq 0 ]; then
    ran=$(cat "$RUN_TMP/l1-ran") || fail "the L1 harness passed without recording a test count"
    echo "run_tests.sh: l1: ran $ran tests"
fi
exit "$status"
