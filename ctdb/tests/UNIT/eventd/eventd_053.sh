#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "run through timeout, process terminated after debug"

setup_eventd

export CTDB_EVENT_RUN_ALL=1

result_filter()
{
	_pid="[0-9][0-9]*"
	sed -e "s|^args: ${_pid}|args: PID|"
}

required_error ETIMEDOUT <<EOF
Event timeoutall in multi timed out
EOF
simple_test run 5 multi timeoutall

# wait for debug hung script
sleep 5

ok <<EOF
args: PID timeoutall
EOF
unit_test cat "${CTDB_BASE}/debug_script.log"

pid=$(cat "${CTDB_BASE}/debug_script.log" | awk '{print $2}')

ok_null
unit_test pstree "$pid"

# No script is left running, even without debugging it
ok_null
# shellcheck disable=SC2016
# $1 must only be expanded by sh -c
unit_test sh -c 'for f in "$1"/timeoutall.*.pid; do
	pid=$(cat "$f")
	if kill -0 "$pid" 2>/dev/null; then
		echo "Script with PID ${pid} still running"
	fi
done' sh "$CTDB_BASE"
