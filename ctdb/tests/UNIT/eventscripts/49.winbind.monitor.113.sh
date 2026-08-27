#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "invalid items ignored, winbind down"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="bogus ping-dc:often ping"
EOF

ok <<EOF
WARNING: Invalid check "bogus" in CTDB_MONITOR_WINBIND
WARNING: Invalid interval "often" in "ping-dc" check
EOF
simple_test

wbinfo_down

required_result 1 <<EOF
WARNING: Invalid check "bogus" in CTDB_MONITOR_WINBIND
WARNING: Invalid interval "often" in "ping-dc" check
ERROR: wbinfo --ping: fail count 1 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test
