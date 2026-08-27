#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "winbind down, warn, then error"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping:0:1:2"
EOF

wbinfo_down

ok <<EOF
WARNING: wbinfo --ping: fail count 1 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test

required_result 1 <<EOF
ERROR: wbinfo --ping: fail count 2 >= threshold 2
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test
