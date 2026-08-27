#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "winbind down, warn only"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping:0:1"
EOF

wbinfo_down

ok <<EOF
WARNING: wbinfo --ping: fail count 1 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test

ok_null
simple_test

setup_date_one_hour_from_now

ok <<EOF
WARNING: wbinfo --ping: fail count 3 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test
