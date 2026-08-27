#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "winbind down, warn, interval 30s"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping:30:1"
EOF

wbinfo_down

ok <<EOF
WARNING: wbinfo --ping: fail count 1 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test

# This one isn't counted due to interval
ok_null
simple_test

setup_date_offset 60

# This one is counted due to above offset
ok_null
simple_test

setup_date_one_hour_from_now

ok <<EOF
WARNING: wbinfo --ping: fail count 3 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test

wbinfo_up

ok "NOTICE: wbinfo --ping: no longer failing"
simple_test

ok_null
simple_test
