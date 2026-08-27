#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "recommended, ping-dc failure"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping ping-dc:60:1:10 check-secret:900:1"
EOF

ok_null
simple_test

wbinfo_down ping-dc

setup_date_offset 100

ok <<EOF
WARNING: wbinfo --ping-dc: fail count 1 >= threshold 1
checking the NETLOGON for domain[EXAMPLE] dc connection to "dc.example.com" failed
EOF
simple_test

setup_date

# Check not run, interval not exceeded
ok_null
simple_test

setup_date_offset 100

ok "WARNING: wbinfo --ping-dc: fail count 2 >= threshold 1"
simple_test

setup_date_offset 1000

ok "WARNING: wbinfo --ping-dc: fail count 3 >= threshold 1"
simple_test

wbinfo_up

ok "NOTICE: wbinfo --ping-dc: no longer failing"
simple_test
