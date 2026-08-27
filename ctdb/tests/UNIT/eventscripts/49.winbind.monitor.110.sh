#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "ping-dc failure, error stands when check skipped"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping ping-dc:60:1:2"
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

setup_date_offset 200

required_result 1 <<EOF
ERROR: wbinfo --ping-dc: fail count 2 >= threshold 2
checking the NETLOGON for domain[EXAMPLE] dc connection to "dc.example.com" failed
EOF
simple_test

setup_date

# Check not run, interval not exceeded, still failing
required_result 1 <<EOF
ERROR: wbinfo --ping-dc: fail count 2 >= threshold 2
EOF
simple_test

wbinfo_up

# Check still not run, so still failing
simple_test

setup_date_offset 300

ok "NOTICE: wbinfo --ping-dc: no longer failing"
simple_test

setup_date

# Check not run, interval not exceeded, no longer failing
ok_null
simple_test
