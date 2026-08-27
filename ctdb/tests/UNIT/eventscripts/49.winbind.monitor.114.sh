#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "ping-dc failure, forgotten at startup"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping ping-dc:60:1:3"
EOF

wbinfo_down ping-dc

ok <<EOF
WARNING: wbinfo --ping-dc: fail count 1 >= threshold 1
checking the NETLOGON for domain[EXAMPLE] dc connection to "dc.example.com" failed
EOF
simple_test

ok <<EOF
Starting winbind: OK
EOF
simple_test_event "startup"

# Interval and fail count start again
ok <<EOF
WARNING: wbinfo --ping-dc: fail count 1 >= threshold 1
checking the NETLOGON for domain[EXAMPLE] dc connection to "dc.example.com" failed
EOF
simple_test_event "monitor"
