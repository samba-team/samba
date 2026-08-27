#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "ping-dc failure, check-secret not run"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping ping-dc:0:1 check-secret:0:1"
EOF

ok_null
simple_test

wbinfo_down ping-dc

ok <<EOF
WARNING: wbinfo --ping-dc: fail count 1 >= threshold 1
checking the NETLOGON for domain[EXAMPLE] dc connection to "dc.example.com" failed
EOF
simple_test

# ping-dc warning is not repeated but check-secret is still not run
ok_null
simple_test

ok_null
simple_test

wbinfo_up

ok "NOTICE: wbinfo --ping-dc: no longer failing"
simple_test
