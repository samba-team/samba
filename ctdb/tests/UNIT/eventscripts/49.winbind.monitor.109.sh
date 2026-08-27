#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "ping-dc test only, ping failure"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping-dc:0:1:1"
EOF

ok_null
simple_test

wbinfo_down ping

required_result 1 <<EOF
ERROR: wbinfo --ping-dc: fail count 1 >= threshold 1
could not obtain winbind interface_details: WBC_ERR_WINBIND_NOT_AVAILABLE
could not obtain winbind domain name!
checking the NETLOGON for domain[] dc connection to "" failed
failed to call wbcPingDc: WBC_ERR_WINBIND_NOT_AVAILABLE
EOF
simple_test

wbinfo_up

ok "NOTICE: wbinfo --ping-dc: no longer failing"
simple_test
