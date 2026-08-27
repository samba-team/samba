#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "only check-secret; ping and ping-dc failures"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="check-secret:0:1:1"
EOF

ok_null
simple_test

wbinfo_down ping

required_result 1 <<EOF
ERROR: wbinfo --check-secret: fail count 1 >= threshold 1
could not obtain winbind interface_details: WBC_ERR_WINBIND_NOT_AVAILABLE
could not obtain winbind domain name!
checking the trust secret for domain (null) via RPC calls failed
failed to call wbcCheckTrustCredentials: WBC_ERR_WINBIND_NOT_AVAILABLE
Could not check secret
EOF
simple_test

wbinfo_up

ok "NOTICE: wbinfo --check-secret: no longer failing"
simple_test

wbinfo_down ping-dc

required_result 1 <<EOF
ERROR: wbinfo --check-secret: fail count 1 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
EOF
simple_test

wbinfo_up

ok "NOTICE: wbinfo --check-secret: no longer failing"
simple_test
