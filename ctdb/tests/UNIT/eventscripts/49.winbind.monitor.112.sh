#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "check-secret failure, only checked on leader"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping check-secret:0:1:2"
EOF

wbinfo_down check-secret

ctdb_set_leader 1

# Not leader, check not run
ok_null
simple_test

ctdb_set_leader 0

ok <<EOF
WARNING: wbinfo --check-secret: fail count 1 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOF
simple_test

ctdb_set_leader 1

# No longer leader, check not run, failure forgotten
ok_null
simple_test

ctdb_set_leader 0

# Fail count starts again
ok <<EOF
WARNING: wbinfo --check-secret: fail count 1 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOF
simple_test

required_result 1 <<EOF
ERROR: wbinfo --check-secret: fail count 2 >= threshold 2
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOF
simple_test
