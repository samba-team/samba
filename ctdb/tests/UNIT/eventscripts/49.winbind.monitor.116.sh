#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "check-secret failure, leader unknown"

setup

setup_script_options <<EOT
CTDB_MONITOR_WINBIND="ping check-secret:0:1:3"
EOT

wbinfo_down check-secret

ctdb_set_leader 0

ok <<EOT
WARNING: wbinfo --check-secret: fail count 1 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOT
simple_test

ok <<EOT
WARNING: wbinfo --check-secret: fail count 2 >= threshold 1
EOT
simple_test

# Leader can't be determined, so the failure count is kept
ctdb_set_leader FAIL

ok <<EOT
Failed to get leader
EOT
simple_test

ctdb_set_leader UNKNOWN

ok_null
simple_test

ctdb_set_leader 0

required_result 1 <<EOT
ERROR: wbinfo --check-secret: fail count 3 >= threshold 3
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOT
simple_test
