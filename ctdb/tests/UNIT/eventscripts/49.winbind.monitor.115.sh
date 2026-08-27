#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "check-secret failure, leader change before interval expires"

setup

setup_script_options <<EOT
CTDB_MONITOR_WINBIND="ping check-secret:900:1:2"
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

setup_date_offset 1000

required_result 1 <<EOT
ERROR: wbinfo --check-secret: fail count 2 >= threshold 2
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOT
simple_test

# The interval has not expired since the last check
setup_date

ctdb_set_leader 1

# No longer leader, so the failure is forgotten
ok_null
simple_test

ctdb_set_leader 0

# Leader again, so the check is run immediately
ok <<EOT
WARNING: wbinfo --check-secret: fail count 1 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOT
simple_test
