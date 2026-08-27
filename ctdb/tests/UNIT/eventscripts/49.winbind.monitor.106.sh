#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "recommended, invalid secret"

setup

setup_script_options <<EOF
CTDB_MONITOR_WINBIND="ping ping-dc:60:1:10 check-secret:900:1"
EOF

ok_null
simple_test

wbinfo_down check-secret

setup_date_offset 1000

ok <<EOF
WARNING: wbinfo --check-secret: fail count 1 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOF
simple_test

setup_date_offset 100

ok_null
simple_test

setup_date_offset 1000

ok_null
simple_test

setup_date_one_hour_from_now

ok <<EOF
WARNING: wbinfo --check-secret: fail count 4 >= threshold 1
checking the trust secret for domain EXAMPLE via RPC calls failed
wbcCheckTrustCredentials(EXAMPLE): error code was NT_STATUS_DOMAIN_CONTROLLER_NOT_FOUND (0xc0000233)
failed to call wbcCheckTrustCredentials: WBC_ERR_AUTH_ERROR
Could not check secret
EOF
simple_test

#
# all ok
#

wbinfo_up

ok "NOTICE: wbinfo --check-secret: no longer failing"
simple_test
