#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "only invalid items, falls back to ping"

setup

setup_script_options <<EOT
CTDB_MONITOR_WINBIND="bogus ping-dc:often"
EOT

ok <<EOT
WARNING: Invalid check "bogus" in CTDB_MONITOR_WINBIND
WARNING: Invalid interval "often" in "ping-dc" check
WARNING: No valid checks in CTDB_MONITOR_WINBIND, using "ping"
EOT
simple_test

wbinfo_down

required_result 1 <<EOT
WARNING: Invalid check "bogus" in CTDB_MONITOR_WINBIND
WARNING: Invalid interval "often" in "ping-dc" check
WARNING: No valid checks in CTDB_MONITOR_WINBIND, using "ping"
ERROR: wbinfo --ping: fail count 1 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOT
simple_test
