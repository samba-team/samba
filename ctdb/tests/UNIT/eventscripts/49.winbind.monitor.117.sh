#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "ping-dc times out"

setup

setup_script_options <<EOT
CTDB_MONITOR_WINBIND="ping ping-dc:0:1:2"
EOT

timeout_trigger "wbinfo --ping-dc"

ok <<EOT
WARNING: wbinfo --ping-dc: fail count 1 >= threshold 1
wbinfo --ping-dc timed out after 5s
EOT
simple_test

required_result 1 <<EOT
ERROR: wbinfo --ping-dc: fail count 2 >= threshold 2
wbinfo --ping-dc timed out after 5s
EOT
simple_test
