#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "defaults, ping times out"

setup

timeout_trigger "wbinfo --ping"

required_result 1 <<EOT
ERROR: wbinfo --ping: fail count 1 >= threshold 1
wbinfo --ping timed out after 10s
EOT
simple_test
