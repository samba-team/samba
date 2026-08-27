#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "defaults, winbind down"

setup

wbinfo_down

required_result 1 <<EOF
ERROR: wbinfo --ping: fail count 1 >= threshold 1
Ping to winbindd failed
could not ping winbindd!
EOF
simple_test
