#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "winbind down"

setup

wbinfo_down

required_result 1 "ERROR: wbinfo --ping returned error"

simple_test
