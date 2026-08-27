#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "defaults, all OK"

setup

ok_null

simple_test
