#!/bin/sh

. "${TEST_SCRIPTS_DIR}/unit.sh"

define_test "logging check"

setup_eventd

ok_null
simple_test run 10 random verbose

ok <<EOF
random/02.enabled: Running event verbose
EOF
# eventd_logfile is set in scripts/local.sh
# shellcheck disable=SC2154
unit_test grep "02.enabled:" "$eventd_logfile"

# Output from legacy scripts is not prefixed with the component
ok_null
simple_test run 10 legacy verbose

ok <<EOF
01.test: Running event verbose
EOF
# shellcheck disable=SC2154
unit_test grep "^01.test:" "$eventd_logfile"
