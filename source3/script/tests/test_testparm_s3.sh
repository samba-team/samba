#!/bin/sh

# Tests for lp_load() via testparm.
#
# The main purpose (for now) is to test all the special handlers
# and the macro expansions.

if [ $# -lt 1 ]; then
	cat <<EOF
Usage: test_testparm_s3.sh LOCAL_PATH
EOF
	exit 1
fi

LOCAL_PATH="$1"

TEMP_CONFFILE=${LOCAL_PATH}/smb.conf.tmp
TESTPARM="$VALGRIND ${TESTPARM:-$BINDIR/testparm} --suppress-prompt --skip-logic-checks"
TESTPARM_LOGIC="${BINDIR}/testparm --suppress-prompt"
# samba-tool is not available in all build configurations
SAMBA_TOOL_TESTPARM=""
if [ -x "${BINDIR}/samba-tool" ]; then
	SAMBA_TOOL_TESTPARM="${BINDIR}/samba-tool testparm --suppress-prompt"
fi

incdir=$(dirname $0)/../../../testprogs/blackbox
. $incdir/subunit.sh

failed=0

test_include_expand_macro()
{
	MACRO=$1
	rm -f ${TEMP_CONFFILE}
	cat >${TEMP_CONFFILE} <<EOF
[global]
	include = ${TEMP_CONFFILE}.%${MACRO}
EOF
	${TESTPARM} ${TEMP_CONFFILE}
}

test_one_global_option()
{
	OPTION="$@"
	rm -f ${TEMP_CONFFILE}
	cat >${TEMP_CONFFILE} <<EOF
[global]
	${OPTION}
EOF
	${TESTPARM} ${TEMP_CONFFILE}
}

test_smb3_algorithms_warning()
{
	case "$1" in
	server_signing_gmac)
		OPTION="server smb3 signing algorithms = AES-128-GMAC AES-128-CMAC"
		EXPECTED="see CVE-2026-126983"
		;;
	client_signing_gmac)
		OPTION="client smb3 signing algorithms = aes-128-gmac"
		EXPECTED="see CVE-2026-126983"
		;;
	server_encryption_unknown)
		OPTION="server smb3 encryption algorithms = AES-128-GCM wurst"
		EXPECTED="The value 'wurst' for 'server smb3 encryption algorithms' is unknown"
		;;
	server_signing_valid)
		OPTION="server smb3 signing algorithms = AES-128-CMAC HMAC-SHA256"
		EXPECTED="WARNING: The value"
		;;
	*)
		return 1
		;;
	esac

	rm -f ${TEMP_CONFFILE}
	cat >${TEMP_CONFFILE} <<EOF
[global]
	state directory = /tmp
	cache directory = /tmp
	${OPTION}
EOF
	out=$(${TESTPARM_LOGIC} ${TEMP_CONFFILE} 2>&1)
	if ! echo "${out}" | grep -F "${EXPECTED}"; then
		echo "testparm output:"
		echo "${out}"
		return 1
	fi
	if [ -z "${SAMBA_TOOL_TESTPARM}" ]; then
		return 0
	fi
	out=$(${SAMBA_TOOL_TESTPARM} -s ${TEMP_CONFFILE} 2>&1)
	if ! echo "${out}" | grep -F "${EXPECTED}"; then
		echo "samba-tool testparm output:"
		echo "${out}"
		return 1
	fi
	return 0
}

test_copy()
{
	rm -f ${TEMP_CONFFILE}
	cat >${TEMP_CONFFILE} <<EOF
[share1]
	path = /tmp
	read only = no

[share2]
	copy = share1
EOF
	${TESTPARM} ${TEMP_CONFFILE}
}

test_testparm_deprecated()
{
	name=$1
	old_SAMBA_DEPRECATED_SUPPRESS=$SAMBA_DEPRECATED_SUPPRESS
	SAMBA_DEPRECATED_SUPPRESS=
	export SAMBA_DEPRECATED_SUPPRESS
	testit_grep $name 'WARNING: The "lsaovernetlogon" option is deprecated' $VALGRIND ${TESTPARM} ${TEMP_CONFFILE} --option='lsaovernetlogon=true'
	SAMBA_DEPRECATED_SUPPRESS=$old_SAMBA_DEPRECATED_SUPPRESS
	export SAMBA_DEPRECATED_SUPPRESS
}

test_testparm_deprecated_suppress()
{
	name=$1
	subunit_start_test "$name"
	output=$(SAMBA_DEPRECATED_SUPPRESS=1 $VALGRIND ${TESTPARM} ${TEMP_CONFFILE} --option='lsa over netlogon = true' 2>&1)
	status=$?
	if [ "$status" = "0" ]; then
		echo "$output" | grep --quiet 'WARNING: The "lsa over netlogon " option is deprecated'
		status=$?
		if [ "$status" = "1" ]; then
			subunit_pass_test "$name"
		else
			echo $output | subunit_fail_test "$name"
		fi
	else
		echo $output | subunit_fail_test "$name"
	fi
}

testit "name resolve order = lmhosts wins host bcast" \
	test_one_global_option "name resolve order = lmhosts wins host bcast" ||
	failed=$(expr ${failed} + 1)

testit_expect_failure "name resolve order = bad wins host bcast" \
	test_one_global_option "name resolve order = bad wins host bcast" ||
	failed=$(expr ${failed} + 1)

testit_expect_failure "name resolve order = lmhosts bad host bcast" \
	test_one_global_option "name resolve order = lmhosts bad host bcast" ||
	failed=$(expr ${failed} + 1)

testit_expect_failure "name resolve order = lmhosts wins bad bcast" \
	test_one_global_option "name resolve order = lmhosts wins bad bcast" ||
	failed=$(expr ${failed} + 1)

testit_expect_failure "name resolve order = lmhosts wins host bad" \
	test_one_global_option "name resolve order = lmhosts wins host bad" ||
	failed=$(expr ${failed} + 1)

testit "netbios name" \
	test_one_global_option "netbios name = funky" ||
	failed=$(expr ${failed} + 1)

testit "netbios aliases" \
	test_one_global_option "netbios aliases = funky1 funky2 funky3" ||
	failed=$(expr ${failed} + 1)

testit "netbios scope" \
	test_one_global_option "netbios scope = abc" ||
	failed=$(expr ${failed} + 1)

testit "workgroup" \
	test_one_global_option "workgroup = samba" ||
	failed=$(expr ${failed} + 1)

testit "display charset" \
	test_one_global_option "display charset = UTF8" ||
	failed=$(expr ${failed} + 1)

testit "ldap debug level" \
	test_one_global_option "ldap debug level = 7" ||
	failed=$(expr ${failed} + 1)

for LETTER in U G D I i L N M R T a d h m v w V; do
	testit "include with %${LETTER} macro expansion" \
		test_include_expand_macro "${LETTER}" ||
		failed=$(expr ${failed} + 1)
done

testit "copy" \
	test_copy ||
	failed=$(expr ${failed} + 1)

test_testparm_deprecated "test_deprecated_warning_printed"
test_testparm_deprecated_suppress "test_deprecated_warning_suppressed"

testit "server smb3 signing algorithms with AES-128-GMAC" \
	test_smb3_algorithms_warning server_signing_gmac ||
	failed=$(expr ${failed} + 1)
testit "client smb3 signing algorithms with AES-128-GMAC" \
	test_smb3_algorithms_warning client_signing_gmac ||
	failed=$(expr ${failed} + 1)
testit "server smb3 encryption algorithms with an unknown value" \
	test_smb3_algorithms_warning server_encryption_unknown ||
	failed=$(expr ${failed} + 1)
testit_expect_failure "server smb3 signing algorithms without warning" \
	test_smb3_algorithms_warning server_signing_valid ||
	failed=$(expr ${failed} + 1)

rm -f ${TEMP_CONFFILE}

testok $0 ${failed}
