#!/bin/sh

if [ $# -lt 2 ]; then
	cat <<EOF
Usage: $0 VFSTEST PREFIX [OPTIONS]
EOF
	exit 1
fi

TESTBASE=$(cd "$(dirname "$0")" && pwd) || exit 1
VFSTEST=$1
PREFIX=$2
shift 2

incdir="$TESTBASE/../../../../testprogs/blackbox"
. "$incdir/subunit.sh"

VFSTEST_TMPDIR=$(mktemp -d "$PREFIX/vfstest-xattr-tdb-ignore-user.XXXXXX") ||
	exit 1
trap 'rm -rf "$VFSTEST_TMPDIR"' 0
cd "$VFSTEST_TMPDIR" || exit 1

#
# Run the vfstest commands given on stdin and check that the user.native
# and security.tdb names match $1 and any command failure matches $2.
#
run_vfstest()
{
	expected_names=$1
	expected_error=$2
	shift 2

	output=$($VALGRIND "$VFSTEST" -f - "$@" \
		--option="vfs objects=xattr_tdb" \
		--option="xattr_tdb:file=$VFSTEST_TMPDIR/xattr.tdb" \
		--option="xattr_tdb:ignore_user_xattr=yes" 2>&1)
	status=$?
	if [ "$status" -ne 0 ]; then
		printf '%s\n' "$output"
		return 1
	fi

	# vfstest -f reports command failures without failing the process.
	errors=$(printf '%s\n' "$output" |
		grep -E '^result was |^command not found:|^Usage:')
	if [ "$errors" != "$expected_error" ]; then
		printf '%s\n' "$output"
		echo "Expected error: ${expected_error:-none}"
		return 1
	fi

	# The native list may contain other names, such as security.selinux.
	names=$(printf '%s\n' "$output" | grep -Ex 'user\.native|security\.tdb')
	if [ "$names" != "$expected_names" ]; then
		printf '%s\n' "$output"
		echo "Expected names:"
		printf '%s\n' "$expected_names"
		return 1
	fi
	return 0
}

test_native_only()
{
	run_vfstest "user.native" "" "$@" <<'EOF'
connect
open native RC 0600
fsetxattr native user.native native
listxattr native
EOF
}

test_tdb_and_native()
{
	expected=$(printf 'security.tdb\nuser.native')
	run_vfstest "$expected" "" "$@" <<'EOF'
connect
open both RC 0600
fsetxattr both security.tdb tdb
fsetxattr both user.native native
listxattr both
EOF
}

test_exact_fit()
{
	# security.tdb fills 13 bytes including its terminating NUL.
	# vfstest maps ERANGE to NT_STATUS_INTEGER_OVERFLOW.
	run_vfstest "" "result was NT_STATUS_INTEGER_OVERFLOW" "$@" <<'EOF'
connect
open exact-fit RC 0600
fsetxattr exact-fit security.tdb tdb
fsetxattr exact-fit user.native native
listxattr exact-fit 13
EOF
}

failed=0
testit "native_only" test_native_only "$@" ||
	failed=$(expr "$failed" + 1)
testit "tdb_and_native" test_tdb_and_native "$@" ||
	failed=$(expr "$failed" + 1)
testit "exact_fit" test_exact_fit "$@" ||
	failed=$(expr "$failed" + 1)

exit "$failed"
