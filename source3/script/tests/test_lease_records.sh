#!/bin/sh
#
# Check that lease records in leases.tdb do not leak.
#

if [ $# -lt 5 ]; then
	cat <<USAGE
Usage: test_lease_records.sh SERVER_IP SHARE USERNAME PASSWORD LOCK_DIR
USAGE
	exit 1
fi

SERVER_IP="$1"
SHARE="$2"
USERNAME="$3"
PASSWORD="$4"
LOCK_DIR="$5"
shift 5

incdir=$(dirname "$0")/../../../testprogs/blackbox
. "$incdir"/subunit.sh

failed=0

DB="$LOCK_DIR/leases.tdb"
TDBDUMP=tdbdump
if [ -x "$BINDIR/tdbdump" ]; then
	TDBDUMP="$BINDIR/tdbdump"
fi
BEFORE="$SELFTEST_TMPDIR/lease_keys_before"
AFTER="$SELFTEST_TMPDIR/lease_keys_after"

# tdbdump reads without locks and can fail while smbd writes, retry then.
list_lease_keys()
{
	_j=0
	while [ "$_j" -lt 10 ]; do
		if _dump=$("$TDBDUMP" "$DB"); then
			printf '%s\n' "$_dump" | grep '^key' | sort
			return
		fi
		sleep 0.5
		_j=$((_j + 1))
	done
	return 1
}

# Compare the set of keys rather than counting them, records of other tests'
# disconnected durable handles can disappear while we run and hide a leak.
run_and_check()
{
	_test="$1"

	list_lease_keys >"$BEFORE" || return 1

	$VALGRIND $BINDIR/smbtorture --basedir="$SELFTEST_TMPDIR" \
		"//$SERVER_IP/$SHARE" \
		-U"$USERNAME"%"$PASSWORD" "$_test" || return 1

	_i=0
	while [ "$_i" -lt 5 ]; do
		list_lease_keys >"$AFTER" || return 1
		_new=$(comm -13 "$BEFORE" "$AFTER")
		if [ -z "$_new" ]; then
			return 0
		fi
		sleep 1
		_i=$((_i + 1))
	done

	echo "leaked $(echo "$_new" | wc -l) lease records:"
	echo "$_new"
	return 1
}

testit "stale_prune" \
	run_and_check smb2.lease.stale-prune ||
	failed=$((failed + 1))

testok "$0" "$failed"
