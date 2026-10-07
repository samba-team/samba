#!/usr/bin/env bash

# Ensure a deleted record is not resurrected from a revoked read-only copy
#
# Revoking read-only delegations leaves the former read-only copies on
# the other nodes as normal copies with the record's data.  If the
# lmaster is also the dmaster and the record is then deleted, vacuuming
# must delete those copies before the lmaster's own copy.  Otherwise a
# recovery resurrects the deleted data from them.
#
# 1. Store value1 on the lmaster
# 2. Fetch a read-only copy to another node
# 3. Delete the record on the lmaster, this revokes the delegation
# 4. Run a vacuuming run on the lmaster
# 5. Confirm that vacuuming deleted the record on the lmaster
# 6. Trigger a recovery
# 7. Confirm that the record is still deleted

. "${TEST_SCRIPTS_DIR}/integration.bash"

set -e

ctdb_test_init

echo "Stall vacuuming on all nodes"
ctdb_onnode -p all "setvar VacuumInterval 99999"

db="ro_revoke_test.tdb"
key="test1"

echo "Getting list of nodes..."
ctdb_get_all_pnns

echo "Create/wipe test database ${db}, enable read-only delegations"
ctdb_onnode 0 "attach ${db}"
ctdb_onnode 0 "wipedb ${db}"
ctdb_onnode all "setdbreadonly ${db}"

echo "Determine lmaster node for key"
testprog_onnode 0 "ctdb-db-test get-lmaster ${key}"
# $out is set above by testprog_onnode()
# shellcheck disable=SC2154
lmaster="$out"
echo "lmaster=${lmaster}"

other=""
# all_pnns is set above by ctdb_get_all_pnns()
# shellcheck disable=SC2154
for n in $all_pnns; do
	if [ "$n" != "$lmaster" ]; then
		other="$n"
		break
	fi
done

echo
echo "Store key(${key}) data(value1) on lmaster ${lmaster}"
ctdb_onnode "$lmaster" "writekey ${db} ${key} value1"
db_test_key_dmaster "$lmaster" "$db" "$key"

echo "Fetch a read-only copy to node ${other}"
ctdb_onnode "$other" "readkey ${db} ${key} readonly"
db_test_key_has_flag "$other" "$db" "$key" RO_HAVE_READONLY

echo
echo "Delete key(${key}) on lmaster ${lmaster}"
ctdb_onnode "$lmaster" "deletekey ${db} ${key}"
db_test_key_dmaster "$lmaster" "$db" "$key"

echo "Vacuuming run on lmaster ${lmaster}"
testprog_onnode "$lmaster" "ctdb-db-test vacuum ${db}"
check_cattdb_num_records "$db" 0 "$lmaster"

echo
echo "Trigger a recovery"
ctdb_onnode "$lmaster" recover

echo "Confirm that the record is still deleted"
ctdb_onnode -v "$lmaster" "catdb ${db}"
# $outfile is set above by ctdb_onnode()
# shellcheck disable=SC2154
if grep -q '^key(' "$outfile"; then
	ctdb_test_fail "BAD: deleted record has been resurrected"
fi

echo "GOOD: deleted record is still gone"
