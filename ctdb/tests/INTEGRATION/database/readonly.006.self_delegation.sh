#!/usr/bin/env bash

# Verify that a node does not delegate a read-only copy to itself
#
# A read-only call can come back to its own node as dmaster: the
# node's write call migrates the record to it while the read-only
# call is redirected via the old dmaster and the lmaster.
#
# 1. Migrate the record from node A to node X to the lmaster, so that
#    node A's copy points to node X
# 2. Lock the record on node X
# 3. Fetch a read-only copy on node A in the background, the call
#    waits for the lock on node X
# 4. Point node A's copy to the lmaster
# 5. Write on node A, the lmaster migrates the record to node A
# 6. Unlock the record on node X, the read-only call goes to the
#    lmaster and back to node A
# 7. Confirm that node A has no delegations

. "${TEST_SCRIPTS_DIR}/integration.bash"

set -e

ctdb_test_init

db="ro_self_delegation_test.tdb"
key="test1"

echo "Getting list of nodes..."
ctdb_get_all_pnns

echo "Disable fetch collapsing, node A's write must not wait for its read"
ctdb_onnode all "setvar FetchCollapse 0"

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

node_a=""
node_x=""
# all_pnns is set above by ctdb_get_all_pnns()
# shellcheck disable=SC2154
for n in $all_pnns; do
	if [ "$n" = "$lmaster" ]; then
		continue
	fi
	if [ -z "$node_a" ]; then
		node_a="$n"
	elif [ -z "$node_x" ]; then
		node_x="$n"
	fi
done
if [ -z "$node_x" ]; then
	ctdb_test_skip "This test needs at least 3 nodes"
fi
echo "node A=${node_a}, node X=${node_x}"

echo
echo "Migrate the record from node ${node_a} to ${node_x} to ${lmaster}"
ctdb_onnode "$node_a" "writekey ${db} ${key} value1"
ctdb_onnode "$node_x" "writekey ${db} ${key} value2"
ctdb_onnode "$lmaster" "writekey ${db} ${key} value3"
db_test_key_dmaster "$lmaster" "$db" "$key"
db_test_key_dmaster "$node_a" "$db" "$key" "$node_x"

echo
echo "Lock record on node ${node_x}"
testprog_onnode "$node_x" "ctdb-db-test local-lock ${db} ${key}"
pid="${out#OK }"
ctdb_test_cleanup_pid_set "$node_x" "$pid"

echo "Fetch a read-only copy on node ${node_a} in background"
reader_out="${CTDB_TEST_TMP_DIR}/reader.out"
onnode -q "$node_a" "$CTDB readkey ${db} ${key} readonly" \
	>"$reader_out" 2>&1 &
reader_pid=$!
ctdb_test_exit_hook_add "kill ${reader_pid} >/dev/null 2>&1"

ro_call_waits()
{
	local n

	ctdb_onnode "$node_x" "dbstatistics ${db}"
	# $out is set above by ctdb_onnode()
	n=$(echo "$out" |
		awk '$1 == "num_current" || $1 == "num_pending" { s += $2 }
		     END { print s + 0 }')
	[ "$n" -gt 0 ]
}

echo "Wait until the read-only call waits for the lock on node ${node_x}"
if ! wait_until 30 ro_call_waits; then
	cat "$reader_out"
	ctdb_test_fail "BAD: read-only call does not wait on node ${node_x}"
fi

echo
echo "Point the record on node ${node_a} to lmaster ${lmaster}"
tdb=$(db_get_path "$node_a" "$db")
if [ -z "$tdb" ]; then
	ctdb_test_fail "BAD: no path for database ${db} on node ${node_a}"
fi
ctdb_onnode "$node_a" "tfetch ${tdb} ${key}"
rsn=$(echo "$out" | sed -n 's|^rsn: ||p')
flags=$(echo "$out" | sed -n 's|^flags: \(0x[0-9a-f]*\).*|\1|p')
data=$(echo "$out" | sed -n 's|^data([0-9]*) = "\(.*\)"$|\1|p')
if [ -z "$rsn" ] || [ -z "$flags" ] || [ -z "$data" ]; then
	echo "$out"
	ctdb_test_fail "BAD: can not parse key ${key} on node ${node_a}"
fi
ctdb_onnode "$node_a" \
	"tstore ${tdb} ${key} ${data} ${rsn} ${lmaster} $((flags))"
db_test_key_dmaster "$node_a" "$db" "$key" "$lmaster"

echo "Write key(${key}) data(value4) on node ${node_a}"
ctdb_onnode "$node_a" "writekey ${db} ${key} value4"
db_test_key_dmaster "$node_a" "$db" "$key"

echo
echo "Kill lock process ${pid} on node ${node_x}"
try_command_on_node "$node_x" "kill ${pid}"
ctdb_test_cleanup_pid_clear

echo "Wait for the read-only fetch to finish"
if ! wait "$reader_pid"; then
	cat "$reader_out"
	ctdb_test_fail "BAD: read-only fetch failed"
fi
cat "$reader_out"
val=$(sed -n 's|^Data: size:.* ptr:\[\(.*\)\]$|\1|p' "$reader_out")
if [ "$val" != "value4" ]; then
	ctdb_test_fail "BAD: node ${node_a} read \"${val}\" (not \"value4\")"
fi

echo "Confirm that node ${node_a} did not delegate to itself"
db_test_key_dmaster "$node_a" "$db" "$key"
db_test_key_lacks_flag "$node_a" "$db" "$key" RO_HAVE_DELEGATIONS

echo "GOOD: node ${node_a} did not delegate to itself"
