# Hey Emacs, this is a -*- shell-script -*- !!!  :-)

check_cattdb_num_records()
{
	local db="$1"
	local num="$2"
	local nodes="$3"

	# $nodes has embedded newlines - put list on 1 line for printing
	local t
	t=$(echo "$nodes" | xargs)
	echo "Confirm that ${db} has ${num} record(s) on node(s): ${t}"

	local ret=0
	local node
	for node in $nodes; do
		local num_found

		num_found=$(db_ctdb_cattdb_count_records "$node" "$db")
		if [ "$num_found" = "$num" ]; then
			continue
		fi

		printf 'BAD: %s on node %d has %d record(s), expected %d\n' \
			"$db" "$node" "$num_found" "$num"
		ctdb_onnode -v "$node" "cattdb $db"
		ret=1
	done

	return $ret
}

_key_attr_check()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local attr="$4"
	local val="${5:-${node}}"

	testprog_onnode "$node" "ctdb-db-test local-read ${db} ${key}"

	# shellcheck disable=SC2154
	# $outfile is set above by try_command_on_node()
	grep -Fqx "${attr}: ${val}" "$outfile"
}

_key_attr_fail()
{
	local node="$1"
	local attr="$2"
	local val="$3"

	echo "BAD: node ${node} has ${attr} != ${val}"
	# shellcheck disable=SC2154
	# $outfile is set by the caller via _key_dmaster_check()
	cat "$outfile"
	ctdb_test_fail
}

db_test_key_attr()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local attr="$4"
	local val="${5:-${node}}"

	if ! _key_attr_check "$node" "$db" "$key" "$attr" "$val"; then
		_key_attr_fail "$node" "$attr" "$val"
	fi
}

db_test_key_dmaster()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local dmaster="${4:-${node}}"

	db_test_key_attr "$node" "$db" "$key" "dmaster" "$dmaster"
}

db_test_wait_key_dmaster()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local dmaster="${4:-${node}}"

	if ! wait_until 30 \
		_key_attr_check "$node" "$db" "$key" "dmaster" "$dmaster"; then
		_key_attr_fail "$node" "dmaster" "$dmaster"
	fi
}

# Sets $key_flags, which the caller should declare local. Not to be
# called in a command substitution, which would mask a failing read.
db_key_flags()
{
	local node="$1"
	local db="$2"
	local key="$3"

	if ! testprog_onnode "$node" \
		"ctdb-db-test local-read ${db} ${key}"; then
		ctdb_test_fail "BAD: node ${node} can not read key ${key}"
	fi
	# shellcheck disable=SC2154
	# $outfile is set above by testprog_onnode()
	key_flags=$(sed -n -e 's/^flags: //p' "$outfile")
	if [ -z "$key_flags" ]; then
		ctdb_test_fail "BAD: node ${node} printed no flags for key ${key}"
	fi
}

db_test_key_has_flag()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local flag="$4"
	local key_flags

	db_key_flags "$node" "$db" "$key"
	if ! echo "$key_flags" | grep -Eq " ${flag}( |$)"; then
		ctdb_test_fail "BAD: node ${node} has no ${flag} flag: ${key_flags}"
	fi
}

db_test_key_lacks_flag()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local flag="$4"
	local key_flags

	db_key_flags "$node" "$db" "$key"
	if echo "$key_flags" | grep -Eq " ${flag}( |$)"; then
		ctdb_test_fail "BAD: node ${node} has ${flag} flag: ${key_flags}"
	fi
}

db_confirm_key_empty_dmaster()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local dmaster="${4:-${node}}"

	echo "Confirm record key=\"${key}\" is empty and dmaster=${dmaster}"

	db_test_key_dmaster "$node" "$db" "$key" "$dmaster"

	if ! grep -Fqx 'data(0) = ""' "$outfile"; then
		echo "BAD: record not empty"
		cat "$outfile"
		ctdb_test_fail
	fi
}

db_confirm_key_has_value()
{
	local node="$1"
	local db="$2"
	local key="$3"
	local val="$4"

	local out

	ctdb_onnode "$node" "readkey ${db} ${key}"
	outv=$(echo "$out" | sed -n 's|^Data: size:.* ptr:\[\(.*\)\]$|\1|p')
	if [ "$val" != "$outv" ]; then
		ctdb_test_fail \
			"BAD: value for \"${key}\"=\"${outv}\" (not \"${val}\")"
	fi
}
