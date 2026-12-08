#!/bin/sh

if [ $# -lt 6 ]; then
	cat <<EOF
Usage: $0 SERVER SHARE USERNAME PASSWORD LOCAL_PATH SMBCLIENT
EOF
	exit 1
fi

SERVER="${1}"
SHARE="${2}"
USERNAME="${3}"
PASSWORD="${4}"
LOCAL_PATH="${5}"
SMBCLIENT="${6}"
SMBCLIENT="$VALGRIND ${SMBCLIENT}"

incdir=$(dirname "$0")/../../../testprogs/blackbox
. "$incdir/subunit.sh"

failed=0
NUM_STREAMS=40

stream_name()
{
	printf "stream-with-a-name-long-enough-to-matter-%02d" "$1"
}

put_streams()
{
	cmds="lcd $LOCAL_PATH; put src manynames"
	i=0
	while [ $i -lt $NUM_STREAMS ]; do
		cmds="$cmds; put src manynames:$(stream_name $i)"
		i=$((i + 1))
	done
	$SMBCLIENT //"$SERVER"/"$SHARE" -U"$USERNAME"%"$PASSWORD" -c "$cmds" >/dev/null 2>&1
}

list_all_streams()
{
	out=$($SMBCLIENT //"$SERVER"/"$SHARE" -U"$USERNAME"%"$PASSWORD" -c "allinfo manynames" 2>&1)
	ret=$?
	if [ $ret -ne 0 ]; then
		echo "$out"
		return 1
	fi
	i=0
	while [ $i -lt $NUM_STREAMS ]; do
		echo "$out" | grep -q "stream: \[:$(stream_name $i):\$DATA\]" || {
			echo "$out"
			echo "stream $(stream_name $i) not listed"
			return 1
		}
		i=$((i + 1))
	done
	return 0
}

cleanup()
{
	$SMBCLIENT //"$SERVER"/"$SHARE" -U"$USERNAME"%"$PASSWORD" -c "rm manynames" >/dev/null 2>&1
	rm -f "$LOCAL_PATH/src"
}

echo "x" >"$LOCAL_PATH/src"

testit "put_streams" put_streams || failed=$((failed + 1))
testit "list_all_streams" list_all_streams || failed=$((failed + 1))

cleanup

testok "$0" "$failed"
