setup()
{
	# shellcheck disable=SC2034
	# Used in expected output
	service_name="winbind"

	if [ "$1" != "down" ]; then

		debug "Marking Winbind service as up"

		service "winbind" force-started

		FAKE_WBINFO_FAIL=""

	else
		debug "Marking Winbind service as down"

		service "winbind" force-stopped

		wbinfo_down
	fi

	export FAKE_WBINFO_FAIL
}

wbinfo_down()
{
	# Default is all checks fail
	if [ $# -eq 0 ]; then
		set -- ping ping-dc check-secret
	fi

	debug "Making wbinfo commands fail: $*"

	FAKE_WBINFO_FAIL="$*"
}

wbinfo_up()
{
	debug "Making wbinfo commands succeed"

	FAKE_WBINFO_FAIL=""
}
