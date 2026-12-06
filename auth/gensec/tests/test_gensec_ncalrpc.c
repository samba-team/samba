/*
 * Unix SMB/CIFS implementation.
 *
 * Unit tests for gensec_ncalrpc_peer_address()
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "lib/util/cmocka_samba.h"
#include "auth/gensec/gensec.h"
#include "lib/tsocket/tsocket.h"
#include "librpc/gen_ndr/dcerpc.h"

#define SERVER_UID ((uid_t)1234)
#define OTHER_UID ((uid_t)1000)

static struct tsocket_address *unix_addr(TALLOC_CTX *mem_ctx, const char *path)
{
	struct tsocket_address *addr = NULL;
	int ret;

	ret = tsocket_address_unix_from_path(mem_ctx, path, &addr);
	assert_int_equal(ret, 0);
	return addr;
}

static void assert_unix_path(const struct tsocket_address *addr,
			     const char *expected)
{
	char *path = NULL;

	assert_non_null(addr);
	path = tsocket_address_unix_path(addr, NULL);
	assert_non_null(path);
	assert_string_equal(path, expected);
	TALLOC_FREE(path);
}

static void check_peer(TALLOC_CTX *mem_ctx,
		       const char *peer_path,
		       uid_t peer_uid,
		       NTSTATUS expected_status,
		       const char *expected_path)
{
	struct tsocket_address *peer = NULL;
	struct tsocket_address *remote = NULL;
	NTSTATUS status;

	peer = unix_addr(mem_ctx, peer_path);

	status = gensec_ncalrpc_peer_address(
		mem_ctx, peer, peer_uid, SERVER_UID, &remote);
	assert_ntstatus_equal(status, expected_status);

	if (expected_path == NULL) {
		assert_null(remote);
	} else {
		assert_unix_path(remote, expected_path);
	}

	TALLOC_FREE(remote);
	TALLOC_FREE(peer);
}

/* The server's own uid gets the token, whatever it is bound to */
static void test_server_uid_unbound(void **state)
{
	check_peer(*state,
		   "",
		   SERVER_UID,
		   NT_STATUS_OK,
		   AS_SYSTEM_MAGIC_PATH_TOKEN);
}

static void test_server_uid_bound(void **state)
{
	check_peer(*state,
		   "/tmp/x",
		   SERVER_UID,
		   NT_STATUS_OK,
		   AS_SYSTEM_MAGIC_PATH_TOKEN);
}

static void test_server_uid_token(void **state)
{
	check_peer(*state,
		   AS_SYSTEM_MAGIC_PATH_TOKEN,
		   SERVER_UID,
		   NT_STATUS_OK,
		   AS_SYSTEM_MAGIC_PATH_TOKEN);
}

/* Other uids keep their own address */
static void test_other_uid_unbound(void **state)
{
	check_peer(*state, "", OTHER_UID, NT_STATUS_OK, "");
}

static void test_other_uid_bound(void **state)
{
	check_peer(*state, "/tmp/x", OTHER_UID, NT_STATUS_OK, "/tmp/x");
}

/*
 * BUG 16505: a non-root peer bound to the token path, for example in
 * a private mount namespace, must not reach ncalrpc_as_system
 */
static void test_other_uid_token(void **state)
{
	check_peer(*state,
		   AS_SYSTEM_MAGIC_PATH_TOKEN,
		   OTHER_UID,
		   NT_STATUS_ACCESS_DENIED,
		   NULL);
}

static void test_other_uid_inet(void **state)
{
	TALLOC_CTX *mem_ctx = *state;
	struct tsocket_address *peer = NULL;
	struct tsocket_address *remote = NULL;
	NTSTATUS status;
	int ret;

	ret = tsocket_address_inet_from_strings(
		mem_ctx, "ip", "127.0.0.1", 1024, &peer);
	assert_int_equal(ret, 0);

	status = gensec_ncalrpc_peer_address(
		mem_ctx, peer, OTHER_UID, SERVER_UID, &remote);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);
	assert_null(remote);

	TALLOC_FREE(peer);
}

int main(int argc, char *argv[])
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_server_uid_unbound),
		cmocka_unit_test(test_server_uid_bound),
		cmocka_unit_test(test_server_uid_token),
		cmocka_unit_test(test_other_uid_unbound),
		cmocka_unit_test(test_other_uid_bound),
		cmocka_unit_test(test_other_uid_token),
		cmocka_unit_test(test_other_uid_inet),
	};

	if (argc == 2) {
		cmocka_set_test_filter(argv[1]);
	}
	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);

	return cmocka_run_group_tests(tests,
				      setup_talloc_context,
				      teardown_talloc_context);
}
