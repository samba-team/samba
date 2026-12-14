/*
 * Unix SMB/CIFS implementation.
 *
 * Test the PDU size checks in the tstream PDU readers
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

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include "includes.h"
#include "system/network.h"
#include "lib/tsocket/tsocket.h"
#include "libcli/util/tstream.h"
#include "source3/lib/util_tsock.h"

#define HEADER_SIZE 7

struct test_ctx {
	struct tevent_context *ev;
	struct tstream_context *stream;
};

/*
 * Connect a tstream to a peer that sends a HEADER_SIZE bytes header
 * and then closes the connection
 */
static int setup_stream(void **state)
{
	struct test_ctx *ctx = NULL;
	uint8_t header[HEADER_SIZE] = {};
	int fds[2] = {-1, -1};
	ssize_t written;
	int ret;

	ctx = talloc_zero(NULL, struct test_ctx);
	assert_non_null(ctx);

	ctx->ev = tevent_context_init(ctx);
	assert_non_null(ctx->ev);

	ret = socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
	assert_return_code(ret, errno);

	ret = tstream_bsd_existing_socket(ctx, fds[0], &ctx->stream);
	assert_return_code(ret, errno);

	written = write(fds[1], header, sizeof(header));
	assert_int_equal(written, sizeof(header));
	close(fds[1]);

	*state = ctx;
	return 0;
}

static int teardown_stream(void **state)
{
	struct test_ctx *ctx = *state;

	TALLOC_FREE(ctx);
	return 0;
}

static NTSTATUS huge_full_fn(struct tstream_context *stream,
			     void *private_data,
			     DATA_BLOB blob,
			     size_t *packet_size)
{
	/*
	 * Like a BER header 30 84 ff ff ff ff: this does not fit the
	 * "unsigned" count talloc_realloc() took before talloc 2.6.0
	 * and was truncated to 5. Can't overflow, the test is skipped
	 * on 32-bit.
	 */
	*packet_size = (size_t)UINT_MAX + 6;
	return STATUS_MORE_ENTRIES;
}

static void test_read_pdu_blob_huge(void **state)
{
	struct test_ctx *ctx = *state;
	struct tevent_req *req = NULL;
	DATA_BLOB blob = {};
	NTSTATUS status;
	bool ok;

	if (sizeof(size_t) <= sizeof(unsigned int)) {
		skip();
	}

	req = tstream_read_pdu_blob_send(
		ctx, ctx->ev, ctx->stream, HEADER_SIZE,
		TSTREAM_HARD_MAX_PDU_SIZE, huge_full_fn, NULL);
	assert_non_null(req);

	ok = tevent_req_poll(req, ctx->ev);
	assert_true(ok);

	status = tstream_read_pdu_blob_recv(req, ctx, &blob);
	assert_int_equal(NT_STATUS_V(status),
			 NT_STATUS_V(NT_STATUS_INVALID_BUFFER_SIZE));
	TALLOC_FREE(req);
}

static ssize_t huge_more(uint8_t *buf, size_t buflen, void *private_data)
{
	/*
	 * buflen + UINT_MAX does not fit the "unsigned" count
	 * talloc_realloc() took before talloc 2.6.0. Fits into ssize_t,
	 * the test is skipped on 32-bit.
	 */
	return (ssize_t)UINT_MAX;
}

static void test_read_packet_huge(void **state)
{
	struct test_ctx *ctx = *state;
	struct tevent_req *req = NULL;
	uint8_t *buf = NULL;
	ssize_t nread;
	int err = 0;
	bool ok;

	if (sizeof(size_t) <= sizeof(unsigned int)) {
		skip();
	}

	req = tstream_read_packet_send(
		ctx, ctx->ev, ctx->stream, HEADER_SIZE, huge_more, NULL);
	assert_non_null(req);

	ok = tevent_req_poll(req, ctx->ev);
	assert_true(ok);

	nread = tstream_read_packet_recv(req, ctx, &buf, &err);
	assert_int_equal(nread, -1);
	assert_int_equal(err, EMSGSIZE);
	TALLOC_FREE(req);
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_read_pdu_blob_huge,
						setup_stream,
						teardown_stream),
		cmocka_unit_test_setup_teardown(test_read_packet_huge,
						setup_stream,
						teardown_stream),
	};

	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);
	return cmocka_run_group_tests(tests, NULL, NULL);
}
