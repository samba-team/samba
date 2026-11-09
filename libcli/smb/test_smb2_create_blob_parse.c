/*
 * Unit tests for smb2_create_blob_parse()
 *
 * Copyright (C) Volker Lendecke 2026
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
#include <string.h>
#include <cmocka.h>

#include "replace.h"
#include <talloc.h>
#include "libcli/util/ntstatus.h"
#include "lib/util/cmocka_samba.h"
#include "lib/util/bytearray.h"
#include "libcli/smb/smb2_create_blob.h"

static DATA_BLOB alloc_blob(TALLOC_CTX *mem_ctx, size_t len)
{
	DATA_BLOB blob = data_blob_talloc_zero(mem_ctx, len);

	assert_non_null(blob.data);

	return blob;
}

static void test_empty_buffer(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = {.data = NULL, .length = 0};
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 0);

	TALLOC_FREE(mem_ctx);
}

static void test_too_short_buffer(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	static const size_t lens[] = {1, 8, 15};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(lens); i++) {
		struct smb2_create_blobs blobs = {};
		DATA_BLOB buffer = alloc_blob(mem_ctx, lens[i]);
		NTSTATUS status;

		status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
		assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);
		TALLOC_FREE(buffer.data);
	}

	TALLOC_FREE(mem_ctx);
}

static void test_single_blob_roundtrip(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs out = {};
	struct smb2_create_blobs in = {};
	DATA_BLOB tag_data = data_blob_string_const("hello");
	DATA_BLOB wire = {};
	NTSTATUS status;

	status = smb2_create_blob_add(mem_ctx, &out, "TAG1", tag_data);
	assert_ntstatus_ok(status);

	status = smb2_create_blob_push(mem_ctx, &wire, out);
	assert_ntstatus_ok(status);

	status = smb2_create_blob_parse(mem_ctx, wire, &in);
	assert_ntstatus_ok(status);

	assert_int_equal(in.num_blobs, 1);
	assert_string_equal(in.blobs[0].tag, "TAG1");
	assert_int_equal(in.blobs[0].data.length, tag_data.length);
	assert_memory_equal(in.blobs[0].data.data,
			    tag_data.data,
			    tag_data.length);

	TALLOC_FREE(mem_ctx);
}

static void test_multiple_blobs_roundtrip(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs out = {};
	struct smb2_create_blobs in = {};
	DATA_BLOB one = data_blob_string_const("one");
	DATA_BLOB three = data_blob_string_const("three!!");
	DATA_BLOB wire = {};
	NTSTATUS status;

	status = smb2_create_blob_add(mem_ctx, &out, "AAAA", one);
	assert_ntstatus_ok(status);

	/* A blob with no data at all. */
	status = smb2_create_blob_add(mem_ctx, &out, "BBBB", data_blob_null);
	assert_ntstatus_ok(status);

	status = smb2_create_blob_add(mem_ctx, &out, "CCCCCCC", three);
	assert_ntstatus_ok(status);

	status = smb2_create_blob_push(mem_ctx, &wire, out);
	assert_ntstatus_ok(status);

	status = smb2_create_blob_parse(mem_ctx, wire, &in);
	assert_ntstatus_ok(status);

	assert_int_equal(in.num_blobs, 3);

	assert_string_equal(in.blobs[0].tag, "AAAA");
	assert_int_equal(in.blobs[0].data.length, one.length);
	assert_memory_equal(in.blobs[0].data.data, one.data, one.length);

	assert_string_equal(in.blobs[1].tag, "BBBB");
	assert_int_equal(in.blobs[1].data.length, 0);

	assert_string_equal(in.blobs[2].tag, "CCCCCCC");
	assert_int_equal(in.blobs[2].data.length, three.length);
	assert_memory_equal(in.blobs[2].data.data, three.data, three.length);

	TALLOC_FREE(mem_ctx);
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_empty_buffer),
		cmocka_unit_test(test_too_short_buffer),
		cmocka_unit_test(test_single_blob_roundtrip),
		cmocka_unit_test(test_multiple_blobs_roundtrip),
	};

	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);
	return cmocka_run_group_tests(tests, NULL, NULL);
}
