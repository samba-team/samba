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

/*
 * Write a fixed 16-byte SMB2_CREATE_CONTEXT header at byte offset "at"
 * within "b". Any name/data payload bytes are left to the caller to
 * fill in separately (or not, if the test doesn't care about their
 * content).
 */
static void set_blob_hdr_at(DATA_BLOB *b,
			    size_t at,
			    uint32_t next,
			    uint16_t name_offset,
			    uint16_t name_length,
			    uint16_t data_offset,
			    uint32_t data_length)
{
	uint8_t *p = b->data + at;

	PUSH_LE_U32(p, 0, next);
	PUSH_LE_U16(p, 4, name_offset);
	PUSH_LE_U16(p, 6, name_length);
	PUSH_LE_U16(p, 8, 0); /* reserved */
	PUSH_LE_U16(p, 10, data_offset);
	PUSH_LE_U32(p, 12, data_length);
}

static void set_blob_hdr(DATA_BLOB *b,
			 uint32_t next,
			 uint16_t name_offset,
			 uint16_t name_length,
			 uint16_t data_offset,
			 uint32_t data_length)
{
	set_blob_hdr_at(b,
			0,
			next,
			name_offset,
			name_length,
			data_offset,
			data_length);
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

static void test_bad_next_alignment(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 40);
	NTSTATUS status;

	/*
	 * name_end is 20, so 21 would cover the content fine -- were
	 * it not for failing the "multiple of 8" check.
	 */
	set_blob_hdr(&buffer, 21, 16, 4, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_bad_name_offset(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 8, 4, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_name_length_too_small(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 16, 3, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_name_out_of_bounds(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 16, 100, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_bad_data_offset_alignment(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 40);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 16, 4, 21, 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_data_overlaps_name(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 40);
	NTSTATUS status;

	/* name_end is 24, data_offset 16 is aligned but inside the name. */
	set_blob_hdr(&buffer, 0, 16, 8, 16, 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_data_out_of_bounds(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 32);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 16, 4, 24, 100);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_data_end_wraps_uint32(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 48);
	NTSTATUS status;

	/*
	 * data_offset + data_length is 0x100000010 and wraps to 16 in
	 * uint32_t. A wrapped data_end is below name_end (20), so it
	 * must not be able to make the "next" check (next=24) pass
	 * and have the valid second blob at 24 accepted with a
	 * 4GB data_length.
	 */
	set_blob_hdr_at(&buffer, 0, 24, 16, 4, 24, 0xFFFFFFF8);
	memcpy(buffer.data + 16, "TAG1", 4);
	set_blob_hdr_at(&buffer, 24, 0, 16, 4, 0, 0);
	memcpy(buffer.data + 24 + 16, "TAG2", 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);
	assert_int_equal(blobs.num_blobs, 0);

	TALLOC_FREE(mem_ctx);
}

static void test_next_smaller_than_content(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 40);
	NTSTATUS status;

	/*
	 * Blob 1's name_end is 20, so next=16 is 8-aligned and within
	 * "remaining", but does not cover the name. It lands exactly
	 * on a second, otherwise perfectly well-formed, terminal blob
	 * squatting inside blob 1's own name. Without the "next covers
	 * name+data" check, this buffer would parse as two valid
	 * blobs instead of being rejected.
	 */
	set_blob_hdr_at(&buffer, 0, 16, 16, 4, 0, 0);
	set_blob_hdr_at(&buffer, 16, 0, 16, 4, 0, 0);
	memcpy(buffer.data + 16 + 16, "TAG2", 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_data_offset_zero_with_data(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 40);
	NTSTATUS status;

	/*
	 * data_offset 0 with data_length != 0 would hand out the
	 * context's own header and name as "data".
	 */
	set_blob_hdr(&buffer, 0, 16, 4, 0, 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_next_smaller_than_data(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 64);
	NTSTATUS status;

	/*
	 * Name ends at 20, data covers 24..32. next=24 is aligned and
	 * covers the name, but not the data: A second terminal blob
	 * would start inside the first one's data.
	 */
	set_blob_hdr_at(&buffer, 0, 24, 16, 4, 24, 8);
	set_blob_hdr_at(&buffer, 24, 0, 16, 4, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_empty_data_stale_offset_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 48);
	NTSTATUS status;

	/*
	 * Empty data does not occupy space, so a data_offset pointing
	 * beyond "next" must not make the chain invalid.
	 */
	set_blob_hdr_at(&buffer, 0, 24, 16, 4, 40, 0);
	memcpy(buffer.data + 16, "TAG1", 4);
	set_blob_hdr_at(&buffer, 24, 0, 16, 4, 0, 0);
	memcpy(buffer.data + 24 + 16, "TAG2", 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 2);
	assert_string_equal(blobs.blobs[0].tag, "TAG1");
	assert_int_equal(blobs.blobs[0].data.length, 0);
	assert_string_equal(blobs.blobs[1].tag, "TAG2");

	TALLOC_FREE(mem_ctx);
}

static void test_empty_data_offset_inside_name(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24);
	NTSTATUS status;

	/*
	 * name_end is 24. MS-SMB2 2.2.13.2: The server MUST ignore
	 * DataOffset if DataLength is 0, so a data_offset pointing
	 * into the header is fine.
	 */
	set_blob_hdr(&buffer, 0, 16, 8, 8, 0);
	memcpy(buffer.data + 16, "TAG1TAG2", 8);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 1);
	assert_string_equal(blobs.blobs[0].tag, "TAG1TAG2");
	assert_int_equal(blobs.blobs[0].data.length, 0);

	TALLOC_FREE(mem_ctx);
}

static void test_blobs_untouched_on_failure(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 48);
	NTSTATUS status;

	/*
	 * The first blob is valid, the second one has a bad
	 * name_offset. Nothing of the first one must show up in
	 * "blobs".
	 */
	set_blob_hdr_at(&buffer, 0, 24, 16, 4, 0, 0);
	memcpy(buffer.data + 16, "TAG1", 4);
	set_blob_hdr_at(&buffer, 24, 0, 8, 4, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);
	assert_int_equal(blobs.num_blobs, 0);
	assert_null(blobs.blobs);

	TALLOC_FREE(mem_ctx);
}

static void test_nonempty_blobs_rejected(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 16, 4, 0, 0);
	memcpy(buffer.data + 16, "TAG1", 4);

	/*
	 * Parsing into a "blobs" that already has entries is a caller
	 * bug, not bad wire data. "blobs" must stay as it was.
	 */
	status = smb2_create_blob_add(mem_ctx, &blobs, "AAAA", data_blob_null);
	assert_ntstatus_ok(status);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INTERNAL_ERROR);
	assert_int_equal(blobs.num_blobs, 1);
	assert_string_equal(blobs.blobs[0].tag, "AAAA");

	TALLOC_FREE(mem_ctx);
}

static void test_chain_runs_out_of_room(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	/*
	 * First blob: name_end=20, so next must be a multiple of 8
	 * that is >= 20, i.e. 24 at minimum. Only 10 bytes follow
	 * that, too little for a second header.
	 */
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24 + 10);
	NTSTATUS status;

	set_blob_hdr(&buffer, 24, 16, 4, 0, 0);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_trailing_garbage_after_last_blob_is_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	/*
	 * The single blob's content ends at 20, "next" is 0 (last
	 * blob), and there are 14 unclaimed trailing bytes. Nothing
	 * ever validates those, by design.
	 */
	DATA_BLOB buffer = alloc_blob(mem_ctx, 20 + 14);
	NTSTATUS status;

	set_blob_hdr(&buffer, 0, 16, 4, 0, 0);
	memcpy(buffer.data + 16, "TAG1", 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_ok(status);

	assert_int_equal(blobs.num_blobs, 1);
	assert_string_equal(blobs.blobs[0].tag, "TAG1");
	assert_int_equal(blobs.blobs[0].data.length, 0);

	TALLOC_FREE(mem_ctx);
}

/*
 * Build the wire form of "n" minimal (4-byte tag, no data) create
 * context blobs chained together.
 */
static DATA_BLOB build_n_minimal_blobs_wire(TALLOC_CTX *mem_ctx, uint32_t n)
{
	/*
	 * Each minimal (4-byte tag, no data) blob takes exactly 24
	 * bytes on the wire: a 16-byte header, a 4-byte tag, and 4
	 * bytes of padding to the next 8-byte boundary. Building the
	 * buffer directly, rather than looping over
	 * smb2_create_blob_add()/push(), avoids their O(n^2) behaviour
	 * (each call reallocs by one blob's worth) at the thousands of
	 * blobs used below.
	 */
	const size_t blob_size = 24;
	DATA_BLOB wire = alloc_blob(mem_ctx, (size_t)n * blob_size);
	uint32_t i;

	for (i = 0; i < n; i++) {
		bool last = (i == n - 1);
		size_t at = (size_t)i * blob_size;

		set_blob_hdr_at(&wire, at, last ? 0 : blob_size, 16, 4, 0, 0);
		memcpy(wire.data + at + 16, "AAAA", 4);
	}

	return wire;
}

static void test_max_blob_count_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	uint32_t n = SMB2_CREATE_BLOB_MAX_COUNT;
	DATA_BLOB wire = build_n_minimal_blobs_wire(mem_ctx, n);
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, wire, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, n);

	TALLOC_FREE(mem_ctx);
}

static void test_too_many_blobs_rejected(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	uint32_t n = SMB2_CREATE_BLOB_MAX_COUNT + 1;
	DATA_BLOB wire = build_n_minimal_blobs_wire(mem_ctx, n);
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, wire, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

/*
 * "num_blobs" blobs, each with a payload_size (name_length +
 * data_length + 1) of "payload_size". Used to land exactly on, or one
 * past, the total-bytes cap, either with one blob or summed up.
 */
static DATA_BLOB build_blobs_with_payload_size(TALLOC_CTX *mem_ctx,
					       size_t payload_size,
					       size_t num_blobs)
{
	struct smb2_create_blobs blobs = {};
	DATA_BLOB wire = {};
	DATA_BLOB data = {};
	NTSTATUS status;
	size_t i;

	/* payload_size == name_length(4) + data_length + 1 */
	data = data_blob_talloc_zero(mem_ctx, payload_size - 4 - 1);
	assert_non_null(data.data);

	for (i = 0; i < num_blobs; i++) {
		status = smb2_create_blob_add(mem_ctx, &blobs, "AAAA", data);
		assert_ntstatus_ok(status);
	}

	status = smb2_create_blob_push(mem_ctx, &wire, blobs);
	assert_ntstatus_ok(status);

	return wire;
}

static void test_max_payload_bytes_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	size_t payload_size = SMB2_CREATE_BLOB_MAX_TOTAL_BYTES;
	DATA_BLOB wire = build_blobs_with_payload_size(mem_ctx,
						       payload_size,
						       1);
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, wire, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 1);

	TALLOC_FREE(mem_ctx);
}

static void test_too_much_payload_bytes_rejected(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	size_t payload_size = SMB2_CREATE_BLOB_MAX_TOTAL_BYTES + 1;
	DATA_BLOB wire = build_blobs_with_payload_size(mem_ctx,
						       payload_size,
						       1);
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, wire, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_max_payload_bytes_summed_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	size_t payload_size = SMB2_CREATE_BLOB_MAX_TOTAL_BYTES / 2;
	DATA_BLOB wire = build_blobs_with_payload_size(mem_ctx,
						       payload_size,
						       2);
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, wire, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 2);

	TALLOC_FREE(mem_ctx);
}

static void test_too_much_payload_bytes_summed_rejected(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	size_t payload_size = SMB2_CREATE_BLOB_MAX_TOTAL_BYTES / 2 + 1;
	DATA_BLOB wire = build_blobs_with_payload_size(mem_ctx,
						       payload_size,
						       2);
	NTSTATUS status;

	status = smb2_create_blob_parse(mem_ctx, wire, &blobs);
	assert_ntstatus_equal(status, NT_STATUS_INVALID_PARAMETER);

	TALLOC_FREE(mem_ctx);
}

static void test_empty_data_unaligned_offset_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 24);
	NTSTATUS status;

	/*
	 * MS-SMB2 2.2.13.2: The server MUST ignore DataOffset if
	 * DataLength is 0, so an unaligned data_offset is fine.
	 */
	set_blob_hdr(&buffer, 0, 16, 4, 21, 0);
	memcpy(buffer.data + 16, "TAG1", 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 1);
	assert_string_equal(blobs.blobs[0].tag, "TAG1");
	assert_int_equal(blobs.blobs[0].data.length, 0);

	TALLOC_FREE(mem_ctx);
}

static void test_empty_data_offset_beyond_buffer_accepted(void **state)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct smb2_create_blobs blobs = {};
	DATA_BLOB buffer = alloc_blob(mem_ctx, 20);
	NTSTATUS status;

	/*
	 * The buffer ends right behind the tag. MS-SMB2 2.2.13.2:
	 * The server MUST ignore DataOffset if DataLength is 0, so a
	 * data_offset beyond the buffer is fine.
	 */
	set_blob_hdr(&buffer, 0, 16, 4, 24, 0);
	memcpy(buffer.data + 16, "TAG1", 4);

	status = smb2_create_blob_parse(mem_ctx, buffer, &blobs);
	assert_ntstatus_ok(status);
	assert_int_equal(blobs.num_blobs, 1);
	assert_string_equal(blobs.blobs[0].tag, "TAG1");
	assert_int_equal(blobs.blobs[0].data.length, 0);

	TALLOC_FREE(mem_ctx);
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_empty_buffer),
		cmocka_unit_test(test_too_short_buffer),
		cmocka_unit_test(test_single_blob_roundtrip),
		cmocka_unit_test(test_multiple_blobs_roundtrip),
		cmocka_unit_test(test_bad_next_alignment),
		cmocka_unit_test(test_bad_name_offset),
		cmocka_unit_test(test_name_length_too_small),
		cmocka_unit_test(test_name_out_of_bounds),
		cmocka_unit_test(test_bad_data_offset_alignment),
		cmocka_unit_test(test_data_overlaps_name),
		cmocka_unit_test(test_data_out_of_bounds),
		cmocka_unit_test(test_data_end_wraps_uint32),
		cmocka_unit_test(test_next_smaller_than_content),
		cmocka_unit_test(test_data_offset_zero_with_data),
		cmocka_unit_test(test_next_smaller_than_data),
		cmocka_unit_test(test_empty_data_stale_offset_accepted),
		cmocka_unit_test(test_empty_data_offset_inside_name),
		cmocka_unit_test(test_blobs_untouched_on_failure),
		cmocka_unit_test(test_nonempty_blobs_rejected),
		cmocka_unit_test(test_chain_runs_out_of_room),
		cmocka_unit_test(
			test_trailing_garbage_after_last_blob_is_accepted),
		cmocka_unit_test(test_max_blob_count_accepted),
		cmocka_unit_test(test_too_many_blobs_rejected),
		cmocka_unit_test(test_max_payload_bytes_accepted),
		cmocka_unit_test(test_too_much_payload_bytes_rejected),
		cmocka_unit_test(test_max_payload_bytes_summed_accepted),
		cmocka_unit_test(test_too_much_payload_bytes_summed_rejected),
		cmocka_unit_test(test_empty_data_unaligned_offset_accepted),
		cmocka_unit_test(
			test_empty_data_offset_beyond_buffer_accepted),
	};

	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);
	return cmocka_run_group_tests(tests, NULL, NULL);
}
