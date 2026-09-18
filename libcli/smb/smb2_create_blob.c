/*
   Unix SMB/CIFS implementation.

   SMB2 Create Context Blob handling

   Copyright (C) Andrew Tridgell 2005
   Copyright (C) Stefan Metzmacher 2008-2009

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "includes.h"
#include "../libcli/smb/smb_common.h"

static size_t smb2_create_blob_padding(uint32_t offset, size_t n)
{
	if ((offset & (n-1)) == 0) return 0;
	return n - (offset & (n-1));
}

struct smb2_create_blob_hdr {
	uint32_t next;
	/*
	 * The next 3 are uint16 on the wire. Make them uint32 here so
	 * that adding name_offset and name_length can't overflow.
	 * data_offset + data_length can, data_length is a full uint32.
	 */
	uint32_t name_offset;
	uint32_t name_length;
	uint32_t data_offset;
	uint32_t data_length;
};

static struct smb2_create_blob_hdr smb2_create_blob_pull_hdr(
	const uint8_t *data)
{
	return (struct smb2_create_blob_hdr){
		.next = PULL_LE_U32(data, 0),
		.name_offset = PULL_LE_U16(data, 4),
		.name_length = PULL_LE_U16(data, 6),
		.data_offset = PULL_LE_U16(data, 10),
		.data_length = PULL_LE_U32(data, 12),
	};
}

/*
  parse a set of SMB2 create blobs
*/
NTSTATUS smb2_create_blob_parse(TALLOC_CTX *mem_ctx, const DATA_BLOB buffer,
				struct smb2_create_blobs *blobs)
{
	const uint8_t *data = buffer.data;
	uint32_t remaining;
	uint32_t payload_size = 0;
	uint32_t num_blobs = 0;
	uint32_t num_nonempty = 0;
	uint8_t *pool = NULL;
	struct smb2_create_blob *array = NULL;
	uint32_t i;

	if ((blobs->num_blobs != 0) || (blobs->blobs != NULL)) {
		return NT_STATUS_INTERNAL_ERROR;
	}

	if (buffer.length == 0) {
		return NT_STATUS_OK;
	}

	if (buffer.length > UINT32_MAX) {
		return NT_STATUS_INVALID_PARAMETER;
	}

	remaining = buffer.length;

	/*
	 * Validate the wire format, work out how many blobs there are
	 * and how much space their tag strings and data will need.
	 */
	while (remaining >= 16) {
		struct smb2_create_blob_hdr hdr = smb2_create_blob_pull_hdr(
			data);
		uint32_t name_end = 0;
		uint32_t data_end = 0;
		bool oob;

		if (((hdr.next & 0x7) != 0) || (hdr.next > remaining) ||
		    (hdr.name_offset != 16) || (hdr.name_length < 4))
		{
			return NT_STATUS_INVALID_PARAMETER;
		}

		oob = smb_buffer_oob(remaining,
				     hdr.name_offset,
				     hdr.name_length);
		if (oob) {
			return NT_STATUS_INVALID_PARAMETER;
		}
		name_end = hdr.name_offset + hdr.name_length;

		/*
		 * MS-SMB2 2.2.13.2: The server MUST ignore DataOffset
		 * if DataLength is 0, and Windows clients send any
		 * value there. So only look at data_offset for
		 * non-empty data. Empty data does not occupy any space
		 * in the chain, so it must not influence "next" either.
		 */
		if (hdr.data_length != 0) {
			/*
			 * name_end >= 20, so this also rejects a
			 * data_offset of 0.
			 */
			if (((hdr.data_offset & 0x7) != 0) ||
			    (hdr.data_offset < name_end))
			{
				return NT_STATUS_INVALID_PARAMETER;
			}

			oob = smb_buffer_oob(remaining,
					     hdr.data_offset,
					     hdr.data_length);
			if (oob) {
				return NT_STATUS_INVALID_PARAMETER;
			}

			/*
			 * data_length is a full uint32: Only add it
			 * after the smb_buffer_oob() check above has
			 * bounded the sum.
			 */
			data_end = hdr.data_offset + hdr.data_length;
			num_nonempty += 1;
		}

		if ((hdr.next != 0) && (hdr.next < MAX(name_end, data_end))) {
			return NT_STATUS_INVALID_PARAMETER;
		}

		/*
		 * Can't overflow: There are less than 2^28 blobs, see
		 * the comment at talloc_pooled_object() below.
		 * num_nonempty counts a subset of the same blobs.
		 */
		num_blobs += 1;
		if (num_blobs > SMB2_CREATE_BLOB_MAX_COUNT) {
			return NT_STATUS_INVALID_PARAMETER;
		}

		/*
		 * This can't overflow: "payload_size" is bounded by
		 * buffer.length via "remaining". The minimum size of
		 * 16 bytes for the header protects the "+1".
		 */
		payload_size += hdr.name_length + hdr.data_length + 1;
		if (payload_size > SMB2_CREATE_BLOB_MAX_TOTAL_BYTES) {
			return NT_STATUS_INVALID_PARAMETER;
		}

		if (hdr.next == 0) {
			break;
		}

		/*
		 * Can't underflow, "hdr.next > remaining" was
		 * rejected above.
		 */
		remaining -= hdr.next;
		data += hdr.next;
	}

	if (remaining < 16) {
		/*
		 * Something left in "buffer" that won't even fill a header
		 */
		return NT_STATUS_INVALID_PARAMETER;
	}

	array = talloc_array(mem_ctx, struct smb2_create_blob, num_blobs);
	if (array == NULL) {
		return NT_STATUS_NO_MEMORY;
	}

	/*
	 * Pool for the per-blob tags and data. It hangs off the array,
	 * so freeing blobs->blobs releases everything. "uint8_t" is just
	 * an anchor for the pool. Every blob needs a tag, but empty data
	 * becomes data_blob_null without a talloc chunk, so don't reserve
	 * talloc headers for it.
	 *
	 * "num_blobs + num_nonempty" can't overflow: Every blob but the
	 * last one takes at least 24 bytes ("next" is 8-aligned and not
	 * below name_end >= 20), so buffer.length <= UINT32_MAX allows
	 * less than 2^28 blobs. num_nonempty <= num_blobs.
	 */
	pool = talloc_pooled_object(array,
				    uint8_t,
				    num_blobs + num_nonempty,
				    payload_size);
	if (pool == NULL) {
		goto fail;
	}

	data = buffer.data;

	/*
	 * The loop above checked the data structures and sized the
	 * pool exactly, so the allocations below are expected to be
	 * served from the pool. Still check for failure: talloc falls
	 * back to malloc when a pool is exhausted, and we should not
	 * crash if the allocation pattern here is ever changed.
	 */
	for (i = 0; i < num_blobs; i++) {
		struct smb2_create_blob_hdr hdr = smb2_create_blob_pull_hdr(
			data);
		const char *name = (const char *)data + hdr.name_offset;
		struct smb2_create_blob *b = &array[i];

		/*
		 * Leaves b->data as data_blob_null for empty data
		 */
		*b = (struct smb2_create_blob){
			.tag = talloc_strndup(pool, name, hdr.name_length),
		};
		if (b->tag == NULL) {
			goto fail;
		}

		if (hdr.data_length != 0) {
			b->data = data_blob_talloc(pool,
						   data + hdr.data_offset,
						   hdr.data_length);
			if (b->data.data == NULL) {
				goto fail;
			}
		}

		if (hdr.next == 0) {
			break;
		}
		data += hdr.next;
	}

	blobs->blobs = array;
	blobs->num_blobs = num_blobs;

	return NT_STATUS_OK;

fail:
	TALLOC_FREE(array);
	return NT_STATUS_NO_MEMORY;
}


/*
  add a blob to a smb2_create attribute blob
*/
static NTSTATUS smb2_create_blob_push_one(TALLOC_CTX *mem_ctx, DATA_BLOB *buffer,
					  const struct smb2_create_blob *blob,
					  bool last)
{
	uint32_t ofs = buffer->length;
	size_t tag_length = strlen(blob->tag);
	size_t blob_offset = 0;
	size_t blob_pad = 0;
	size_t next_offset = 0;
	size_t next_pad = 0;
	bool ok;

	blob_offset = 0x10 + tag_length;
	blob_pad = smb2_create_blob_padding(blob_offset, 8);
	next_offset = blob_offset + blob_pad + blob->data.length;
	if (!last) {
		next_pad = smb2_create_blob_padding(next_offset, 8);
	}

	ok = data_blob_realloc(mem_ctx, buffer,
			       buffer->length + next_offset + next_pad);
	if (!ok) {
		return NT_STATUS_NO_MEMORY;
	}

	if (last) {
		SIVAL(buffer->data, ofs+0x00, 0);
	} else {
		SIVAL(buffer->data, ofs+0x00, next_offset + next_pad);
	}
	SSVAL(buffer->data, ofs+0x04, 0x10); /* offset of tag */
	SIVAL(buffer->data, ofs+0x06, tag_length); /* tag length */
	SSVAL(buffer->data, ofs+0x0A, blob_offset + blob_pad); /* offset of data */
	SIVAL(buffer->data, ofs+0x0C, blob->data.length);
	memcpy(buffer->data+ofs+0x10, blob->tag, tag_length);
	if (blob_pad > 0) {
		memset(buffer->data+ofs+blob_offset, 0, blob_pad);
		blob_offset += blob_pad;
	}
	memcpy(buffer->data+ofs+blob_offset, blob->data.data, blob->data.length);
	if (next_pad > 0) {
		memset(buffer->data+ofs+next_offset, 0, next_pad);
	}

	return NT_STATUS_OK;
}


/*
  create a buffer of a set of create blobs
*/
NTSTATUS smb2_create_blob_push(TALLOC_CTX *mem_ctx, DATA_BLOB *buffer,
			       const struct smb2_create_blobs blobs)
{
	uint32_t i;
	NTSTATUS status;

	*buffer = (DATA_BLOB) { 0 };
	for (i=0; i < blobs.num_blobs; i++) {
		bool last = false;
		const struct smb2_create_blob *c;

		if ((i + 1) == blobs.num_blobs) {
			last = true;
		}

		c = &blobs.blobs[i];
		status = smb2_create_blob_push_one(mem_ctx, buffer, c, last);
		if (!NT_STATUS_IS_OK(status)) {
			return status;
		}
	}
	return NT_STATUS_OK;
}


NTSTATUS smb2_create_blob_add(TALLOC_CTX *mem_ctx, struct smb2_create_blobs *b,
			      const char *tag, DATA_BLOB data)
{
	struct smb2_create_blob *array;

	array = talloc_realloc(mem_ctx, b->blobs,
			       struct smb2_create_blob,
			       b->num_blobs + 1);
	NT_STATUS_HAVE_NO_MEMORY(array);
	b->blobs = array;

	b->blobs[b->num_blobs].tag = talloc_strdup(b->blobs, tag);
	NT_STATUS_HAVE_NO_MEMORY(b->blobs[b->num_blobs].tag);

	if (data.data) {
		b->blobs[b->num_blobs].data = data_blob_talloc(b->blobs,
							       data.data,
							       data.length);
		NT_STATUS_HAVE_NO_MEMORY(b->blobs[b->num_blobs].data.data);
	} else {
		b->blobs[b->num_blobs].data = data_blob_null;
	}

	b->num_blobs += 1;

	return NT_STATUS_OK;
}

/*
 * return the first blob with the given tag
 */
struct smb2_create_blob *smb2_create_blob_find(const struct smb2_create_blobs *b,
					       const char *tag)
{
	uint32_t i;

	if (b == NULL) {
		return NULL;
	}

	for (i=0; i < b->num_blobs; i++) {
		if (strcmp(b->blobs[i].tag, tag) == 0) {
			return &b->blobs[i];
		}
	}

	return NULL;
}
