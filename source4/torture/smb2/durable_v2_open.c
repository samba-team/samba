/*
   Unix SMB/CIFS implementation.

   test suite for SMB2 version two of durable opens

   Copyright (C) Michael Adam 2012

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
#include "libcli/smb2/smb2.h"
#include "libcli/smb2/smb2_calls.h"
#include "../libcli/smb/smbXcli_base.h"
#include "torture/torture.h"
#include "torture/smb2/proto.h"
#include "librpc/ndr/libndr.h"
#include "lease_break_handler.h"

#define CHECK_VAL(v, correct) \
	torture_assert_u64_equal_goto(tctx, v, correct, ret, done, __location__)

#define CHECK_STATUS(status, correct) \
	torture_assert_ntstatus_equal_goto(tctx, status, correct, ret, done, __location__)

#define CHECK_CREATED(__io, __created, __attribute)			\
	do {								\
		CHECK_VAL((__io)->out.create_action, NTCREATEX_ACTION_ ## __created); \
		CHECK_VAL((__io)->out.size, 0);				\
		CHECK_VAL((__io)->out.file_attr, (__attribute));	\
		CHECK_VAL((__io)->out.reserved2, 0);			\
	} while(0)

#define CHECK_LEASE_V2(__io, __state, __oplevel, __key, __flags, __parent, __epoch) \
	do {								\
		CHECK_VAL((__io)->out.lease_response_v2.lease_version, 2); \
		if (__oplevel) {					\
			CHECK_VAL((__io)->out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE); \
			CHECK_VAL((__io)->out.lease_response_v2.lease_key.data[0], (__key)); \
			CHECK_VAL((__io)->out.lease_response_v2.lease_key.data[1], ~(__key)); \
			CHECK_VAL((__io)->out.lease_response_v2.lease_state, smb2_util_lease_state(__state)); \
		} else {						\
			CHECK_VAL((__io)->out.oplock_level, SMB2_OPLOCK_LEVEL_NONE); \
			CHECK_VAL((__io)->out.lease_response_v2.lease_key.data[0], 0); \
			CHECK_VAL((__io)->out.lease_response_v2.lease_key.data[1], 0); \
			CHECK_VAL((__io)->out.lease_response_v2.lease_state, 0); \
		}							\
									\
		CHECK_VAL((__io)->out.lease_response_v2.lease_flags, __flags); \
		if (__flags & SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET) { \
			CHECK_VAL((__io)->out.lease_response_v2.parent_lease_key.data[0], (__parent)); \
			CHECK_VAL((__io)->out.lease_response_v2.parent_lease_key.data[1], ~(__parent)); \
		} \
		CHECK_VAL((__io)->out.lease_response_v2.lease_duration, 0); \
		CHECK_VAL((__io)->out.lease_response_v2.lease_epoch, (__epoch)); \
	} while(0)

static struct {
	int count;
	struct smb2_close cl;
} break_info;

static void torture_oplock_close_callback(struct smb2_request *req)
{
	smb2_close_recv(req, &break_info.cl);
}

/* A general oplock break notification handler.  This should be used when a
 * test expects to break from batch or exclusive to a lower level. */
static bool torture_oplock_handler(struct smb2_transport *transport,
				   const struct smb2_handle *handle,
				   uint8_t level,
				   void *private_data)
{
	struct smb2_tree *tree = private_data;
	struct smb2_request *req;

	break_info.count++;

	ZERO_STRUCT(break_info.cl);
	break_info.cl.in.file.handle = *handle;

	req = smb2_close_send(tree, &break_info.cl);
	req->async.fn = torture_oplock_close_callback;
	req->async.private_data = NULL;
	return true;
}

/**
 * testing various create blob combinations.
 */
bool test_durable_v2_open_create_blob(struct torture_context *tctx,
				      struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	bool ret = true;
	struct smbcli_options options;
	uint32_t share_capabilities;
	bool share_is_so;
	uint8_t expected_oplock_granted;
	bool expected_dhv2_granted;
	uint32_t expected_dhv2_timeout;

	share_capabilities = smb2cli_tcon_capabilities(tree->smbXcli);
	share_is_so = share_capabilities & SMB2_SHARE_CAP_SCALEOUT;

	if (share_is_so) {
		expected_oplock_granted = SMB2_OPLOCK_LEVEL_II;
		expected_dhv2_granted = false;
		expected_dhv2_timeout = 0;
	} else {
		expected_oplock_granted = SMB2_OPLOCK_LEVEL_BATCH;
		expected_dhv2_granted = true;
		expected_dhv2_timeout = 300*1000;
}

	options = tree->session->transport->options;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_create_blob_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, expected_oplock_granted);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, expected_dhv2_granted);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, expected_dhv2_timeout);

	/* disconnect */
	TALLOC_FREE(tree);

	/* create a new session (same client_guid) */
	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * check invalid combinations of durable handle
	 * request and reconnect blobs
	 * See MS-SMB2: 3.3.5.9.12
	 * Handling the SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 Create Context
	 */
	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h; /* durable v2 reconnect request */
	io.in.durable_open = true;   /* durable v1 handle request */
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_INVALID_PARAMETER);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle = h;     /* durable v1 reconnect request */
	io.in.durable_open_v2 = true; /* durable v2 handle request */
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_INVALID_PARAMETER);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle = h;    /* durable v1 reconnect request */
	io.in.durable_handle_v2 = h; /* durable v2 reconnect request */
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_INVALID_PARAMETER);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;  /* durable v2 reconnect request */
	io.in.durable_open_v2 = true; /* durable v2 handle request */
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_INVALID_PARAMETER);

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}


/**
 * basic durable_open test.
 * durable state should only be granted when requested
 * along with a batch oplock or a handle lease.
 *
 * This test tests durable open with all possible oplock types.
 */

struct durable_open_vs_oplock {
	const char *level;
	const char *share_mode;
	bool durable;
	bool persistent;
};

#define NUM_OPLOCK_TYPES 4
#define NUM_SHARE_MODES 8
#define NUM_OPLOCK_OPEN_TESTS ( NUM_OPLOCK_TYPES * NUM_SHARE_MODES )
static struct durable_open_vs_oplock durable_open_vs_oplock_table[NUM_OPLOCK_OPEN_TESTS] =
{
	{ "", "", false, false },
	{ "", "R", false, false },
	{ "", "W", false, false },
	{ "", "D", false, false },
	{ "", "RD", false, false },
	{ "", "RW", false, false },
	{ "", "WD", false, false },
	{ "", "RWD", false, false },

	{ "s", "", false, false },
	{ "s", "R", false, false },
	{ "s", "W", false, false },
	{ "s", "D", false, false },
	{ "s", "RD", false, false },
	{ "s", "RW", false, false },
	{ "s", "WD", false, false },
	{ "s", "RWD", false, false },

	{ "x", "", false, false },
	{ "x", "R", false, false },
	{ "x", "W", false, false },
	{ "x", "D", false, false },
	{ "x", "RD", false, false },
	{ "x", "RW", false, false },
	{ "x", "WD", false, false },
	{ "x", "RWD", false, false },

	{ "b", "", true, false },
	{ "b", "R", true, false },
	{ "b", "W", true, false },
	{ "b", "D", true, false },
	{ "b", "RD", true, false },
	{ "b", "RW", true, false },
	{ "b", "WD", true, false },
	{ "b", "RWD", true, false },
};

static bool test_one_durable_v2_open_oplock(struct torture_context *tctx,
					    struct smb2_tree *tree,
					    const char *fname,
					    bool request_persistent,
					    struct durable_open_vs_oplock test)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	uint32_t share_capabilities;
	bool share_is_so;
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	bool ret = true;
	struct smb2_create io;
	uint8_t expected_oplock_level;
	bool expected_durable;

	smb2_util_unlink(tree, fname);

	share_capabilities = smb2cli_tcon_capabilities(tree->smbXcli);
	share_is_so = share_capabilities & SMB2_SHARE_CAP_SCALEOUT;

	expected_oplock_level = smb2_util_oplock_level(test.level);
	expected_durable = test.durable;

	if (share_is_so) {
		/*
		 * MS-SMB2 3.3.5.9 Receiving an SMB2 CREATE Request
		 *
		 * If Connection.Dialect belongs to the SMB 3.x dialect family,
		 * TreeConnect.Share.Type is STYPE_CLUSTER_SOFS as specified in
		 * [MS-SRVS] section 2.2.2.4, and the RequestedOplockLevel is
		 * SMB2_OPLOCK_LEVEL_BATCH, the server MUST set
		 * RequestedOplockLevel to SMB2_OPLOCK_LEVEL_II.
		 */
		if (expected_oplock_level == SMB2_OPLOCK_LEVEL_BATCH) {
			expected_oplock_level = SMB2_OPLOCK_LEVEL_II;
		}
		/*
		 * No Durable Handles on SOFS shares, only Persistent Handles.
		 */
		if (!request_persistent) {
			expected_durable = false;
		}
	}

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(test.share_mode),
				 smb2_util_oplock_level(test.level));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = request_persistent;
	io.in.create_guid = GUID_random();

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, expected_durable);
	CHECK_VAL(io.out.persistent_open, test.persistent);
	CHECK_VAL(io.out.oplock_level, expected_oplock_level);

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}
	smb2_util_unlink(tree, fname);
	talloc_free(mem_ctx);

	return ret;
}

static bool test_durable_v2_open_oplock_table(struct torture_context *tctx,
					      struct smb2_tree *tree,
					      const char *fname,
					      bool request_persistent,
					      struct durable_open_vs_oplock *table,
					      uint8_t num_tests)
{
	bool ret = true;
	uint8_t i;

	smb2_util_unlink(tree, fname);

	for (i = 0; i < num_tests; i++) {
		ret = test_one_durable_v2_open_oplock(tctx,
						      tree,
						      fname,
						      request_persistent,
						      table[i]);
		if (ret == false) {
			goto done;
		}
	}

done:
	smb2_util_unlink(tree, fname);

	return ret;
}

bool test_durable_v2_open_oplock(struct torture_context *tctx,
				 struct smb2_tree *tree)
{
	bool ret;
	char fname[256];

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_open_oplock_%s.dat",
		 generate_random_str(tctx, 8));

	ret = test_durable_v2_open_oplock_table(tctx, tree, fname,
						false, /* request_persistent */
						durable_open_vs_oplock_table,
						NUM_OPLOCK_OPEN_TESTS);

	talloc_free(tree);

	return ret;
}

/**
 * basic durable handle open test.
 * persistent state should only be granted when requested
 * along with a batch oplock or a handle lease.
 *
 * This test tests persistent open with all valid lease types.
 */

struct durable_open_vs_lease {
	const char *type;
	const char *share_mode;
	bool durable;
	bool persistent;
};

#define NUM_LEASE_TYPES 5
#define NUM_LEASE_OPEN_TESTS ( NUM_LEASE_TYPES * NUM_SHARE_MODES )
static struct durable_open_vs_lease durable_open_vs_lease_table[NUM_LEASE_OPEN_TESTS] =
{
	{ "", "", false, false },
	{ "", "R", false, false },
	{ "", "W", false, false },
	{ "", "D", false, false },
	{ "", "RW", false, false },
	{ "", "RD", false, false },
	{ "", "WD", false, false },
	{ "", "RWD", false, false },

	{ "R", "", false, false },
	{ "R", "R", false, false },
	{ "R", "W", false, false },
	{ "R", "D", false, false },
	{ "R", "RW", false, false },
	{ "R", "RD", false, false },
	{ "R", "DW", false, false },
	{ "R", "RWD", false, false },

	{ "RW", "", false, false },
	{ "RW", "R", false, false },
	{ "RW", "W", false, false },
	{ "RW", "D", false, false },
	{ "RW", "RW", false, false },
	{ "RW", "RD", false, false },
	{ "RW", "WD", false, false },
	{ "RW", "RWD", false, false },

	{ "RH", "", true, false },
	{ "RH", "R", true, false },
	{ "RH", "W", true, false },
	{ "RH", "D", true, false },
	{ "RH", "RW", true, false },
	{ "RH", "RD", true, false },
	{ "RH", "WD", true, false },
	{ "RH", "RWD", true, false },

	{ "RHW", "", true, false },
	{ "RHW", "R", true, false },
	{ "RHW", "W", true, false },
	{ "RHW", "D", true, false },
	{ "RHW", "RW", true, false },
	{ "RHW", "RD", true, false },
	{ "RHW", "WD", true, false },
	{ "RHW", "RWD", true, false },
};

static bool test_one_durable_v2_open_lease(struct torture_context *tctx,
					   struct smb2_tree *tree,
					   const char *fname,
					   bool request_persistent,
					   bool share_is_so,
					   struct durable_open_vs_lease test)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	bool ret = true;
	struct smb2_create io;
	struct smb2_lease ls;
	uint64_t lease;
	uint8_t expected_lease_granted;
	bool expected_durable;

	smb2_util_unlink(tree, fname);

	lease = random();

	expected_lease_granted = smb2_util_lease_state(test.type);
	expected_durable = test.durable;
	if (share_is_so) {
		expected_lease_granted &= SMB2_LEASE_READ;
		if (!request_persistent) {
			expected_durable = false;
		}
	}

	smb2_lease_create_share(&io, &ls, false /* dir */, fname,
				smb2_util_share_access(test.share_mode),
				lease,
				smb2_util_lease_state(test.type));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = request_persistent;
	io.in.create_guid = GUID_random();

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, expected_durable);
	CHECK_VAL(io.out.persistent_open, test.persistent);
	if (smb2_util_lease_state(test.type) != 0) {
		CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
		CHECK_VAL(io.out.lease_response.lease_key.data[0], lease);
		CHECK_VAL(io.out.lease_response.lease_key.data[1], ~lease);
		CHECK_VAL(io.out.lease_response.lease_state,
			  expected_lease_granted);
	}
done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}
	smb2_util_unlink(tree, fname);
	talloc_free(mem_ctx);

	return ret;
}

static bool test_durable_v2_open_lease_table(struct torture_context *tctx,
					     struct smb2_tree *tree,
					     const char *fname,
					     bool request_persistent,
					     bool share_is_so,
					     struct durable_open_vs_lease *table,
					     uint8_t num_tests)
{
	bool ret = true;
	uint8_t i;

	smb2_util_unlink(tree, fname);

	for (i = 0; i < num_tests; i++) {
		ret = test_one_durable_v2_open_lease(tctx,
						     tree,
						     fname,
						     request_persistent,
						     share_is_so,
						     table[i]);
		if (ret == false) {
			goto done;
		}
	}

done:
	smb2_util_unlink(tree, fname);

	return ret;
}

bool test_durable_v2_open_lease(struct torture_context *tctx,
				struct smb2_tree *tree)
{
	char fname[256];
	bool ret = true;
	uint32_t caps;
	uint32_t share_capabilities;
	bool share_is_so;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	share_capabilities = smb2cli_tcon_capabilities(tree->smbXcli);
	share_is_so = share_capabilities & SMB2_SHARE_CAP_SCALEOUT;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_open_lease_%s.dat", generate_random_str(tctx, 8));

	ret = test_durable_v2_open_lease_table(tctx, tree, fname,
					       false, /* request_persistent */
					       share_is_so,
					       durable_open_vs_lease_table,
					       NUM_LEASE_OPEN_TESTS);

	talloc_free(tree);
	return ret;
}

/**
 * basic test for doing a durable open
 * and do a durable reopen on the same connection
 * while the first open is still active (fails)
 */
bool test_durable_v2_open_reopen1(struct torture_context *tctx,
				  struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	bool ret = true;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen1_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);

	/* try a durable reconnect while the file is still open */
	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * Basic test for doing a durable open
 * and do a session reconnect while the first
 * session is still active and the handle is
 * still open in the client.
 * This closes the original session and  a
 * durable reconnect on the new session succeeds.
 */
bool test_durable_v2_open_reopen1a(struct torture_context *tctx,
				   struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	bool ret = true;
	struct smb2_tree *tree2 = NULL;
	struct smb2_tree *tree3 = NULL;
	uint64_t previous_session_id;
	struct smbcli_options options;
	struct GUID orig_client_guid;

	options = tree->session->transport->options;
	orig_client_guid = options.client_guid;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen1a_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);

	/*
	 * a session reconnect on a second tcp connection
	 */

	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	/* for oplocks, the client guid can be different: */
	options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options, &tree2);
	torture_assert_goto(tctx, ret, ret, done, "couldn't reconnect");

	/*
	 * check that this has deleted the old session
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_USER_SESSION_DELETED);

	TALLOC_FREE(tree);

	/*
	 * but a durable reconnect on the new session succeeds:
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 0);
	_h = io.out.file.handle;
	h = &_h;

	/*
	 * a session reconnect on a second tcp connection
	 */

	previous_session_id = smb2cli_session_current_id(tree2->session->smbXcli);

	/* it works the same with the original guid */
	options.client_guid = orig_client_guid;

	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options, &tree3);
	torture_assert_goto(tctx, ret, ret, done, "couldn't reconnect");

	/*
	 * check that this has deleted the old session
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_USER_SESSION_DELETED);
	TALLOC_FREE(tree2);

	/*
	 * but a durable reconnect on the new session succeeds:
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	status = smb2_create(tree3, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 0);
	_h = io.out.file.handle;
	h = &_h;

done:
	if (tree == NULL) {
		tree = tree2;
	}

	if (tree == NULL) {
		tree = tree3;
	}

	if (tree != NULL) {
		if (h != NULL) {
			smb2_util_close(tree, *h);
		}

		smb2_util_unlink(tree, fname);

		talloc_free(tree);
	}

	talloc_free(mem_ctx);

	return ret;
}

/**
 * lease variant of reopen1a
 *
 * Basic test for doing a durable open and doing a session
 * reconnect while the first session is still active and the
 * handle is still open in the client.
 * This closes the original session and  a durable reconnect on
 * the new session succeeds depending on the client guid:
 *
 * Durable reconnect on a session with a different client guid fails.
 * Durable reconnect on a session with the original client guid succeeds.
 */
bool test_durable_v2_open_reopen1a_lease(struct torture_context *tctx,
					 struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smb2_tree *tree2 = NULL;
	struct smb2_tree *tree3 = NULL;
	uint64_t previous_session_id;
	struct smbcli_options options;
	struct GUID orig_client_guid;

	options = tree->session->transport->options;
	orig_client_guid = options.client_guid;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen1a_lease_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	lease_key = random();
	smb2_lease_create(&io, &ls, false /* dir */, fname,
			  lease_key, smb2_util_lease_state("RWH"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response.lease_flags, 0);
	CHECK_VAL(io.out.lease_response.lease_duration, 0);

	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	/*
	 * a session reconnect on a second tcp connection
	 * with a different client_guid does not allow
	 * the durable reconnect.
	 */

	options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options, &tree2);
	torture_assert_goto(tctx, ret, ret, done, "couldn't reconnect");

	/*
	 * check that this has deleted the old session
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_USER_SESSION_DELETED);
	TALLOC_FREE(tree);

	/*
	 * but a durable reconnect on the new session with the wrong
	 * client guid fails
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);


	/*
	 * now a session reconnect on a second tcp connection
	 * with original client_guid allows the durable reconnect.
	 */

	options.client_guid = orig_client_guid;
	//options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options, &tree3);
	torture_assert_goto(tctx, ret, ret, done, "couldn't reconnect");

	/*
	 * check that this has deleted the old session
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	TALLOC_FREE(tree2);

	/*
	 * but a durable reconnect on the new session succeeds:
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	status = smb2_create(tree3, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 0);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response.lease_flags, 0);
	CHECK_VAL(io.out.lease_response.lease_duration, 0);
	_h = io.out.file.handle;
	h = &_h;

done:
	if (tree == NULL) {
		tree = tree2;
	}

	if (tree == NULL) {
		tree = tree3;
	}

	if (tree != NULL) {
		if (h != NULL) {
			smb2_util_close(tree, *h);
		}

		smb2_util_unlink(tree, fname);

		talloc_free(tree);
	}

	talloc_free(mem_ctx);

	return ret;
}

/**
 * basic test for doing a durable open
 * tcp disconnect, reconnect, do a durable reopen (succeeds)
 */
bool test_durable_v2_open_reopen2(struct torture_context *tctx,
				  struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct GUID create_guid_invalid = GUID_random();
	bool ret = true;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen2_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection(tctx, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * first a few failure cases
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = "__non_existing_fname__";
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/* a non-zero but non-matching create_guid does not change it: */
	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid_invalid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/*
	 * now success:
	 * The important difference is that the create_guid is provided.
	 */
	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	_h = io.out.file.handle;
	h = &_h;

	/* disconnect one more time */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection(tctx, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	/* These are completely ignored by the server */
	io.in.security_flags = 0x78;
	io.in.oplock_level = 0x78;
	io.in.impersonation_level = 0x12345678;
	io.in.create_flags = 0x12345678;
	io.in.reserved = 0x12345678;
	io.in.desired_access = 0x12345678;
	io.in.file_attributes = 0x12345678;
	io.in.share_access = 0x12345678;
	io.in.create_disposition = 0x12345678;
	io.in.create_options = 0x12345678;
	io.in.fname = "__non_existing_fname__";

	/*
	 * only io.in.durable_handle_v2 and
	 * io.in.create_guid are checked
	 */
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	_h = io.out.file.handle;
	h = &_h;

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * durable reconnect test:
 * connect with v2, reconnect with v1
 */
bool test_durable_v2_open_reopen2b(struct torture_context *tctx,
				   struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	bool ret = true;
	struct smbcli_options options;

	options = tree->session->transport->options;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen2b_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;     /* durable v2 reconnect */
	io.in.create_guid = GUID_zero(); /* but zero create GUID */
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle = h; /* durable v1 (!) reconnect */
	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	_h = io.out.file.handle;
	h = &_h;

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}
/**
 * durable reconnect test:
 * connect with v1, reconnect with v2 : fails (no create_guid...)
 */
bool test_durable_v2_open_reopen2c(struct torture_context *tctx,
				   struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	bool ret = true;
	struct smbcli_options options;

	options = tree->session->transport->options;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen2c_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = true;
	io.in.durable_open_v2 = false;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open, true);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 0);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;     /* durable v2 reconnect */
	io.in.create_guid = create_guid;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * lease variant of reopen2
 * basic test for doing a durable open
 * tcp disconnect, reconnect, do a durable reopen (succeeds)
 */
bool test_durable_v2_open_reopen2_lease(struct torture_context *tctx,
					struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options = tree->session->transport->options;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_reopen2_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	lease_key = generate_random_u64();
	smb2_lease_create(&io, &ls, false /* dir */, fname,
			  lease_key, smb2_util_lease_state("RWH"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response.lease_flags, 0);
	CHECK_VAL(io.out.lease_response.lease_duration, 0);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/* a few failure tests: */

	/*
	 * several attempts without lease attached:
	 * all fail with NT_STATUS_OBJECT_NAME_NOT_FOUND
	 * irrespective of file name provided
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = "__non_existing_fname__";
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/*
	 * attempt with lease provided, but
	 * with a changed lease key. => fails
	 */
	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;
	/* a wrong lease key lets the request fail */
	ls.lease_key.data[0]++;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/* restore the correct lease key */
	ls.lease_key.data[0]--;

	/*
	 * this last failing attempt is almost correct:
	 * only problem is: we use the wrong filename...
	 * Note that this gives INVALID_PARAMETER.
	 * This is different from oplocks!
	 */
	ZERO_STRUCT(io);
	io.in.fname = "__non_existing_fname__";
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_INVALID_PARAMETER);

	/*
	 * Now for a succeeding reconnect:
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	/* the requested lease state is irrelevant */
	ls.lease_state = smb2_util_lease_state("");

	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response.lease_flags, 0);
	CHECK_VAL(io.out.lease_response.lease_duration, 0);
	_h = io.out.file.handle;
	h = &_h;

	/* disconnect one more time */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * demonstrate that various parameters are ignored
	 * in the reconnect
	 */

	ZERO_STRUCT(io);
	/*
	 * These are completely ignored by the server
	 */
	io.in.security_flags = 0x78;
	io.in.oplock_level = 0x78;
	io.in.impersonation_level = 0x12345678;
	io.in.create_flags = 0x12345678;
	io.in.reserved = 0x12345678;
	io.in.desired_access = 0x12345678;
	io.in.file_attributes = 0x12345678;
	io.in.share_access = 0x12345678;
	io.in.create_disposition = 0x12345678;
	io.in.create_options = 0x12345678;

	/*
	 * only these are checked:
	 * - io.in.fname
	 * - io.in.durable_handle_v2,
	 * - io.in.create_guid
	 * - io.in.lease_request->lease_key
	 */

	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request = &ls;

	/* the requested lease state is irrelevant */
	ls.lease_state = smb2_util_lease_state("");

	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response.lease_flags, 0);
	CHECK_VAL(io.out.lease_response.lease_duration, 0);

	_h = io.out.file.handle;
	h = &_h;

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * lease_v2 variant of reopen2
 * basic test for doing a durable open
 * tcp disconnect, reconnect, do a durable reopen (succeeds)
 */
bool test_durable_v2_open_reopen2_lease_v2(struct torture_context *tctx,
					   struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options = tree->session->transport->options;

	smb2_deltree(tree, __func__);
	status = torture_smb2_testdir(tree, __func__, &_h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree, _h);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\durable_v2_open_reopen2_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[1], ~lease_key);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/* a few failure tests: */

	/*
	 * several attempts without lease attached:
	 * all fail with NT_STATUS_OBJECT_NAME_NOT_FOUND
	 * irrespective of file name provided
	 */

	ZERO_STRUCT(io);
	io.in.fname = "";
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = "__non_existing_fname__";
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/*
	 * attempt with lease provided, but
	 * with a changed lease key. => fails
	 */
	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;
	/* a wrong lease key lets the request fail */
	ls.lease_key.data[0]++;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/* restore the correct lease key */
	ls.lease_key.data[0]--;


	/*
	 * this last failing attempt is almost correct:
	 * only problem is: we use the wrong filename...
	 * Note that this gives INVALID_PARAMETER.
	 * This is different from oplocks!
	 */
	ZERO_STRUCT(io);
	io.in.fname = "__non_existing_fname__";
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_INVALID_PARAMETER);

	/*
	 * Now for a succeeding reconnect:
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	/* the requested lease state is irrelevant */
	ls.lease_state = smb2_util_lease_state("");

	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response_v2.lease_flags, 0);
	CHECK_VAL(io.out.lease_response_v2.lease_duration, 0);
	_h = io.out.file.handle;
	h = &_h;

	/* disconnect one more time */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * demonstrate that various parameters are ignored
	 * in the reconnect
	 */

	ZERO_STRUCT(io);
	/*
	 * These are completely ignored by the server
	 */
	io.in.security_flags = 0x78;
	io.in.oplock_level = 0x78;
	io.in.impersonation_level = 0x12345678;
	io.in.create_flags = 0x12345678;
	io.in.reserved = 0x12345678;
	io.in.desired_access = 0x12345678;
	io.in.file_attributes = 0x12345678;
	io.in.share_access = 0x12345678;
	io.in.create_disposition = 0x12345678;
	io.in.create_options = 0x12345678;
	io.in.fname = "__non_existing_fname__";

	/*
	 * only these are checked:
	 * - io.in.fname
	 * - io.in.durable_handle_v2,
	 * - io.in.create_guid
	 * - io.in.lease_request_v2->lease_key
	 */

	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;

	/* the requested lease state is irrelevant */
	ls.lease_state = smb2_util_lease_state("");

	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response_v2.lease_flags, 0);
	CHECK_VAL(io.out.lease_response_v2.lease_duration, 0);

	_h = io.out.file.handle;
	h = &_h;

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);
	smb2_deltree(tree, __func__);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}

/*
  Open(BATCH), take BRL, disconnect, reconnect.
*/
static bool test_durable_v2_open_lock_oplock(struct torture_context *tctx,
					     struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct smb2_handle h = {{0}};
	struct smb2_lock lck;
	struct smb2_lock_element el[2];
	NTSTATUS status;
	char fname[256];
	bool ret = true;
	struct smbcli_options options;

	options = tree->session->transport->options;

	snprintf(fname, 256, "durable_v2_open_lock_oplock_%s.dat", generate_random_str(tctx, 8));

	/* Clean slate */
	smb2_util_unlink(tree, fname);

	/* Create with lease */

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = io.out.file.handle;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));

	ZERO_STRUCT(lck);
	ZERO_STRUCT(el);
	lck.in.locks		= el;
	lck.in.lock_count	= 0x0001;
	lck.in.lock_sequence	= 0x00000000;
	lck.in.file.handle	= h;
	el[0].offset		= 0;
	el[0].length		= 1;
	el[0].reserved		= 0x00000000;
	el[0].flags		= SMB2_LOCK_FLAG_EXCLUSIVE;
	status = smb2_lock(tree, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* Disconnect/Reconnect. */
	talloc_free(tree);
	tree = NULL;

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &h;
	io.in.create_guid = create_guid;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = io.out.file.handle;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));

	lck.in.file.handle	= h;
	el[0].flags		= SMB2_LOCK_FLAG_UNLOCK;
	status = smb2_lock(tree, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

 done:
	if (tree != NULL) {
		smb2_util_close(tree, h);
		smb2_util_unlink(tree, fname);
	}
	talloc_free(tree);

	return ret;
}

/*
  Open(RWH), take BRL, disconnect, reconnect.
*/
static bool test_durable_v2_open_lock_lease(struct torture_context *tctx,
					    struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_create io;
	struct smb2_lease ls;
	struct GUID create_guid = GUID_random();
	struct smb2_handle h = {{0}};
	struct smb2_lock lck;
	struct smb2_lock_element el[2];
	NTSTATUS status;
	char fname[256];
	bool ret = true;
	uint64_t lease;
	uint32_t caps;
	struct smbcli_options options;

	options = tree->session->transport->options;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	/*
	 * Choose a random name and random lease in case the state is left a
	 * little funky.
	 */
	lease = random();
	snprintf(fname, 256, "durable_v2_open_lock_lease_%s.dat", generate_random_str(tctx, 8));

	/* Clean slate */
	smb2_util_unlink(tree, fname);

	/* Create with lease */

	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = io.out.file.handle;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease,
		       0, 0, ls.lease_epoch);

	ZERO_STRUCT(lck);
	ZERO_STRUCT(el);
	lck.in.locks		= el;
	lck.in.lock_count	= 0x0001;
	lck.in.lock_sequence	= 0x00000000;
	lck.in.file.handle	= h;
	el[0].offset		= 0;
	el[0].length		= 1;
	el[0].reserved		= 0x00000000;
	el[0].flags		= SMB2_LOCK_FLAG_EXCLUSIVE;
	status = smb2_lock(tree, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* Disconnect/Reconnect. */
	talloc_free(tree);
	tree = NULL;

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = io.out.file.handle;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease,
		       0, 0, ls.lease_epoch);

	lck.in.file.handle	= h;
	el[0].flags		= SMB2_LOCK_FLAG_UNLOCK;
	status = smb2_lock(tree, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

 done:
	if (tree != NULL) {
		smb2_util_close(tree, h);
		smb2_util_unlink(tree, fname);
	}
	talloc_free(tree);

	return ret;
}

/*
  Open(RH), take BRL, disconnect, fails reconnect without W LEASE
*/
static bool test_durable_v2_open_lock_noW_lease(struct torture_context *tctx,
						struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_create io;
	struct smb2_lease ls;
	struct GUID create_guid = GUID_random();
	struct smb2_handle h = {{0}};
	struct smb2_lock lck;
	struct smb2_lock_element el[2];
	NTSTATUS status;
	char fname[256];
	bool ret = true;
	uint64_t lease;
	uint32_t caps;
	struct smbcli_options options;

	options = tree->session->transport->options;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	/*
	 * Choose a random name and random lease in case the state is left a
	 * little funky.
	 */
	lease = random();
	snprintf(fname, 256, "durable_v2_open_lock_noW_lease_%s.dat", generate_random_str(tctx, 8));

	/* Clean slate */
	smb2_util_unlink(tree, fname);

	/* Create with lease */

	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = io.out.file.handle;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease,
		       0, 0, ls.lease_epoch);

	ZERO_STRUCT(lck);
	ZERO_STRUCT(el);
	lck.in.locks		= el;
	lck.in.lock_count	= 0x0001;
	lck.in.lock_sequence	= 0x00000000;
	lck.in.file.handle	= h;
	el[0].offset		= 0;
	el[0].length		= 1;
	el[0].reserved		= 0x00000000;
	el[0].flags		= SMB2_LOCK_FLAG_EXCLUSIVE;
	status = smb2_lock(tree, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* Disconnect/Reconnect. */
	talloc_free(tree);
	tree = NULL;

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

 done:
	if (tree != NULL) {
		smb2_util_close(tree, h);
		smb2_util_unlink(tree, fname);
	}
	talloc_free(tree);

	return ret;
}

/*
 * 1. durable open with L1(RWH) => h1, write to it
 * 2. lock byte 0 on h1
 * 3. disconnect
 * 4. reconnect
 * 5. open and close without lease
 * 6. open with L2(RWH) => h2
 * 7. durable reconnect L1(RWH) => h1 fails
 *
 * The open in step 5 removes the disconnected open h1, and with it h1's
 * byte-range lock, as on Windows: h2 gets RWH. Don't take another
 * byte-range lock: the request could remove the stale lock before the
 * Samba blackbox test can inspect brlock.tdb.
 */
static bool test_durable_v2_open_lock_removed_disconnected(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = NULL;
	struct smb2_create io = {};
	struct smb2_lease ls1 = {};
	struct smb2_lease ls2 = {};
	struct GUID create_guid = GUID_random();
	struct GUID_txt_buf guid_buf = {};
	struct smb2_handle h1 = {};
	struct smb2_handle h2 = {};
	bool h2_open = false;
	struct smb2_lock lck = {};
	struct smb2_lock_element el = {};
	NTSTATUS status;
	const char *fname = NULL;
	bool keep_file = false;
	bool ret = true;
	uint64_t lease1;
	uint64_t lease2;
	uint32_t caps;
	uint32_t lease_state;
	struct smbcli_options options = {};
	bool ok;

	caps = smb2cli_conn_server_capabilities(
		tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	mem_ctx = talloc_new(tctx);
	options = tree->session->transport->options;

	/* The blackbox test needs the file's inode after this test exits. */
	fname = torture_setting_string(tctx, "brlock-test-file", NULL);
	keep_file = fname != NULL;
	if (fname == NULL) {
		const char *guid = GUID_buf_string(&create_guid, &guid_buf);

		fname = talloc_asprintf(mem_ctx, "brlock-%s.dat", guid);
		torture_assert_goto(tctx,
				    fname != NULL,
				    ret,
				    done,
				    "Could not allocate the test file name");
	}

	lease1 = random();
	lease2 = lease1 + 1;
	lease_state = smb2_util_lease_state("RWH");

	smb2_lease_v2_create(&io,
			     &ls1,
			     false /* dir */,
			     fname,
			     lease1,
			     NULL, /* parent lease key */
			     lease_state,
			     0 /* lease epoch */);
	io.in.durable_open_v2 = true;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1 = io.out.file.handle;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open_v2, true);
	ls1.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease1, 0, 0, ls1.lease_epoch);

	status = smb2_util_write(tree, h1, "data", 0, 4);
	CHECK_STATUS(status, NT_STATUS_OK);

	lck.in.locks = &el;
	lck.in.lock_count = 1;
	lck.in.file.handle = h1;
	el.offset = 0;
	el.length = 1;
	el.flags = SMB2_LOCK_FLAG_EXCLUSIVE | SMB2_LOCK_FLAG_FAIL_IMMEDIATELY;
	status = smb2_lock(tree, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* Disconnect without closing h1. */
	TALLOC_FREE(tree);

	ok = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	if (!ok) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	smb2_generic_create(&io,
			    NULL,
			    false /* dir */,
			    fname,
			    NTCREATEX_DISP_OPEN,
			    SMB2_OPLOCK_LEVEL_NONE,
			    0,
			    0);
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_VAL(io.out.create_action, NTCREATEX_ACTION_EXISTED);
	status = smb2_util_close(tree, io.out.file.handle);
	CHECK_STATUS(status, NT_STATUS_OK);

	smb2_lease_v2_create(&io,
			     &ls2,
			     false /* dir */,
			     fname,
			     lease2,
			     NULL, /* parent lease key */
			     lease_state,
			     0 /* lease epoch */);
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = io.out.file.handle;
	h2_open = true;
	CHECK_VAL(io.out.create_action, NTCREATEX_ACTION_EXISTED);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease2, 0, 0, ls2.lease_epoch);

	status = smb2_util_close(tree, h2);
	h2_open = false;
	CHECK_STATUS(status, NT_STATUS_OK);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = &h1;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls1;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

done:
	if (tree != NULL && h2_open) {
		smb2_util_close(tree, h2);
	}

	/*
	 * If the test failed, h1's lock may still be in brlock.tdb.
	 * Keep the file in that case so its file id cannot be reused.
	 */
	if (tree != NULL && ret && !keep_file) {
		smb2_util_unlink(tree, fname);
	}

	TALLOC_FREE(tree);
	TALLOC_FREE(mem_ctx);

	return ret;
}

/**
 * 1. stat open (without lease) => h1
 * 2. durable open with RWH => h2
 * 3. disconnect
 * 4. reconnect
 * 5. durable reconnect RWH => h2
 */
static bool test_durable_v2_open_stat_and_lease(struct torture_context *tctx,
						struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	smb2_generic_create(&io, NULL, false /* dir */, fname,
			    FILE_OPEN_IF, 0, 0, 0);
	io.in.desired_access  = SEC_FILE_READ_ATTRIBUTE;
	io.in.desired_access |= SEC_FILE_WRITE_ATTRIBUTE;
	io.in.desired_access |= SEC_STD_SYNCHRONIZE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_NONE);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);
	h1 = NULL;

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	status = smb2_util_close(tree1, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}

	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree1 != NULL && h2 != NULL) {
		smb2_util_close(tree1, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. non stat open (without a lease) => h1
 * 2. durable open with RWH => h2 => RH
 * 3. disconnect
 * 4. reconnect
 * 5. durable reconnect RH => h2
 */
static bool test_durable_v2_open_nonstat_and_lease(struct torture_context *tctx,
						   struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	smb2_generic_create(&io, NULL, false /* dir */, fname,
			    FILE_OPEN_IF, 0, 0, 0);
	io.in.desired_access  = SEC_FILE_READ_ATTRIBUTE;
	io.in.desired_access |= SEC_FILE_WRITE_ATTRIBUTE;
	io.in.desired_access |= SEC_STD_SYNCHRONIZE;
	/*
	 * SEC_STD_READ_CONTROL means we no longer
	 * have a stat open that would allow a RWH lease
	 */
	io.in.desired_access |= SEC_STD_READ_CONTROL;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_NONE);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key,
		       0, 0, ls.lease_epoch);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);
	h1 = NULL;

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key,
		       0, 0, ls.lease_epoch);

	status = smb2_util_close(tree1, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}

	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree1 != NULL && h2 != NULL) {
		smb2_util_close(tree1, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. stat open with RH lease => h1
 * 2. durable open with RWH => h2 => RH
 * 3. disconnect
 * 4. reconnect
 * 5. durable reconnect RH => h2
 */
static bool test_durable_v2_open_statRH_and_lease(struct torture_context *tctx,
						  struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	smb2_generic_create(&io, NULL, false /* dir */, fname,
			    FILE_OPEN_IF, 0, 0, 0);
	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.desired_access = SEC_FILE_READ_ATTRIBUTE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key,
		       0, 0, ls.lease_epoch);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key,
		       0, 0, ls.lease_epoch);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);
	h1 = NULL;

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key,
		       0, 0, ls.lease_epoch);

	status = smb2_util_close(tree1, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}

	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree1 != NULL && h2 != NULL) {
		smb2_util_close(tree1, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1(RWH) => h1
 * 2. durable open with L1(RWH) => h2
 * 3. disconnect
 * 4. reconnect
 * 5. durable reconnect L1(RWH) => h1
 * 6. durable reconnect L1(RWH) => h2
 */
static bool test_durable_v2_open_two_same_lease(struct torture_context *tctx,
						struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1;
	io.in.create_guid = create_guid1;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	status = smb2_util_close(tree1, *h1);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1 = NULL;

	status = smb2_util_close(tree1, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}

	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree1 != NULL && h2 != NULL) {
		smb2_util_close(tree1, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	talloc_free(mem_ctx);

	return ret;
}

/*
 * Reconnect a disconnected durable v2 open with its lease and close it, so
 * that its byte-range locks go with it. Returns false, and the caller keeps
 * the file, if that fails: the locks of a disconnected open can outlive the
 * file and turn up on a later file with the same file id. name names the open
 * in the warning.
 */
static bool durable_v2_reconnect_close(struct torture_context *tctx,
				       struct smb2_tree *tree,
				       TALLOC_CTX *mem_ctx,
				       const char *fname,
				       const char *name,
				       struct smb2_handle *dh,
				       struct GUID create_guid,
				       struct smb2_lease *ls)
{
	struct smb2_create io = {
		.in.fname = fname,
		.in.durable_handle_v2 = dh,
		.in.create_guid = create_guid,
		.in.lease_request_v2 = ls,
		.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE,
	};
	NTSTATUS status;

	status = smb2_create(tree, mem_ctx, &io);
	if (NT_STATUS_IS_OK(status)) {
		status = smb2_util_close(tree, io.out.file.handle);
	}
	if (!NT_STATUS_IS_OK(status)) {
		torture_warning(tctx, "cleanup: keeping %s, reconnecting and "
				"closing %s failed: %s\n",
				fname, name, nt_errstr(status));
		return false;
	}
	return true;
}

/**
 * 1. durable open with L1(RWH) => h1
 * 2. durable open with L1(RWH) => h2
 * 3. lock byte 0 on h1
 * 4. disconnect
 * 5. reconnect
 * 6. durable reconnect L1(RWH) => h2
 * 7. durable reconnect L1(RWH) => h1
 * 8. unlock byte 0 on h1
 *
 * The RWH lease keeps both opens durable across the disconnect, and h1
 * keeps its lock. h2's reconnect finds h1's lock on the file, which must
 * not stop it, and h1 must then reconnect with its lock, as on Windows.
 */
static bool test_durable_v2_open_two_same_lease_lock(
	struct torture_context *tctx,
	struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = NULL;
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_handle disconnected_h1;
	struct smb2_handle disconnected_h2;
	bool h1_disconnected = false;
	struct smb2_create io;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls;
	struct smb2_lock lck;
	struct smb2_lock_element el;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	mem_ctx = talloc_new(tctx);

	options1 = tree1->session->transport->options;

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	ls.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	ZERO_STRUCT(lck);
	ZERO_STRUCT(el);
	lck.in.locks = &el;
	lck.in.lock_count = 1;
	lck.in.file.handle = *h1;
	el.offset = 0;
	el.length = 1;
	el.flags = SMB2_LOCK_FLAG_EXCLUSIVE | SMB2_LOCK_FLAG_FAIL_IMMEDIATELY;
	status = smb2_lock(tree1, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);
	disconnected_h1 = *h1;
	disconnected_h2 = *h2;
	h1 = NULL;
	h2 = NULL;
	h1_disconnected = true;

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &disconnected_h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &disconnected_h1;
	io.in.create_guid = create_guid1;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	h1_disconnected = false;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease_key,
		       0, 0, ls.lease_epoch);

	/* h1 still holds its lock */
	lck.in.file.handle = *h1;
	el.flags = SMB2_LOCK_FLAG_UNLOCK;
	status = smb2_lock(tree1, &lck);
	CHECK_STATUS(status, NT_STATUS_OK);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}

	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree1 != NULL && h2 != NULL) {
		smb2_util_close(tree1, *h2);
	}

	/*
	 * h1 must not stay disconnected with its lock when the file goes.
	 * h2 holds no lock, and deleting the file purges it.
	 */
	if (tree1 != NULL &&
	    (!h1_disconnected ||
	     durable_v2_reconnect_close(tctx, tree1, mem_ctx, fname, "h1",
					&disconnected_h1, create_guid1, &ls)))
	{
		smb2_deltree(tree1, __func__);
	}

	TALLOC_FREE(tree1);
	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1(RH) => h1
 * 2. durable open with L2(RH) => h2
 * 3. disconnect
 * 4. reconnect
 * 5. durable reconnect L1(RH) => h1
 * 6. durable reconnect L2(RH) => h2
 */
static bool test_durable_v2_open_two_different_leases(struct torture_context *tctx,
						      struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1;
	uint64_t lease_key1;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1 = random();
	smb2_lease_v2_create(&io, &ls1, false /* dir */, fname,
			     lease_key1, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1,
		       0, 0, ls1.lease_epoch);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1;
	io.in.create_guid = create_guid1;
	io.in.lease_request_v2 = &ls1;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1,
		       0, 0, ls1.lease_epoch);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls2;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	status = smb2_util_close(tree1, *h1);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1 = NULL;

	status = smb2_util_close(tree1, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}

	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree1 != NULL && h2 != NULL) {
		smb2_util_close(tree1, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1A(RH) on tree1 => h1a
 * 1. durable open with L1B(RH) on tree1 => h1b
 * 2. disconnect tree1
 * 3. stat open on tree2 => h2
 * 4. reconnect tree1
 * 5. durable reconnect L1A(RH) => h1a
 * 6. durable reconnect L1B(RH) => h1a
 */
static bool test_durable_v2_open_keep_disconnected_rh_with_stat_open(struct torture_context *tctx,
								     struct smb2_tree *tree1,
								     struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1a;
	struct smb2_handle *h1a = NULL;
	struct smb2_handle _h1b;
	struct smb2_handle *h1b = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1a = GUID_random();
	struct GUID create_guid1b = GUID_random();
	struct smb2_lease ls1a;
	uint64_t lease_key1a;
	struct smb2_lease ls1b;
	uint64_t lease_key1b;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1a = random();
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	lease_key1b = random();
	smb2_lease_v2_create(&io, &ls1b, false /* dir */, fname,
			     lease_key1b, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1b;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1b.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	smb2_generic_create(&io, NULL, false /* dir */, fname,
			    FILE_OPEN_IF, 0, 0, 0);
	io.in.desired_access = SEC_FILE_READ_ATTRIBUTE;
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1a;
	io.in.create_guid = create_guid1a;
	io.in.lease_request_v2 = &ls1a;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1b;
	io.in.create_guid = create_guid1b;
	io.in.lease_request_v2 = &ls1b;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	status = smb2_util_close(tree1, *h1a);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1a = NULL;

	status = smb2_util_close(tree1, *h1b);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1b = NULL;

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1a != NULL) {
		smb2_util_close(tree1, *h1a);
	}
	if (tree1 != NULL && h1b != NULL) {
		smb2_util_close(tree1, *h1b);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1A(RH) on tree1 => h1a
 * 1. durable open with L1B(RH) on tree1 => h1b
 * 2. disconnect tree1
 * 3. durable open with L2(RH) on tree2 => h2
 * 4. reconnect tree1
 * 5. durable reconnect L1A(RH) => h1a
 * 6. durable reconnect L1B(RH) => h1a
 */
static bool test_durable_v2_open_keep_disconnected_rh_with_rh_open(struct torture_context *tctx,
								   struct smb2_tree *tree1,
								   struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1a;
	struct smb2_handle *h1a = NULL;
	struct smb2_handle _h1b;
	struct smb2_handle *h1b = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1a = GUID_random();
	struct GUID create_guid1b = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1a;
	uint64_t lease_key1a;
	struct smb2_lease ls1b;
	uint64_t lease_key1b;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1a = random();
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	lease_key1b = random();
	smb2_lease_v2_create(&io, &ls1b, false /* dir */, fname,
			     lease_key1b, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1b;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1b.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1a;
	io.in.create_guid = create_guid1a;
	io.in.lease_request_v2 = &ls1a;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1b;
	io.in.create_guid = create_guid1b;
	io.in.lease_request_v2 = &ls1b;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	status = smb2_util_close(tree1, *h1a);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1a = NULL;

	status = smb2_util_close(tree1, *h1b);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1b = NULL;

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1a != NULL) {
		smb2_util_close(tree1, *h1a);
	}
	if (tree1 != NULL && h1b != NULL) {
		smb2_util_close(tree1, *h1b);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1A(RH) on tree1 => h1a
 * 1. durable open with L1B(RH) on tree1 => h1b
 * 2. disconnect tree1
 * 3. durable open with L2(RWH) on tree2 => h2 => RH
 * 4. reconnect tree1
 * 5. durable reconnect L1A(RH) => h1a
 * 6. durable reconnect L1B(RH) => h1a
 */
static bool test_durable_v2_open_keep_disconnected_rh_with_rwh_open(struct torture_context *tctx,
								    struct smb2_tree *tree1,
								    struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1a;
	struct smb2_handle *h1a = NULL;
	struct smb2_handle _h1b;
	struct smb2_handle *h1b = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1a = GUID_random();
	struct GUID create_guid1b = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1a;
	uint64_t lease_key1a;
	struct smb2_lease ls1b;
	uint64_t lease_key1b;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1a = random();
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	lease_key1b = random();
	smb2_lease_v2_create(&io, &ls1b, false /* dir */, fname,
			     lease_key1b, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1b;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1b.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1a;
	io.in.create_guid = create_guid1a;
	io.in.lease_request_v2 = &ls1a;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1b;
	io.in.create_guid = create_guid1b;
	io.in.lease_request_v2 = &ls1b;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	status = smb2_util_close(tree1, *h1a);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1a = NULL;

	status = smb2_util_close(tree1, *h1b);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1b = NULL;

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1a != NULL) {
		smb2_util_close(tree1, *h1a);
	}
	if (tree1 != NULL && h1b != NULL) {
		smb2_util_close(tree1, *h1b);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1(RWH) on tree1 => h1
 * 2. disconnect tree1
 * 3. stat open on tree2 => h2
 * 4. reconnect tree1
 * 5. durable reconnect L1(RWH) => h1
 */
static bool test_durable_v2_open_keep_disconnected_rwh_with_stat_open(struct torture_context *tctx,
								      struct smb2_tree *tree1,
								      struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1 = GUID_random();
	struct smb2_lease ls1;
	uint64_t lease_key1;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1 = random();
	smb2_lease_v2_create(&io, &ls1, false /* dir */, fname,
			     lease_key1, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key1,
		       0, 0, ls1.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	smb2_generic_create(&io, NULL, false /* dir */, fname,
			    FILE_OPEN_IF, 0, 0, 0);
	io.in.desired_access = SEC_FILE_READ_ATTRIBUTE;
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1;
	io.in.create_guid = create_guid1;
	io.in.lease_request_v2 = &ls1;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);

	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_LEASE_V2(&io, "RWH", true, lease_key1,
		       0, 0, ls1.lease_epoch);

	status = smb2_util_close(tree1, *h1);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1 = NULL;

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1(RWH) on tree1 => h1
 * 2. disconnect tree1
 * 3. durable open with L2(RWH) on tree2 => h2
 * 4. reconnect tree1
 * 5. durable reconnect L1(RH) => h1 => not found
 */
static bool test_durable_v2_open_purge_disconnected_rwh_with_rwh_open(struct torture_context *tctx,
								      struct smb2_tree *tree1,
								      struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1;
	uint64_t lease_key1;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1 = random();
	smb2_lease_v2_create(&io, &ls1, false /* dir */, fname,
			     lease_key1, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key1,
		       0, 0, ls1.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1;
	io.in.create_guid = create_guid1;
	io.in.lease_request_v2 = &ls1;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;
	ls1.lease_state = smb2_util_lease_state("RH");

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1(RWH) on tree1 => h1
 * 2. disconnect tree1
 * 3. durable open with L2(RH) on tree2 => h2
 * 4. reconnect tree1
 * 5. durable reconnect L1(RH) => h1 => not found
 */
static bool test_durable_v2_open_purge_disconnected_rwh_with_rh_open(struct torture_context *tctx,
								     struct smb2_tree *tree1,
								     struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1;
	struct smb2_handle *h1 = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1;
	uint64_t lease_key1;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1 = random();
	smb2_lease_v2_create(&io, &ls1, false /* dir */, fname,
			     lease_key1, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RWH", true, lease_key1,
		       0, 0, ls1.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1;
	io.in.create_guid = create_guid1;
	io.in.lease_request_v2 = &ls1;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;
	ls1.lease_state = smb2_util_lease_state("RH");

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1A(RH) on tree1 => h1a
 * 2. durable open with L1B(RH) on tree1 => h1b
 * 3. disconnect tree1
 * 4. open with SHARE_NONE on tree2 => h2
 * 5. reconnect tree1
 * 6. durable reconnect L1A(RH) => not found
 * 7. durable reconnect L1B(RH) => not found
 */
static bool test_durable_v2_open_purge_disconnected_rh_with_share_none_open(struct torture_context *tctx,
									    struct smb2_tree *tree1,
									    struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1a;
	struct smb2_handle *h1a = NULL;
	struct smb2_handle _h1b;
	struct smb2_handle *h1b = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1a = GUID_random();
	struct GUID create_guid1b = GUID_random();
	struct smb2_lease ls1a;
	uint64_t lease_key1a;
	struct smb2_lease ls1b;
	uint64_t lease_key1b;
	bool ret = true;
	struct smbcli_options options1;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options1 = tree1->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1a = random();
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	lease_key1b = random();
	smb2_lease_v2_create(&io, &ls1b, false /* dir */, fname,
			     lease_key1b, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1b;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1b.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree1);

	CHECK_NO_BREAK(tctx);

	smb2_generic_create_share(&io, &ls1a, false /* dir */, fname,
				  NTCREATEX_DISP_OPEN_IF,
				  FILE_SHARE_NONE,
				  SMB2_OPLOCK_LEVEL_NONE, 0, 0);
	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false);
	CHECK_VAL(io.out.persistent_open, false);

	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options1, &tree1)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1a;
	io.in.create_guid = create_guid1a;
	io.in.lease_request_v2 = &ls1a;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	h1a = NULL;

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h1b;
	io.in.create_guid = create_guid1b;
	io.in.lease_request_v2 = &ls1b;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	h1b = NULL;

	status = smb2_util_close(tree2, *h2);
	CHECK_STATUS(status, NT_STATUS_OK);
	h2 = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1a != NULL) {
		smb2_util_close(tree1, *h1a);
	}
	if (tree1 != NULL && h1b != NULL) {
		smb2_util_close(tree1, *h1b);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1A(RH) on tree1 => h1a
 * 2. durable open with L1B(RH) on tree1 => h1b
 * 3. durable open with L2(RH) on tree2 => h2
 * 4. disconnect tree2
 * 5.1 write to h1a
 * 5.2 lease break to NONE for L1B (ack requested, but ignored)
 * 6. reconnect tree2
 * 7. durable reconnect L2(RH) => h2 => not found
 * 8. close h1a
 * 9. durable open with L1A(RWH) on tree1 => h1a only RH
 */
static bool test_durable_v2_open_purge_disconnected_rh_with_write(struct torture_context *tctx,
								  struct smb2_tree *tree1,
								  struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[256];
	struct smb2_handle dh;
	struct smb2_handle _h1a;
	struct smb2_handle *h1a = NULL;
	struct smb2_handle _h1b;
	struct smb2_handle *h1b = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1a = GUID_random();
	struct GUID create_guid1b = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1a;
	uint64_t lease_key1a;
	struct smb2_lease ls1b;
	uint64_t lease_key1b;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	struct smb2_write wrt;
	bool ret = true;
	struct smbcli_options options2;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options2 = tree2->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	lease_key1a = random();
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	lease_key1b = random();
	smb2_lease_v2_create(&io, &ls1b, false /* dir */, fname,
			     lease_key1b, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1b;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1b.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree2);

	CHECK_NO_BREAK(tctx);
	lease_break_info.lease_skip_ack = true;

	ZERO_STRUCT(wrt);
	wrt.in.file.handle = *h1a;
	wrt.in.offset = 0;
	wrt.in.data = data_blob_string_const("data");
	status = smb2_write(tree1, &wrt);
	CHECK_STATUS(status, NT_STATUS_OK);

	ls1b.lease_epoch += 1;
	CHECK_BREAK_INFO_V2(tree1->session->transport,
			    "RH", "", lease_key1b, ls1b.lease_epoch);
	torture_reset_lease_break_info(tctx, &lease_break_info);
	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options2, &tree2)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls2;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	h2 = NULL;

	status = smb2_util_close(tree1, *h1a);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1a = NULL;

	/*
	 * Now there's only lease_key2 with state NONE
	 *
	 * And that means an additional open still
	 * only gets RH...
	 */
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RHW"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_VAL(io.out.create_action, NTCREATEX_ACTION_EXISTED);
	CHECK_VAL(io.out.size, wrt.in.data.length);
	CHECK_VAL(io.out.file_attr, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	status = smb2_util_close(tree1, *h1a);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1a = NULL;

	status = smb2_util_close(tree1, *h1b);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1b = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1a != NULL) {
		smb2_util_close(tree1, *h1a);
	}
	if (tree1 != NULL && h1b != NULL) {
		smb2_util_close(tree1, *h1b);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * 1. durable open with L1A(RH) on tree1 => h1a
 * 2. durable open with L1B(RH) on tree1 => h1b
 * 3. durable open with L2(RH) on tree2 => h2
 * 4. disconnect tree2
 * 5.1 rename h1a
 * 5.2 lease break to R for L1B (ack requested, and required)
 * 6. reconnect tree2
 * 7. durable reconnect L2(RH) => h2 => not found
 */
static bool test_durable_v2_open_purge_disconnected_rh_with_rename(struct torture_context *tctx,
								   struct smb2_tree *tree1,
								   struct smb2_tree *tree2)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	NTSTATUS status;
	char fname[128];
	char fname_renamed[140];
	struct smb2_handle dh;
	struct smb2_handle _h1a;
	struct smb2_handle *h1a = NULL;
	struct smb2_handle _h1b;
	struct smb2_handle *h1b = NULL;
	struct smb2_handle _h2;
	struct smb2_handle *h2 = NULL;
	struct smb2_create io;
	struct GUID create_guid1a = GUID_random();
	struct GUID create_guid1b = GUID_random();
	struct GUID create_guid2 = GUID_random();
	struct smb2_lease ls1a;
	uint64_t lease_key1a;
	struct smb2_lease ls1b;
	uint64_t lease_key1b;
	struct smb2_lease ls2;
	uint64_t lease_key2;
	union smb_setfileinfo sinfo;
	bool ret = true;
	struct smbcli_options options2;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree1->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options2 = tree2->session->transport->options;

	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	smb2_deltree(tree1, __func__);
	status = torture_smb2_testdir(tree1, __func__, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree1, dh);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 128, "%s\\file_%s.dat",
		 __func__, generate_random_str(tctx, 8));
	snprintf(fname_renamed, 140, "%s.renamed", fname);

	smb2_util_unlink(tree1, fname);
	smb2_util_unlink(tree1, fname_renamed);

	lease_key1a = random();
	smb2_lease_v2_create(&io, &ls1a, false /* dir */, fname,
			     lease_key1a, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1a;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1a = io.out.file.handle;
	h1a = &_h1a;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1a.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1a,
		       0, 0, ls1a.lease_epoch);

	lease_key1b = random();
	smb2_lease_v2_create(&io, &ls1b, false /* dir */, fname,
			     lease_key1b, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid1b;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1b = io.out.file.handle;
	h1b = &_h1b;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls1b.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key1b,
		       0, 0, ls1b.lease_epoch);

	lease_key2 = random();
	smb2_lease_v2_create(&io, &ls2, false /* dir */, fname,
			     lease_key2, 0, /* parent lease key */
			     smb2_util_lease_state("RH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid2;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	ls2.lease_epoch += 1;
	CHECK_LEASE_V2(&io, "RH", true, lease_key2,
		       0, 0, ls2.lease_epoch);

	CHECK_NO_BREAK(tctx);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree2);

	CHECK_NO_BREAK(tctx);

	ZERO_STRUCT(sinfo);
	sinfo.rename_information.level = RAW_SFILEINFO_RENAME_INFORMATION;
	sinfo.rename_information.in.file.handle = *h1a;
	sinfo.rename_information.in.overwrite = 0;
	sinfo.rename_information.in.root_fid = 0;
	sinfo.rename_information.in.new_name = fname_renamed;
	status = smb2_setinfo_file(tree1, &sinfo);
	CHECK_STATUS(status, NT_STATUS_OK);

	ls1b.lease_epoch += 1;
	CHECK_BREAK_INFO_V2(tree1->session->transport,
			    "RH", "R", lease_key1b, ls1b.lease_epoch);
	torture_reset_lease_break_info(tctx, &lease_break_info);
	CHECK_NO_BREAK(tctx);

	if (!torture_smb2_connection_ext(tctx, 0, &options2, &tree2)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	tree2->session->transport->lease.handler = torture_lease_handler;
	tree2->session->transport->lease.private_data = tree2;

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h2;
	io.in.create_guid = create_guid2;
	io.in.lease_request_v2 = &ls2;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	status = smb2_create(tree2, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	h2 = NULL;

	status = smb2_util_close(tree1, *h1a);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1a = NULL;

	status = smb2_util_close(tree1, *h1b);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1b = NULL;

	CHECK_NO_BREAK(tctx);

done:
	if (tree1 != NULL) {
		smb2_keepalive(tree1->session->transport);
	}
	if (tree2 != NULL) {
		smb2_keepalive(tree2->session->transport);
	}
	if (tree1 != NULL && h1a != NULL) {
		smb2_util_close(tree1, *h1a);
	}
	if (tree1 != NULL && h1b != NULL) {
		smb2_util_close(tree1, *h1b);
	}
	if (tree2 != NULL && h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
		smb2_util_unlink(tree1, fname_renamed);
		smb2_deltree(tree1, __func__);

		TALLOC_FREE(tree1);
	}

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * Test durable request / reconnect with AppInstanceId
 */
bool test_durable_v2_open_app_instance(struct torture_context *tctx,
				       struct smb2_tree *tree1,
				       struct smb2_tree *tree2)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h1, _h2;
	struct smb2_handle *h1 = NULL, *h2 = NULL;
	struct smb2_create io1, io2;
	bool ret = true;
	struct GUID create_guid_1 = GUID_random();
	struct GUID create_guid_2 = GUID_random();
	struct GUID app_instance_id = GUID_random();

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "durable_v2_open_app_instance_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree1, fname);

	ZERO_STRUCT(break_info);
	tree1->session->transport->oplock.handler = torture_oplock_handler;
	tree1->session->transport->oplock.private_data = tree1;

	smb2_oplock_create_share(&io1, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io1.in.durable_open = false;
	io1.in.durable_open_v2 = true;
	io1.in.persistent_open = false;
	io1.in.create_guid = create_guid_1;
	io1.in.app_instance_id = &app_instance_id;
	io1.in.timeout = UINT32_MAX;

	status = smb2_create(tree1, mem_ctx, &io1);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h1 = io1.out.file.handle;
	h1 = &_h1;
	CHECK_CREATED(&io1, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io1.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io1.out.durable_open, false);
	CHECK_VAL(io1.out.durable_open_v2, true);
	CHECK_VAL(io1.out.persistent_open, false);
	CHECK_VAL(io1.out.timeout, 300*1000);

	/*
	 * try to open the file as durable from a second tree with
	 * a different create guid but the same app_instance_id
	 * while the first handle is still open.
	 */

	smb2_oplock_create_share(&io2, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io2.in.durable_open = false;
	io2.in.durable_open_v2 = true;
	io2.in.persistent_open = false;
	io2.in.create_guid = create_guid_2;
	io2.in.app_instance_id = &app_instance_id;
	io2.in.timeout = UINT32_MAX;

	status = smb2_create(tree2, mem_ctx, &io2);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h2 = io2.out.file.handle;
	h2 = &_h2;
	CHECK_CREATED(&io2, EXISTED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io2.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io2.out.durable_open, false);
	CHECK_VAL(io2.out.durable_open_v2, true);
	CHECK_VAL(io2.out.persistent_open, false);
	CHECK_VAL(io2.out.timeout, 300*1000);

	CHECK_VAL(break_info.count, 0);

	status = smb2_util_close(tree1, *h1);
	CHECK_STATUS(status, NT_STATUS_FILE_CLOSED);
	h1 = NULL;

done:
	if (h1 != NULL) {
		smb2_util_close(tree1, *h1);
	}
	if (h2 != NULL) {
		smb2_util_close(tree2, *h2);
	}

	smb2_util_unlink(tree2, fname);

	talloc_free(tree1);
	talloc_free(tree2);

	talloc_free(mem_ctx);

	return ret;
}


/**
 * basic persistent open test.
 *
 * This test tests durable open with all possible oplock types.
 */

struct durable_open_vs_oplock persistent_open_oplock_ca_table[NUM_OPLOCK_OPEN_TESTS] =
{
	{ "", "", true, true },
	{ "", "R", true, true },
	{ "", "W", true, true },
	{ "", "D", true, true },
	{ "", "RD", true, true },
	{ "", "RW", true, true },
	{ "", "WD", true, true },
	{ "", "RWD", true, true },

	{ "s", "", true, true },
	{ "s", "R", true, true },
	{ "s", "W", true, true },
	{ "s", "D", true, true },
	{ "s", "RD", true, true },
	{ "s", "RW", true, true },
	{ "s", "WD", true, true },
	{ "s", "RWD", true, true },

	{ "x", "", true, true },
	{ "x", "R", true, true },
	{ "x", "W", true, true },
	{ "x", "D", true, true },
	{ "x", "RD", true, true },
	{ "x", "RW", true, true },
	{ "x", "WD", true, true },
	{ "x", "RWD", true, true },

	{ "b", "", true, true },
	{ "b", "R", true, true },
	{ "b", "W", true, true },
	{ "b", "D", true, true },
	{ "b", "RD", true, true },
	{ "b", "RW", true, true },
	{ "b", "WD", true, true },
	{ "b", "RWD", true, true },
};

bool test_persistent_open_oplock(struct torture_context *tctx,
				 struct smb2_tree *tree)
{
	char fname[256];
	bool ret = true;
	uint32_t share_capabilities;
	bool share_is_ca = false;
	struct durable_open_vs_oplock *table;

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "persistent_open_oplock_%s.dat", generate_random_str(tctx, 8));

	share_capabilities = smb2cli_tcon_capabilities(tree->smbXcli);
	share_is_ca = share_capabilities & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY;

	if (share_is_ca) {
		table = persistent_open_oplock_ca_table;
	} else {
		table = durable_open_vs_oplock_table;
	}

	ret = test_durable_v2_open_oplock_table(tctx, tree, fname,
						true, /* request_persistent */
						table,
						NUM_OPLOCK_OPEN_TESTS);

	talloc_free(tree);

	return ret;
}

/**
 * basic persistent handle open test.
 * persistent state should only be granted when requested
 * along with a batch oplock or a handle lease.
 *
 * This test tests persistent open with all valid lease types.
 */

struct durable_open_vs_lease persistent_open_lease_ca_table[NUM_LEASE_OPEN_TESTS] =
{
	{ "", "", true, true },
	{ "", "R", true, true },
	{ "", "W", true, true },
	{ "", "D", true, true },
	{ "", "RW", true, true },
	{ "", "RD", true, true },
	{ "", "WD", true, true },
	{ "", "RWD", true, true },

	{ "R", "", true, true },
	{ "R", "R", true, true },
	{ "R", "W", true, true },
	{ "R", "D", true, true },
	{ "R", "RW", true, true },
	{ "R", "RD", true, true },
	{ "R", "DW", true, true },
	{ "R", "RWD", true, true },

	{ "RW", "", true, true },
	{ "RW", "R", true, true },
	{ "RW", "W", true, true },
	{ "RW", "D", true, true },
	{ "RW", "RW", true, true },
	{ "RW", "RD", true, true },
	{ "RW", "WD", true, true },
	{ "RW", "RWD", true, true },

	{ "RH", "", true, true },
	{ "RH", "R", true, true },
	{ "RH", "W", true, true },
	{ "RH", "D", true, true },
	{ "RH", "RW", true, true },
	{ "RH", "RD", true, true },
	{ "RH", "WD", true, true },
	{ "RH", "RWD", true, true },

	{ "RHW", "", true, true },
	{ "RHW", "R", true, true },
	{ "RHW", "W", true, true },
	{ "RHW", "D", true, true },
	{ "RHW", "RW", true, true },
	{ "RHW", "RD", true, true },
	{ "RHW", "WD", true, true },
	{ "RHW", "RWD", true, true },
};

bool test_persistent_open_lease(struct torture_context *tctx,
				struct smb2_tree *tree)
{
	char fname[256];
	bool ret = true;
	uint32_t caps;
	uint32_t share_capabilities;
	bool share_is_ca;
	bool share_is_so;
	struct durable_open_vs_lease *table;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "persistent_open_lease_%s.dat", generate_random_str(tctx, 8));

	share_capabilities = smb2cli_tcon_capabilities(tree->smbXcli);
	share_is_ca = share_capabilities & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY;
	share_is_so = share_capabilities & SMB2_SHARE_CAP_SCALEOUT;

	if (share_is_ca) {
		table = persistent_open_lease_ca_table;
	} else {
		table = durable_open_vs_lease_table;
	}

	ret = test_durable_v2_open_lease_table(tctx, tree, fname,
					       true, /* request_persistent */
					       share_is_so,
					       table,
					       NUM_LEASE_OPEN_TESTS);

	talloc_free(tree);

	return ret;
}

/**
 * setfileinfo test for doing a durable open
 * create the file with lease and durable handle,
 * write to it (via set end-of-file), tcp disconnect,
 * reconnect, do a durable reopen - should succeed.
 *
 * BUG: https://bugzilla.samba.org/show_bug.cgi?id=15022
 */
bool test_durable_v2_setinfo(struct torture_context *tctx,
					   struct smb2_tree *tree)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	union smb_setfileinfo si;
	struct GUID create_guid = GUID_random();
	struct smb2_lease ls;
	uint64_t lease_key;
	bool ret = true;
	struct smbcli_options options;
	uint32_t caps;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	options = tree->session->transport->options;

	smb2_deltree(tree, __func__);
	status = torture_smb2_testdir(tree, __func__, &_h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed\n");
	smb2_util_close(tree, _h);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname, 256, "%s\\durable_v2_setinfo%s.dat",
		 __func__, generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	lease_key = random();
	smb2_lease_v2_create(&io, &ls, false /* dir */, fname,
			     lease_key, 0, /* parent lease key */
			     smb2_util_lease_state("RWH"), 0 /* lease epoch */);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_CREATED(&io, CREATED, FILE_ATTRIBUTE_ARCHIVE);
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.timeout, 300*1000);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[1], ~lease_key);

	/*
	 * Set EOF to 0x100000.
	 * Mimics an Apple client test, but most importantly
	 * causes the mtime timestamp on disk to be updated.
	 */
	ZERO_STRUCT(si);
	si.generic.level = SMB_SFILEINFO_END_OF_FILE_INFORMATION;
	si.generic.in.file.handle = io.out.file.handle;
	si.end_of_file_info.in.size = 0x100000;
	status = smb2_setinfo_file(tree, &si);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* disconnect, reconnect and then do durable reopen */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * Now for a succeeding reconnect:
	 */

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	io.in.lease_request_v2 = &ls;
	io.in.oplock_level = SMB2_OPLOCK_LEVEL_LEASE;

	/* the requested lease state is irrelevant */
	ls.lease_state = smb2_util_lease_state("");

	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	CHECK_VAL(io.out.create_action, NTCREATEX_ACTION_EXISTED);
	CHECK_VAL(io.out.size, 0x100000);				\
	CHECK_VAL(io.out.durable_open, false);
	CHECK_VAL(io.out.durable_open_v2, false); /* no dh2q response blob */
	CHECK_VAL(io.out.persistent_open, false);
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[0], lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_key.data[1], ~lease_key);
	CHECK_VAL(io.out.lease_response_v2.lease_state,
		  smb2_util_lease_state("RWH"));
	CHECK_VAL(io.out.lease_response_v2.lease_flags, 0);
	CHECK_VAL(io.out.lease_response_v2.lease_duration, 0);
	_h = io.out.file.handle;
	h = &_h;

done:

	if (h != NULL) {
		smb2_util_close(tree, *h);
	}

	smb2_util_unlink(tree, fname);
	smb2_deltree(tree, __func__);

	talloc_free(tree);

	talloc_free(mem_ctx);

	return ret;
}

static bool test_reconnect_twice(struct torture_context *tctx,
				 struct smb2_tree *tree,
				 struct smb2_tree *tree2)
{
       NTSTATUS status;
       TALLOC_CTX *mem_ctx = talloc_new(tctx);
       char fname[256];
       struct smb2_handle _h;
       struct smb2_handle *h = NULL;
       struct smb2_create io;
       struct GUID create_guid = GUID_random();
       struct smbcli_options options;
       uint64_t previous_session_id;
       uint8_t b = 0;
       bool ret = true;
       bool ok;

       options = tree->session->transport->options;
       previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

       /* Choose a random name in case the state is left a little funky. */
       snprintf(fname,
                sizeof(fname),
                "durable_v2_reconnect_delay_%s.dat",
                generate_random_str(tctx, 8));

       smb2_util_unlink(tree, fname);

       smb2_oplock_create_share(&io, fname,
                                smb2_util_share_access(""),
                                smb2_util_oplock_level("b"));
       io.in.durable_open = false;
       io.in.durable_open_v2 = true;
       io.in.persistent_open = false;
       io.in.create_guid = create_guid;
       io.in.timeout = 5000;

       status = smb2_create(tree, mem_ctx, &io);
       CHECK_STATUS(status, NT_STATUS_OK);

       _h = io.out.file.handle;
       h = &_h;
       CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
       CHECK_VAL(io.out.durable_open_v2, true);

       status = smb2_util_write(tree, *h, &b, 0, 1);
       CHECK_STATUS(status, NT_STATUS_OK);

       /* disconnect, leaving the durable open */
       TALLOC_FREE(tree);
       h = NULL;

       /*
	* Getting us closer to the time the Durable Handle scavenger fires: in
	* one second it will go off...
	*/
       sleep(4);

       ok = torture_smb2_connection_ext(tctx, previous_session_id,
                                        &options, &tree);
       torture_assert_goto(tctx, ok, ret, done, "couldn't reconnect, bailing\n");

       ZERO_STRUCT(io);
       io.in.fname = fname;
       io.in.durable_open_v2 = false;
       io.in.durable_handle_v2 = &_h;
       io.in.create_guid = create_guid;

       status = smb2_create(tree, mem_ctx, &io);
       CHECK_STATUS(status, NT_STATUS_OK);
       CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
       _h = io.out.file.handle;
       h = &_h;

       /* Second disconnect, leaving the durable open */
       TALLOC_FREE(tree);
       h = NULL;

       /*
	* Sleep longer then remaining first timeout and check if the
	* scavenger time started by the first disconnect wipes the handle.
	*/
       sleep(2);

       ok = torture_smb2_connection_ext(tctx, previous_session_id,
                                        &options, &tree);
       torture_assert_goto(tctx, ok, ret, done, "couldn't reconnect, bailing\n");

       ZERO_STRUCT(io);
       io.in.fname = fname;
       io.in.durable_open_v2 = false;
       io.in.durable_handle_v2 = &_h;
       io.in.create_guid = create_guid;

       status = smb2_create(tree, mem_ctx, &io);
       CHECK_STATUS(status, NT_STATUS_OK);
       CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
       _h = io.out.file.handle;
       h = &_h;

done:
       if (h != NULL) {
               smb2_util_close(tree, *h);
       }
       smb2_util_unlink(tree2, fname);
       talloc_free(mem_ctx);
       return ret;
}

/*
 * Reconnecting a durable v2 handle with a v1 request is valid. A v1 request
 * carries no create GUID, so the one stored with the open record has to
 * survive the reconnect.
 *
 * Do a second reconnect as v2 to further verify the earlier v1 reconnect
 * maintained the original create GUID.
 */
static bool test_durable_v2_open_replay_cache_reconnect_v1(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	NTSTATUS status;
	bool ret = true;

	snprintf(fname, sizeof(fname), "replay_cache_reconnect_v1_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_VAL(io.out.durable_open_v2, true);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection(tctx, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	/* the path name is ignored by the server */
	io.in.fname = fname;
	io.in.durable_handle = h; /* durable v1 reconnect request */
	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	_h = io.out.file.handle;
	h = &_h;

	/* disconnect once more, still leaving the durable open */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection(tctx, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * The create GUID of the original create still has to match, so this
	 * fails with NT_STATUS_OBJECT_NAME_NOT_FOUND if the v1 reconnect above
	 * overwrote it.
	 */
	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;

	status = smb2_util_close(tree, *h);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = NULL;

done:
	if (tree != NULL) {
		if (h != NULL) {
			smb2_util_close(tree, *h);
		}
		smb2_util_unlink(tree, fname);
	}
	talloc_free(mem_ctx);
	return ret;
}

/*
 * A durable v2 handle reconnected with a v2 request. The reconnected open is a
 * fresh one in the server, it has to pick the replay-cache record of the
 * original create back up and remove it on the final close.
 */
static bool test_durable_v2_open_replay_cache_reconnect_v2(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	NTSTATUS status;
	bool ret = true;

	snprintf(fname, sizeof(fname), "replay_cache_reconnect_v2_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;
	CHECK_VAL(io.out.durable_open_v2, true);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection(tctx, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_handle_v2 = h;
	io.in.create_guid = create_guid;
	h = NULL;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	_h = io.out.file.handle;
	h = &_h;

	status = smb2_util_close(tree, *h);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = NULL;

done:
	if (tree != NULL) {
		if (h != NULL) {
			smb2_util_close(tree, *h);
		}
		smb2_util_unlink(tree, fname);
	}
	talloc_free(mem_ctx);
	return ret;
}

/*
 * A durable v2 request without an oplock or a lease. No durable handle is
 * granted, but a replay-cache record is stored all the same, and closing the
 * handle has to remove it again.
 * A replay recovers a lost create response, whether the open is durable or not.
 *
 * This passes on its own, samba3.blackbox.replay_cache_records compares the
 * replay-cache records in smbXsrv_open_global.tdb before and after the test to
 * detect stale records.
 */
static bool test_durable_v2_open_replay_cache_no_durable(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_create io;
	NTSTATUS status;
	bool ret = true;

	snprintf(fname, sizeof(fname), "replay_cache_no_durable_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access("RWD"),
				 smb2_util_oplock_level(""));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = GUID_random();
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	/*
	 * Without an oplock or a lease there is nothing to base a
	 * durable handle on.
	 */
	CHECK_VAL(io.out.durable_open_v2, false);

	status = smb2_util_close(tree, io.out.file.handle);
	CHECK_STATUS(status, NT_STATUS_OK);

done:
	smb2_util_unlink(tree, fname);
	talloc_free(mem_ctx);
	return ret;
}

/*
 * Durable v2 that is not closed: the connection is dropped and the
 * server tears the opens down itself.
 *
 * When closing a handle, the close carries the file id, and looking that up
 * already removes the replay-cache record. Abandoning the handle leaves
 * smbXsrv_open_close() as the only thing that can remove it.
 *
 * This passes on its own, samba3.blackbox.replay_cache_records compares the
 * replay-cache records in smbXsrv_open_global.tdb before and after the test to
 * detect stale records.
 */
static bool test_durable_v2_open_replay_cache_abandon(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_create io;
	NTSTATUS status;
	bool ret = true;

	snprintf(fname, sizeof(fname), "replay_cache_abandon_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access("RWD"),
				 smb2_util_oplock_level(""));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = GUID_random();
	io.in.timeout = UINT32_MAX;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_VAL(io.out.durable_open_v2, false);

	/* drop the connection and let the server clean up after us */
	TALLOC_FREE(tree);

	if (!torture_smb2_connection(tctx, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

done:
	if (tree != NULL) {
		smb2_util_unlink(tree, fname);
	}
	talloc_free(mem_ctx);
	return ret;
}

/*
 * A durable v2 request with an all-zero create GUID. Opening and closing the
 * file twice in a row has to work both times.
 */
static bool test_durable_v2_open_replay_cache_zero_guid(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_create io;
	NTSTATUS status;
	bool ret = true;
	int i;

	snprintf(fname, sizeof(fname), "replay_cache_zero_guid_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	for (i = 0; i < 2; i++) {
		smb2_oplock_create_share(&io, fname,
					 smb2_util_share_access("RWD"),
					 smb2_util_oplock_level(""));
		io.in.durable_open = false;
		io.in.durable_open_v2 = true;
		io.in.persistent_open = false;
		io.in.create_guid = GUID_zero();
		io.in.timeout = UINT32_MAX;

		status = smb2_create(tree, mem_ctx, &io);
		CHECK_STATUS(status, NT_STATUS_OK);

		status = smb2_util_close(tree, io.out.file.handle);
		CHECK_STATUS(status, NT_STATUS_OK);
	}

done:
	smb2_util_unlink(tree, fname);
	talloc_free(mem_ctx);
	return ret;
}

/*
 * Leave a disconnected durable handle on durable_v2_file_id.dat behind.
 * samba3.blackbox.durable_file_id passes the create GUID in
 * torture:create_guid and checks the file id and name hash in the open record.
 */
static bool test_durable_v2_open_file_id_disconnect(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	const char *fname = "durable_v2_file_id.dat";
	const char *guid_str = NULL;
	struct smb2_create io;
	struct GUID create_guid;
	NTSTATUS status;
	bool ret = true;

	guid_str = torture_setting_string(tctx, "create_guid", NULL);
	if (guid_str == NULL) {
		torture_skip(tctx, "only run by samba3.blackbox.durable_file_id\n");
	}
	status = GUID_from_string(guid_str, &create_guid);
	CHECK_STATUS(status, NT_STATUS_OK);

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = 10000;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_VAL(io.out.durable_open_v2, true);

	/* disconnect, leaving the durable handle */
	TALLOC_FREE(tree);

done:
	talloc_free(mem_ctx);
	return ret;
}

/*
 * A reconnect that is rejected by the lease check, after the file was
 * reopened, must not extend the lifetime of the handle.
 *
 * Reject a reconnect every 500ms for twice the handle timeout, then check the
 * handle expired on time.
 */
static bool test_durable_v2_open_reconnect_reject_no_renew(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smbcli_options options = tree->session->transport->options;
	char fname[256];
	struct smb2_handle h = {};
	struct smb2_create io;
	struct smb2_lease ls;
	struct GUID create_guid = GUID_random();
	uint64_t lease_key = random();
	int timeout_s = 5;
	struct timespec ts1;
	struct timespec ts2;
	uint32_t caps;
	NTSTATUS status;
	bool ret = true;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	snprintf(fname, sizeof(fname), "reconnect_reject_no_renew_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_lease_v2_create(&io, &ls, false, fname, lease_key, 0,
			     smb2_util_lease_state("RWH"), 0);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = timeout_s * 1000;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h = io.out.file.handle;
	CHECK_VAL(io.out.durable_open_v2, true);
	CHECK_VAL(io.out.timeout, timeout_s * 1000);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);
	clock_gettime_mono(&ts1);

	if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
		torture_warning(tctx, "couldn't reconnect, bailing\n");
		ret = false;
		goto done;
	}

	/*
	 * A wrong lease key is only noticed after the file was reopened. Once
	 * the handle expires the same request is answered with the same
	 * error, so the loop does not have to tell the two apart.
	 */
	while (true) {
		clock_gettime_mono(&ts2);
		if (timespec_elapsed2(&ts1, &ts2) > (double)(timeout_s * 2)) {
			break;
		}

		smb_msleep(500);

		smb2_lease_v2_create(&io, &ls, false, fname, lease_key + 1, 0,
				     smb2_util_lease_state("RWH"), 0);
		io.in.durable_handle_v2 = &h;
		io.in.create_guid = create_guid;

		status = smb2_create(tree, mem_ctx, &io);
		if (NT_STATUS_IS_OK(status)) {
			smb2_util_close(tree, io.out.file.handle);
		}
		CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	}

	/*
	 * The handle was disconnected more than twice its timeout ago, so it
	 * has to be gone.
	 */
	smb2_lease_v2_create(&io, &ls, false, fname, lease_key, 0,
			     smb2_util_lease_state("RWH"), 0);
	io.in.durable_handle_v2 = &h;
	io.in.create_guid = create_guid;

	status = smb2_create(tree, mem_ctx, &io);
	if (NT_STATUS_IS_OK(status)) {
		smb2_util_close(tree, io.out.file.handle);
	}
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

done:
	if (tree != NULL) {
		smb2_util_unlink(tree, fname);
	}
	talloc_free(mem_ctx);
	return ret;
}

struct torture_suite *torture_smb2_durable_v2_open_init(TALLOC_CTX *ctx)
{
	struct torture_suite *suite =
	    torture_suite_create(ctx, "durable-v2-open");

	torture_suite_add_1smb2_test(suite, "create-blob", test_durable_v2_open_create_blob);
	torture_suite_add_1smb2_test(suite, "replay-cache-reconnect-v1", test_durable_v2_open_replay_cache_reconnect_v1);
	torture_suite_add_1smb2_test(suite, "replay-cache-reconnect-v2", test_durable_v2_open_replay_cache_reconnect_v2);
	torture_suite_add_1smb2_test(suite, "replay-cache-no-durable", test_durable_v2_open_replay_cache_no_durable);
	torture_suite_add_1smb2_test(suite, "replay-cache-abandon", test_durable_v2_open_replay_cache_abandon);
	torture_suite_add_1smb2_test(suite, "replay-cache-zero-guid", test_durable_v2_open_replay_cache_zero_guid);
	torture_suite_add_1smb2_test(suite, "open-oplock", test_durable_v2_open_oplock);
	torture_suite_add_1smb2_test(suite, "open-lease", test_durable_v2_open_lease);
	torture_suite_add_1smb2_test(suite, "reopen1", test_durable_v2_open_reopen1);
	torture_suite_add_1smb2_test(suite, "reopen1a", test_durable_v2_open_reopen1a);
	torture_suite_add_1smb2_test(suite, "reopen1a-lease", test_durable_v2_open_reopen1a_lease);
	torture_suite_add_1smb2_test(suite, "reopen2", test_durable_v2_open_reopen2);
	torture_suite_add_1smb2_test(suite, "reopen2b", test_durable_v2_open_reopen2b);
	torture_suite_add_1smb2_test(suite, "reopen2c", test_durable_v2_open_reopen2c);
	torture_suite_add_1smb2_test(suite, "reopen2-lease", test_durable_v2_open_reopen2_lease);
	torture_suite_add_1smb2_test(suite, "reopen2-lease-v2", test_durable_v2_open_reopen2_lease_v2);
	torture_suite_add_1smb2_test(suite, "durable-v2-setinfo", test_durable_v2_setinfo);
	torture_suite_add_1smb2_test(suite, "lock-oplock", test_durable_v2_open_lock_oplock);
	torture_suite_add_1smb2_test(suite, "lock-lease", test_durable_v2_open_lock_lease);
	torture_suite_add_1smb2_test(suite, "lock-noW-lease", test_durable_v2_open_lock_noW_lease);
	torture_suite_add_1smb2_test(suite, "lock-removed-disconnected", test_durable_v2_open_lock_removed_disconnected);
	torture_suite_add_1smb2_test(suite, "stat-and-lease", test_durable_v2_open_stat_and_lease);
	torture_suite_add_1smb2_test(suite, "nonstat-and-lease", test_durable_v2_open_nonstat_and_lease);
	torture_suite_add_1smb2_test(suite, "statRH-and-lease", test_durable_v2_open_statRH_and_lease);
	torture_suite_add_1smb2_test(suite, "two-same-lease", test_durable_v2_open_two_same_lease);
	torture_suite_add_1smb2_test(suite, "two-same-lease-lock", test_durable_v2_open_two_same_lease_lock);
	torture_suite_add_1smb2_test(suite, "two-different-lease", test_durable_v2_open_two_different_leases);
	torture_suite_add_2smb2_test(suite, "keep-disconnected-rh-with-stat-open", test_durable_v2_open_keep_disconnected_rh_with_stat_open);
	torture_suite_add_2smb2_test(suite, "keep-disconnected-rh-with-rh-open", test_durable_v2_open_keep_disconnected_rh_with_rh_open);
	torture_suite_add_2smb2_test(suite, "keep-disconnected-rh-with-rwh-open", test_durable_v2_open_keep_disconnected_rh_with_rwh_open);
	torture_suite_add_2smb2_test(suite, "keep-disconnected-rwh-with-stat-open", test_durable_v2_open_keep_disconnected_rwh_with_stat_open);
	torture_suite_add_2smb2_test(suite, "purge-disconnected-rwh-with-rwh-open", test_durable_v2_open_purge_disconnected_rwh_with_rwh_open);
	torture_suite_add_2smb2_test(suite, "purge-disconnected-rwh-with-rh-open", test_durable_v2_open_purge_disconnected_rwh_with_rh_open);
	torture_suite_add_2smb2_test(suite, "purge-disconnected-rh-with-share-none-open", test_durable_v2_open_purge_disconnected_rh_with_share_none_open);
	torture_suite_add_2smb2_test(suite, "purge-disconnected-rh-with-write", test_durable_v2_open_purge_disconnected_rh_with_write);
	torture_suite_add_2smb2_test(suite, "purge-disconnected-rh-with-rename", test_durable_v2_open_purge_disconnected_rh_with_rename);
	torture_suite_add_2smb2_test(suite, "app-instance", test_durable_v2_open_app_instance);
	torture_suite_add_1smb2_test(suite, "persistent-open-oplock", test_persistent_open_oplock);
	torture_suite_add_1smb2_test(suite, "persistent-open-lease", test_persistent_open_lease);
	torture_suite_add_2smb2_test(suite, "reconnect-twice", test_reconnect_twice);
	torture_suite_add_1smb2_test(suite, "file-id-disconnect", test_durable_v2_open_file_id_disconnect);
	torture_suite_add_1smb2_test(suite, "reconnect-reject-no-renew", test_durable_v2_open_reconnect_reject_no_renew);

	suite->description = talloc_strdup(suite, "SMB2-DURABLE-V2-OPEN tests");

	return suite;
}

/**
 * basic test for doing a durable open
 * tcp disconnect, reconnect, do a durable reopen (succeeds)
 */
static bool test_durable_v2_reconnect_delay(struct torture_context *tctx,
					    struct smb2_tree *tree,
					    struct smb2_tree *tree2)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct smbcli_options options;
	uint64_t previous_session_id;
	uint8_t b = 0;
	bool ret = true;
	bool ok;

	options = tree->session->transport->options;
	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname,
		 sizeof(fname),
		 "durable_v2_reconnect_delay_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = 0;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	_h = io.out.file.handle;
	h = &_h;
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open_v2, true);

	status = smb2_util_write(tree, *h, &b, 0, 1);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);
	h = NULL;

	ok = torture_smb2_connection_ext(tctx, previous_session_id,
					 &options, &tree);
	torture_assert_goto(tctx, ok, ret, done, "couldn't reconnect, bailing\n");

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &_h;
	io.in.create_guid = create_guid;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	_h = io.out.file.handle;
	h = &_h;

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}
	TALLOC_FREE(tree);

	smb2_util_unlink(tree2, fname);

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * basic test for doing a durable open with 1msec cleanup time
 * tcp disconnect, wait a bit, reconnect, do a durable reopen (fails)
 */
static bool test_durable_v2_reconnect_delay_msec(struct torture_context *tctx,
						 struct smb2_tree *tree,
						 struct smb2_tree *tree2)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct smb2_lease ls;
	struct GUID create_guid = GUID_random();
	struct smbcli_options options;
	uint64_t previous_session_id;
	uint8_t b = 0;
	bool ret = true;
	bool ok;

	options = tree->session->transport->options;
	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname,
		 sizeof(fname),
		 "durable_v2_reconnect_delay_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_lease_create(
		&io,
		&ls,
		false /* dir */,
		fname,
		generate_random_u64(),
		smb2_util_lease_state("RWH"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = 1;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	_h = io.out.file.handle;
	h = &_h;
	CHECK_VAL(io.out.oplock_level, SMB2_OPLOCK_LEVEL_LEASE);
	CHECK_VAL(io.out.durable_open_v2, true);

	status = smb2_util_write(tree, *h, &b, 0, 1);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);
	h = NULL;

	ok = torture_smb2_connection_ext(tctx, previous_session_id,
					 &options, &tree);
	torture_assert_goto(tctx, ok, ret, done, "couldn't reconnect, bailing\n");

	sleep(10);

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &_h;
	io.in.create_guid = create_guid;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);
	_h = io.out.file.handle;
	h = &_h;

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}
	TALLOC_FREE(tree);

	smb2_util_unlink(tree2, fname);

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

/**
 * basic test for doing a durable open
 * tcp disconnect, reconnect, do a durable reopen (succeeds)
 */
static bool test_durable_v2_reconnect_bug15624(struct torture_context *tctx,
					       struct smb2_tree *tree,
					       struct smb2_tree *tree2)
{
	NTSTATUS status;
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char fname[256];
	struct smb2_handle _h;
	struct smb2_handle *h = NULL;
	struct smb2_create io;
	struct GUID create_guid = GUID_random();
	struct smbcli_options options;
	uint64_t previous_session_id;
	uint8_t b = 0;
	bool ret = true;
	bool ok;

	if (!torture_setting_bool(tctx, "bug15624", false)) {
		torture_comment(tctx,
				"share requires:\n"
				"'vfs objects = error_inject'\n"
				"'error_inject:durable_reconnect=st_ex_nlink'\n"
				"test requires:\n"
				"'--option=torture:bug15624=yes'\n");
		torture_skip(tctx, "'--option=torture:bug15624=yes' missing");
	}

	options = tree->session->transport->options;
	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	/* Choose a random name in case the state is left a little funky. */
	snprintf(fname,
		 sizeof(fname),
		 "durable_v2_reconnect_bug15624_%s.dat",
		 generate_random_str(tctx, 8));

	smb2_util_unlink(tree, fname);

	smb2_oplock_create_share(&io, fname,
				 smb2_util_share_access(""),
				 smb2_util_oplock_level("b"));
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = false;
	io.in.create_guid = create_guid;
	io.in.timeout = 0;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);

	_h = io.out.file.handle;
	h = &_h;
	CHECK_VAL(io.out.oplock_level, smb2_util_oplock_level("b"));
	CHECK_VAL(io.out.durable_open_v2, true);

	status = smb2_util_write(tree, *h, &b, 0, 1);
	CHECK_STATUS(status, NT_STATUS_OK);

	/* disconnect, leaving the durable open */
	TALLOC_FREE(tree);
	h = NULL;

	ok = torture_smb2_connection_ext(tctx, previous_session_id,
					 &options, &tree);
	torture_assert_goto(tctx, ok, ret, done, "couldn't reconnect, bailing\n");

	ZERO_STRUCT(io);
	io.in.fname = fname;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &_h;
	io.in.create_guid = create_guid;

	/*
	 * This assumes 'error_inject:durable_reconnect = st_ex_nlink'
	 * will cause the durable reconnect to fail...
	 * in order to have a regression test for the dead lock.
	 */
	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/*
	 * With the regression this will fail with
	 * a timeout...
	 */
	status = smb2_util_unlink(tree2, fname);
	CHECK_STATUS(status, NT_STATUS_OK);

done:
	if (h != NULL) {
		smb2_util_close(tree, *h);
	}
	TALLOC_FREE(tree);

	smb2_util_unlink(tree2, fname);

	TALLOC_FREE(tree2);

	talloc_free(mem_ctx);

	return ret;
}

struct torture_suite *torture_smb2_durable_v2_delay_init(TALLOC_CTX *ctx)
{
	struct torture_suite *suite =
	    torture_suite_create(ctx, "durable-v2-delay");

	torture_suite_add_2smb2_test(suite,
				     "durable_v2_reconnect_delay",
				     test_durable_v2_reconnect_delay);
	torture_suite_add_2smb2_test(suite,
				     "durable_v2_reconnect_delay_msec",
				     test_durable_v2_reconnect_delay_msec);

	return suite;
}

struct torture_suite *torture_smb2_durable_v2_regressions_init(TALLOC_CTX *ctx)
{
	struct torture_suite *suite =
	    torture_suite_create(ctx, "durable-v2-regressions");

	torture_suite_add_2smb2_test(suite,
				     "durable_v2_reconnect_bug15624",
				     test_durable_v2_reconnect_bug15624);

	return suite;
}

static struct {
	const char *req_lease;
	const char *exp_granted_fo_win;
	const char *exp_granted_so_win;
	const char *exp_granted_fo_samba;
	const char *exp_granted_fo_max_rwh_samba;
	const char *exp_granted_so_samba;
} ph_lease_tests[] = {
	/*      Windows         Samba             */
	/* Req  FO      SO      FO(R)   FO(RWH) SO */
	{"",    "",     "",     "",     "",     "",},
	{"R",   "R",    "R",    "R",    "R",    "R"},
	{"RW",  "RW",   "R",    "R",    "RW",   "R"},
	{"RH",  "RH",   "R",    "R",    "RH",   "R"},
	{"RWH", "RWH",  "R",    "R",    "RWH",  "R"},
};

/*
 * Basic testing of reconnecting persistent opens with various lease levels
 *
 * This demonstrates that you don't need a lease for a persistent open.
 *
 * Windows only grants R leases on SO-shares. On non-SO shares (FO), Windows
 * grants RWH, Samba defaults to only grant R, as true active/passive failover
 * is currently not tested in our CI, where the lease state is lost and in
 * theory recreated when reconnecting. We have the option "smb3 ca:max lease
 * mask" to allow changing this, which is what this test uses to check both
 * behaviours.
 */
static bool test_persistent_leaselevels_share(struct torture_context *tctx,
					      struct smb2_tree *_tree,
					      const char *share)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_tree *tree = NULL;
	struct smb2_create io;
	struct smb2_lease ls;
	struct smb2_handle h1 = {};
	uint32_t tcon_caps;
	int i;
	bool share_is_so;
	NTSTATUS status;
	bool ret = true;

	for (i = 0; i < ARRAY_SIZE(ph_lease_tests); i++) {
		char *fname = NULL;
		const char *lease = ph_lease_tests[i].req_lease;
		uint64_t previous_session_id;
		struct smbcli_options options =
			_tree->session->transport->options;
		uint64_t lease1 = random();
		struct GUID create_guid = GUID_random();
		struct smb2_lease *_ls = NULL;
		uint16_t expected_granted;
		const char *exp_granted_str = NULL;

		fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
		torture_assert_not_null_goto(tctx, fname, ret, done,
					     "talloc_asprintf failed\n");

		options.client_guid = GUID_random();

		ret = torture_smb2_connection_share_ext(
			tctx, share, 0, &options, &tree);
		torture_assert_goto(tctx, ret, ret, done,
				    "torture_smb2_connection_ext failed\n");
		previous_session_id = smb2cli_session_current_id(
			tree->session->smbXcli);

		tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
		if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
			torture_fail(tctx, "Expect CA\n");
		}
		share_is_so = (tcon_caps & SMB2_SHARE_CAP_SCALEOUT);
		if (share_is_so) {
			torture_comment(tctx, "SMB2_SHARE_CAP_SCALEOUT\n");
		}

		if (TARGET_IS_SAMBA3(tctx)) {
			if (share_is_so) {
				exp_granted_str = ph_lease_tests[i].
					exp_granted_so_samba;
			} else {
				if (strequal(share, "ca_fo_max_rwh")) {
					exp_granted_str = ph_lease_tests[i].
						exp_granted_fo_max_rwh_samba;
				} else {
					exp_granted_str = ph_lease_tests[i].
						exp_granted_fo_samba;
				}
			}
		} else {
			if (share_is_so) {
				exp_granted_str = ph_lease_tests[i].
					exp_granted_so_win;
			} else {
				exp_granted_str = ph_lease_tests[i].
					exp_granted_fo_win;
			}
		}

		expected_granted = smb2_util_lease_state(exp_granted_str);

		torture_comment(tctx, "%2d: Request PH with [%-4s] lease, "
				"granted lease level [%-4s]\n",
				i+1, lease, exp_granted_str);

		/*
		 * Grab durable open
		 */
		if (lease[0] != '\0') {
			_ls = &ls;
		}

		ZERO_STRUCT(io);
		smb2_lease_create_share(&io, _ls, false, fname,
					smb2_util_share_access("RWD"), lease1,
					smb2_util_lease_state(lease));
		io.in.durable_open_v2 = true;
		io.in.persistent_open = true;
		io.in.create_guid = create_guid;
		status = smb2_create(tree, mem_ctx, &io);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
		h1 = io.out.file.handle;

		if (_ls != NULL) {
			torture_assert_int_equal_goto(
				tctx, io.out.oplock_level,
				SMB2_OPLOCK_LEVEL_LEASE,
				ret, done, "Bad lease level\n");
			torture_assert_int_equal_goto(
				tctx, io.out.lease_response.lease_state,
				expected_granted,
				ret, done, "Bad lease level\n");
		}

		/*
		 * Now disconnect
		 */
		TALLOC_FREE(tree);
		sleep(1);

		/*
		 * Now reconnect the session and the persistent handle
		 */
		ret = torture_smb2_connection_share_ext(tctx,
							share,
							previous_session_id,
							&options,
							&tree);
		torture_assert_goto(tctx, ret, ret, done,
				    "torture_smb2_connection_ext failed\n");
		tree->session->transport->lease.handler	= torture_lease_handler;
		tree->session->transport->lease.private_data = tree;

		ZERO_STRUCT(io);
		smb2_lease_create(&io, _ls, false, fname, lease1,
				  smb2_util_lease_state(lease));
		h1.data[1] = 0;
		io.in.durable_handle_v2 = &h1;
		io.in.create_guid = create_guid;
		io.in.persistent_open = true;
		status = smb2_create(tree, mem_ctx, &io);

		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"reconnect failed\n");
		h1 = io.out.file.handle;

		if (_ls != NULL) {
			torture_assert_goto(
				tctx,
				io.out.oplock_level == SMB2_OPLOCK_LEVEL_LEASE,
				ret, done, "Bad oplock level\n");
			torture_assert_int_equal_goto(
				tctx,
				io.out.lease_response.lease_state,
				expected_granted,
				ret, done, "Bad lease level\n");
		}
		smb2_util_close(tree, h1);
		ZERO_STRUCT(h1);

		status = smb2_util_unlink(_tree, fname);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"unlink failed\n");
		TALLOC_FREE(tree);
		TALLOC_FREE(fname);
	}

 done:
	if (!smb2_util_handle_empty(h1) && tree != NULL) {
		smb2_util_close(tree, h1);
	}

	talloc_free(mem_ctx);

	return ret;
}

static bool test_persistent_leaselevels(struct torture_context *tctx,
					struct smb2_tree *_tree)
{
	const char *share = torture_setting_string(tctx, "share", NULL);

	return test_persistent_leaselevels_share(tctx, _tree, share);
}

static bool test_persistent_leaselevels_fo(struct torture_context *tctx,
					   struct smb2_tree *_tree)
{
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		torture_skip(tctx, "Runs against standalone, "
			     "skip against SO\n");
	}

	ret = test_persistent_leaselevels_share(tctx, _tree, "ca_fo");
	return ret;
}

static bool test_persistent_leaselevels_fo_max_rwh(struct torture_context *tctx,
						   struct smb2_tree *_tree)
{
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		torture_skip(tctx, "Runs against standalone, "
			     "skip against SO\n");
	}

	ret = test_persistent_leaselevels_share(tctx, _tree, "ca_fo_max_rwh");
	return ret;
}

static bool test_persistent_leaselevels_so(struct torture_context *tctx,
					   struct smb2_tree *_tree)
{
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_SCALEOUT)) {
		torture_skip(tctx, "Runs against SO, "
			     "skip against standalone\n");
	}

	ret = test_persistent_leaselevels_share(tctx, _tree, "ca_so");
	return ret;
}

struct persistent_reconnect_contend_results {
	/* Parameters for the first client's persistent open */
	const char *held_lease;
	const char *share_mode;
	bool do_brlck;
	const char *reconnect_lease;
	const char *broken_to_lease;

	/* Parameters for the second client's contending open */
	uint32_t desired_access;
	bool overwrite;
	NTSTATUS status;
	bool async;
	const char *new_lease;
	const char *new_granted;
};

#define RO (SEC_RIGHTS_FILE_READ)
#define RW (SEC_RIGHTS_FILE_READ|SEC_RIGHTS_FILE_WRITE)
#define RWD (SEC_RIGHTS_FILE_READ|SEC_RIGHTS_FILE_WRITE|SEC_STD_DELETE)

static struct persistent_reconnect_contend_results contend_results_fo[] = {
	/* L,	SM,	brlck,	RL,	BL,	DA,	DO,	status,				async,	NL,	NG */
	{"",	"",	false,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	false,	"RH",	"R",	RO,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"",	false,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	false,	"RWH",	"RW",	RO,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	false,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	false,	"RH",	"RH",	RO,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"R",	false,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	false,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RW",	false,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	false,	"RH",	"RH",	RO,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RW",	false,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	false,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"RH",	RO,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{"",	"",	false,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	false,	"RH",	"R",	RO,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"",	false,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	false,	"RWH",	"RW",	RO,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	false,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	false,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	false,	"RH",	"",	RO,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RW",	false,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	false,	"RWH",	"",	RO,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"",	RO,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"",	RO,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{"",	"",	false,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	false,	"RH",	"R",	RW,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"",	false,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	false,	"RWH",	"RW",	RW,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	false,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	false,	"RH",	"R",	RW,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"R",	false,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	false,	"RWH",	"RW",	RW,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	false,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	false,	"RH",	"RH",	RW,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RW",	false,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	false,	"RWH",	"RH",	RW,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"RH",	RW,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"RH",	RW,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{"",	"",	false,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	false,	"RH",	"R",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"",	false,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	false,	"RWH",	"RW",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	false,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	false,	"RH",	"R",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"R",	false,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	false,	"RWH",	"RW",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	false,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	false,	"RH",	"",	RW,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RW",	false,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	false,	"RWH",	"",	RW,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"",	RW,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"",	RW,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{"",	"",	false,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	false,	"RH",	"R",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"",	false,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	false,	"RWH",	"RW",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	false,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	false,	"RH",	"R",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"R",	false,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	false,	"RWH",	"RW",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	false,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	false,	"RH",	"R",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"RW",	false,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	false,	"RWH",	"RW",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"RH",	RWD,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"RH",	RWD,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{"",	"",	false,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	false,	"RH",	"R",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"",	false,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	false,	"RWH",	"RW",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	false,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	false,	"RH",	"R",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"R",	false,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	false,	"RWH",	"RW",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	false,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	false,	"RH",	"R",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"RW",	"RW",	false,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	false,	"RWH",	"RW",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"",	RWD,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"",	RWD,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{"",	"",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"",	true,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	true,	"RWH",	"RW",	RO,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	true,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	true,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	""},
	{"",	"RW",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RW",	true,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	true,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	""},
	{"",	"",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"",	true,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	true,	"RWH",	"RW",	RO,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	true,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	/*
	 * The next one has two bugs in Windows: return
	 * STATUS_OBJECT_NAME_NOT_FOUND and breaks to RH instead of RW.
	{"RWH",	"R",	true,	"RWH",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	 */
	{"",	"RW",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RW",	true,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	true,	"RWH",	"",	RO,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"",	RO,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"",	true,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	true,	"RWH",	"RW",	RW,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	true,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	true,	"RWH",	"RW",	RW,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RW",	true,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	true,	"RWH",	"RH",	RW,	false,	NT_STATUS_OK,			true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"RH",	RW,	false,	NT_STATUS_OK,			true,	"RWH",	""},
	{"",	"",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"",	true,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	true,	"RWH",	"RW",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	true,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	true,	"RWH",	"RW",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RW",	true,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	true,	"RWH",	"",	RW,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"",	RW,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"",	true,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	true,	"RWH",	"RW",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	true,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	true,	"RWH",	"RW",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RW",	true,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	true,	"RWH",	"RW",	RWD,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"RH",	RWD,	false,	NT_STATUS_OK,			true,	"RWH",	""},
	{"",	"",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"",	true,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"",	true,	"RWH",	"RW",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"R",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"R",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"R",	true,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"R",	true,	"RWH",	"RW",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RW",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RW",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RW",	true,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RW",	true,	"RWH",	"RW",	RWD,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"",	RWD,	true,	NT_STATUS_OK,			true,	"RWH",	"RH"},

	{NULL,	NULL,	false,	NULL,	NULL,	0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

static struct persistent_reconnect_contend_results contend_results_fo_win_broken[] = {
	/*
	 * The next one has a bug in Windows: it returns
	 * STATUS_OBJECT_NAME_NOT_FOUND.
	 */
	{"RH",	"R",	false,	"RH",	"R",	RO,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	/*
	 * The next one has two bugs in Windows: return
	 * STATUS_OBJECT_NAME_NOT_FOUND and breaks to RH instead of NONE.
	 */
	{"RWH",	"R",	false,	"RWH",	"RW",	RO,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"RWH",	""},
	{NULL,	NULL,	false,	NULL,	NULL,	0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};


/*
 * On a share with SMB2_SHARE_CAP_SCALEOUT the server doesn't grant W or H
 * leases.
 */
static struct persistent_reconnect_contend_results contend_results_so[] = {
	{"",	"",	false,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	false,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	false,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	false,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	false,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	false,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	false,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	false,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	false,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	false,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	false,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	false,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	false,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	false,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	false,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	false,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},

	{"",	"",	true,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	true,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	true,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	true,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	true,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	true,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	true,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	true,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	true,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	true,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	true,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	true,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	true,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	true,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	true,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"",	true,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"",	true,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"R",	true,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RW",	true,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},

	{NULL,	NULL,	false,	NULL,	NULL,   0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

static struct persistent_reconnect_contend_results contend_results_so_failover[] = {
	{"R",	"R",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"R",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RW",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},

	{NULL,	NULL,	false,	NULL,	NULL,   0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

#undef RO
#undef RW
#undef RWD

/*
 * This tests trying to open a file with a disconnected persistent handle
 * with various different lease levels, sharemodes and create disposition
 * combinations.
 *
 * The client then disconnects and we try to open (contend) the now disconnected
 * Persistent Handle from the first client. This will either fail with
 * NT_STATUS_FILE_NOT_AVAILABLE or trigger a lease break which gets dispatched
 * once the first client reconnects.
 *
 * The client must always be able to reconnect the disconnected open and the
 * server guarantees that any operations which break W or H leases are blocked.
 *
 * The bottom line is:
 *
 * - incompatible opens without H-lease are blocked with
 *   NT_STATUS_FILE_NOT_AVAILABLE
 *
 * - incompatible opens with a H lease trigger a lease break and are deferred
 *   until the first client reconnects the handle
 *
 * - in addition to that, if the file has byterange locks the lease must include
 *   W, otherwise contending opens are also blocked with
 *   NT_STATUS_FILE_NOT_AVAILABLE
 * */
static bool test_persistent_reconnect_contended_do_one(
		struct torture_context *tctx,
		struct smb2_tree *_tree,
		struct persistent_reconnect_contend_results *table,
		int testnum,
		bool node_failure)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smbcli_options options1 = _tree->session->transport->options;
	struct smbcli_options options2 = _tree->session->transport->options;
	struct smb2_tree *tree1 = NULL;
	struct smb2_tree *tree2 = NULL;
	uint8_t pnn;
	bool stopped = false;
	struct smb2_request *req = NULL;
	struct smb2_create io;
	struct smb2_create io2;
	struct smb2_lease ls1;
	struct smb2_lease ls2;
	struct smb2_lease *ls = NULL;
	struct smb2_handle h1 = {};
	struct smb2_handle rh = {};
	struct smb2_handle h2 = {};
	struct smb2_lock lck = {};
	struct smb2_lock_element el[1];
	uint64_t previous_session_id;
	uint64_t lease1 = 1;
	uint64_t lease2 = 2;
	struct GUID create_guid = GUID_random();
	char *fname = NULL;
	int rc;
	bool expect_break = false;
	bool expect_acquire = false;
	bool expect_block = false;
	NTSTATUS status;
	bool ret = true;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	fname = talloc_asprintf(mem_ctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	status = torture_setup_simple_file(tctx, _tree, fname);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_setup_simple_file failed\n");

	torture_comment(tctx,
			"%2d: "
			"Lease [%-3s] "
			"Sharemode [%-3s] "
			"Brl [%s]. "
			"Contend access [0x%0"PRIX32"] "
			"Overwrite [%s] "
			"Result [%18s]. "
			"Reconnect [%-3s] "
			"Break [%-3s]\n",
			testnum,
			table->held_lease,
			table->share_mode,
			table->do_brlck ? "yes" : "no ",
			table->desired_access,
			table->overwrite ? "yes" : "no ",
			nt_errstr(table->status) + 10,
			table->reconnect_lease,
			table->broken_to_lease);

	options1.client_guid = GUID_random();
	options2.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	previous_session_id = smb2cli_session_current_id(
		tree1->session->smbXcli);
	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	if (smb2_util_lease_state(table->held_lease) == SMB2_LEASE_READ &&
	    smb2_util_lease_state(table->reconnect_lease) == SMB2_LEASE_READ)
	{
		expect_acquire = true;
	}

	if (smb2_util_lease_state(table->reconnect_lease) !=
	    smb2_util_lease_state(table->broken_to_lease))
	{
		expect_break = true;
	}

	if (NT_STATUS_EQUAL(table->status, NT_STATUS_FILE_NOT_AVAILABLE)) {
		expect_block = true;
	}

	/*
	 * Get persistent open
	 */
	if (table->held_lease[0] != '\0') {
		ls = &ls1;
	} else {
		ls = NULL;
	}
	smb2_lease_v2_create_share(&io,
				   ls,
				   false,
				   fname,
				   smb2_util_share_access(table->share_mode),
				   lease1,
				   NULL,
				   smb2_util_lease_state(table->held_lease),
				   0);
	io.in.durable_open_v2 = true;
	io.in.persistent_open = true;
	io.in.create_guid = create_guid;
	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io.out.file.handle;
	rh = h1;

	torture_assert_goto(
		tctx, io.out.persistent_open == true,
		ret, done, "Persistent open not granted\n");

	if (io.in.lease_request_v2 != NULL) {
		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			SMB2_OPLOCK_LEVEL_LEASE,
			ret, done,
			"Bad lease level\n");
		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_state,
			smb2_util_lease_state(table->held_lease),
			ret, done,
			"Bad lease level\n");
	}

	if (table->do_brlck) {
		ZERO_ARRAY(el);
		ZERO_STRUCT(lck);
		el[0].offset = 0;
		el[0].length = 1;
		el[0].flags = SMB2_LOCK_FLAG_EXCLUSIVE |
			SMB2_LOCK_FLAG_FAIL_IMMEDIATELY;
		lck.in.locks = el;
		lck.in.lock_count = 1;
		lck.in.file.handle = h1;

		status = smb2_lock(tree1, &lck);
		torture_assert_ntstatus_equal_goto(
			tctx, status, NT_STATUS_OK,
			ret, done, "smb2_lock failed\n");
	}

	/*
	 * Now disconnect
	 */
	ZERO_STRUCT(h1);
	if (!node_failure) {
		/*
		 * On logoff the server keeps the persistent handle
		 * as disconnected open ([MS-SMB2] 3.3.5.6) and that
		 * is done when the response arrives. Just closing the
		 * connection races with the contending open below,
		 * the server may notice the disconnect too late.
		 */
		status = smb2_logoff(tree1->session);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_logoff failed\n");
		TALLOC_FREE(tree1);
	} else {
		ret = torture_stop_ctdb_node(tctx, &tree1, &pnn);
		torture_assert_goto(tctx, ret, ret, done,
				    "torture_ctdb_stop_node failed\n");
		stopped = true;
		smb_msleep(1000);
	}

	/*
	 * Contend durable open with second open from second client
	 */

	ret = torture_smb2_connection_ext(tctx, 0, &options2, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_lease_v2_create(&io2, &ls2, false, fname,
			     lease2, NULL,
			     smb2_util_lease_state(table->new_lease), 0);
	io2.in.desired_access = table->desired_access;
	if (table->overwrite) {
		io2.in.create_disposition = NTCREATEX_DISP_OVERWRITE;
	}

	req = smb2_create_send(tree2, &io2);
	torture_assert_not_null_goto(tctx, req, ret, done,
				     "smb2_create_send failed\n");

	while (!req->cancel.can_cancel &&
	       (req->state < SMB2_REQUEST_DONE))
	{
		rc = tevent_loop_once(req->transport->ev);
		torture_assert_goto(tctx, rc == 0, ret, done,
				    "tevent_loop_once failed\n");
	}

	if (table->async) {
		torture_assert_goto(tctx, req->state < SMB2_REQUEST_DONE,
				    ret, done,
				    "Expected async interim response\n");
	} else {
		torture_assert_goto(tctx, req->state == SMB2_REQUEST_DONE,
				    ret, done,
				    "Expected response\n");
	}

	/*
	 * Now reconnect first client and the persistent handle
	 */
	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");
	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	if (table->held_lease[0] != '\0') {
		ls = &ls1;
	} else {
		ls = NULL;
	}
	smb2_lease_v2_create_share(&io,
				   ls,
				   false,
				   fname,
				   smb2_util_share_access(table->share_mode),
				   lease1,
				   NULL,
				   smb2_util_lease_state(table->held_lease),
				   128);
	io.in.durable_handle_v2 = &rh;
	io.in.create_guid = create_guid;
	io.in.persistent_open = true;
	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io.out.file.handle;

	if (io.in.lease_request_v2 != NULL) {
		int expect_epoch;

		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			SMB2_OPLOCK_LEVEL_LEASE,
			ret, done,
			"Bad lease level\n");
		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_state,
			smb2_util_lease_state(table->reconnect_lease),
			ret, done,
			"Bad lease level\n");

		if (expect_break) {
			expect_epoch = 1;
		} else if (expect_acquire) {
			expect_epoch = 129;
		} else if (expect_block) {
			expect_epoch = 128;
		} else {
			expect_epoch = 1;
		}

		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_epoch,
			expect_epoch,
			ret,
			done,
			"Bad lease epoch\n");

		if (expect_break) {
			CHECK_BREAK_INFO_V2(tree1->session->transport,
					    table->held_lease,
					    table->broken_to_lease,
					    lease1,
					    2);
		} else {
			CHECK_NO_BREAK(tctx);
		}
	}

	status = smb2_create_recv(req, tctx, &io2);
	if (!NT_STATUS_IS_OK(table->status)) {
		torture_assert_ntstatus_equal_goto(
			tctx, status, table->status,
			ret, done, "smb2_create failed\n");
	} else {
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
		h2 = io2.out.file.handle;

		if (io2.in.lease_request_v2 != NULL) {
			torture_assert_int_equal_goto(
				tctx,
				io2.out.oplock_level,
				SMB2_OPLOCK_LEVEL_LEASE,
				ret, done,
				"Bad lease level\n");
			torture_assert_int_equal_goto(
				tctx,
				io2.out.lease_response_v2.lease_state,
				smb2_util_lease_state(table->new_granted),
				ret, done,
				"Bad lease level\n");
		}

		status = smb2_util_close(tree2, h2);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_close failed\n");
		ZERO_STRUCT(h2);
	}

	if ((smb2_util_share_access(table->share_mode) &
	    NTCREATEX_SHARE_ACCESS_READ) &&
	    table->do_brlck)
	{
		status = torture_smb2_testfile_access(
			tree2, fname, &h2,
			SEC_RIGHTS_FILE_READ);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");

		ZERO_ARRAY(el);
		ZERO_STRUCT(lck);
		el[0].offset = 0;
		el[0].length = 1;
		el[0].flags = SMB2_LOCK_FLAG_SHARED |
			SMB2_LOCK_FLAG_FAIL_IMMEDIATELY;
		lck.in.locks = el;
		lck.in.lock_count = 1;
		lck.in.file.handle = h2;

		status = smb2_lock(tree2, &lck);
		torture_assert_ntstatus_equal_goto(
			tctx, status, NT_STATUS_LOCK_NOT_GRANTED,
			ret, done, "smb2_lock failed\n");

		status = smb2_util_close(tree2, h2);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_close failed\n");
		ZERO_STRUCT(h2);
	}

	status = smb2_util_close(tree1, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_close failed\n");
	ZERO_STRUCT(h1);

done:
	/*
	 * Restart the node from here only. Doing it on the success path as
	 * well restarted it twice whenever that attempt failed, as the jump
	 * to done: left stopped set. Don't assign to ret either: a failure
	 * in the test body must not be overwritten by a successful restart.
	 */
	if (stopped) {
		bool started;

		started = torture_start_ctdb_node(tctx, _tree, pnn);
		if (!started) {
			torture_fail(tctx, "torture_ctdb_start_node failed");
		}
		stopped = false;
	}

	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree1, h1);
	}
	if (!smb2_util_handle_empty(h2)) {
		smb2_util_close(tree2, h2);
	}
	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
	} else if (tree2 != NULL) {
		smb2_util_unlink(tree2, fname);
	}
	TALLOC_FREE(tree1);
	TALLOC_FREE(tree2);
	TALLOC_FREE(mem_ctx);
	return ret;
}

static bool test_persistent_reconnect_contended_do_table(
		struct torture_context *tctx,
		struct smb2_tree *_tree,
		struct persistent_reconnect_contend_results *table,
		bool failover)
{
	int i;
	bool single;
	bool ok;

	i = torture_setting_int(tctx, "subtest", 0);
	single = torture_setting_bool(tctx, "single", false);

	for (; table[i].held_lease != NULL; i++) {
		ok = test_persistent_reconnect_contended_do_one(
			tctx, _tree, &table[i], i, failover);
		if (!ok) {
			return false;
		}
		if (single) {
			return true;
		}
	}
	return true;
}

static bool test_persistent_reconnect_contended(struct torture_context *tctx,
						struct smb2_tree *_tree)
{
	struct persistent_reconnect_contend_results *table = NULL;
	uint32_t caps;
	uint32_t tcon_caps;

	caps = smb2cli_conn_server_capabilities(_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		table = contend_results_so;
	} else {
		table = contend_results_fo;
	}

	return test_persistent_reconnect_contended_do_table(
		tctx, _tree, table, false);
}

static bool test_persistent_reconnect_contended_win_broken(
	struct torture_context *tctx,
	struct smb2_tree *_tree)
{
	uint32_t caps;
	uint32_t tcon_caps;

	caps = smb2cli_conn_server_capabilities(_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		torture_skip(tctx, "SMB2_SHARE_CAP_SCALEOUT\n");
	}

	if (!TARGET_IS_SAMBA3(tctx)) {
		torture_skip(tctx, "Broken on Windows\n");
	}

	return test_persistent_reconnect_contended_do_table(
		tctx, _tree, contend_results_fo_win_broken, false);
}

#define RO (SEC_RIGHTS_FILE_READ)
#define RW (SEC_RIGHTS_FILE_READ|SEC_RIGHTS_FILE_WRITE)
#define RWD (SEC_RIGHTS_FILE_READ|SEC_RIGHTS_FILE_WRITE|SEC_STD_DELETE)

static struct persistent_reconnect_contend_results contend_results_two_fo[] = {
	/* L,	SM,	brlck,	RL,	BL,	DA,	DO,	status,				async,	NL,	NG */
	{"",	"RWD",	false,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"RH",	RO,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"RH",	RO,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"",	RO,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"RH",	RW,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"RH",	RW,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"",	RW,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"RH",	RWD,	false,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"RH",	RWD,	false,	NT_STATUS_OK,			true,	"RWH",	"RH"},
	{"",	"RWD",	false,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	false,	"RH",	"",	RWD,	true,	NT_STATUS_OK,			false,	"RWH",	"RH"},
	{"RW",	"RWD",	false,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	false,	"RWH",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"RH",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"",	RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"RH",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"RH",	RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RH",	"RWD",	true,	"",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RW",	"RWD",	true,	"RW",	"RW",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"RWH",	"RWD",	true,	"RWH",	"",	RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	true,	"RWH",	""},

	{NULL,	NULL,	false,	NULL,	NULL,	0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

/*
 * On a share with SMB2_SHARE_CAP_SCALEOUT the server doesn't grant W or H
 * leases.
 */
static struct persistent_reconnect_contend_results contend_results_two_so[] = {
	{"",	"RWD",	false,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	false,	"",	"",     RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	false,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RO,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"",	"RWD",	true,	"",	"",     RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RWD,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},
	{"R",	"RWD",	true,	"R",	"R",    RWD,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"RWH",	""},

	{NULL,	NULL,	false,	NULL,	NULL,   0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

#undef RO
#undef RW
#undef RWD

static bool test_persistent_reconnect_contended_do_two(
		struct torture_context *tctx,
		struct smb2_tree *_tree,
		struct persistent_reconnect_contend_results *table,
		int testnum)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smbcli_options options1 = _tree->session->transport->options;
	struct smbcli_options options2 = _tree->session->transport->options;
	struct smb2_tree *tree1 = NULL;
	struct smb2_tree *tree2 = NULL;
	struct smb2_request *req = NULL;
	struct smb2_create io;
	struct smb2_create io2;
	struct smb2_lease ls1;
	struct smb2_lease ls2;
	struct smb2_lease *ls = NULL;
	struct smb2_handle h1 = {};
	struct smb2_handle h2 = {};
	struct smb2_handle h3 = {};
	struct smb2_handle rh = {};
	struct smb2_handle rh2 = {};
	struct smb2_lock lck = {0};
	struct smb2_lock_element el[1];
	uint64_t previous_session_id;
	uint64_t lease1 = 1;
	uint64_t lease2 = 2;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	char *fname = NULL;
	int rc;
	bool expect_break = false;
	bool expect_acquire = false;
	bool expect_block = false;
	int expect_epoch = 0;
	NTSTATUS status;
	bool ret = true;

	torture_reset_lease_break_info(tctx, &lease_break_info);

	fname = talloc_asprintf(mem_ctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	torture_comment(tctx,
			"%2d: "
			"Lease [%-3s] "
			"Sharemode [%-3s] "
			"Brl [%s]. "
			"Contend access [0x%0"PRIX32"] "
			"Overwrite [%s] "
			"Result [%18s]. "
			"Reconnect [%-3s] "
			"Break [%-3s]\n",
			testnum,
			table->held_lease,
			table->share_mode,
			table->do_brlck ? "yes" : "no ",
			table->desired_access,
			table->overwrite ? "yes" : "no ",
			nt_errstr(table->status) + 10,
			table->reconnect_lease,
			table->broken_to_lease);

	options1.client_guid = GUID_random();
	options2.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done, "torture_smb2_connection_ext failed\n");
	previous_session_id = smb2cli_session_current_id(tree1->session->smbXcli);
	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	if (smb2_util_lease_state(table->held_lease) == SMB2_LEASE_READ &&
	    smb2_util_lease_state(table->reconnect_lease) == SMB2_LEASE_READ)
	{
		expect_acquire = true;
	}

	if (smb2_util_lease_state(table->reconnect_lease) !=
	    smb2_util_lease_state(table->broken_to_lease))
	{
		expect_break = true;
	}

	if (NT_STATUS_EQUAL(table->status, NT_STATUS_FILE_NOT_AVAILABLE)) {
		expect_block = true;
	}

	status = torture_setup_simple_file(tctx, tree1, fname);
	torture_assert_ntstatus_ok(tctx, status, "setup file failed\n");

	/*
	 * Get persistent open
	 */
	if (table->held_lease[0] != '\0') {
		ls = &ls1;
	} else {
		ls = NULL;
	}
	smb2_lease_v2_create_share(&io,
				   ls,
				   false,
				   fname,
				   smb2_util_share_access(table->share_mode),
				   lease1,
				   NULL,
				   smb2_util_lease_state(table->held_lease),
				   0);
	io.in.durable_open_v2 = true;
	io.in.persistent_open = true;
	io.in.create_guid = create_guid1;
	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io.out.file.handle;
	rh = h1;

	torture_assert_goto(
		tctx, io.out.persistent_open == true,
		ret, done, "Persistent open not granted\n");

	if (io.in.lease_request_v2 != NULL) {
		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			SMB2_OPLOCK_LEVEL_LEASE,
			ret, done,
			"Bad lease level\n");
		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_state,
			smb2_util_lease_state(table->held_lease),
			ret, done,
			"Bad lease level\n");
	}

	/*
	 * Get a second persistent open
	 */
	io.in.create_guid = create_guid2;

	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h2 = io.out.file.handle;
	rh2 = h2;

	torture_assert_goto(
		tctx, io.out.persistent_open == true,
		ret, done, "Persistent open not granted\n");

	if (io.in.lease_request_v2 != NULL) {
		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			SMB2_OPLOCK_LEVEL_LEASE,
			ret, done,
			"Bad lease level\n");
		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_state,
			smb2_util_lease_state(table->held_lease),
			ret, done,
			"Bad lease level\n");
	}

	if (table->do_brlck) {
		ZERO_ARRAY(el);
		ZERO_STRUCT(lck);
		el[0].offset = 0;
		el[0].length = 1;
		el[0].flags = SMB2_LOCK_FLAG_EXCLUSIVE|SMB2_LOCK_FLAG_FAIL_IMMEDIATELY;
		lck.in.locks = el;
		lck.in.lock_count = 1;
		lck.in.file.handle = h1;

		status = smb2_lock(tree1, &lck);
		torture_assert_ntstatus_equal_goto(
			tctx, status, NT_STATUS_OK,
			ret, done, "smb2_lock failed\n");
	}

	/*
	 * Now disconnect
	 */
	TALLOC_FREE(tree1);
	ZERO_STRUCT(h1);
	ZERO_STRUCT(h2);

	/*
	 * Reconnect the session of the first client with
	 * previous_session_id, but not the persistent handles yet.
	 *
	 * The server removes the old session before the
	 * session setup returns ([MS-SMB2] 3.3.5.5.3), so the
	 * persistent handles are disconnected opens now, even if
	 * the server didn't notice the closed connection yet.
	 * Otherwise the contending open below would race with
	 * the server noticing the disconnect.
	 */
	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");
	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	/*
	 * Contend durable open with second open from second client
	 */

	ret = torture_smb2_connection_ext(tctx, 0, &options2, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_lease_v2_create(&io2, &ls2, false, fname,
			     lease2, NULL,
			     smb2_util_lease_state(table->new_lease), 0);
	io2.in.desired_access = table->desired_access;
	if (table->overwrite) {
		io2.in.create_disposition = NTCREATEX_DISP_OVERWRITE;
	}

	req = smb2_create_send(tree2, &io2);
	torture_assert_not_null_goto(tctx, req, ret, done,
				     "smb2_create_send failed\n");

	while (!req->cancel.can_cancel &&
	       (req->state < SMB2_REQUEST_DONE))
	{
		rc = tevent_loop_once(req->transport->ev);
		torture_assert_goto(tctx, rc == 0, ret, done,
				    "tevent_loop_once failed\n");
	}

	if (table->async) {
		torture_assert_goto(tctx, req->state < SMB2_REQUEST_DONE,
				    ret, done,
				    "Expected async interim response\n");
	} else {
		torture_assert_goto(tctx, req->state == SMB2_REQUEST_DONE,
				    ret, done,
				    "Expected response\n");
	}

	/*
	 * Now reconnect the persistent handles
	 */
	if (table->held_lease[0] != '\0') {
		ls = &ls1;
	} else {
		ls = NULL;
	}
	smb2_lease_v2_create_share(&io,
				   ls,
				   false,
				   fname,
				   smb2_util_share_access(table->share_mode),
				   lease1,
				   NULL,
				   smb2_util_lease_state(table->held_lease),
				   128);
	io.in.durable_handle_v2 = &rh;
	io.in.create_guid = create_guid1;
	io.in.persistent_open = true;
	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io.out.file.handle;

	if (io.in.lease_request_v2 != NULL) {
		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			SMB2_OPLOCK_LEVEL_LEASE,
			ret, done,
			"Bad lease level\n");
		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_state,
			smb2_util_lease_state(table->reconnect_lease),
			ret, done,
			"Bad lease level\n");

		if (expect_break) {
			expect_epoch = 1;
		} else if (expect_acquire) {
			expect_epoch = 129;
		} else if (expect_block) {
			expect_epoch = 128;
		} else {
			expect_epoch = 1;
		}

		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_epoch,
			expect_epoch,
			ret,
			done,
			"Bad lease epoch\n");

		if (expect_break) {
			CHECK_BREAK_INFO_V2(tree1->session->transport,
					    table->held_lease,
					    table->broken_to_lease,
					    lease1,
					    2);
		} else {
			CHECK_NO_BREAK(tctx);
		}
	}

	torture_reset_lease_break_info(tctx, &lease_break_info);

	io.in.durable_handle_v2 = &rh2;
	io.in.create_guid = create_guid2;
	ls1.lease_epoch = expect_epoch + 1;
	ls1.lease_state = lease_break_info.lease_break.new_lease_state;

	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h2 = io.out.file.handle;

	if (io.in.lease_request_v2 != NULL) {
		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			SMB2_OPLOCK_LEVEL_LEASE,
			ret, done,
			"Bad lease level\n");
		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_state,
			smb2_util_lease_state(table->broken_to_lease),
			ret, done,
			"Bad lease level\n");

		if (expect_break) {
			expect_epoch = 2;
		} else if (expect_acquire) {
			expect_epoch = 129;
		} else if (expect_block) {
			expect_epoch = 128;
		} else {
			expect_epoch = 1;
		}

		torture_assert_int_equal_goto(
			tctx,
			io.out.lease_response_v2.lease_epoch,
			expect_epoch,
			ret,
			done,
			"Bad lease epoch\n");
	}
	CHECK_NO_BREAK(tctx);

	status = smb2_create_recv(req, tctx, &io2);
	if (!NT_STATUS_IS_OK(table->status)) {
		torture_assert_ntstatus_equal_goto(
			tctx, status, table->status,
			ret, done, "smb2_create failed\n");
	} else {
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
		h3 = io2.out.file.handle;

		if (io2.in.lease_request_v2 != NULL) {
			torture_assert_int_equal_goto(
				tctx,
				io2.out.oplock_level,
				SMB2_OPLOCK_LEVEL_LEASE,
				ret, done,
				"Bad lease level\n");
			torture_assert_int_equal_goto(
				tctx,
				io2.out.lease_response_v2.lease_state,
				smb2_util_lease_state(table->new_granted),
				ret, done,
				"Bad lease level\n");
		}

		status = smb2_util_close(tree2, h3);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_close failed\n");
		ZERO_STRUCT(h3);
	}

	if ((smb2_util_share_access(table->share_mode) &
	     NTCREATEX_SHARE_ACCESS_READ) &&
	    table->do_brlck)
	{
		status = torture_smb2_testfile_access(
			tree2, fname, &h3,
			SEC_RIGHTS_FILE_READ);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");

		ZERO_ARRAY(el);
		ZERO_STRUCT(lck);
		el[0].offset = 0;
		el[0].length = 1;
		el[0].flags = SMB2_LOCK_FLAG_SHARED |
			SMB2_LOCK_FLAG_FAIL_IMMEDIATELY;
		lck.in.locks = el;
		lck.in.lock_count = 1;
		lck.in.file.handle = h3;

		status = smb2_lock(tree2, &lck);
		torture_assert_ntstatus_equal_goto(
			tctx, status, NT_STATUS_LOCK_NOT_GRANTED,
			ret, done, "smb2_lock failed\n");

		status = smb2_util_close(tree2, h3);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_close failed\n");
		ZERO_STRUCT(h3);
	}

	status = smb2_util_close(tree1, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_close failed\n");
	ZERO_STRUCT(h1);

	status = smb2_util_close(tree1, h2);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_close failed\n");
	ZERO_STRUCT(h2);

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree1, h1);
	}
	if (!smb2_util_handle_empty(h2)) {
		smb2_util_close(tree1, h2);
	}
	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
	} else if (tree2 != NULL) {
		smb2_util_unlink(tree2, fname);
	}
	TALLOC_FREE(tree1);
	TALLOC_FREE(tree2);
	TALLOC_FREE(mem_ctx);
	return ret;
}

static bool test_persistent_reconnect_contended_two_do_table(
		struct torture_context *tctx,
		struct smb2_tree *_tree,
		struct persistent_reconnect_contend_results *table)
{
	int i;
	bool single;
	bool ok;

	i = torture_setting_int(tctx, "subtest", 0);
	single = torture_setting_bool(tctx, "single", false);

	for (; table[i].held_lease != NULL; i++) {
		ok = test_persistent_reconnect_contended_do_two(
			tctx, _tree, &table[i], i);
		if (!ok) {
			return false;
		}
		if (single) {
			return true;
		}
	}
	return true;
}

static bool test_persistent_reconnect_contended_two(
	struct torture_context *tctx,
	struct smb2_tree *_tree)
{
	struct persistent_reconnect_contend_results *table = NULL;
	uint32_t caps;
	uint32_t tcon_caps;

	caps = smb2cli_conn_server_capabilities(_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		table = contend_results_two_so;
	} else {
		table = contend_results_two_fo;
	}

	return test_persistent_reconnect_contended_two_do_table(
		tctx, _tree, table);
}

struct oplock_persistent_reconnect_contend_results {
	/* Parameters for the first client's persistent open */
	const char *oplock;
	const char *share_mode;
	const char *reconnect_oplock;
	const char *broken_to_oplock;

	/* Parameters for the second client's contending open */
	uint32_t desired_access;
	bool overwrite;
	NTSTATUS status;
	bool async;
	const char *new_oplock;
	const char *new_granted_oplock;
};

#define RO (SEC_RIGHTS_FILE_READ)
#define RW (SEC_RIGHTS_FILE_READ|SEC_RIGHTS_FILE_WRITE)
#define RWD (SEC_RIGHTS_FILE_READ|SEC_RIGHTS_FILE_WRITE|SEC_STD_DELETE)

static struct oplock_persistent_reconnect_contend_results oplock_contend_results_fo[] = {
	{"",	"",	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"",	"x",	"x",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"",	"b",	"s",	RO,	false,	NT_STATUS_SHARING_VIOLATION,	true,	"b",	""},
	{"",	"R",	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"R",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"R",	"x",	"x",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"R",	"b",	"s",	RO,	false,	NT_STATUS_OK,			true,	"b",	"s"},
	{"",	"RW",	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"RW",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"RW",	"x",	"x",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"RW",	"b",	"s",	RO,	false,	NT_STATUS_OK,			true,	"b",	"s"},
	{"",	"RWD",	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"RWD",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"RWD",	"x",	"x",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"RWD",	"b",	"s",	RO,	false,	NT_STATUS_OK,			true,	"b",	"s"},
	{"",	"",	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"",	"s",	"s",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"",	"x",	"x",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"",	"b",	"s",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"b",	""},
	{"",	"R",	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"R",	"s",	"s",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"R",	"x",	"x",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"R",	"b",	"s",	RW,	true,	NT_STATUS_SHARING_VIOLATION,	true,	"b",	""},
	{"",	"RW",	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"RW",	"s",	"s",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"RW",	"x",	"x",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"RW",	"b",	"",	RW,	true,	NT_STATUS_OK,			true,	"b",	"s"},
	{"",	"RWD",	"",	"",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"RWD",	"s",	"s",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"RWD",	"x",	"x",	RW,	true,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"RWD",	"b",	"",	RW,	true,	NT_STATUS_OK,			true,	"b",	"s"},

	{NULL,	NULL,	NULL,	NULL,	0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

/*
 * On a share with SMB2_SHARE_CAP_SCALEOUT the server doesn't grant exclusive or
 * batch oplocks.
 */
static struct oplock_persistent_reconnect_contend_results oplock_contend_results_so[] = {
	{"",	"",	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"",	"R",	"",	"",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"R",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"R",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"R",	"s",	"s",	RO,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"",	"",	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"",	"s",	"s",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"",	"s",	"s",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"",	"s",	"s",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"",	"RW",	"",	"",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"s",	"RW",	"s",	"s",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"x",	"RW",	"s",	"s",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},
	{"b",	"RW",	"s",	"s",	RW,	false,	NT_STATUS_FILE_NOT_AVAILABLE,	false,	"b",	""},

	{NULL,	NULL,	NULL,	NULL,	0,	false,	NT_STATUS_INTERNAL_ERROR,	false,	 NULL,	NULL}
};

#undef RO
#undef RW
#undef RWD

static void ph_oplock_break_callback(struct smb2_request *req)
{
	NTSTATUS status;
	struct smb2_break br;

	ZERO_STRUCT(br);
	status = smb2_break_recv(req, &br);
	if (!NT_STATUS_IS_OK(status))
		lease_break_info.oplock_failures++;

	return;
}

/* a oplock break request handler */
static bool ph_oplock_handler(struct smb2_transport *transport,
			      const struct smb2_handle *handle,
			      uint8_t level, void *private_data)
{
	struct smb2_tree *tree = private_data;
	struct smb2_request *req;
	struct smb2_break br;

	lease_break_info.oplock_handle = *handle;
	lease_break_info.oplock_level	= level;
	lease_break_info.oplock_count++;

	ZERO_STRUCT(br);
	br.in.file.handle = *handle;
	br.in.oplock_level = level;

	if (lease_break_info.held_oplock_level > SMB2_OPLOCK_LEVEL_NONE) {
		req = smb2_break_send(tree, &br);
		req->async.fn = ph_oplock_break_callback;
		req->async.private_data = NULL;
	}
	lease_break_info.held_oplock_level = level;

	return true;
}

static bool test_persistent_reconnect_contended_oplock_do_one(
		struct torture_context *tctx,
		struct smb2_tree *_tree,
		struct oplock_persistent_reconnect_contend_results *table,
		int testnum)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	uint32_t tcon_caps;
	struct smbcli_options options1 = _tree->session->transport->options;
	struct smbcli_options options2 = _tree->session->transport->options;
	struct smb2_tree *tree1 = NULL;
	struct smb2_tree *tree2 = NULL;
	struct smb2_request *req = NULL;
	struct smb2_create io;
	struct smb2_create io2;
	struct smb2_handle h1 = {{0}};
	struct smb2_handle h2 = {{0}};
	uint64_t previous_session_id;
	struct GUID create_guid = GUID_random();
	char *fname = NULL;
	int rc;
	NTSTATUS status;
	bool ret = true;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	torture_reset_lease_break_info(tctx, &lease_break_info);

	fname = talloc_asprintf(mem_ctx, "%s-%ld.dat", __FUNCTION__, random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	torture_comment(tctx,
			"%2d: Hold [%s] "
			"Sharemode [%-3s] "
			"Reconnect [%s] "
			"Break [%s]. "
			"Contend [%0"PRIX32"] "
			"Overwrite [%s] "
			"Result [%18s]\n",
			testnum,
			table->oplock,
			table->share_mode,
			table->reconnect_oplock,
			table->broken_to_oplock,
			table->desired_access,
			table->overwrite ? "yes" : "no ",
			nt_errstr(table->status) + 10);

	options1.client_guid = GUID_random();
	options2.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");
	previous_session_id = smb2cli_session_current_id(
		tree1->session->smbXcli);

	/*
	 * Get persistent open
	 */

	status = torture_setup_simple_file(tctx, tree1, fname);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	smb2_oplock_create_share(&io,
				 fname,
				 smb2_util_share_access(table->share_mode),
				 smb2_util_oplock_level(table->oplock));
	io.in.durable_open_v2 = true;
	io.in.persistent_open = true;
	io.in.create_guid = create_guid;
	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	torture_assert_goto(
		tctx, io.out.persistent_open == true,
		ret, done, "Persistent open not granted\n");

	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		if (smb2_util_oplock_level(table->oplock) >
		    SMB2_OPLOCK_LEVEL_II)
		{
			torture_assert_int_equal_goto(
				tctx,
				io.out.oplock_level,
				SMB2_OPLOCK_LEVEL_II,
				ret, done, "Bad oplock level\n");
		} else {
			torture_assert_int_equal_goto(
				tctx,
				io.out.oplock_level,
				smb2_util_oplock_level(table->oplock),
				ret, done, "Bad oplock level\n");
		}
	} else {
		torture_assert_int_equal_goto(
			tctx,
			io.out.oplock_level,
			smb2_util_oplock_level(table->oplock),
			ret, done, "Bad oplock level\n");
	}

	/*
	 * Now disconnect
	 */
	TALLOC_FREE(tree1);

	/*
	 * Reconnect the session of the first client with
	 * previous_session_id, but not the persistent handles yet.
	 *
	 * The server removes the old session before the
	 * session setup returns ([MS-SMB2] 3.3.5.5.3), so the
	 * persistent handles are disconnected opens now, even if
	 * the server didn't notice the closed connection yet.
	 * Otherwise the contending open below would race with
	 * the server noticing the disconnect.
	 */
	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	torture_reset_lease_break_info(tctx, &lease_break_info);
	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;
	tree1->session->transport->oplock.handler = ph_oplock_handler;
	tree1->session->transport->oplock.private_data = tree1;

	/*
	 * Contend durable open with second open from second client
	 */

	ret = torture_smb2_connection_ext(tctx, 0, &options2, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_oplock_create(&io2,
			   fname,
			   smb2_util_oplock_level(table->new_oplock));
	io2.in.desired_access = table->desired_access;
	if (table->overwrite) {
		io2.in.create_disposition = NTCREATEX_DISP_OVERWRITE;
	}

	req = smb2_create_send(tree2, &io2);
	torture_assert_not_null_goto(tctx, req, ret, done,
				     "smb2_create_send failed\n");

	while (!req->cancel.can_cancel &&
	       (req->state < SMB2_REQUEST_DONE))
	{
		rc = tevent_loop_once(req->transport->ev);
		torture_assert_goto(tctx, rc == 0, ret, done,
				    "tevent_loop_once failed\n");
	}

	if (table->async) {
		torture_assert_goto(tctx, req->state < SMB2_REQUEST_DONE,
				    ret, done,
				    "Expected async interim response\n");
	} else {
		torture_assert_goto(tctx, req->state == SMB2_REQUEST_DONE,
				    ret, done,
				    "Expected response\n");
	}

	/*
	 * Now reconnect the persistent handle
	 */
	smb2_oplock_create_share(&io,
				 fname,
				 smb2_util_share_access(table->share_mode),
				 smb2_util_oplock_level(table->oplock));
	io.in.durable_handle_v2 = &h1;
	io.in.create_guid = create_guid;
	io.in.persistent_open = true;
	status = smb2_create(tree1, mem_ctx, &io);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io.out.file.handle;
	lease_break_info.held_oplock_level = io.out.oplock_level;

	if (io.in.oplock_level != SMB2_OPLOCK_LEVEL_NONE) {
		torture_assert_goto(
			tctx,
			io.out.oplock_level == smb2_util_oplock_level(
				table->reconnect_oplock),
			ret, done,
			"Bad oplock level\n");

		if (smb2_util_oplock_level(table->reconnect_oplock) !=
		    smb2_util_oplock_level(table->broken_to_oplock))
		{
			CHECK_OPLOCK_BREAK(table->broken_to_oplock);
		} else {
			CHECK_NO_BREAK(tctx);
		}
	}

	status = smb2_create_recv(req, tctx, &io2);
	if (!NT_STATUS_IS_OK(table->status)) {
		torture_assert_ntstatus_equal_goto(
			tctx, status, table->status,
			ret, done, "smb2_create failed\n");
	} else {
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
		h2 = io2.out.file.handle;

		if (io2.in.oplock_level != SMB2_OPLOCK_LEVEL_NONE) {
			torture_assert_goto(
				tctx,
				io2.out.oplock_level == smb2_util_oplock_level(
					table->new_granted_oplock),
				ret, done,
				"Bad lease state\n");
		}

		status = smb2_util_close(tree2, h2);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_close failed\n");
		ZERO_STRUCT(h2);
	}

	status = smb2_util_close(tree1, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_close failed\n");
	ZERO_STRUCT(h1);

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree1, h1);
	}
	if (!smb2_util_handle_empty(h2)) {
		smb2_util_close(tree2, h2);
	}
	if (tree1 != NULL) {
		smb2_util_unlink(tree1, fname);
	}
	TALLOC_FREE(tree1);
	TALLOC_FREE(tree2);
	TALLOC_FREE(mem_ctx);
	return ret;
}

static bool test_persistent_reconnect_contended_oplock_do_table(
		struct torture_context *tctx,
		struct smb2_tree *_tree,
		struct oplock_persistent_reconnect_contend_results *table)
{
	int i;
	bool single;
	bool ok;

	i = torture_setting_int(tctx, "subtest", 0);
	single = torture_setting_bool(tctx, "single", false);

	for (; table[i].oplock != NULL; i++) {
		ok = test_persistent_reconnect_contended_oplock_do_one(
			tctx, _tree, &table[i], i);
		if (!ok) {
			return false;
		}
		if (single) {
			return true;
		}
	}
	return true;
}

static bool test_persistent_reconnect_contended_oplock(
	struct torture_context *tctx,
	struct smb2_tree *_tree)
{
	struct oplock_persistent_reconnect_contend_results *table = NULL;
	uint32_t tcon_caps;

	/*
	 * Persistent Handles together with oplocks are broken on Windows:
	 * oplocks are "silently" downgraded from B to S when reconnecting a PH,
	 * instead of sending an oplock break with the downgraded oplock level
	 * (eg --option=torture:subtest=7).
	 *
	 * Samba doesn't grant Persistent Handles with oplocks at all, only with
	 * leases or without an oplock or lease.
	 *
	 * Skip these tests altogether, they're merely kept for historical
	 * reference and in case this subject needs furthter exploration in the
	 * future.
	 */

	torture_skip(tctx, "Broken on Windows\n");

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		table = oplock_contend_results_so;
	} else {
		table = oplock_contend_results_fo;
	}

	return test_persistent_reconnect_contended_oplock_do_table(
		tctx, _tree, table);
}

/*
 * This tests verifies, that a
 *
 * - contending open on a disconnected persistent open that triggers a lease
 *   break is blocked,
 *
 * - a replay of the create that caused the lease break fails with
 *   NT_STATUS_FILE_NOT_AVAILABLE as long the the persistent open is still
 *   disconnected,
 *
 * - after the persistent open is reconnected the second replay of the
 *   contending open succeeds
 *
 * - the client with the persistent open receives a lease break
 */
static bool test_persistent_reconnect_contended_replay(
	struct torture_context *tctx,
	struct smb2_tree *_tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_tree *tree1 = NULL;
	struct smb2_tree *tree2 = NULL;
	struct smb2_request *req = NULL;
	struct smb2_create io1;
	struct smb2_create io2;
	struct smb2_lease ls1;
	struct smb2_handle h1 = {0};
	struct smb2_handle h2 = {0};
	uint32_t caps;
	uint32_t tcon_caps;
	struct smbcli_options options1 = _tree->session->transport->options;
	struct smbcli_options options2 = _tree->session->transport->options;
	uint64_t lease1 = random();
	uint64_t lease2 = random();
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	char *fname = NULL;
	int rc;
	NTSTATUS status;
	bool ret = true;

	caps = smb2cli_conn_server_capabilities(_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		torture_skip(tctx,
			     "SO share, test requires RWH lease, skipping\n");
	}

	fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	options1.client_guid = GUID_random();
	options1.request_timeout = 240;
	options2.client_guid = GUID_random();
	options2.request_timeout = 240;

	ret = torture_smb2_connection_ext(tctx, 0, &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	ret = torture_smb2_connection_ext(tctx, 0, &options2, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	/*
	 * Get persistent open
	 */
	smb2_lease_v2_create_share(&io1, &ls1, false, fname,
				   smb2_util_share_access("RWD"),
				   lease1, NULL,
				   smb2_util_lease_state("RWH"), 1);
	io1.in.durable_open_v2 = true;
	io1.in.persistent_open = true;
	io1.in.create_guid = create_guid1;
	status = smb2_create(tree1, mem_ctx, &io1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io1.out.file.handle;
	torture_assert_goto(tctx, io1.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");

	torture_assert_int_equal_goto(tctx,
				      io1.out.oplock_level,
				      SMB2_OPLOCK_LEVEL_LEASE,
				      ret, done,
				      "Bad oplock level\n");
	torture_assert_int_equal_goto(tctx,
				      io1.out.lease_response_v2.lease_state,
				      smb2_util_lease_state("RWH"),
				      ret, done,
				      "Bad lease state\n");

	TALLOC_FREE(tree1);
	sleep(1);

	/*
	 * Contend disconnected durable open with second open from second client
	 */
	smb2_lease_v2_create(&io2, NULL, false, fname, lease2, NULL,
			     smb2_util_lease_state("none"), 1);
	io2.in.durable_open_v2 = true;
	io2.in.create_guid = create_guid2;
	req = smb2_create_send(tree2, &io2);
	torture_assert_not_null_goto(tctx, req, ret, done,
				     "smb2_create_send failed\n");

	/*
	 * Wait til the interim response for the create arrives and then
	 * disconnect
	 */
	while (!req->cancel.can_cancel) {
		rc = tevent_loop_once(req->transport->ev);
		torture_assert_goto(tctx, rc == 0, ret, done,
				    "tevent_loop_once failed\n");
	}

	TALLOC_FREE(req);
	TALLOC_FREE(tree2);
	sleep(1);

	/*
	 * Reconnect second client and send a create replay. As the first create
	 * did not finish before we disconnected, there is no open on the server
	 * and no replay cache entry, so this second create is handled as a
	 * "normal" create, again getting STATUS_PENDING.
	 */

	ret = torture_smb2_connection_ext(tctx, 0,
					  &options2, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2cli_session_start_replay(tree2->session->smbXcli);

	req = smb2_create_send(tree2, &io2);
	torture_assert_not_null_goto(tctx, req, ret, done,
				     "smb2_create_send failed\n");
	smb2cli_session_stop_replay(tree2->session->smbXcli);

	/*
	 * Wait til the interim response for the create arrives and then
	 * disconnect
	 */
	while (!req->cancel.can_cancel) {
		rc = tevent_loop_once(req->transport->ev);
		torture_assert_goto(tctx, rc == 0, ret, done,
				    "tevent_loop_once failed\n");
	}
	TALLOC_FREE(req);
	TALLOC_FREE(tree2);

	/*
	 * Now reconnect the first client and reconnect the persistent open
	 */
	ret = torture_smb2_connection_ext(tctx, 0, &options1, &tree1);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");
	torture_reset_lease_break_info(tctx, &lease_break_info);
	tree1->session->transport->lease.handler = torture_lease_handler;
	tree1->session->transport->lease.private_data = tree1;

	ZERO_STRUCT(io1);
	smb2_lease_v2_create(&io1, &ls1, false, fname, lease1, NULL,
			     smb2_util_lease_state("RWH"), 1);
	io1.in.durable_handle_v2 = &h1;
	io1.in.create_guid = create_guid1;
	io1.in.persistent_open = true;
	status = smb2_create(tree1, mem_ctx, &io1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io1.out.file.handle;
	torture_assert_int_equal_goto(tctx,
				      io1.out.oplock_level,
				      SMB2_OPLOCK_LEVEL_LEASE,
				      ret, done,
				      "Bad lease level\n");

	torture_wait_for_lease_break(tctx);

	CHECK_BREAK_INFO_V2(tree1->session->transport,
			    "RWH", "RH",
			    lease1,
			    ls1.lease_epoch+2);

	/*
	 * Second client replays open, passes now. Note that this will not have
	 * been a replay on the server, but there's no way to verify this, just
	 * expect success.
	 */

	ret = torture_smb2_connection_ext(tctx, 0, &options2, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2cli_session_start_replay(tree2->session->smbXcli);
	status = smb2_create(tree2, mem_ctx, &io2);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	smb2cli_session_stop_replay(tree2->session->smbXcli);
	h2 = io2.out.file.handle;

	status = smb2_util_close(tree1, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_util_close failed\n");
	ZERO_STRUCT(h1);

	status = smb2_util_close(tree2, h2);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_util_close failed\n");
	ZERO_STRUCT(h2);

done:
	if (!smb2_util_handle_empty(h1) && (tree1 != NULL)) {
		smb2_util_close(tree1, h1);
	}
	if (!smb2_util_handle_empty(h2) && (tree2 != NULL)) {
		smb2_util_close(tree2, h2);
	}
	if (fname != NULL) {
		smb2_util_unlink(_tree, fname);
		TALLOC_FREE(fname);
	}

	TALLOC_FREE(tree1);
	TALLOC_FREE(tree2);
	TALLOC_FREE(mem_ctx);
	return ret;
}

/*
 * Verify that a disconnected Persistent Handle with a timeout of 5 seconds is
 * reaped by the scavenger after the timeout expires, so another client can then
 * open the file.
 */
static bool test_persistent_timeout_do(struct torture_context *tctx,
				       struct smb2_tree *_tree,
				       int requested,
				       int expected)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct smb2_tree *tree = NULL;
	struct smb2_create c;
	struct smb2_handle h = {0};
	uint32_t caps;
	uint32_t tcon_caps;
	struct smbcli_options options = _tree->session->transport->options;
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	char *fname = NULL;
	struct timespec ts1;
	struct timespec ts2;
	NTSTATUS status;
	bool ret = true;

	torture_comment(tctx,
			"requested [%d] expected [%d]\n",
			requested,
			expected);

	caps = smb2cli_conn_server_capabilities(_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	fname = talloc_asprintf(frame, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	/*
	 * Get persistent open
	 */
	smb2_lease_v2_create_share(&c, NULL, false, fname,
				   smb2_util_share_access("RWD"),
				   0, NULL, 0, 1);
	c.in.durable_open_v2 = true;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid1;
	c.in.timeout = requested * 1000;
	status = smb2_create(tree, frame, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h = c.out.file.handle;
	torture_assert_goto(tctx, c.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");
	torture_assert_int_equal_goto(tctx, c.out.timeout, expected * 1000,
				      ret, done, "bad timeout\n");

	TALLOC_FREE(tree);
	ZERO_STRUCT(h);
	clock_gettime_mono(&ts1);

	sleep(1);

	/*
	 * Retry open until it succeeds and then check elapsed time
	 */
	options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_lease_v2_create(&c, NULL, false, fname, 0, NULL,
			     0, 1);
	c.in.durable_open_v2 = true;
	c.in.create_guid = create_guid2;

	ZERO_STRUCT(h);
	while (true) {
		clock_gettime_mono(&ts2);
		if (timespec_elapsed2(&ts1, &ts2) > expected + 10) {
			break;
		}
		status = smb2_create(tree, frame, &c);
		if (NT_STATUS_IS_OK(status)) {
			h = c.out.file.handle;
			break;
		}
		torture_assert_ntstatus_equal_goto(tctx, status,
						   NT_STATUS_FILE_NOT_AVAILABLE,
						   ret, done,
						   "wrong error\n");
		torture_comment(tctx, ".");
		smb_msleep(1000);
	}
	torture_comment(tctx, "\n");

	if (timespec_elapsed2(&ts1, &ts2) < expected - 1) {
		ret = false;
		torture_fail_goto(tctx, done,
				  "Open succeeded to early\n");
	}

	if (smb2_util_handle_empty(h)) {
		ret = false;
		torture_fail_goto(tctx, done,
				  "Failed to open file in time\n");
	}

	status = smb2_util_close(tree, h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_close failed\n");
	ZERO_STRUCT(h);

done:
	if (!smb2_util_handle_empty(h)) {
		smb2_util_close(tree, h);
	}
	if (fname != NULL) {
		smb2_util_unlink(_tree, fname);
		TALLOC_FREE(fname);
	}

	TALLOC_FREE(tree);
	TALLOC_FREE(frame);
	return ret;
}

static bool test_persistent_timeout_5(struct torture_context *tctx,
				      struct smb2_tree *tree)
{
	bool ok;

	ok = test_persistent_timeout_do(tctx, tree, 5, 5);
	torture_assert_goto(tctx, ok, ok, done,
			    "test_persistent_timeout_do failed\n");

done:
	return ok;
}

/*
 * Verifies rename a directory containing a disconnected Persistent Handle
 * fails.
 */
static bool test_persistent_rename_dir_open_files(struct torture_context *tctx,
						  struct smb2_tree *tree1)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_tree *tree2 = NULL;
	struct smb2_handle testdirh;
	struct smb2_create c;
	union smb_setfileinfo sinfo;
	struct smb2_handle h1 = {{0}};
	struct smb2_handle ph = {{0}};
	uint32_t tcon_caps;
	struct smbcli_options options = tree1->session->transport->options;
	struct GUID create_guid1 = GUID_random();
	const char *dname = __func__;
	const char *fname = NULL;
	const char *newname = NULL;
	NTSTATUS status;
	bool ret = true;

	tcon_caps = smb2cli_tcon_capabilities(tree1->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	fname = talloc_asprintf(mem_ctx, "%s\\file", dname);
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	newname = talloc_asprintf(mem_ctx, "%s_renamed", dname);
	torture_assert_not_null_goto(tctx, newname, ret, done,
				     "talloc_asprintf failed\n");

	smb2_deltree(tree1, dname);

	options.client_guid = GUID_random();
	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree2);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	status = torture_smb2_testdir(tree2, dname, &testdirh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"torture_smb2_testdir failed");
	smb2_util_close(tree2, testdirh);

	/*
	 * Get persistent handle
	 */

	ZERO_STRUCT(c);
	smb2_lease_v2_create(&c, NULL, false, fname, 0, NULL, 0, 0);
	c.in.durable_open_v2 = true;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid1;

	status = smb2_create(tree2, mem_ctx, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	ph = c.out.file.handle;

	torture_assert_goto(tctx, c.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");

	/*
	 * Disconnect session
	 */
	TALLOC_FREE(tree2);

	/*
	 * Now try to rename parent directory of file with the disconnected
	 * persistent handle.
	 */

	ZERO_STRUCT(c);
	c.in.desired_access = SEC_FILE_ALL;
	c.in.create_options = NTCREATEX_OPTIONS_DIRECTORY;
	c.in.file_attributes = FILE_ATTRIBUTE_NORMAL;
	c.in.share_access = NTCREATEX_SHARE_ACCESS_MASK;
	c.in.create_disposition = NTCREATEX_DISP_OPEN_IF;
	c.in.impersonation_level = SMB2_IMPERSONATION_ANONYMOUS;
	c.in.fname = dname;

	status = smb2_create(tree1, tctx, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	h1 = c.out.file.handle;

	ZERO_STRUCT(sinfo);
	sinfo.rename_information.level = RAW_SFILEINFO_RENAME_INFORMATION;
	sinfo.rename_information.in.file.handle = h1;
	sinfo.rename_information.in.new_name = newname;

	status = smb2_setinfo_file(tree1, &sinfo);
	torture_assert_ntstatus_equal_goto(
		tctx, status, NT_STATUS_ACCESS_DENIED, ret, done,
		"smb2_setinfo_file failed\n");

	status = smb2_util_close(tree1, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_util_close failed\n");
	ZERO_STRUCT(h1);

	/* Reconnect PH so we can delete it */

	ZERO_STRUCT(c);
	smb2_lease_v2_create(&c, NULL, false, fname, 0, NULL, 0, 0);
	c.in.durable_handle_v2 = &ph;
	c.in.create_guid = create_guid1;
	c.in.persistent_open = true;
	status = smb2_create(tree1, tree1, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	ph = c.out.file.handle;

	status = smb2_util_close(tree1, ph);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_util_close failed\n");
	ZERO_STRUCT(ph);

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree1, h1);
	}
	if (!smb2_util_handle_empty(ph)) {
		smb2_util_close(tree1, ph);
	}
	smb2_deltree(tree1, dname);
	talloc_free(mem_ctx);
	return ret;
}

/*
 * Get a persistent handle, then
 * - disconnect
 * - reconnect
 * - replay
 * - use reconnected handle by writing to it
 */
static bool test_persistent_replay_reconnect(struct torture_context *tctx,
					     struct smb2_tree *tree)
{
	struct smb2_create io1;
	struct smb2_lease ls1;
	struct smb2_handle h1 = {0};
	uint32_t caps;
	struct smbcli_options options = tree->session->transport->options;
	uint64_t lease1 = random();
	struct GUID create_guid1 = GUID_random();
	char *fname = NULL;
	struct smb2_write wrt;
	NTSTATUS status;
	bool ret = true;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}
	caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	/*
	 * Get a durable open
	 */
	smb2_lease_v2_create_share(&io1, &ls1, false, fname,
				   smb2_util_share_access("RWD"),
				   lease1, NULL,
				   smb2_util_lease_state("R"), 1);
	io1.in.durable_open_v2 = true;
	io1.in.persistent_open = true;
	io1.in.create_guid = create_guid1;
	status = smb2_create(tree, tree, &io1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	torture_assert_goto(tctx, io1.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");

	torture_assert_int_equal_goto(tctx,
				      io1.out.oplock_level,
				      SMB2_OPLOCK_LEVEL_LEASE,
				      ret, done,
				      "Bad oplock level\n");
	torture_assert_int_equal_goto(tctx,
				      io1.out.lease_response_v2.lease_state,
				      smb2_util_lease_state("R"),
				      ret, done,
				      "Bad lease state\n");

	TALLOC_FREE(tree);
	sleep(1);

	/*
	 * Reconnect, then
	 * - replay, should work
	 * - use handle by writing to it, should work
	 */

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io1.out.file.handle;

	CHECK_VAL(io1.out.create_action, NTCREATEX_ACTION_CREATED);

	ZERO_STRUCT(wrt);
	wrt.in.file.handle = h1;
	wrt.in.offset = 0;
	wrt.in.data = data_blob_string_const("data");

	status = smb2_write(tree, &wrt);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_write failed\n");

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree, h1);
	}
	if (fname != NULL && tree != NULL) {
		smb2_util_unlink(tree, fname);
	}
	TALLOC_FREE(tree);
	return ret;
}

/*
 * Verify a replay on a Persistent Handle that has been used still fails after
 * the handle was disconnected and reconnected.
 */
static bool test_persistent_replay_used_reconnect(struct torture_context *tctx,
						  struct smb2_tree *tree)
{
	struct smb2_create io1;
	struct smb2_create io2;
	struct smb2_lease ls1;
	struct smb2_lease ls2;
	struct smb2_handle h1 = {0};
	uint32_t caps;
	struct smbcli_options options = tree->session->transport->options;
	uint64_t lease1 = random();
	struct GUID create_guid1 = GUID_random();
	char *fname = NULL;
	struct smb2_write wrt;
	NTSTATUS status;
	bool ret = true;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}
	caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	fname = talloc_asprintf(tctx, "replay_used_reconnect-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	smb2_lease_v2_create_share(&io1, &ls1, false, fname,
				   smb2_util_share_access("RWD"),
				   lease1, NULL,
				   smb2_util_lease_state("R"), 1);
	io1.in.durable_open_v2 = true;
	io1.in.persistent_open = true;
	io1.in.create_guid = create_guid1;
	status = smb2_create(tree, tree, &io1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	torture_assert_goto(tctx, io1.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");
	h1 = io1.out.file.handle;

	/*
	 * Use the handle, this ends replay of the create
	 */
	ZERO_STRUCT(wrt);
	wrt.in.file.handle = h1;
	wrt.in.offset = 0;
	wrt.in.data = data_blob_string_const("data");

	status = smb2_write(tree, &wrt);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_write failed\n");

	TALLOC_FREE(tree);
	sleep(1);

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_lease_v2_create(&io2, &ls2, false, fname, lease1, NULL,
			     smb2_util_lease_state("R"), 1);
	io2.in.durable_handle_v2 = &h1;
	io2.in.create_guid = create_guid1;
	io2.in.persistent_open = true;
	status = smb2_create(tree, tree, &io2);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"reconnect failed\n");
	h1 = io2.out.file.handle;

	/*
	 * The reconnect must not have made the create replayable again
	 */
	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);
	torture_assert_ntstatus_equal_goto(tctx,
					   status,
					   NT_STATUS_FILE_NOT_AVAILABLE,
					   ret, done,
					   "replay after reconnect\n");

done:
	if (!smb2_util_handle_empty(h1) && tree != NULL) {
		smb2_util_close(tree, h1);
	}
	if (fname != NULL && tree != NULL) {
		smb2_util_unlink(tree, fname);
	}
	TALLOC_FREE(tree);
	return ret;
}

/*
 * Verify a create can be replayed multiple times and that a replay on a
 * Persistent Handle fails after it has been used.
 */
static bool test_persistent_replay_multi(struct torture_context *tctx,
					 struct smb2_tree *tree)
{
	struct smb2_create io1;
	struct smb2_lease ls1;
	struct smb2_handle h1 = {0};
	uint32_t caps;
	struct smbcli_options options = tree->session->transport->options;
	uint64_t lease1 = random();
	struct GUID create_guid1 = GUID_random();
	char *fname = NULL;
	struct smb2_write wrt;
	NTSTATUS status;
	bool ret = true;

	caps = smb2cli_conn_server_capabilities(tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}
	if (!(caps & SMB2_CAP_PERSISTENT_HANDLES)) {
		torture_skip(tctx, "PH's are not supported");
	}

	fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	/*
	 * Get a persistent open
	 */
	smb2_lease_v2_create_share(&io1, &ls1, false, fname,
				   smb2_util_share_access("RWD"),
				   lease1, NULL,
				   smb2_util_lease_state("R"), 1);
	io1.in.durable_open_v2 = true;
	io1.in.persistent_open = true;
	io1.in.create_guid = create_guid1;

	status = smb2_create(tree, tree, &io1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	torture_assert_goto(tctx, io1.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");

	torture_assert_int_equal_goto(tctx,
				      io1.out.oplock_level,
				      SMB2_OPLOCK_LEVEL_LEASE,
				      ret, done,
				      "Bad oplock level\n");
	torture_assert_int_equal_goto(tctx,
				      io1.out.lease_response_v2.lease_state,
				      smb2_util_lease_state("R"),
				      ret, done,
				      "Bad lease state\n");

	TALLOC_FREE(tree);
	sleep(1);

	/*
	 * Reconnect SMB, then replay create
	 */

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2cli_session_increment_channel_sequence(tree->session->smbXcli);

	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = io1.out.file.handle;

	CHECK_VAL(io1.out.create_action, NTCREATEX_ACTION_CREATED);

	/*
	 * Replay again
	 */

	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	/*
	 * Replay again
	 */

	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	/*
	 * Replay again
	 */

	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	/*
	 * Verify the handle is usable
	 */

	ZERO_STRUCT(wrt);
	wrt.in.file.handle = h1;
	wrt.in.offset = 0;
	wrt.in.data = data_blob_string_const("data");

	status = smb2_write(tree, &wrt);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_write failed\n");

	/*
	 * Verify replay fails once the handle has been used.
	 */

	smb2cli_session_start_replay(tree->session->smbXcli);
	status = smb2_create(tree, tree, &io1);
	smb2cli_session_stop_replay(tree->session->smbXcli);

	torture_assert_ntstatus_equal_goto(tctx,
					   status,
					   NT_STATUS_FILE_NOT_AVAILABLE,
					   ret, done,
					   "smb2_create failed\n");

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree, h1);
	}
	if (fname != NULL && tree != NULL) {
		smb2_util_unlink(tree, fname);
	}
	TALLOC_FREE(tree);
	return ret;
}

static struct {
	const char *requested_lease;
	const char *expected_granted_fo_win;
	const char *expected_granted_fo_ca_win;
	const char *expected_granted_so_win;
	const char *expected_granted_so_ca_win;
	const char *expected_granted_fo_samba;
	const char *expected_granted_fo_ca_samba;
	const char *expected_granted_so_samba;
	const char *expected_granted_so_ca_samba;
} ph_dirlease_tests[] = {
	/*      Windows behaviour               Samba behaviour */
	/*      FO      FO_CA   SO      SO_CA   FO      FO_CA   SO      SO_CA */
	{"",    "",     "",     "",     "",     "",     "",     "",     ""},
	{"R",   "R",    "R",    "",     "",     "R",    "",     "R",    ""},
	{"RW",  "R",    "R",    "",     "",     "R",    "",     "R",    ""},
	{"RH",  "RH",   "RH",   "",     "",     "RH",   "",     "RH",   ""},
	{"RWH", "RH",   "RH",   "",     "",     "RH",   "",     "RH",   ""},
};

/*
 * Basic testing of Persistent Handles and various lease levels on directories
 *
 * Windows doesn't grant leases on SO. Samba differs and doesn't grant leases on
 * CA. See smbd_smb2_tree_connect() for an explanation.
 */
static bool test_directory_leaselevels(struct torture_context *tctx,
				       struct smb2_tree *tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	char *dname = NULL;
	struct smb2_create io;
	struct smb2_lease ls;
	struct smb2_handle h1 = {};
	uint32_t tcon_caps;
	int i;
	bool share_is_so;
	bool share_is_ca;
	NTSTATUS status;
	bool ret = true;

	if (TARGET_IS_SAMBA3(tctx)) {
		torture_comment(tctx, "Target is Samba\n");
	} else {
		torture_comment(tctx, "Target is Windows\n");
	}

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CLUSTER)) {
		torture_skip(tctx, "Supposed to be run against a cluster\n");
	}
	torture_comment(tctx, "SMB2_SHARE_CAP_CLUSTER\n");

	share_is_so = (tcon_caps & SMB2_SHARE_CAP_SCALEOUT);
	if (share_is_so) {
		torture_comment(tctx, "SMB2_SHARE_CAP_SCALEOUT\n");
	}
	share_is_ca = (tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY);
	if (share_is_ca) {
		torture_comment(tctx,
				"SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY\n");
	}

	for (i = 0; i < ARRAY_SIZE(ph_dirlease_tests); i++) {
		const char *lease = ph_dirlease_tests[i].requested_lease;
		uint64_t lease1 = random();
		struct smb2_lease *_ls = NULL;
		uint16_t expected_granted;
		const char *exp_granted_str = NULL;

		if (!TARGET_IS_SAMBA3(tctx)) {
			if (share_is_so) {
				if (share_is_ca) {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_so_ca_win;
				} else {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_so_win;
				}
			} else {
				if (share_is_ca) {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_fo_ca_win;
				} else {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_fo_win;
				}
			}
		} else {
			if (share_is_so) {
				if (share_is_ca) {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_so_ca_samba;
				} else {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_so_samba;
				}
			} else {
				if (share_is_ca) {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_fo_ca_samba;
				} else {
					exp_granted_str = ph_dirlease_tests[i].
						expected_granted_fo_samba;
				}
			}
		}

		expected_granted = smb2_util_lease_state(exp_granted_str);

		torture_comment(tctx, "%2d: Request PH with [%-4s] lease, "
				"granted lease level [%-4s]\n",
				i+1, lease, exp_granted_str);

		dname = talloc_asprintf(tctx, "lease_break-%ld.dir", random());
		torture_assert_not_null_goto(tctx, dname, ret, done,
					     "talloc_asprintf failed\n");

		if (lease[0] != '\0') {
			_ls = &ls;
		}

		ZERO_STRUCT(io);
		smb2_lease_v2_create_share(&io,
					   _ls,
					   true,
					   dname,
					   smb2_util_share_access("RWD"),
					   lease1,
					   NULL,
					   smb2_util_lease_state(lease),
					   0);
		status = smb2_create(tree, mem_ctx, &io);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
		h1 = io.out.file.handle;

		if (_ls != NULL) {
			torture_assert_int_equal_goto(
				tctx,
				io.out.oplock_level,
				SMB2_OPLOCK_LEVEL_LEASE,
				ret, done,
				"Bad lease level\n");
			torture_assert_int_equal_goto(
				tctx,
				io.out.lease_response_v2.lease_state,
				expected_granted,
				ret, done,
				"Bad lease level\n");
		}

		status = smb2_util_close(tree, h1);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"close failed\n");
		ZERO_STRUCT(h1);

		/*
		 * Try the same again requesting a PH if the share is CA, should
		 * grant the same lease level as without a PH.
		 */

		if (!share_is_ca) {
			goto cleanup;
		}

		io.in.durable_open_v2 = true;
		io.in.persistent_open = true;
		io.in.create_guid = GUID_random();

		status = smb2_create(tree, mem_ctx, &io);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
		h1 = io.out.file.handle;

		if (_ls != NULL) {
			torture_assert_int_equal_goto(
				tctx,
				io.out.oplock_level,
				SMB2_OPLOCK_LEVEL_LEASE,
				ret, done,
				"Bad lease level\n");
			torture_assert_int_equal_goto(
				tctx,
				io.out.lease_response_v2.lease_state,
				expected_granted,
				ret, done,
				"Bad lease level\n");
		}

		status = smb2_util_close(tree, h1);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"close failed\n");
		ZERO_STRUCT(h1);

cleanup:
		status = smb2_util_rmdir(tree, dname);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"unlink failed\n");

		TALLOC_FREE(dname);
	}

done:
	TALLOC_FREE(dname);
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree, h1);
	}

	talloc_free(mem_ctx);

	return ret;
}

static bool test_directory_leaselevels_fo(struct torture_context *tctx,
					  struct smb2_tree *_tree)
{
	struct smb2_tree *tree = NULL;
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		torture_skip(tctx, "Runs against standalone, "
			     "skip against SO\n");
	}

	ret = torture_smb2_con_share(tctx, "fo", &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY) {
		torture_fail(tctx, "Expect no CA\n");
	}

	ret = test_directory_leaselevels(tctx, tree);

done:
	TALLOC_FREE(tree);
	return ret;
}

static bool test_directory_leaselevels_fo_ca(struct torture_context *tctx,
					     struct smb2_tree *_tree)
{
	struct smb2_tree *tree = NULL;
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (tcon_caps & SMB2_SHARE_CAP_SCALEOUT) {
		torture_skip(tctx, "Runs against standalone, "
			     "skip against SO\n");
	}

	ret = torture_smb2_con_share(tctx, "ca_fo", &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_fail(tctx, "Expect CA\n");
	}

	ret = test_directory_leaselevels(tctx, tree);

done:
	TALLOC_FREE(tree);
	return ret;
}

static bool test_directory_leaselevels_so(struct torture_context *tctx,
					  struct smb2_tree *_tree)
{
	struct smb2_tree *tree = NULL;
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_SCALEOUT)) {
		torture_skip(tctx, "Need SO\n");
	}

	ret = torture_smb2_con_share(tctx, "so", &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY) {
		torture_fail(tctx, "Expect no CA\n");
	}

	ret = test_directory_leaselevels(tctx, tree);

done:
	TALLOC_FREE(tree);
	return ret;
}

static bool test_directory_leaselevels_so_ca(struct torture_context *tctx,
					     struct smb2_tree *_tree)
{
	struct smb2_tree *tree = NULL;
	uint32_t tcon_caps;
	bool ret;

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_SCALEOUT)) {
		torture_skip(tctx, "Need SO\n");
	}

	ret = torture_smb2_con_share(tctx, "ca_so", &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_fail(tctx, "Expect CA\n");
	}

	ret = test_directory_leaselevels(tctx, tree);

done:
	TALLOC_FREE(tree);
	return ret;
}

/*
 * Verifies a disconnected Persistent Handle on a directory adheres to the same
 * basic rule as a file.
 */
static bool test_directory_disconnect(struct torture_context *tctx,
				      struct smb2_tree *tree)
{
	struct smbcli_options options = tree->session->transport->options;
	uint64_t previous_session_id;
	struct smb2_create c;
	struct smb2_handle h1 = {};
	struct smb2_handle ph= {};
	char *dname = NULL;
	struct GUID create_guid = GUID_random();
	NTSTATUS status;
	bool ret = true;

	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	dname = talloc_asprintf(tctx, "lease_break-%ld.dir", random());
	torture_assert_not_null_goto(tctx, dname, ret, done,
				     "talloc_asprintf failed\n");

	smb2_lease_v2_create_share(&c,
				   NULL,
				   true,
				   dname,
				   smb2_util_share_access(""),
				   0,
				   NULL,
				   smb2_util_lease_state(""),
				   0);
	c.in.desired_access = SEC_RIGHTS_FILE_READ;
	c.in.durable_open_v2 = true;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid;
	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = c.out.file.handle;

	/*
	 * A second open must fail with STATUS_SHARING_VIOLATION
	 */
	c.in.durable_open_v2 = false;
	c.in.persistent_open = false;
	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_equal_goto(tctx,
					   status,
					   NT_STATUS_SHARING_VIOLATION,
					   ret, done,
					   "smb2_create failed\n");

	/*
	 * Now disconnect
	 */
	TALLOC_FREE(tree);
	ph = h1;
	ZERO_STRUCT(h1);
	sleep(1);

	/*
	 * Now reconnect the session
	 */
	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_lease_v2_create_share(&c,
				   NULL,
				   true,
				   dname,
				   smb2_util_share_access("RWD"),
				   0,
				   NULL,
				   smb2_util_lease_state(""),
				   0);

	c.in.desired_access = SEC_RIGHTS_FILE_READ;
	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_equal_goto(tctx,
					   status,
					   NT_STATUS_FILE_NOT_AVAILABLE,
					   ret, done,
					   "smb2_create failed\n");

	smb2_lease_v2_create_share(&c,
				   NULL,
				   true,
				   dname,
				   smb2_util_share_access(""),
				   0,
				   NULL,
				   smb2_util_lease_state(""),
				   0);

	c.in.desired_access = SEC_RIGHTS_FILE_READ;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid;
	c.in.durable_handle_v2 = &ph;

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");

	h1 = c.out.file.handle;

	status = smb2_util_close(tree, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_util_close failed\n");
	ZERO_STRUCT(h1);

	status = smb2_util_rmdir(tree, dname);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"unlink failed\n");

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree, h1);
	}
	if (tree != NULL) {
		smb2_util_rmdir(tree, dname);
	}
	TALLOC_FREE(dname);
	TALLOC_FREE(tree);

	return ret;
}

struct deleteonclose_test {
	bool initial;
	bool expire;
};

static struct deleteonclose_test deleteonclose_test_reconnect[] = {
	{false, false},
	{true, false},
};

static struct deleteonclose_test deleteonclose_test_expire[] = {
	{false, true},
	{true, true},
};

static bool test_persistent_deleteonclose_do(struct torture_context *tctx,
					     struct smb2_tree *_tree,
					     bool initial,
					     bool expire)
{
	struct smbcli_options options = _tree->session->transport->options;
	struct smb2_tree *tree = NULL;
	struct smb2_create c = {};
	struct smb2_handle ph = {};
	struct smb2_handle h = {};
	union smb_setfileinfo sfinfo = {};
	struct GUID create_guid1 = GUID_random();
	char *fname = NULL;
	NTSTATUS status;
	bool ret = true;

	torture_comment(tctx, "initial=%s expire=%s\n",
			initial ? "yes":"no",
			expire ? "yes":"no");

	options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	/*
	 * Get persistent open
	 */
	c.in.fname = fname;
	c.in.create_disposition = NTCREATEX_DISP_CREATE;
	c.in.desired_access = SEC_RIGHTS_FILE_ALL;
	c.in.share_access = NTCREATEX_SHARE_ACCESS_MASK;
	c.in.durable_open_v2 = true;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid1;
	c.in.timeout = 2000;
	if (initial) {
		c.in.create_options = NTCREATEX_OPTIONS_DELETE_ON_CLOSE;
	}
	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h = c.out.file.handle;
	torture_assert_goto(tctx, c.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");
	torture_assert_int_equal_goto(tctx, c.out.timeout, 2000,
				      ret, done, "bad timeout\n");

	if (!initial) {
		sfinfo.disposition_info.in.delete_on_close = 1;
		sfinfo.generic.level = RAW_SFILEINFO_DISPOSITION_INFORMATION;
		sfinfo.generic.in.file.handle = h;

		status = smb2_setinfo_file(tree, &sfinfo);
		torture_assert_ntstatus_ok_goto(
			tctx, status, ret, done,
			"Set DELETE_ON_CLOSE disposition "
			"returned un expected status.\n");
	}

	TALLOC_FREE(tree);
	ph = h;
	ZERO_STRUCT(h);

	if (expire) {
		sleep(5);
	} else {
		sleep(1);
	}

	/*
	 * Reconnect
	 */
	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	if (!expire) {
		c.in.durable_handle_v2 = &ph;
	}

	c.in.create_options = 0;
	c.in.durable_open_v2 = false;
	c.in.create_disposition = NTCREATEX_DISP_OPEN;

	status = smb2_create(tree, tree, &c);
	if (expire) {
		/*
		 * If expired, the file should have been deleted (sic!)
		 */
		torture_assert_ntstatus_equal_goto(
			tctx,
			status,
			NT_STATUS_OBJECT_NAME_NOT_FOUND,
			ret, done,
			"file still there?\n");
		goto done;
	}

	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"reconnect failed\n");
	h = c.out.file.handle;

	/*
	 * If not expired, we should have just reconnected the handle.
	 */
	torture_assert_int_equal_goto(tctx,
				      c.out.create_action,
				      NTCREATEX_ACTION_EXISTED,
				      ret, done,
				      "Bad create_action\n");

	status = smb2_util_close(tree, h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"close failed\n");
	ZERO_STRUCT(h);

	/*
	 * The close should have deleted the file, verify it is gone
	 */

	c.in.create_disposition = NTCREATEX_DISP_OPEN;
	c.in.durable_handle_v2 = NULL;
	c.in.create_options = 0;
	c.in.durable_open_v2 = false;
	c.in.persistent_open = false;

	status = smb2_create(tree, tree, &c);
	if (NT_STATUS_IS_OK(status)) {
		h = c.out.file.handle;
	}
	torture_assert_ntstatus_equal_goto(tctx,
					   status,
					   NT_STATUS_OBJECT_NAME_NOT_FOUND,
					   ret, done,
					   "file still there?\n");

done:
	if (!smb2_util_handle_empty(h)) {
		smb2_util_close(tree, h);
	}
	if (fname != NULL && tree != NULL) {
		smb2_util_unlink(tree, fname);
		TALLOC_FREE(fname);
	}

	TALLOC_FREE(tree);
	return ret;
}


/*
 * This verifies PH reconnect with delete-on-close pending
 *
 * 1a. SMB2-CREATE + PH + initial-delete-on-close, or
 * 1b. SMB2-CREATE + PH + SMB2-SETINFO(delete-on-close), then
 * 2. Disconnect TCP
 * 3. Reconnect TCP and handle
 * 4. SMB2-CLOSE -> should delete the file
 * 5. Try to open -> should fail with NT_STATUS_OBJECT_NAME_NOT_FOUND
 */
static bool test_persistent_deleteonclose_reconnect(struct torture_context *tctx,
						    struct smb2_tree *tree)
{
	uint32_t tcon_caps;
	int i;
	bool ok;

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	for (i = 0; i < ARRAY_SIZE(deleteonclose_test_reconnect); i++) {
		ok = test_persistent_deleteonclose_do(
			tctx,
			tree,
			deleteonclose_test_reconnect[i].initial,
			deleteonclose_test_reconnect[i].expire);
		if (!ok) {
			return false;
		}
	}
	return true;
}

/*
 * This verifies PH expiration deletes the file
 *
 * 1. SMB2-CREATE + PH + initial-delete-on-close, or
 * 1. SMB2-CREATE + PH + SMB2-SETINFO(delete-on-close)
 * 2. Disconnect TCP
 * 3. Wait until handle expires
 * 4. Reconnect TCP and handle
 * 5. Try to open -> should fail with NT_STATUS_OBJECT_NAME_NOT_FOUND
 *
 * This fails against Samba, but works against Windows. The reason is current
 * lack of support for accessing our VFS from the scavenger. Note that the same
 * problem applies to Durable Handles, not just Persistent Handles.
 */
static bool test_persistent_deleteonclose_expire(struct torture_context *tctx,
						 struct smb2_tree *tree)
{
	uint32_t tcon_caps;
	int i;
	bool ok;

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	for (i = 0; i < ARRAY_SIZE(deleteonclose_test_expire); i++) {
		ok = test_persistent_deleteonclose_do(
			tctx,
			tree,
			deleteonclose_test_expire[i].initial,
			deleteonclose_test_expire[i].expire);
		if (!ok) {
			return false;
		}
	}
	return true;
}

/*
 * Verifies cleanup of stale delete-on-close token. This only works against
 * Samba where we have to implement DoC token expiration instead of fully
 * deleting the file (and the token).
 *
 * 1. Open file with PH an handle-timeout of 1s
 * 2. Open file a second time with PH an handle-timeout of 10s
 * 3. Set Doc on handle from (1)
 * 4. Set Doc on handle from (2)
 * 5. Disconnect
 * 6. Sleep 2s, handle from (1) should expire, scavenger should not
 *    cleanup DoC token as that is from (3)
 * 7. Reconnect session and handle from (3)
 * 8. Close file, should now get removed as Doc should still be set
 * 9. Verify file is gone
 */
static bool test_persistent_deleteonclose_twice(struct torture_context *tctx,
						struct smb2_tree *tree)
{
	struct smbcli_options options = tree->session->transport->options;
	struct smb2_create c = {};
	struct smb2_handle h1 = {};
	struct smb2_handle h2 = {};
	struct smb2_handle ph = {};
	union smb_setfileinfo sfinfo = {};
	struct GUID create_guid1 = GUID_random();
	struct GUID create_guid2 = GUID_random();
	char *fname = NULL;
	NTSTATUS status;
	bool ret = true;

	options.client_guid = GUID_random();

	fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	/*
	 * 1. Get persistent open
	 */
	c.in.fname = fname;
	c.in.create_disposition = NTCREATEX_DISP_OPEN_IF;
	c.in.desired_access = SEC_RIGHTS_FILE_ALL;
	c.in.share_access = NTCREATEX_SHARE_ACCESS_MASK;
	c.in.durable_open_v2 = true;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid1;
	c.in.timeout = 1000;

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h1 = c.out.file.handle;
	torture_assert_goto(tctx, c.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");
	torture_assert_int_equal_goto(tctx, c.out.timeout, 1000,
				      ret, done, "bad timeout\n");

	/* 2. Second open with timeout=10s */
	c.in.timeout = 10000;
	c.in.create_guid = create_guid2;

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_create failed\n");
	h2 = c.out.file.handle;
	torture_assert_goto(tctx, c.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");
	torture_assert_int_equal_goto(tctx, c.out.timeout, 10000,
				      ret, done, "bad timeout\n");

	/* 3. Set delete_on_close */
	sfinfo.disposition_info.in.delete_on_close = 1;
	sfinfo.generic.level = RAW_SFILEINFO_DISPOSITION_INFORMATION;
	sfinfo.generic.in.file.handle = h1;

	status = smb2_setinfo_file(tree, &sfinfo);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"Set DELETE_ON_CLOSE disposition "
					"returned un expected status.\n");

	/* 4. Set delete_on_close */
	sfinfo.generic.in.file.handle = h2;

	status = smb2_setinfo_file(tree, &sfinfo);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"Set DELETE_ON_CLOSE disposition "
					"returned un expected status.\n");

	/* 5. */
	TALLOC_FREE(tree);
	ph = h2;
	ZERO_STRUCT(h1);
	ZERO_STRUCT(h2);

	/* 6. */
	sleep(2);

	/* 7. Reconnect */
	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	c.in.durable_handle_v2 = &ph;
	c.in.durable_open_v2 = false;

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"reconnect failed\n");
	h1 = c.out.file.handle;

	/* 8. */
	status = smb2_util_close(tree, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"close failed\n");
	ZERO_STRUCT(h1);

	/*
	 * 9. The close should have deleted the file, verify it is gone
	 */

	c.in.create_disposition = NTCREATEX_DISP_OPEN;
	c.in.durable_handle_v2 = NULL;
	c.in.create_options = 0;
	c.in.durable_open_v2 = false;
	c.in.persistent_open = false;

	status = smb2_create(tree, tree, &c);
	if (NT_STATUS_IS_OK(status)) {
		h1 = c.out.file.handle;
	}
	torture_assert_ntstatus_equal_goto(tctx,
					   status,
					   NT_STATUS_OBJECT_NAME_NOT_FOUND,
					   ret, done,
					   "file still there?\n");

done:
	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree, h1);
	}
	if (!smb2_util_handle_empty(h2)) {
		smb2_util_close(tree, h2);
	}
	if (fname != NULL && tree != NULL) {
		smb2_util_unlink(tree, fname);
		TALLOC_FREE(fname);
	}

	TALLOC_FREE(tree);
	return ret;
}

/*
 * A persistent handle reconnected without asking for a persistent handle back.
 * The server rejects that, but it has already claimed the open record, so it has
 * to give it back or the handle can never be reconnected again.
 */
static bool test_persistent_reconnect_mismatch(struct torture_context *tctx,
					       struct smb2_tree *_tree)
{
	TALLOC_CTX *mem_ctx = talloc_new(tctx);
	struct smb2_tree *tree = NULL;
	struct smbcli_options options = _tree->session->transport->options;
	char fname[256];
	struct smb2_handle h1 = {{0}};
	struct smb2_create io;
	struct smb2_lease ls;
	struct GUID create_guid = GUID_random();
	uint64_t lease_key;
	uint32_t caps;
	uint32_t tcon_caps;
	NTSTATUS status;
	bool ret = true;

	caps = smb2cli_conn_server_capabilities(
		_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	snprintf(fname, sizeof(fname), "persistent_reconnect_mismatch_%s.dat",
		 generate_random_str(tctx, 8));
	lease_key = random();

	options.client_guid = GUID_random();

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_util_unlink(tree, fname);

	smb2_lease_v2_create_share(&io, &ls, false, fname,
				   smb2_util_share_access("RWD"),
				   lease_key, NULL,
				   smb2_util_lease_state("R"), 1);
	io.in.durable_open = false;
	io.in.durable_open_v2 = true;
	io.in.persistent_open = true;
	io.in.create_guid = create_guid;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1 = io.out.file.handle;
	torture_assert_goto(tctx, io.out.persistent_open == true,
			    ret, done, "Persistent open not granted\n");

	/* disconnect, leaving the persistent open */
	TALLOC_FREE(tree);

	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	/*
	 * Not asking for the persistent handle back is a mismatch and is
	 * rejected, after the server has claimed the open record.
	 */
	smb2_lease_v2_create_share(&io, &ls, false, fname,
				   smb2_util_share_access("RWD"),
				   lease_key, NULL,
				   smb2_util_lease_state("R"), 1);
	io.in.durable_open = false;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &h1;
	io.in.create_guid = create_guid;
	io.in.persistent_open = false;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OBJECT_NAME_NOT_FOUND);

	/*
	 * The handle has to still be there. Without giving the open record
	 * back, this fails with NT_STATUS_OBJECT_NAME_NOT_FOUND as well.
	 */
	smb2_lease_v2_create_share(&io, &ls, false, fname,
				   smb2_util_share_access("RWD"),
				   lease_key, NULL,
				   smb2_util_lease_state("R"), 1);
	io.in.durable_open = false;
	io.in.durable_open_v2 = false;
	io.in.durable_handle_v2 = &h1;
	io.in.create_guid = create_guid;
	io.in.persistent_open = true;

	status = smb2_create(tree, mem_ctx, &io);
	CHECK_STATUS(status, NT_STATUS_OK);
	h1 = io.out.file.handle;

	status = smb2_util_close(tree, h1);
	CHECK_STATUS(status, NT_STATUS_OK);
	ZERO_STRUCT(h1);

done:
	if (tree != NULL) {
		smb2_util_unlink(tree, fname);
	}
	talloc_free(mem_ctx);
	return ret;
}

struct torture_suite *torture_smb2_persistent_open_init(TALLOC_CTX *ctx)
{
	struct torture_suite *suite =
	    torture_suite_create(ctx, "persistent-open");

	suite->description = talloc_strdup(suite, "SMB2-PERSISTENT-OPEN tests");

	torture_suite_add_1smb2_test(suite, "leaselevels", test_persistent_leaselevels);
	torture_suite_add_1smb2_test(suite, "leaselevels_fo", test_persistent_leaselevels_fo);
	torture_suite_add_1smb2_test(suite, "leaselevels_fo_max_rwh", test_persistent_leaselevels_fo_max_rwh);
	torture_suite_add_1smb2_test(suite, "leaselevels_so", test_persistent_leaselevels_so);
	torture_suite_add_1smb2_test(suite, "timeout_5", test_persistent_timeout_5);
	torture_suite_add_1smb2_test(suite, "reconnect-mismatch", test_persistent_reconnect_mismatch);
	torture_suite_add_1smb2_test(suite, "rename-dir-open-files", test_persistent_rename_dir_open_files);
	torture_suite_add_1smb2_test(suite, "replay-reconnect", test_persistent_replay_reconnect);
	torture_suite_add_1smb2_test(suite, "replay-multi", test_persistent_replay_multi);
	torture_suite_add_1smb2_test(suite, "replay-used-reconnect", test_persistent_replay_used_reconnect);
	torture_suite_add_1smb2_test(suite, "directory-leaselevels", test_directory_leaselevels);
	torture_suite_add_1smb2_test(suite, "directory-leaselevels-fo", test_directory_leaselevels_fo);
	torture_suite_add_1smb2_test(suite, "directory-leaselevels-fo-ca", test_directory_leaselevels_fo_ca);
	torture_suite_add_1smb2_test(suite, "directory-leaselevels-so", test_directory_leaselevels_so);
	torture_suite_add_1smb2_test(suite, "directory-leaselevels-so-ca", test_directory_leaselevels_so_ca);
	torture_suite_add_1smb2_test(suite, "directory-disconnect", test_directory_disconnect);
	torture_suite_add_1smb2_test(suite, "deleteonclose-reconnect", test_persistent_deleteonclose_reconnect);
	torture_suite_add_1smb2_test(suite, "deleteonclose-expire", test_persistent_deleteonclose_expire);
	torture_suite_add_1smb2_test(suite, "deleteonclose-twice", test_persistent_deleteonclose_twice);

	return suite;
}

static bool test_persistent_failover_reconnect(struct torture_context *tctx,
					       struct smb2_tree *tree)
{
	struct smbcli_options options = tree->session->transport->options;
	char *fname = NULL;
	uint64_t previous_session_id;
	struct GUID create_guid = GUID_random();
	struct smb2_create c;
	struct smb2_lease ls;
	struct smb2_handle h1 = {};
	struct smb2_handle ph = {};
	uint32_t tcon_caps;
	bool share_is_so;
	uint8_t pnn;
	bool stopped = false;
	NTSTATUS status;
	bool ret = true;

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	share_is_so = (tcon_caps & SMB2_SHARE_CAP_SCALEOUT);
	if (!share_is_so) {
		torture_skip(tctx, "Need SO share\n");
	}

	previous_session_id = smb2cli_session_current_id(tree->session->smbXcli);

	fname = talloc_asprintf(tctx, "lease_break-%ld.dat", random());
	torture_assert_not_null_goto(tctx, fname, ret, done,
				     "talloc_asprintf failed\n");

	smb2_lease_v2_create_share(&c,
				   &ls,
				   false,
				   fname,
				   smb2_util_share_access("RWD"),
				   1,
				   NULL,
				   smb2_util_lease_state("RWH"),
				   0);

	c.in.durable_open_v2 = true;
	c.in.persistent_open = true;
	c.in.create_guid = create_guid;

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"smb2_create failed\n");
	h1 = c.out.file.handle;
	ph = h1;

	torture_assert_int_equal_goto(
		tctx,
		c.out.oplock_level,
		SMB2_OPLOCK_LEVEL_LEASE,
		ret, done,
		"Bad lease level\n");
	torture_assert_int_equal_goto(
		tctx,
		c.out.lease_response_v2.lease_state,
		smb2_util_lease_state("R"),
		ret, done,
		"Bad lease level\n");

	/*
	 * Trigger a node shutdown
	 */

	ZERO_STRUCT(h1);
	ret = torture_stop_ctdb_node(tctx, &tree, &pnn);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_ctdb_stop_node failed\n");
	stopped = true;
	sleep(1);

	/*
	 * Now reconnect the session and the persistent handle
	 */
	ret = torture_smb2_connection_ext(tctx, previous_session_id,
					  &options, &tree);
	torture_assert_goto(tctx, ret, ret, done,
			    "torture_smb2_connection_ext failed\n");

	smb2_lease_v2_create_share(&c,
				   &ls,
				   false,
				   fname,
				   smb2_util_share_access("RWD"),
				   1,
				   NULL,
				   smb2_util_lease_state("RWH"),
				   100);

	c.in.durable_handle_v2 = &ph;
	c.in.create_guid = create_guid;
	c.in.persistent_open = true;

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"reconnect failed\n");
	h1 = c.out.file.handle;

	torture_assert_int_equal_goto(
		tctx,
		c.out.oplock_level,
		SMB2_OPLOCK_LEVEL_LEASE,
		ret, done,
		"Bad lease level\n");
	torture_assert_int_equal_goto(
		tctx,
		c.out.lease_response_v2.lease_state,
		smb2_util_lease_state("R"),
		ret, done,
		"Bad lease level\n");
	torture_assert_int_equal_goto(
		tctx,
		c.out.lease_response_v2.lease_epoch,
		101,
		ret, done,
		"Bad lease level\n");

	status = smb2_util_close(tree, h1);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"smb2_util_close failed\n");
	ZERO_STRUCT(h1);

done:
	/*
	 * Restart the node from here only. Doing it on the success path as
	 * well restarted it twice whenever that attempt failed, as the jump
	 * to done: left stopped set. Don't assign to ret either: a failure
	 * in the test body must not be overwritten by a successful restart.
	 */
	if (stopped && tree != NULL) {
		bool started;

		started = torture_start_ctdb_node(tctx, tree, pnn);
		if (!started) {
			torture_fail(tctx, "torture_ctdb_start_node failed");
		}
		stopped = false;
	}

	if (!smb2_util_handle_empty(h1)) {
		smb2_util_close(tree, h1);
	}

	if (tree != NULL && fname != NULL) {
		smb2_util_unlink(tree, fname);
	}

	TALLOC_FREE(tree);
	TALLOC_FREE(fname);
	return ret;
}

/*
 * Open fname without a lease and close it again. A share mode entry left
 * over from a closed persistent handle makes this fail with
 * NT_STATUS_FILE_NOT_AVAILABLE.
 */
static NTSTATUS persistent_failover_open_close(struct smb2_tree *tree,
					       const char *fname)
{
	struct smb2_create c = {
		.in.fname = fname,
		.in.create_disposition = NTCREATEX_DISP_OPEN,
		.in.desired_access = SEC_RIGHTS_FILE_READ,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
	};
	NTSTATUS status;

	status = smb2_create(tree, tree, &c);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	return smb2_util_close(tree, c.out.file.handle);
}

/*
 * A stale persistent share mode entry blocks the unlink with
 * NT_STATUS_FILE_NOT_AVAILABLE. The blocked open schedules the scavenger,
 * which removes the entry once the handle timeout has passed, the tests use
 * one second. Retry for a while, so that the entry does not hit later tests
 * that get the same inode number.
 */
static void persistent_failover_unlink(struct torture_context *tctx,
				       struct smb2_tree *tree,
				       const char *fname)
{
	NTSTATUS status = NT_STATUS_OK;
	const char *err = NULL;
	int i;

	for (i = 0; i < 10; i++) {
		status = smb2_util_unlink(tree, fname);
		if (!NT_STATUS_EQUAL(status, NT_STATUS_FILE_NOT_AVAILABLE)) {
			return;
		}
		smb_msleep(1000);
	}
	err = nt_errstr(status);
	torture_warning(tctx, "Could not unlink %s: %s\n", fname, err);
}

/*
 * Continue a node the test has stopped and remove fname. A failed test may
 * have left no connection, as torture_stop_ctdb_node() frees it, so connect
 * again if needed.
 */
static bool persistent_failover_cleanup(struct torture_context *tctx,
					struct smbcli_options *options,
					struct smb2_tree **ptree,
					bool stopped,
					uint8_t pnn,
					const char *fname)
{
	bool ok = true;

	if (!stopped && (fname == NULL)) {
		return true;
	}

	if (*ptree == NULL) {
		ok = torture_smb2_connection_ext(tctx, 0, options, ptree);
		if (!ok) {
			torture_warning(tctx,
					"Could not connect for cleanup\n");
			return false;
		}
	}

	if (stopped) {
		ok = torture_start_ctdb_node(tctx, *ptree, pnn);
		if (!ok) {
			torture_warning(tctx,
					"torture_start_ctdb_node failed\n");
		}
	}

	if (fname != NULL) {
		persistent_failover_unlink(tctx, *ptree, fname);
	}

	return ok;
}

/*
 * A persistent handle pushes its locking.tdb and smbXsrv_open_global.tdb
 * records to all nodes. Closing the handle has to update these copies as
 * well, otherwise a recovery without the dmaster brings back the closed
 * handle.
 *
 * 1. Open a file with a persistent handle and close it again
 * 2. Stop the node right away, the other nodes recover locking.tdb
 *    without the dmaster's copy
 * 3. Open the file from another node: no persistent open must be left
 * 4. Continue the node, open the file again
 */
static bool test_persistent_failover_closed_stop(struct torture_context *tctx,
						 struct smb2_tree *tree)
{
	struct smbcli_options options = tree->session->transport->options;
	struct smb2_create c = {};
	struct smb2_handle h = {};
	char *fname = NULL;
	uint32_t tcon_caps;
	uint8_t pnn = 0;
	long rnd;
	bool stopped = false;
	bool empty;
	bool ok;
	NTSTATUS status;
	bool ret = true;

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}
	if (!(tcon_caps & SMB2_SHARE_CAP_SCALEOUT)) {
		torture_skip(tctx, "Need SO share\n");
	}

	rnd = random();
	fname = talloc_asprintf(tctx, "ph_closed_stop-%ld.dat", rnd);
	torture_assert_not_null_goto(
		tctx, fname, ret, done, "talloc_asprintf failed\n");

	/* 1. */
	c = (struct smb2_create){
		.in.fname = fname,
		.in.create_disposition = NTCREATEX_DISP_OVERWRITE_IF,
		.in.desired_access = SEC_RIGHTS_FILE_ALL,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.durable_open_v2 = true,
		.in.persistent_open = true,
		.in.create_guid = GUID_random(),
		.in.timeout = 1000,
	};

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "smb2_create failed\n");
	h = c.out.file.handle;
	torture_assert_goto(tctx,
			    c.out.persistent_open,
			    ret,
			    done,
			    "Persistent open not granted\n");

	status = smb2_util_close(tree, h);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "smb2_util_close failed\n");
	ZERO_STRUCT(h);

	/* 2. */
	ret = torture_stop_ctdb_node(tctx, &tree, &pnn);
	torture_assert_goto(
		tctx, ret, ret, done, "torture_stop_ctdb_node failed\n");
	stopped = true;

	/* 3. */
	options.client_guid = GUID_random();
	ret = torture_smb2_connection_ext(tctx, 0, &options, &tree);
	torture_assert_goto(
		tctx, ret, ret, done, "torture_smb2_connection_ext failed\n");

	status = persistent_failover_open_close(tree, fname);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "open after stop failed\n");

	/* 4. */
	stopped = false;
	ret = torture_start_ctdb_node(tctx, tree, pnn);
	torture_assert_goto(
		tctx, ret, ret, done, "torture_start_ctdb_node failed\n");

	status = persistent_failover_open_close(tree, fname);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "open after continue failed\n");

done:
	empty = smb2_util_handle_empty(h);
	if (!empty) {
		smb2_util_close(tree, h);
	}

	ok = persistent_failover_cleanup(
		tctx, &options, &tree, stopped, pnn, fname);
	if (!ok && ret) {
		torture_result(tctx, TORTURE_FAIL, "Cleanup failed\n");
		ret = false;
	}

	TALLOC_FREE(tree);
	TALLOC_FREE(fname);
	return ret;
}

/*
 * The stopped node keeps its copy of the locking.tdb record while the
 * remaining nodes go on without it.
 *
 * 1. Open a file with a persistent handle
 * 2. Stop the node
 * 3. Reconnect the handle on another node and close it
 * 4. Continue the node, locking.tdb is recovered with its old copy
 * 5. Open the file: no persistent open must be left
 */
static bool test_persistent_failover_closed_continue(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	struct smbcli_options options = tree->session->transport->options;
	struct GUID create_guid = GUID_random();
	struct smb2_create c = {};
	struct smb2_handle h = {};
	struct smb2_handle ph = {};
	uint64_t previous_session_id;
	char *fname = NULL;
	uint32_t tcon_caps;
	uint8_t pnn = 0;
	long rnd;
	bool stopped = false;
	bool empty;
	bool ok;
	NTSTATUS status;
	bool ret = true;

	tcon_caps = smb2cli_tcon_capabilities(tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}
	if (!(tcon_caps & SMB2_SHARE_CAP_SCALEOUT)) {
		torture_skip(tctx, "Need SO share\n");
	}

	previous_session_id = smb2cli_session_current_id(
		tree->session->smbXcli);

	rnd = random();
	fname = talloc_asprintf(tctx, "ph_closed_continue-%ld.dat", rnd);
	torture_assert_not_null_goto(
		tctx, fname, ret, done, "talloc_asprintf failed\n");

	/* 1. */
	c = (struct smb2_create){
		.in.fname = fname,
		.in.create_disposition = NTCREATEX_DISP_OVERWRITE_IF,
		.in.desired_access = SEC_RIGHTS_FILE_ALL,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.durable_open_v2 = true,
		.in.persistent_open = true,
		.in.create_guid = create_guid,
		.in.timeout = 1000,
	};

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "smb2_create failed\n");
	h = c.out.file.handle;
	ph = h;
	torture_assert_goto(tctx,
			    c.out.persistent_open,
			    ret,
			    done,
			    "Persistent open not granted\n");

	/* 2. */
	ZERO_STRUCT(h);
	ret = torture_stop_ctdb_node(tctx, &tree, &pnn);
	torture_assert_goto(
		tctx, ret, ret, done, "torture_stop_ctdb_node failed\n");
	stopped = true;

	/* 3. */
	ret = torture_smb2_connection_ext(tctx,
					  previous_session_id,
					  &options,
					  &tree);
	torture_assert_goto(
		tctx, ret, ret, done, "torture_smb2_connection_ext failed\n");

	c = (struct smb2_create){
		.in.fname = fname,
		.in.create_disposition = NTCREATEX_DISP_OPEN,
		.in.desired_access = SEC_RIGHTS_FILE_ALL,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.durable_handle_v2 = &ph,
		.in.create_guid = create_guid,
		.in.persistent_open = true,
	};

	status = smb2_create(tree, tree, &c);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "reconnect failed\n");
	h = c.out.file.handle;

	status = smb2_util_close(tree, h);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "smb2_util_close failed\n");
	ZERO_STRUCT(h);

	/* 4. */
	stopped = false;
	ret = torture_start_ctdb_node(tctx, tree, pnn);
	torture_assert_goto(
		tctx, ret, ret, done, "torture_start_ctdb_node failed\n");

	/* 5. */
	status = persistent_failover_open_close(tree, fname);
	torture_assert_ntstatus_ok_goto(
		tctx, status, ret, done, "open after continue failed\n");

done:
	empty = smb2_util_handle_empty(h);
	if (!empty) {
		smb2_util_close(tree, h);
	}

	ok = persistent_failover_cleanup(
		tctx, &options, &tree, stopped, pnn, fname);
	if (!ok && ret) {
		torture_result(tctx, TORTURE_FAIL, "Cleanup failed\n");
		ret = false;
	}

	TALLOC_FREE(tree);
	TALLOC_FREE(fname);
	return ret;
}

static bool test_persistent_reconnect_contended_failover(
	struct torture_context *tctx,
	struct smb2_tree *_tree)
{
	uint32_t caps;
	uint32_t tcon_caps;

	caps = smb2cli_conn_server_capabilities(_tree->session->transport->conn);
	if (!(caps & SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}

	tcon_caps = smb2cli_tcon_capabilities(_tree->smbXcli);
	if (!(tcon_caps & SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY)) {
		torture_skip(tctx, "PH are not supported\n");
	}

	if (!(tcon_caps & SMB2_SHARE_CAP_SCALEOUT)) {
		torture_skip(tctx, "Need SO");
	}

	return test_persistent_reconnect_contended_do_table(
		tctx, _tree, contend_results_so_failover, true);
}

struct torture_suite *torture_smb2_persistent_open_failover_init(TALLOC_CTX *ctx)
{
	struct torture_suite *suite =
	    torture_suite_create(ctx, "persistent-open-failover");

	suite->description = talloc_strdup(suite, "SMB3-Persistent-Open Failover Tests");

	torture_suite_add_1smb2_test(suite, "failover-reconnect", test_persistent_failover_reconnect);
	torture_suite_add_1smb2_test(suite, "closed-stop", test_persistent_failover_closed_stop);
	torture_suite_add_1smb2_test(suite, "closed-continue", test_persistent_failover_closed_continue);

	return suite;
}

struct torture_suite *torture_smb2_persistent_reconnect_contended_init(TALLOC_CTX *ctx)
{
	struct torture_suite *suite =
	    torture_suite_create(ctx, "persistent-open-reconnect-contended");

	suite->description = talloc_strdup(suite, "SMB2-PERSISTENT-OPEN-RECONNECT-CONTENDED tests");

	torture_suite_add_1smb2_test(suite, "reconnect-contended", test_persistent_reconnect_contended);
	torture_suite_add_1smb2_test(suite, "reconnect-contended-win-broken", test_persistent_reconnect_contended_win_broken);
	torture_suite_add_1smb2_test(suite, "reconnect-contended-two", test_persistent_reconnect_contended_two);
	torture_suite_add_1smb2_test(suite, "reconnect-contended-oplock", test_persistent_reconnect_contended_oplock);
	torture_suite_add_1smb2_test(suite, "reconnect-contended-replay", test_persistent_reconnect_contended_replay);
	torture_suite_add_1smb2_test(suite, "reconnect-contended-failover", test_persistent_reconnect_contended_failover);

	return suite;
}
