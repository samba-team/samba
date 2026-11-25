/*
 * Unix SMB/CIFS implementation.
 * Test CTDB_CALL_FLAG_LOCAL_ONLY and dbwrap_do_locked_local()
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

#include "includes.h"
#include "torture/proto.h"
#include "system/filesys.h"
#include "lib/dbwrap/dbwrap.h"
#include "lib/dbwrap/dbwrap_ctdb.h"
#include "messages.h"
#include "lib/messages_ctdb.h"
#include "lib/global_contexts.h"
#include "ctdbd_conn.h"
#include "lib/util/bytearray.h"
#include "lib/util_procid.h"

static void dbwrap_ctdb_lmaster_local_fn(struct db_record *rec,
					 TDB_DATA value,
					 void *private_data)
{
	bool *called = private_data;
	*called = true;
}

/*
 * Check CTDB_CALL_FLAG_LOCAL_ONLY in ctdbd and dbwrap_do_locked_local()
 * against the lmaster computed from the vnnmap, and for a record moved
 * to another node
 */
bool run_local_dbwrap_ctdb_lmaster_local(int dummy)
{
	struct messaging_context *msg_ctx = global_messaging_context();
	TALLOC_CTX *frame = NULL;
	struct ctdbd_connection *conn = NULL;
	struct ctdbd_connection *other_conn = NULL;
	struct db_context *db = NULL;
	const char *name = "torture_lmaster_local.tdb";
	uint32_t *map = NULL;
	const char *err = NULL;
	char *envname = NULL;
	const char *other_socket = NULL;
	uint32_t other_vnn = UINT32_MAX;
	uint32_t size = 0;
	uint32_t my_vnn;
	uint32_t db_id = 0;
	uint8_t prefix[8];
	uint8_t moved_keybuf[sizeof(prefix) + sizeof(uint32_t)];
	TDB_DATA moved_key = {.dptr = moved_keybuf,
			      .dsize = sizeof(moved_keybuf)};
	bool have_moved_key = false;
	bool moved_called = false;
	NTSTATUS moved_status;
	unsigned num_local = 0;
	unsigned num_remote = 0;
	unsigned i;
	bool ret = false;
	int res;

	if (msg_ctx == NULL) {
		fprintf(stderr, "global_messaging_context failed\n");
		return false;
	}
	frame = talloc_stackframe();
	conn = messaging_ctdb_connection();
	my_vnn = get_my_vnn();

	db = db_open_ctdb(frame,
			  msg_ctx,
			  name,
			  0,
			  TDB_CLEAR_IF_FIRST,
			  O_RDWR | O_CREAT,
			  0755,
			  DBWRAP_LOCK_ORDER_1,
			  DBWRAP_FLAG_NONE);
	if (db == NULL) {
		perror("db_open_ctdb failed");
		goto fail;
	}

	res = ctdbd_db_attach(conn, name, &db_id, false);
	if (res != 0) {
		err = strerror(res);
		fprintf(stderr, "ctdbd_db_attach failed: %s\n", err);
		goto fail;
	}

	res = ctdbd_vnnmap(conn, frame, NULL, &size, &map);
	if (res != 0) {
		err = strerror(res);
		fprintf(stderr, "ctdbd_vnnmap failed: %s\n", err);
		goto fail;
	}
	if (size < 2) {
		fprintf(stderr, "vnnmap has %" PRIu32 " entries\n", size);
		goto fail;
	}

	generate_random_buffer(prefix, sizeof(prefix));

	for (i = 0; i < 100; i++) {
		uint8_t keybuf[sizeof(prefix) + sizeof(uint32_t)];
		TDB_DATA key = {.dptr = keybuf, .dsize = sizeof(keybuf)};
		bool local;
		bool called = false;
		NTSTATUS status;
		NTSTATUS expected;

		memcpy(keybuf, prefix, sizeof(prefix));
		PUSH_BE_U32(keybuf, sizeof(prefix), i);

		/* size >= 2, no division by 0 */
		local = (map[tdb_jenkins_hash(&key) % size] == my_vnn);

		if (local) {
			num_local += 1;
			if (!have_moved_key) {
				memcpy(moved_keybuf, keybuf, sizeof(keybuf));
				have_moved_key = true;
			}
		} else {
			num_remote += 1;
		}

		/*
		 * ctdbd on its own, for a key nobody has created yet
		 */
		res = ctdbd_become_dmaster_local(conn, db_id, key);
		if (res != (local ? 0 : ENXIO)) {
			fprintf(stderr,
				"key %u local=%d: ctdbd_become_dmaster_local "
				"returned %d\n",
				i,
				(int)local,
				res);
			goto fail;
		}

		expected = local ? NT_STATUS_OK
				 : NT_STATUS_CLUSTER_INVALID_NODE;

		status = dbwrap_do_locked_local(db,
						key,
						dbwrap_ctdb_lmaster_local_fn,
						&called);
		if (!NT_STATUS_EQUAL(status, expected) || (called != local)) {
			fprintf(stderr,
				"key %u local=%d: dbwrap_do_locked_local "
				"returned %s, called=%d\n",
				i,
				(int)local,
				nt_errstr(status),
				(int)called);
			goto fail;
		}
	}

	if ((num_local == 0) || (num_remote == 0)) {
		fprintf(stderr,
			"%u local and %u remote keys\n",
			num_local,
			num_remote);
		goto fail;
	}

	/*
	 * A key with this node as lmaster whose record lives on another
	 * node: move it there through that node's ctdbd
	 */
	for (i = 0; i < size; i++) {
		if (map[i] != my_vnn) {
			other_vnn = map[i];
			break;
		}
	}
	if (other_vnn == UINT32_MAX) {
		fprintf(stderr, "No other node in the vnnmap\n");
		goto fail;
	}

	envname = talloc_asprintf(frame,
				  "CTDB_SOCKET_NODE%" PRIu32,
				  other_vnn);
	if (envname == NULL) {
		fprintf(stderr, "talloc_asprintf failed\n");
		goto fail;
	}
	other_socket = getenv(envname);
	if (other_socket == NULL) {
		fprintf(stderr, "%s not set\n", envname);
		goto fail;
	}

	res = ctdbd_init_connection(frame,
				    other_socket,
				    lp_ctdb_timeout(),
				    &other_conn);
	if (res != 0) {
		err = strerror(res);
		fprintf(stderr, "ctdbd_init_connection failed: %s\n", err);
		goto fail;
	}
	if (ctdbd_vnn(other_conn) != other_vnn) {
		fprintf(stderr,
			"%s is node %" PRIu32 ", not %" PRIu32 "\n",
			other_socket,
			ctdbd_vnn(other_conn),
			other_vnn);
		goto fail;
	}

	res = ctdbd_migrate(other_conn, db_id, moved_key);
	if (res != 0) {
		err = strerror(res);
		fprintf(stderr,
			"ctdbd_migrate to other node failed: %s\n",
			err);
		goto fail;
	}

	res = ctdbd_become_dmaster_local(conn, db_id, moved_key);
	if (res != ENXIO) {
		fprintf(stderr,
			"moved key: ctdbd_become_dmaster_local returned %d\n",
			res);
		goto fail;
	}

	moved_status = dbwrap_do_locked_local(db,
					      moved_key,
					      dbwrap_ctdb_lmaster_local_fn,
					      &moved_called);
	if (!NT_STATUS_EQUAL(moved_status, NT_STATUS_CLUSTER_INVALID_NODE) ||
	    moved_called)
	{
		fprintf(stderr,
			"moved key: dbwrap_do_locked_local returned %s, "
			"called=%d\n",
			nt_errstr(moved_status),
			(int)moved_called);
		goto fail;
	}

	ret = true;
fail:
	TALLOC_FREE(other_conn);
	TALLOC_FREE(map);
	TALLOC_FREE(db);
	TALLOC_FREE(frame);
	return ret;
}
