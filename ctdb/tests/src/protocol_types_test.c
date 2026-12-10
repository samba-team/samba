/*
   protocol types tests

   Copyright (C) Amitay Isaacs  2015

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/

#include "replace.h"
#include "system/filesys.h"
#include "system/wait.h"

#include <signal.h>
#include <sys/resource.h>

#include <assert.h>

#include "protocol/protocol_basic.c"
#include "protocol/protocol_types.c"
#include "protocol/protocol_sock.c"

#include "tests/src/protocol_common.h"

PROTOCOL_TYPE2_TEST(TDB_DATA, ctdb_tdb_data);
PROTOCOL_TYPE2_TEST(TDB_DATA, ctdb_tdb_datan);
PROTOCOL_TYPE1_TEST(struct ctdb_latency_counter, ctdb_latency_counter);

PROTOCOL_TYPE3_TEST(struct ctdb_statistics, ctdb_statistics);
PROTOCOL_TYPE3_TEST(struct ctdb_vnn_map, ctdb_vnn_map);
PROTOCOL_TYPE3_TEST(struct ctdb_dbid, ctdb_dbid);
PROTOCOL_TYPE3_TEST(struct ctdb_dbid_map, ctdb_dbid_map);
PROTOCOL_TYPE3_TEST(struct ctdb_pulldb, ctdb_pulldb);
PROTOCOL_TYPE3_TEST(struct ctdb_pulldb_ext, ctdb_pulldb_ext);
PROTOCOL_TYPE3_TEST(struct ctdb_db_vacuum, ctdb_db_vacuum);
PROTOCOL_TYPE3_TEST(struct ctdb_echo_data, ctdb_echo_data);
PROTOCOL_TYPE1_TEST(struct ctdb_ltdb_header, ctdb_ltdb_header);
PROTOCOL_TYPE3_TEST(struct ctdb_rec_data, ctdb_rec_data);
PROTOCOL_TYPE3_TEST(struct ctdb_rec_buffer, ctdb_rec_buffer);
PROTOCOL_TYPE3_TEST(struct ctdb_traverse_start, ctdb_traverse_start);
PROTOCOL_TYPE3_TEST(struct ctdb_traverse_all, ctdb_traverse_all);
PROTOCOL_TYPE3_TEST(struct ctdb_traverse_start_ext, ctdb_traverse_start_ext);
PROTOCOL_TYPE3_TEST(struct ctdb_traverse_all_ext, ctdb_traverse_all_ext);
PROTOCOL_TYPE3_TEST(ctdb_sock_addr, ctdb_sock_addr);
PROTOCOL_TYPE3_TEST(struct ctdb_connection, ctdb_connection);
PROTOCOL_TYPE3_TEST(struct ctdb_connection_list, ctdb_connection_list);
PROTOCOL_TYPE3_TEST(struct ctdb_tunable, ctdb_tunable);
PROTOCOL_TYPE3_TEST(struct ctdb_node_flag_change, ctdb_node_flag_change);
PROTOCOL_TYPE3_TEST(struct ctdb_var_list, ctdb_var_list);
PROTOCOL_TYPE3_TEST(struct ctdb_tunable_list, ctdb_tunable_list);
PROTOCOL_TYPE3_TEST(struct ctdb_tickle_list, ctdb_tickle_list);
PROTOCOL_TYPE3_TEST(struct ctdb_addr_info, ctdb_addr_info);
PROTOCOL_TYPE3_TEST(struct ctdb_transdb, ctdb_transdb);
PROTOCOL_TYPE3_TEST(struct ctdb_uptime, ctdb_uptime);
PROTOCOL_TYPE3_TEST(struct ctdb_public_ip, ctdb_public_ip);
PROTOCOL_TYPE3_TEST(struct ctdb_public_ip_list, ctdb_public_ip_list);
PROTOCOL_TYPE3_TEST(struct ctdb_node_and_flags, ctdb_node_and_flags);
PROTOCOL_TYPE3_TEST(struct ctdb_node_map, ctdb_node_map);
PROTOCOL_TYPE3_TEST(struct ctdb_script, ctdb_script);
PROTOCOL_TYPE3_TEST(struct ctdb_script_list, ctdb_script_list);
PROTOCOL_TYPE3_TEST(struct ctdb_ban_state, ctdb_ban_state);
PROTOCOL_TYPE3_TEST(struct ctdb_notify_data, ctdb_notify_data);
PROTOCOL_TYPE3_TEST(struct ctdb_iface, ctdb_iface);
PROTOCOL_TYPE3_TEST(struct ctdb_iface_list, ctdb_iface_list);
PROTOCOL_TYPE3_TEST(struct ctdb_public_ip_info, ctdb_public_ip_info);
PROTOCOL_TYPE3_TEST(struct ctdb_statistics_list, ctdb_statistics_list);
PROTOCOL_TYPE3_TEST(struct ctdb_key_data, ctdb_key_data);
PROTOCOL_TYPE3_TEST(struct ctdb_db_statistics, ctdb_db_statistics);
PROTOCOL_TYPE3_TEST(struct ctdb_pid_srvid, ctdb_pid_srvid);
PROTOCOL_TYPE3_TEST(struct ctdb_election_message, ctdb_election_message);
PROTOCOL_TYPE3_TEST(struct ctdb_srvid_message, ctdb_srvid_message);
PROTOCOL_TYPE3_TEST(struct ctdb_disable_message, ctdb_disable_message);
PROTOCOL_TYPE1_TEST(struct ctdb_server_id, ctdb_server_id);
PROTOCOL_TYPE1_TEST(struct ctdb_g_lock, ctdb_g_lock);
PROTOCOL_TYPE3_TEST(struct ctdb_g_lock_list, ctdb_g_lock_list);
PROTOCOL_TYPE3_TEST(struct ctdb_push_record_data, ctdb_push_record_data);

PROTOCOL_TYPE1_TEST(struct sock_packet_header, sock_packet_header);

/*
 * A record length shorter than the fixed part of a record used to make
 * the remaining length underflow, so the rest of the record was
 * parsed beyond the declared length
 */
static void test_ctdb_rec_buffer_traverse_short_record(void)
{
	uint8_t buf[4 * sizeof(uint32_t)] = {0};
	struct ctdb_rec_buffer recbuf = {
		.count = 1,
		.buf = buf,
		.buflen = sizeof(buf),
	};
	size_t length;
	int ret;

	/* The record length is 0 */
	ret = ctdb_rec_buffer_traverse(&recbuf, NULL, &length);
	assert(ret == EMSGSIZE);
}

/*
 * A record length longer than key and data used to be accepted,
 * ctdb_rec_buffer_traverse() then started the next record inside the
 * current one
 */
static void test_ctdb_rec_buffer_traverse_long_record(void)
{
	/* length, reqid, keylen, datalen, 4 bytes of key and data */
	uint32_t buf[5] = {};
	struct ctdb_rec_buffer recbuf = {
		.count = 1,
		.buf = (uint8_t *)buf,
		.buflen = sizeof(buf),
	};
	size_t length;
	int ret;

	/* Key and data fill 2 of the 4 bytes */
	buf[0] = sizeof(buf);
	buf[2] = 1;
	buf[3] = 1;
	ret = ctdb_rec_buffer_traverse(&recbuf, NULL, &length);
	assert(ret == EMSGSIZE);

	/* Key and data fill all 4 bytes */
	buf[3] = 3;
	ret = ctdb_rec_buffer_traverse(&recbuf, NULL, &length);
	assert(ret == 0);
	assert(length == sizeof(buf));
}

static void test_ctdb_rec_buffer_read_write(void)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct ctdb_rec_buffer *p1, **p2;
	char filename[] = "ctdb_rec_buffer_test.XXXXXX";
	int count = 10;
	int fd, i, ret;
	off_t offset;
	mode_t mask;

	p1 = talloc_array(mem_ctx, struct ctdb_rec_buffer, count);
	assert(p1 != NULL);
	for (i=0; i<count; i++) {
		fill_ctdb_rec_buffer(mem_ctx, &p1[i]);
	}

	mask = umask(S_IRWXO | S_IRWXG);
	fd = mkstemp(filename);
	umask(mask);
	assert(fd != -1);
	unlink(filename);

	for (i=0; i<count; i++) {
		ret = ctdb_rec_buffer_write(&p1[i], fd);
		assert(ret == 0);
	}

	offset = lseek(fd, 0, SEEK_CUR);
	assert(offset != -1);
	offset = lseek(fd, -offset, SEEK_CUR);
	assert(offset == 0);

	p2 = talloc_array(mem_ctx, struct ctdb_rec_buffer *, count);
	assert(p2 != NULL);

	for (i=0; i<count; i++) {
		ret = ctdb_rec_buffer_read(fd, mem_ctx, &p2[i]);
		assert(ret == 0);
	}

	close(fd);

	for (i=0; i<count; i++) {
		verify_ctdb_rec_buffer(&p1[i], p2[i]);
	}

	talloc_free(mem_ctx);
}

/*
 * A corrupt file can claim a buffer length that is too large, or more
 * records than fit in the buffer
 */
static void test_ctdb_rec_buffer_read_bad(uint32_t count, size_t buflen)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct ctdb_rec_buffer *p = NULL;
	char filename[] = "ctdb_rec_buffer_test.XXXXXX";
	uint32_t db_id = 0;
	size_t blocks;
	ssize_t n;
	int fd, ret;
	off_t offset;
	mode_t mask;

	mask = umask(S_IRWXO | S_IRWXG);
	fd = mkstemp(filename);
	umask(mask);
	assert(fd != -1);
	unlink(filename);

	n = write(fd, &db_id, sizeof(db_id));
	assert(n == sizeof(db_id));
	n = write(fd, &count, sizeof(count));
	assert(n == sizeof(count));
	n = write(fd, &buflen, sizeof(buflen));
	assert(n == sizeof(buflen));

	offset = lseek(fd, 0, SEEK_SET);
	assert(offset == 0);

	blocks = talloc_total_blocks(mem_ctx);
	ret = ctdb_rec_buffer_read(fd, mem_ctx, &p);
	assert(ret == EMSGSIZE);
	assert(talloc_total_blocks(mem_ctx) == blocks);

	close(fd);
	talloc_free(mem_ctx);
}

/* A pipe can return less data than requested */
static void test_ctdb_rec_buffer_read_pipe(void)
{
	TALLOC_CTX *mem_ctx = talloc_new(NULL);
	struct ctdb_rec_buffer *p1 = NULL, *p2 = NULL;
	char filename[] = "ctdb_rec_buffer_test.XXXXXX";
	TDB_DATA key = {
		.dptr = discard_const("key"),
		.dsize = 3,
	};
	TDB_DATA data = {
		.dptr = discard_const("data"),
		.dsize = 4,
	};
	uint8_t *bytes = NULL;
	int fd, pfd[2], wstatus, ret;
	off_t len, offset;
	ssize_t n;
	mode_t mask;
	pid_t pid;

	p1 = ctdb_rec_buffer_init(mem_ctx, rand32());
	assert(p1 != NULL);
	ret = ctdb_rec_buffer_add(mem_ctx, p1, rand32(), NULL, key, data);
	assert(ret == 0);

	mask = umask(S_IRWXO | S_IRWXG);
	fd = mkstemp(filename);
	umask(mask);
	assert(fd != -1);
	unlink(filename);

	ret = ctdb_rec_buffer_write(p1, fd);
	assert(ret == 0);
	len = lseek(fd, 0, SEEK_CUR);
	assert(len > 0);
	offset = lseek(fd, 0, SEEK_SET);
	assert(offset == 0);
	bytes = talloc_size(mem_ctx, len);
	assert(bytes != NULL);
	n = read(fd, bytes, len);
	assert(n == len);
	close(fd);

	ret = pipe(pfd);
	assert(ret == 0);

	pid = fork();
	assert(pid != -1);
	if (pid == 0) {
		off_t i;

		close(pfd[0]);
		for (i = 0; i < len; i++) {
			n = write(pfd[1], &bytes[i], 1);
			assert(n == 1);
			usleep(1000);
		}
		exit(0);
	}
	close(pfd[1]);

	ret = ctdb_rec_buffer_read(pfd[0], mem_ctx, &p2);
	assert(ret == 0);
	verify_ctdb_rec_buffer(p1, p2);
	close(pfd[0]);

	assert(waitpid(pid, &wstatus, 0) == pid);
	assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

	talloc_free(mem_ctx);
}

/*
 * The error from a write that fails after partial progress must be
 * returned, so run a writer with a limit on the size of files
 */
static void test_ctdb_rec_buffer_write_error(void)
{
	int wstatus;
	pid_t pid;

	pid = fork();
	assert(pid != -1);
	if (pid == 0) {
		TALLOC_CTX *mem_ctx = talloc_new(NULL);
		struct rlimit saved, rl;
		char filename[] = "ctdb_rec_buffer_test.XXXXXX";
		uint8_t value[4096] = {0};
		struct ctdb_rec_buffer *p = NULL;
		TDB_DATA key = {
			.dptr = discard_const("key"),
			.dsize = 3,
		};
		TDB_DATA data = {
			.dptr = value,
			.dsize = sizeof(value),
		};
		mode_t mask;
		int fd, ret, rc;

		p = ctdb_rec_buffer_init(mem_ctx, 0);
		assert(p != NULL);
		ret = ctdb_rec_buffer_add(mem_ctx, p, 0, NULL, key, data);
		assert(ret == 0);

		mask = umask(S_IRWXO | S_IRWXG);
		fd = mkstemp(filename);
		umask(mask);
		assert(fd != -1);
		unlink(filename);

		signal(SIGXFSZ, SIG_IGN);
		ret = getrlimit(RLIMIT_FSIZE, &saved);
		assert(ret == 0);
		rl = saved;
		rl.rlim_cur = 1024;
		ret = setrlimit(RLIMIT_FSIZE, &rl);
		assert(ret == 0);

		ret = ctdb_rec_buffer_write(p, fd);

		/*
		 * Only the soft limit was lowered, so this works.  Exit
		 * handlers, such as for coverage, need to write files.
		 */
		rc = setrlimit(RLIMIT_FSIZE, &saved);
		assert(rc == 0);

		if (ret != EFBIG) {
			fprintf(stderr, "Expected EFBIG, got %d\n", ret);
			exit(1);
		}
		exit(0);
	}

	assert(waitpid(pid, &wstatus, 0) == pid);
	assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
}

static void protocol_types_test(void)
{
	TEST_FUNC(ctdb_tdb_data)();
	TEST_FUNC(ctdb_tdb_datan)();
	TEST_FUNC(ctdb_latency_counter)();

	TEST_FUNC(ctdb_statistics)();
	TEST_FUNC(ctdb_vnn_map)();
	TEST_FUNC(ctdb_dbid)();
	TEST_FUNC(ctdb_dbid_map)();
	TEST_FUNC(ctdb_pulldb)();
	TEST_FUNC(ctdb_pulldb_ext)();
	TEST_FUNC(ctdb_db_vacuum)();
	TEST_FUNC(ctdb_echo_data)();
	TEST_FUNC(ctdb_ltdb_header)();
	TEST_FUNC(ctdb_rec_data)();
	TEST_FUNC(ctdb_rec_buffer)();
	test_ctdb_rec_buffer_traverse_short_record();
	TEST_FUNC(ctdb_traverse_start)();
	TEST_FUNC(ctdb_traverse_all)();
	TEST_FUNC(ctdb_traverse_start_ext)();
	TEST_FUNC(ctdb_traverse_all_ext)();
	TEST_FUNC(ctdb_sock_addr)();
	TEST_FUNC(ctdb_connection)();
	TEST_FUNC(ctdb_connection_list)();
	TEST_FUNC(ctdb_tunable)();
	TEST_FUNC(ctdb_node_flag_change)();
	TEST_FUNC(ctdb_var_list)();
	TEST_FUNC(ctdb_tunable_list)();
	TEST_FUNC(ctdb_tickle_list)();
	TEST_FUNC(ctdb_addr_info)();
	TEST_FUNC(ctdb_transdb)();
	TEST_FUNC(ctdb_uptime)();
	TEST_FUNC(ctdb_public_ip)();
	TEST_FUNC(ctdb_public_ip_list)();
	TEST_FUNC(ctdb_node_and_flags)();
	TEST_FUNC(ctdb_node_map)();
	TEST_FUNC(ctdb_script)();
	TEST_FUNC(ctdb_script_list)();
	TEST_FUNC(ctdb_ban_state)();
	TEST_FUNC(ctdb_notify_data)();
	TEST_FUNC(ctdb_iface)();
	TEST_FUNC(ctdb_iface_list)();
	TEST_FUNC(ctdb_public_ip_info)();
	TEST_FUNC(ctdb_statistics_list)();
	TEST_FUNC(ctdb_key_data)();
	TEST_FUNC(ctdb_db_statistics)();
	TEST_FUNC(ctdb_pid_srvid)();
	TEST_FUNC(ctdb_election_message)();
	TEST_FUNC(ctdb_srvid_message)();
	TEST_FUNC(ctdb_disable_message)();
	TEST_FUNC(ctdb_server_id)();
	TEST_FUNC(ctdb_g_lock)();
	TEST_FUNC(ctdb_g_lock_list)();
	TEST_FUNC(ctdb_push_record_data)();

	TEST_FUNC(sock_packet_header)();

	test_ctdb_rec_buffer_read_write();
	test_ctdb_rec_buffer_read_bad(0, CTDB_REC_BUFFER_MAX_SIZE);
	test_ctdb_rec_buffer_read_bad(1, 0);
}

int main(int argc, const char *argv[])
{
	/* These do not depend on random data, so only run them once */
	test_ctdb_rec_buffer_read_pipe();
	test_ctdb_rec_buffer_traverse_long_record();
	test_ctdb_rec_buffer_write_error();

	protocol_test_iterate(argc, argv, protocol_types_test);
	return 0;
}
