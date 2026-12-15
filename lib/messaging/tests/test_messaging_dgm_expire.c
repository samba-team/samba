/*
 * Unix SMB/CIFS implementation.
 *
 * Test the queue timeout in messages_dgm.c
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
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

/*
 * Two batches of queued fragments are sent half of this apart. The
 * test must see the first batch expire alone, so it must not stall
 * for half of this at the wrong moment. Long enough for loaded CI
 * hosts, short enough for a unit test.
 */
#define MESSAGING_DGM_QUEUE_TIMEOUT_MSECS 2000

#include "lib/messaging/messages_dgm.c"
#include "lib/util/samba_util.h"

#define TIMEOUT_MSECS MESSAGING_DGM_QUEUE_TIMEOUT_MSECS

/*
 * The receiver's address is <sock_dir>/<DST_PID>. No process with
 * that pid takes part, we bind the socket ourselves.
 */
#define DST_PID 1

#define MAX_SEQ 2048
#define BATCH 5

/*
 * Socket paths are relative to the test directory: A selftest TMPDIR
 * can be too long for sun_path.
 */
#define SOCK_DIR "sock"
#define LOCK_DIR "lock"

struct test_state {
	char *dir;
	int old_cwd;
	char *rcv_path;
	struct tevent_context *ev;
	int rcv_sock;

	struct messaging_dgm_out *out;
	uint32_t next_seq;
	bool received[MAX_SEQ];
	size_t num_received;

	size_t want_waiting;
	uint32_t want_seq;
};

static void dummy_recv_cb(struct tevent_context *ev,
			  const uint8_t *msg,
			  size_t msg_len,
			  int *fds,
			  size_t num_fds,
			  void *private_data)
{
	return;
}

static int setup(void **pstate)
{
	struct test_state *s = NULL;
	const char *tmp = tmpdir();
	char *dir = NULL;
	struct sockaddr_un addr = {.sun_family = AF_UNIX};
	uint64_t unique = 0;
	size_t len;
	int ret;

	s = talloc_zero(NULL, struct test_state);
	assert_non_null(s);
	s->rcv_sock = -1;
	s->old_cwd = -1;

	s->dir = talloc_asprintf(s, "%s/dgmexp_XXXXXX", tmp);
	assert_non_null(s->dir);
	dir = mkdtemp(s->dir);
	assert_non_null(dir);

	s->old_cwd = open(".", O_RDONLY | O_DIRECTORY);
	assert_int_not_equal(s->old_cwd, -1);
	ret = chdir(s->dir);
	assert_int_equal(ret, 0);

	ret = mkdir(SOCK_DIR, 0700);
	assert_int_equal(ret, 0);
	ret = mkdir(LOCK_DIR, 0700);
	assert_int_equal(ret, 0);

	s->ev = tevent_context_init(s);
	assert_non_null(s->ev);

	ret = messaging_dgm_init(
		s->ev, &unique, SOCK_DIR, LOCK_DIR, dummy_recv_cb, NULL);
	assert_int_equal(ret, 0);

	s->rcv_path = talloc_asprintf(s, "%s/%u", SOCK_DIR, DST_PID);
	assert_non_null(s->rcv_path);
	len = strlcpy(addr.sun_path, s->rcv_path, sizeof(addr.sun_path));
	assert_true(len < sizeof(addr.sun_path));

	s->rcv_sock = socket(AF_UNIX, SOCK_DGRAM, 0);
	assert_int_not_equal(s->rcv_sock, -1);
	ret = bind(s->rcv_sock,
		   (struct sockaddr *)(void *)&addr,
		   sizeof(addr));
	assert_int_equal(ret, 0);

	*pstate = s;
	return 0;
}

static int teardown(void **pstate)
{
	struct test_state *s = talloc_get_type_abort(*pstate,
						     struct test_state);

	if (s->rcv_sock != -1) {
		close(s->rcv_sock);
	}
	messaging_dgm_destroy();
	TALLOC_FREE(s->ev);

	unlink(s->rcv_path);
	rmdir(SOCK_DIR);
	rmdir(LOCK_DIR);
	if (s->old_cwd != -1) {
		int ret = fchdir(s->old_cwd);

		assert_int_equal(ret, 0);
		close(s->old_cwd);
	}
	rmdir(s->dir);

	TALLOC_FREE(s);
	return 0;
}

static uint32_t send_seq(struct test_state *s)
{
	uint32_t seq = s->next_seq;
	struct iovec iov = {.iov_base = &seq, .iov_len = sizeof(seq)};
	int ret;

	assert_true(seq < MAX_SEQ);
	s->next_seq += 1;

	ret = messaging_dgm_send(DST_PID, &iov, 1, NULL, 0);
	assert_int_equal(ret, 0);

	return seq;
}

static uint32_t state_seq(struct messaging_dgm_out_queue_state *state)
{
	uint32_t seq = 0;

	/*
	 * Small messages carry a 64-bit zero cookie in front
	 */
	assert_int_equal(talloc_get_size(state->buf),
			 sizeof(uint64_t) + sizeof(seq));
	memcpy(&seq, state->buf + sizeof(uint64_t), sizeof(seq));
	return seq;
}

static size_t num_waiting(struct messaging_dgm_out *out)
{
	struct messaging_dgm_out_queue_state *state = NULL;
	size_t n = 0;

	for (state = out->waiting; state != NULL; state = state->next) {
		n += 1;
	}
	return n;
}

static unsigned msec_since(struct timeval start)
{
	struct timeval now = tevent_timeval_current();
	int64_t usec;

	/*
	 * No overflow: Test runtime is seconds
	 */
	usec = ((int64_t)now.tv_sec - start.tv_sec) * 1000000 +
	       (now.tv_usec - start.tv_usec);
	return usec / 1000;
}

static void deadline_handler(struct tevent_context *ev,
			     struct tevent_timer *te,
			     struct timeval current_time,
			     void *private_data)
{
	bool *expired = private_data;

	*expired = true;
}

/*
 * Run the event loop until cond() is true or msecs have passed.
 * Returns whether cond() became true.
 */

static bool run_until(struct test_state *s,
		      bool (*cond)(struct test_state *s),
		      unsigned msecs)
{
	struct timeval start = tevent_timeval_current();
	struct timeval end = tevent_timeval_add(&start,
						msecs / 1000,
						(msecs % 1000) * 1000);
	struct tevent_timer *te = NULL;
	bool expired = false;
	bool ok = false;

	/*
	 * The timer only wakes up tevent_loop_once() at the deadline.
	 * The loop checks the time itself: A buggy timer re-armed in
	 * the past would always run first, tevent would never get to
	 * this later one and the test would spin forever.
	 */
	te = tevent_add_timer(s->ev, s, end, deadline_handler, &expired);
	assert_non_null(te);

	while (msec_since(start) < msecs) {
		int ret;

		if (cond != NULL) {
			ok = cond(s);
			if (ok) {
				break;
			}
		}
		ret = tevent_loop_once(s->ev);
		assert_int_equal(ret, 0);
	}

	if (!ok && (cond != NULL)) {
		/*
		 * cond() might have become true in the last round
		 */
		ok = cond(s);
	}

	if (!expired) {
		/*
		 * Otherwise tevent has freed te
		 */
		TALLOC_FREE(te);
	}
	return ok;
}

static bool cond_waiting(struct test_state *s)
{
	size_t n = num_waiting(s->out);

	return (n == s->want_waiting);
}

static bool cond_queue_empty(struct test_state *s)
{
	size_t qlen = tevent_queue_length(s->out->queue);

	return (qlen == 0);
}

static bool cond_received(struct test_state *s)
{
	return s->received[s->want_seq];
}

static void rcv_handler(struct tevent_context *ev,
			struct tevent_fd *fde,
			uint16_t flags,
			void *private_data)
{
	struct test_state *s = talloc_get_type_abort(private_data,
						     struct test_state);
	uint8_t buf[64] = {};
	uint32_t seq = 0;
	ssize_t n;

	n = recv(s->rcv_sock, buf, sizeof(buf), MSG_DONTWAIT);
	if ((n == -1) && (errno == EAGAIN)) {
		return;
	}
	assert_int_equal(n, sizeof(uint64_t) + sizeof(seq));

	memcpy(&seq, buf + sizeof(uint64_t), sizeof(seq));
	assert_true(seq < MAX_SEQ);
	assert_false(s->received[seq]);

	s->received[seq] = true;
	s->num_received += 1;
}

static void test_queue_expiry(void **pstate)
{
	struct test_state *s = talloc_get_type_abort(*pstate,
						     struct test_state);
	struct messaging_dgm_out_queue_state *state = NULL;
	struct tevent_fd *fde = NULL;
	struct timeval start = {};
	struct timeval start2 = {};
	uint32_t expired1, batch2, mark;
	int sndbuf = 1;
	size_t qlen;
	uint32_t i;
	bool ok;
	int ret;

	/*
	 * Nobody reads the receiver socket. Send until a fragment is
	 * queued: That one goes to the sending thread and blocks there
	 * for the whole test, everything after it waits in the queue.
	 */

	start = tevent_timeval_current();

	send_seq(s);
	s->out = global_dgm_context->outsocks;
	assert_non_null(s->out);
	assert_int_equal(s->out->pid, DST_PID);

	/*
	 * The kernel raises this to its minimum: The socket is full
	 * after a few messages, independent of the host's
	 * net.unix.max_dgram_qlen and net.core.wmem_default.
	 */
	ret = setsockopt(
		s->out->sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	assert_int_equal(ret, 0);

	qlen = tevent_queue_length(s->out->queue);
	while (qlen == 0) {
		send_seq(s);
		qlen = tevent_queue_length(s->out->queue);
	}

	expired1 = s->next_seq;
	for (i = 0; i < BATCH; i++) {
		send_seq(s);
	}
	assert_int_equal(num_waiting(s->out), BATCH + 1);
	assert_non_null(s->out->expire_timer);

	/*
	 * 1: Everything still waiting fails after the timeout, not
	 * earlier. Only the fragment in the thread stays queued.
	 */

	s->want_waiting = 0;
	ok = run_until(s, cond_waiting, 10 * TIMEOUT_MSECS);
	assert_true(ok);
	assert_true(msec_since(start) >= TIMEOUT_MSECS);

	qlen = tevent_queue_length(s->out->queue);
	assert_int_equal(qlen, 1);
	assert_null(s->out->expire_timer);

	/*
	 * 2: Two batches half a timeout apart. The first expires
	 * alone, the timer is re-armed for the second.
	 */

	start = tevent_timeval_current();
	for (i = 0; i < BATCH; i++) {
		send_seq(s);
	}

	ok = run_until(s, NULL, TIMEOUT_MSECS / 2);
	assert_false(ok);
	assert_int_equal(num_waiting(s->out), BATCH);

	start2 = tevent_timeval_current();
	batch2 = s->next_seq;
	for (i = 0; i < BATCH; i++) {
		send_seq(s);
	}
	assert_int_equal(num_waiting(s->out), 2 * BATCH);

	s->want_waiting = BATCH;
	ok = run_until(s, cond_waiting, 10 * TIMEOUT_MSECS);
	assert_true(ok);
	assert_true(msec_since(start) >= TIMEOUT_MSECS);

	for (state = s->out->waiting; state != NULL; state = state->next) {
		uint32_t seq = state_seq(state);

		assert_true(seq >= batch2);
		assert_true(seq < batch2 + BATCH);
	}
	assert_non_null(s->out->expire_timer);

	s->want_waiting = 0;
	ok = run_until(s, cond_waiting, 10 * TIMEOUT_MSECS);
	assert_true(ok);
	assert_true(msec_since(start2) >= TIMEOUT_MSECS);
	assert_null(s->out->expire_timer);

	/*
	 * 3: Once the receiver reads, the blocked fragment goes out,
	 * the queue drains and new messages arrive.
	 */

	fde = tevent_add_fd(
		s->ev, s, s->rcv_sock, TEVENT_FD_READ, rcv_handler, s);
	assert_non_null(fde);

	ok = run_until(s, cond_queue_empty, 10 * TIMEOUT_MSECS);
	assert_true(ok);

	mark = send_seq(s);
	s->want_seq = mark;
	ok = run_until(s, cond_received, 10 * TIMEOUT_MSECS);
	assert_true(ok);

	for (i = 0; i < s->next_seq; i++) {
		bool expired = (i >= expired1) && (i != mark);

		assert_int_equal(s->received[i], !expired);
	}
	assert_int_equal(s->num_received, expired1 + 1);

	TALLOC_FREE(fde);
}

int main(int argc, const char *argv[])
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_queue_expiry,
						setup,
						teardown),
	};

	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);

	return cmocka_run_group_tests(tests, NULL, NULL);
}
