#include "../common/tdb_private.h"
#include "../common/io.c"
#include "../common/tdb.c"
#include "../common/lock.c"
#include "../common/freelist.c"
#include "../common/traverse.c"
#include "../common/transaction.c"
#include "../common/error.c"
#include "../common/open.c"
#include "../common/check.c"
#include "../common/hash.c"
#include "../common/mutex.c"
#include "tap-interface.h"
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdarg.h>

/*
 * Without TDB_CLEAR_IF_FIRST the first opener of a mutexed tdb
 * initializes the mutex area. Make sure a later opener does not
 * reinitialize the mutexes while another process still holds a
 * chain mutex, just because the first opener has exited:
 *
 * A opens the tdb first
 * B opens the tdb and locks a chain
 * A exits
 * C opens the tdb and must not get B's chain lock
 */

#define TEST_DBNAME "mutex-reinit.tdb"

static TDB_DATA key;

static void log_fn(struct tdb_context *tdb,
		   enum tdb_debug_level level,
		   const char *fmt,
		   ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

static struct tdb_context *open_tdb(void)
{
	struct tdb_logging_context log_ctx = {.log_fn = log_fn};
	struct tdb_context *tdb = NULL;

	tdb = tdb_open_ex(TEST_DBNAME,
			  0,
			  TDB_MUTEX_LOCKING,
			  O_RDWR | O_CREAT,
			  0755,
			  &log_ctx,
			  NULL);
	return tdb;
}

static void send_byte(int fd)
{
	char c = 0;
	ssize_t nwritten;

	nwritten = write(fd, &c, sizeof(c));
	ok(nwritten == sizeof(c), "write failed");
}

static void recv_byte(int fd)
{
	char c;
	ssize_t nread;

	nread = read(fd, &c, sizeof(c));
	ok(nread == sizeof(c), "read failed");
}

static int do_first_opener(int to, int from)
{
	struct tdb_context *tdb = NULL;

	alarm(15);

	tdb = open_tdb();
	ok(tdb != NULL, "first opener: tdb_open_ex failed");

	send_byte(to);
	recv_byte(from);

	tdb_close(tdb);
	return 0;
}

static int do_lock_holder(int to, int from)
{
	struct tdb_context *tdb = NULL;
	int ret;

	alarm(15);

	tdb = open_tdb();
	ok(tdb != NULL, "lock holder: tdb_open_ex failed");

	ret = tdb_chainlock(tdb, key);
	ok(ret == 0, "lock holder: tdb_chainlock failed");

	send_byte(to);
	recv_byte(from);

	ret = tdb_chainunlock(tdb, key);
	ok(ret == 0, "lock holder: tdb_chainunlock failed");

	tdb_close(tdb);
	return 0;
}

static void wait_child(pid_t child)
{
	pid_t wait_ret;
	int status;

	wait_ret = waitpid(child, &status, 0);
	ok(wait_ret == child, "waitpid failed");
	ok(WIFEXITED(status) && (WEXITSTATUS(status) == 0),
	   "child %d failed: status %d",
	   (int)child,
	   status);
}

int main(void)
{
	struct tdb_context *tdb = NULL;
	int from_a[2];
	int to_a[2];
	int from_b[2];
	int to_b[2];
	pid_t child_a, child_b;
	bool runtime_support;
	int ret;

	runtime_support = tdb_runtime_check_for_robust_mutexes();
	if (!runtime_support) {
		skip(1, "No robust mutex support");
		return exit_status();
	}

	key.dsize = strlen("hi");
	key.dptr = discard_const_p(uint8_t, "hi");

	unlink(TEST_DBNAME);

	/*
	 * Don't hang if an open or a lock blocks. Pending alarms are
	 * not inherited by fork(), the children set their own.
	 */
	alarm(15);

	ret = pipe(from_a);
	ok(ret == 0, "pipe failed");
	ret = pipe(to_a);
	ok(ret == 0, "pipe failed");

	child_a = fork();
	ok(child_a != -1, "fork failed");
	if (child_a == 0) {
		close(from_a[0]);
		close(to_a[1]);
		return do_first_opener(from_a[1], to_a[0]);
	}
	close(from_a[1]);
	close(to_a[0]);
	recv_byte(from_a[0]);

	ret = pipe(from_b);
	ok(ret == 0, "pipe failed");
	ret = pipe(to_b);
	ok(ret == 0, "pipe failed");

	child_b = fork();
	ok(child_b != -1, "fork failed");
	if (child_b == 0) {
		close(from_a[0]);
		close(to_a[1]);
		close(from_b[0]);
		close(to_b[1]);
		return do_lock_holder(from_b[1], to_b[0]);
	}
	close(from_b[1]);
	close(to_b[0]);
	recv_byte(from_b[0]);

	/* Let the first opener exit */
	send_byte(to_a[1]);
	wait_child(child_a);

	tdb = open_tdb();
	ok(tdb != NULL, "tdb_open_ex failed");

	ret = tdb_chainlock_nonblock(tdb, key);
	ok((ret == -1) && (errno == EAGAIN),
	   "expected EAGAIN for the chain lock held by the other process: "
	   "ret=%d errno=%d",
	   ret,
	   errno);

	send_byte(to_b[1]);
	wait_child(child_b);

	ret = tdb_chainlock_nonblock(tdb, key);
	ok(ret == 0, "tdb_chainlock_nonblock failed");
	ret = tdb_chainunlock(tdb, key);
	ok(ret == 0, "tdb_chainunlock failed");

	tdb_close(tdb);
	unlink(TEST_DBNAME);

	diag("done");
	return exit_status();
}
