/*
 *  Unix SMB/CIFS implementation.
 *
 *  Unit tests for the sd_notify protocol implementation in become_daemon.c
 *
 *  Copyright (C) Andreas Schneider 2026
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include "lib/replace/replace.h"
#include "system/filesys.h"
#include "system/network.h"

#include "lib/util/become_daemon.h"

struct notify_state {
	char dir[64];
	char path[128];
	int fd;
};

/* Receive one pending datagram without blocking, NUL terminated. */
static ssize_t notify_recv(int fd, char *buf, size_t buflen)
{
	ssize_t n;

	n = recv(fd, buf, buflen - 1, MSG_DONTWAIT);
	if (n >= 0) {
		buf[n] = '\0';
	}
	return n;
}

static int setup_path_socket(void **state)
{
	struct sockaddr_un addr = {
		.sun_family = AF_UNIX,
	};
	struct notify_state *s = NULL;
	char *dir = NULL;
	int ret;

	s = calloc(1, sizeof(*s));
	assert_non_null(s);

	snprintf(s->dir, sizeof(s->dir), "/tmp/test_become_daemon.XXXXXX");
	dir = mkdtemp(s->dir);
	assert_non_null(dir);
	snprintf(s->path, sizeof(s->path), "%s/notify", s->dir);

	s->fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	assert_int_not_equal(s->fd, -1);
	strlcpy(addr.sun_path, s->path, sizeof(addr.sun_path));
	ret = bind(s->fd, (struct sockaddr *)&addr, sizeof(addr));
	assert_int_equal(ret, 0);

	ret = setenv("NOTIFY_SOCKET", s->path, 1);
	assert_int_equal(ret, 0);

	*state = s;
	return 0;
}

static int teardown_path_socket(void **state)
{
	struct notify_state *s = *state;

	unsetenv("NOTIFY_SOCKET");
	close(s->fd);
	unlink(s->path);
	rmdir(s->dir);
	free(s);
	return 0;
}

/* daemon_ready() sends READY=1 to a socket given as a filesystem path. */
static void test_notify_ready_path(void **state)
{
	struct notify_state *s = *state;
	char buf[256];
	ssize_t n;

	daemon_ready("test");

	n = notify_recv(s->fd, buf, sizeof(buf));
	assert_true(n > 0);
	assert_string_equal(buf,
			    "READY=1\n"
			    "STATUS=test: ready to serve connections...");
}

/* daemon_sd_notifications(false) suppresses all notifications. */
static void test_notify_disabled(void **state)
{
	struct notify_state *s = *state;
	char buf[256];
	ssize_t n;

	daemon_sd_notifications(false);
	daemon_ready("test");
	daemon_sd_notifications(true);

	n = notify_recv(s->fd, buf, sizeof(buf));
	assert_int_equal(n, -1);
	assert_true(errno == EAGAIN || errno == EWOULDBLOCK);
}

/* A relative NOTIFY_SOCKET isn't a valid address and is ignored. */
static void test_notify_relative_path_ignored(void **state)
{
	struct notify_state *s = *state;
	char buf[256];
	ssize_t n;
	int ret;

	ret = setenv("NOTIFY_SOCKET", "notify", 1);
	assert_int_equal(ret, 0);

	daemon_ready("test");

	n = notify_recv(s->fd, buf, sizeof(buf));
	assert_int_equal(n, -1);
	assert_true(errno == EAGAIN || errno == EWOULDBLOCK);
}

#ifdef __linux__
/* daemon_status() reaches a Linux abstract socket given as "@name". */
static void test_notify_status_abstract(void **state)
{
	struct sockaddr_un addr = {
		.sun_family = AF_UNIX,
	};
	char name[64];
	char buf[256];
	socklen_t addrlen;
	size_t len;
	ssize_t n;
	int ret;
	int fd;

	(void)state;

	len = snprintf(name,
		       sizeof(name),
		       "@test_become_daemon.%d",
		       (int)getpid());
	memcpy(addr.sun_path, name, len);
	addr.sun_path[0] = '\0';
	addrlen = offsetof(struct sockaddr_un, sun_path) + len;

	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	assert_int_not_equal(fd, -1);
	ret = bind(fd, (struct sockaddr *)&addr, addrlen);
	assert_int_equal(ret, 0);

	ret = setenv("NOTIFY_SOCKET", name, 1);
	assert_int_equal(ret, 0);

	daemon_status("test", "hello");

	n = notify_recv(fd, buf, sizeof(buf));
	unsetenv("NOTIFY_SOCKET");
	close(fd);
	assert_true(n > 0);
	assert_string_equal(buf, "STATUS=test: hello");
}
#endif /* __linux__ */

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_notify_ready_path,
						setup_path_socket,
						teardown_path_socket),
		cmocka_unit_test_setup_teardown(test_notify_disabled,
						setup_path_socket,
						teardown_path_socket),
		cmocka_unit_test_setup_teardown(
			test_notify_relative_path_ignored,
			setup_path_socket,
			teardown_path_socket),
#ifdef __linux__
		cmocka_unit_test(test_notify_status_abstract),
#endif
	};

	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);

	return cmocka_run_group_tests(tests, NULL, NULL);
}
