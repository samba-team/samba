/* 
   Unix SMB/CIFS implementation.
   Samba utility functions
   Copyright (C) Andrew Tridgell 1992-1998
   Copyright (C) Jeremy Allison 2001-2002
   Copyright (C) Simo Sorce 2001
   Copyright (C) Jim McDonough (jmcd@us.ibm.com)  2003.
   Copyright (C) James J Myers 2003
   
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

#include "replace.h"
#include "system/filesys.h"
#include "system/locale.h"
#include "system/network.h"

#include "close_low_fd.h"
#include "debug.h"

#include "become_daemon.h"

static bool sd_notifications = true;

/**
 * @brief Send a state string to the service manager via $NOTIFY_SOCKET
 *
 * This implements the sd_notify protocol: a single datagram to the
 * AF_UNIX socket named in $NOTIFY_SOCKET, either a path or, on Linux,
 * an abstract socket name starting with '@'. It doesn't need libsystemd,
 * so supervisors like test rigs get readiness notification on every
 * platform. Notification is best effort, errors are ignored.
 *
 * @param[in] fmt printf-style format of the newline-separated
 *                assignments, e.g. "READY=1\nSTATUS=..."
 */
static void daemon_sd_notifyf(const char *fmt, ...) PRINTF_ATTRIBUTE(1, 2);
static void daemon_sd_notifyf(const char *fmt, ...)
{
	struct sockaddr_un addr = {
		.sun_family = AF_UNIX,
	};
	const char *path = NULL;
	char *state = NULL;
	socklen_t addrlen;
	size_t len;
	va_list ap;
	int type = SOCK_DGRAM;
	int fd;
	int ret;

	path = getenv("NOTIFY_SOCKET");
	if (path == NULL) {
		return;
	}
	len = strlen(path);
	if (len < 2 || len >= sizeof(addr.sun_path)) {
		return;
	}

	memcpy(addr.sun_path, path, len);
	addrlen = offsetof(struct sockaddr_un, sun_path) + len + 1;
	if (path[0] == '@') {
#ifdef __linux__
		/* Abstract names start with NUL and aren't NUL terminated */
		addr.sun_path[0] = '\0';
		addrlen -= 1;
#else
		return;
#endif
	} else if (path[0] != '/') {
		return;
	}

	va_start(ap, fmt);
	ret = vasprintf(&state, fmt, ap);
	va_end(ap);
	if (ret == -1) {
		return;
	}

#ifdef SOCK_CLOEXEC
	type |= SOCK_CLOEXEC;
#endif
	fd = socket(AF_UNIX, type, 0);
	if (fd != -1) {
		(void)sendto(fd,
			     state,
			     strlen(state),
			     0,
			     (struct sockaddr *)&addr,
			     addrlen);
		close(fd);
	}
	free(state);
}

/*******************************************************************
 Enable or disable daemon status systemd notifications
********************************************************************/
void daemon_sd_notifications(bool enable)
{
	sd_notifications = enable;
	DBG_DEBUG("Daemon status systemd notifications %s\n",
		  sd_notifications ? "enabled" : "disabled");
}

/****************************************************************************
 Become a daemon, discarding the controlling terminal.
****************************************************************************/

void become_daemon(bool do_fork, bool no_session, bool log_stdout)
{
	pid_t newpid;
	if (do_fork) {
		newpid = fork();
		if (newpid == -1) {
			exit_daemon("Fork failed", errno);
		}
		if (newpid) {
			_exit(0);
		}
	} else if (sd_notifications) {
		daemon_sd_notifyf("STATUS=Starting process...");
	}

	/* detach from the terminal */
#ifdef HAVE_SETSID
	if (!no_session) {
		int ret = setsid();
		if (ret == -1) {
			exit_daemon("Failed to create session", errno);
		}
	}
#elif defined(TIOCNOTTY)
	if (!no_session) {
		int i = open("/dev/tty", O_RDWR, 0);
		if (i != -1) {
			ioctl(i, (int) TIOCNOTTY, (char *)0);
			close(i);
		}
	}
#endif /* HAVE_SETSID */

	/* Close fd's 0,1,2 as appropriate. Needed if started by rsh. */
	/* stdin must be open if we do not fork, for monitoring for
	 * close.  stdout must be open if we are logging there, and we
	 * never close stderr (but debug might dup it onto a log file) */
	if (do_fork) {
		int ret = close_low_fd(0);
		if (ret != 0) {
			exit_daemon("close_low_fd(0) failed: %s\n", errno);
		}
	}
	if (!log_stdout) {
		int ret = close_low_fd(1);
		if (ret != 0) {
			exit_daemon("close_low_fd(1) failed: %s\n", errno);
		}
	}
}

void exit_daemon(const char *msg, int error)
{
	if (msg == NULL) {
		msg = strerror(error);
	}

	if (sd_notifications) {
		daemon_sd_notifyf("STATUS=daemon failed to start: %s\n"
				  "ERRNO=%i",
				  msg,
				  error);
	}
	DBG_ERR("daemon failed to start: %s, error code %d\n",
		msg, error);
	exit(1);
}

void daemon_ready(const char *daemon)
{
	if (daemon == NULL) {
		daemon = "Samba";
	}
	if (sd_notifications) {
		daemon_sd_notifyf(
			"READY=1\nSTATUS=%s: ready to serve connections...",
			daemon);
	}
	DBG_INFO("daemon '%s' finished starting up and ready to serve "
		"connections\n", daemon);
}

void daemon_status(const char *daemon, const char *msg)
{
	if (daemon == NULL) {
		daemon = "Samba";
	}
	if (sd_notifications) {
		daemon_sd_notifyf("STATUS=%s: %s", daemon, msg);
	}
	DBG_STARTUP_NOTICE("daemon '%s' : %s\n", daemon, msg);
}
