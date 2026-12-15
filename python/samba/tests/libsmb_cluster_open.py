# Unix SMB/CIFS implementation.
# Copyright Volker Lendecke <vl@samba.org> 2026
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

"""Inter-node ctdb traffic caused by opens, session setups and tree
connects in a cluster."""

import os
import subprocess

from samba.samba3 import libsmb_samba_internal as libsmb
from samba.dcerpc import security
import samba.tests
import samba.tests.libsmb


class ClusterOpenTests(samba.tests.libsmb.LibsmbTests):

    def setUp(self):
        super().setUp()

        self.creds.set_domain(samba.tests.env_get_var_value("DOMAIN"))
        self.creds.set_username(
            samba.tests.env_get_var_value("DC_USERNAME"))
        self.creds.set_password(
            samba.tests.env_get_var_value("DC_PASSWORD"))

        self.nodes = []
        i = 0
        while True:
            socket = os.environ.get("CTDB_SOCKET_NODE%d" % i)
            if socket is None:
                break
            base = samba.tests.env_get_var_value("CTDB_BASE_NODE%d" % i)
            self.nodes.append((socket, base))
            i += 1

        self.assertGreater(len(self.nodes), 1, "need several ctdb nodes")

    def served_calls(self, db_name):
        """Sum of the calls ctdbd on all nodes served for db_name on
        behalf of another node: ctdb counts a REQ_CALL packet in the
        hop_count_buckets of the node that is the record's dmaster,
        calls from a local client served locally are not counted."""
        ctdb = os.path.join(samba.tests.BINDIR, "ctdb")
        total = 0

        for socket, base in self.nodes:
            env = dict(os.environ)
            env["CTDB_SOCKET"] = socket
            env["CTDB_BASE"] = base

            out = subprocess.check_output(
                [ctdb, "dbstatistics", db_name], env=env, text=True)

            for line in out.splitlines():
                line = line.strip()
                if line.startswith("hop_count_buckets:"):
                    buckets = line.split(":", 1)[1].split()
                    total += sum(int(b) for b in buckets)
                    break
            else:
                self.fail("no hop_count_buckets in %s" % out)

        return total

    def test_opens_no_remote_calls(self):
        """Opens on one node must not ask another node for their
        smbXsrv_open_global.tdb records"""
        server = samba.tests.env_get_var_value("CTDB_SERVER_NAME_NODE0")
        conn = libsmb.Conn(server, "tmp", self.lp, self.creds)
        fname = "test_opens_no_remote_calls"
        self.addCleanup(self.clean_file, conn, fname)

        fnum = conn.create(fname,
                           DesiredAccess=security.SEC_FILE_WRITE_DATA,
                           CreateDisposition=libsmb.FILE_OVERWRITE_IF)
        conn.close(fnum)

        num_opens = 60
        before = self.served_calls("smbXsrv_open_global.tdb")

        for _ in range(num_opens):
            fnum = conn.create(
                fname,
                DesiredAccess=security.SEC_FILE_READ_ATTRIBUTE,
                ShareAccess=(libsmb.FILE_SHARE_READ |
                             libsmb.FILE_SHARE_WRITE |
                             libsmb.FILE_SHARE_DELETE),
                CreateDisposition=libsmb.FILE_OPEN)
            conn.close(fnum)

        after = self.served_calls("smbXsrv_open_global.tdb")

        # With random keys about (N-1)/N of the opens go to another
        # node. Leave a little room for unrelated activity.
        self.assertLessEqual(after - before,
                             num_opens // 20,
                             "%d of %d opens caused remote calls" %
                             (after - before, num_opens))

    def check_connects_no_remote_calls(self, db_name):
        """New connections to one node, each with a session setup and a
        tree connect, must not ask another node for their db_name
        records"""
        server = samba.tests.env_get_var_value("CTDB_SERVER_NAME_NODE0")
        num_connects = 40

        before = self.served_calls(db_name)

        for _ in range(num_connects):
            conn = libsmb.Conn(server, "tmp", self.lp, self.creds)
            del conn

        after = self.served_calls(db_name)

        # With random keys about (N-1)/N of the connects go to another
        # node. Leave a little room for unrelated activity.
        self.assertLessEqual(after - before,
                             num_connects // 20,
                             "%d of %d connects caused remote calls" %
                             (after - before, num_connects))

    def test_sessions_no_remote_calls(self):
        """Session setups must not ask another node for their
        smbXsrv_session_global.tdb records"""
        self.check_connects_no_remote_calls("smbXsrv_session_global.tdb")

    def test_tcons_no_remote_calls(self):
        """Tree connects must not ask another node for their
        smbXsrv_tcon_global.tdb records"""
        self.check_connects_no_remote_calls("smbXsrv_tcon_global.tdb")
