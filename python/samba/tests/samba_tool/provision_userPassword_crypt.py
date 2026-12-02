# Unix SMB/CIFS implementation.
# Copyright (C) Catalyst IT Ltd. 2021
#
# based on provision_lmdb_size.py:
# Copyright (C) Catalyst IT Ltd. 2019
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

from samba.tests.samba_tool.base import SambaToolCmdTest
from samba import _glue
import os
import shutil


class ProvisionUserPasswordTestCase(SambaToolCmdTest):
    """Test for crypt() hashed passwords"""

    def setUp(self):
        super().setUp()
        self.tempsambadir = os.path.join(self.tempdir, "samba")
        os.mkdir(self.tempsambadir)

    # provision a domain
    #
    # returns the tuple (ret, stdout, stderr)
    def provision(self, machinepass=None):
        command = (
            "samba-tool " +
            "domain provision " +
            "--use-rfc230 " +
            "--realm=\"EXAMPLE.COM\" " +
            "--domain=\"EXAMPLE\" " +
            "--adminpass=\"FooBar123\" " +
            "--server-role=dc " +
            "--host-ip=10.166.183.55 " +
            "--option=\"password hash userPassword " +
            "schemes=CryptSHA256 CryptSHA512\" " +
            ("--targetdir=\"%s\" " % self.tempsambadir) +
            "--use-ntvfs "
        )
        if machinepass:
            command += ("--machinepass=\"%s\"" % machinepass)

        return self.run_command(command)

    def test_crypt(self):
        (result, out, err) = self.provision()
        self.assertEqual(0, result)

    def test_length(self):
        machinepass = "FooBar123" + ("a" * 1024)

        # Not every crypt() limits the passphrase length (seen on
        # Rocky Linux 8). Ask crypt() directly instead of guessing
        # from the provision result.
        rejected = False
        for setting in ["$5$saltsalt", "$6$saltsalt"]:
            try:
                _glue.crypt(machinepass, setting)
            except ValueError:
                rejected = True
        if not rejected:
            self.skipTest("crypt() accepts passwords longer than "
                          "CRYPT_MAX_PASSPHRASE_SIZE on this platform")

        (result, out, err) = self.provision(machinepass=machinepass)
        self.assertNotEqual(0, result)
        self.assertIn("Password exceeds maximum length allowed for "
                      "crypt() hashing", err)

    def tearDown(self):
        super().tearDown()
        shutil.rmtree(self.tempsambadir)
