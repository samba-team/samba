# Regression test for BUG #16280: OOB read in samba_kdc_trust_message2entry()
#
# Copyright (C) Aldo Ariel Panzardo <qwe.aldo@gmail.com> 2026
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

import os
import struct

from samba.dcerpc import drsblobs, security
from samba.ndr import ndr_pack
from samba.samdb import SamDB
from samba.auth import system_session
from samba.tests import BlackboxTestCase, delete_force, env_loadparm

import ldb


TRUST_DN_CN = "BUG16280-TEST"
TRUST_PARTNER = "bug16280-test.example.com"
TRUST_FLAT = "BUG16280"


def build_malformed_trust_blob():
    """Build a trustAuthInOutBlob where the top-level count exceeds the
    actual array sizes.  This triggers the OOB read in
    samba_kdc_trust_message2entry() when the loop bound uses
    password_blob.count instead of password_blob.current.count /
    password_blob.previous.count.
    """
    blob = drsblobs.trustAuthInOutBlob()
    blob.count = 1

    secret = list(b"TestPassword")

    clear = drsblobs.AuthInfoClear()
    clear.size = len(secret)
    clear.password = secret

    ai_clear = drsblobs.AuthenticationInformation()
    ai_clear.LastUpdateTime = 0
    ai_clear.AuthType = 2  # TRUST_AUTH_TYPE_CLEAR
    ai_clear.AuthInfo = clear

    ai_none = drsblobs.AuthenticationInformation()
    ai_none.LastUpdateTime = 0
    ai_none.AuthType = 0  # TRUST_AUTH_TYPE_NONE

    current = drsblobs.AuthenticationInformationArray()
    current.array = [ai_clear, ai_none]
    current.count = 2
    blob.current = current

    previous = drsblobs.AuthenticationInformationArray()
    previous.array = [ai_none]
    previous.count = 1
    blob.previous = previous

    packed = bytearray(ndr_pack(blob))
    # Overwrite the top-level count to create the mismatch.
    # Without the fix, the loop at db-glue.c iterates this many times
    # over current.array[] and previous.array[], reading past the heap
    # allocation.
    struct.pack_into("<I", packed, 0, 0xFFFFFFFF)
    return bytes(packed)


class ExportKeytabTrustTests(BlackboxTestCase):
    """Regression test for bug #16280.

    Plants a trustedDomain object with a malformed trustAuthInOutBlob
    directly into sam.ldb (bypassing LSA RPC validation), then runs
    'samba-tool domain exportkeytab' in a subprocess.  The subprocess
    is necessary because without the fix the process crashes.
    """

    def setUp(self):
        super().setUp()
        self.lp = env_loadparm()
        self.samdb = SamDB(
            url=self.lp.private_path("sam.ldb"),
            session_info=system_session(),
            lp=self.lp,
        )
        base_dn = self.samdb.domain_dn()
        system_dn = "CN=System," + base_dn
        self.trust_dn = "CN=%s,%s" % (TRUST_DN_CN, system_dn)

    def tearDown(self):
        delete_force(self.samdb, self.trust_dn)
        super().tearDown()

    def _plant_malformed_tdo(self):
        malformed_blob = build_malformed_trust_blob()
        sid_blob = ndr_pack(security.dom_sid("S-1-5-21-1000-2000-3000"))

        delete_force(self.samdb, self.trust_dn)

        self.samdb.add({
            "dn": self.trust_dn,
            "objectClass": "trustedDomain",
            "trustPartner": TRUST_PARTNER,
            "flatName": TRUST_FLAT,
            "trustType": "2",
            "trustDirection": "3",
            "trustAttributes": "0",
        })

        m = ldb.Message()
        m.dn = ldb.Dn(self.samdb, self.trust_dn)
        m["trustAuthIncoming"] = ldb.MessageElement(
            malformed_blob, ldb.FLAG_MOD_ADD, "trustAuthIncoming")
        m["trustAuthOutgoing"] = ldb.MessageElement(
            malformed_blob, ldb.FLAG_MOD_ADD, "trustAuthOutgoing")
        m["securityIdentifier"] = ldb.MessageElement(
            sid_blob, ldb.FLAG_MOD_ADD, "securityIdentifier")
        self.samdb.modify(m)

    def test_exportkeytab_with_malformed_trust(self):
        """BUG #16280: exportkeytab must not crash on a malformed trust blob."""
        self._plant_malformed_tdo()

        keytab_path = os.path.join(self.tempdir, "bug16280.keytab")
        self.addCleanup(self.rm_files, keytab_path, allow_missing=True)

        # This runs in a subprocess.  Without the fix for bug #16280
        # the process crashes with SIGSEGV/SIGABRT due to an OOB heap
        # read in samba_kdc_trust_message2entry().
        self.check_run(
            "samba-tool domain exportkeytab %s" % keytab_path
        )
        self.assertTrue(
            os.path.exists(keytab_path),
            "keytab was not created — exportkeytab may have crashed",
        )
