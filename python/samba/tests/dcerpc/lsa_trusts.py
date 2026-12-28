# Unix SMB/CIFS implementation.
# Copyright (C) Volker Lendecke 2026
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

"""Tests for the encrypted passwords in lsa_CreateTrustedDomainEx2/3"""

from samba import NTSTATUSError
from samba.dcerpc import lsa, security
from samba.ntstatus import (
    NT_STATUS_INVALID_PARAMETER,
    NT_STATUS_UNSUCCESSFUL,
)
from samba.tests import TestCase, env_get_var_value


class TrustAuthBlobTests(TestCase):

    def setUp(self):
        super().setUp()

        lp = self.get_loadparm()
        creds = self.get_env_credentials(lp=lp,
                                         env_username="USERNAME",
                                         env_password="PASSWORD",
                                         env_domain="DOMAIN")

        self.conn = lsa.lsarpc(
            "ncacn_np:%s" % env_get_var_value("SERVER"), lp, creds)
        self.policy = self.conn.OpenPolicy2("",
                                            lsa.ObjectAttribute(),
                                            security.SEC_FLAG_MAXIMUM_ALLOWED)

        self.info = lsa.TrustDomainInfoInfoEx()
        self.info.domain_name.string = "nullblob.samba.example.com"
        self.info.netbios_name.string = "NULLBLOB"
        self.info.sid = security.dom_sid("S-1-5-21-97398-379795-4985")
        self.info.trust_direction = lsa.LSA_TRUST_DIRECTION_INBOUND
        self.info.trust_type = lsa.LSA_TRUST_TYPE_UPLEVEL

    def null_blob(self):
        """A NULL pointer that claims to have data"""
        blob = lsa.DATA_BUF2()
        blob.size = 600
        return blob

    def check_rejected(self, create_fn, auth_info):
        with self.assertRaises(NTSTATUSError) as e:
            create_fn(self.policy,
                      self.info,
                      auth_info,
                      security.SEC_FLAG_MAXIMUM_ALLOWED)

        # The source3 server maps all errors to NT_STATUS_UNSUCCESSFUL
        self.assertIn(e.exception.args[0],
                      (NT_STATUS_INVALID_PARAMETER, NT_STATUS_UNSUCCESSFUL))

        # The server must have survived
        self.conn.QueryInfoPolicy(self.policy, lsa.LSA_POLICY_INFO_DOMAIN)

    def test_create_ex2_null_blob(self):
        auth_info = lsa.TrustDomainInfoAuthInfoInternal()
        auth_info.auth_blob = self.null_blob()
        self.check_rejected(self.conn.CreateTrustedDomainEx2, auth_info)

    def test_create_ex3_null_blob(self):
        auth_info = lsa.TrustDomainInfoAuthInfoInternalAES()
        auth_info.cipher = self.null_blob()
        auth_info.salt = [0] * 16
        auth_info.auth_data = [0] * 64
        self.check_rejected(self.conn.CreateTrustedDomainEx3, auth_info)
