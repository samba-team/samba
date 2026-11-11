/*
   Unix SMB/CIFS Implementation.
   Test that the LDAP server rejects an ExtendedResponse before bind

   Copyright (C) Denis Rastyogin 2026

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

#include "includes.h"
#include "libcli/ldap/ldap_client.h"
#include "torture/smbtorture.h"
#include "torture/ldap/proto.h"

bool torture_ldap_extended_response(struct torture_context *tctx)
{
	const char *host = torture_setting_string(tctx, "host", NULL);
	const char *url = talloc_asprintf(tctx, "ldap://%s/", host);
	struct ldap_connection *conn = NULL;
	struct ldap_message *msg = NULL;
	struct ldap_request *req = NULL;
	NTSTATUS status;

	status = torture_ldap_connection(tctx, &conn, url);
	torture_assert_ntstatus_ok(tctx, status, "connect failed");

	/* Must be the first PDU on the connection, before any bind */
	msg = new_ldap_message(conn);
	torture_assert(tctx, msg != NULL, "out of memory");
	msg->type = LDAP_TAG_ExtendedResponse;

	req = ldap_request_send(conn, msg);
	torture_assert(tctx, req != NULL, "ldap_request_send failed");

	status = ldap_result_one(req, &msg, LDAP_TAG_ExtendedResponse);
	torture_assert_ntstatus_ok(tctx, status, "no reply, server crashed?");
	torture_assert_int_equal(tctx,
				 msg->r.ExtendedResponse.response.resultcode,
				 LDAP_PROTOCOL_ERROR,
				 "unexpected result code");

	torture_ldap_close(conn);
	return true;
}
