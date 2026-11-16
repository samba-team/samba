/*
 * Unix SMB/CIFS implementation.
 *
 * Copyright (C) 2020      Andreas Schneider <asn@samba.org>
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
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include "lib/replace/replace.h"
#include <talloc.h>

#include "libcli/smb/util.c"

static void test_smb_signing_setting_translate(void **state)
{
	enum smb_signing_setting signing_state;

	signing_state = smb_signing_setting_translate("wurst");
	assert_int_equal(signing_state, SMB_SIGNING_REQUIRED);

	signing_state = smb_signing_setting_translate("off");
	assert_int_equal(signing_state, SMB_SIGNING_OFF);

	signing_state = smb_signing_setting_translate("if_required");
	assert_int_equal(signing_state, SMB_SIGNING_IF_REQUIRED);

	signing_state = smb_signing_setting_translate("mandatory");
	assert_int_equal(signing_state, SMB_SIGNING_REQUIRED);

}

static void test_smb_encryption_setting_translate(void **state)
{
	enum smb_encryption_setting encryption_state;

	encryption_state = smb_encryption_setting_translate("wurst");
	assert_int_equal(encryption_state, SMB_ENCRYPTION_REQUIRED);

	encryption_state = smb_encryption_setting_translate("off");
	assert_int_equal(encryption_state, SMB_ENCRYPTION_OFF);

	encryption_state = smb_encryption_setting_translate("if_required");
	assert_int_equal(encryption_state, SMB_ENCRYPTION_IF_REQUIRED);

	encryption_state = smb_encryption_setting_translate("mandatory");
	assert_int_equal(encryption_state, SMB_ENCRYPTION_REQUIRED);

}

static void test_smb311_capabilities_parse(void **state)
{
	const char *signing_algos[] = {
		"AES-128-GMAC",
		"wurst",
		"aes-128-cmac",
		"HMAC-SHA256",
		"AES-128-CMAC",
		NULL
	};
	const char *encryption_algos[] = {
		"AES-128-GCM",
		"wurst",
		"aes-256-gcm",
		NULL
	};
	struct smb311_capabilities c;

	c = smb311_capabilities_parse("server",
				      signing_algos,
				      encryption_algos,
				      false);

	/*
	 * AES-128-GMAC is no longer supported,
	 * see CVE-2026-126983, and unknown
	 * and duplicate values are ignored.
	 */
	assert_int_equal(c.signing.num_algos, 2);
	assert_int_equal(c.signing.algos[0], SMB2_SIGNING_AES128_CMAC);
	assert_int_equal(c.signing.algos[1], SMB2_SIGNING_HMAC_SHA256);

	assert_int_equal(c.encryption.num_algos, 2);
	assert_int_equal(c.encryption.algos[0], SMB2_ENCRYPTION_AES128_GCM);
	assert_int_equal(c.encryption.algos[1], SMB2_ENCRYPTION_AES256_GCM);
}

int main(int argc, char *argv[])
{
	int rc;
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_smb_signing_setting_translate),
		cmocka_unit_test(test_smb_encryption_setting_translate),
		cmocka_unit_test(test_smb311_capabilities_parse),
	};

	if (argc == 2) {
		cmocka_set_test_filter(argv[1]);
	}
	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);

	rc = cmocka_run_group_tests(tests, NULL, NULL);

	return rc;
}
