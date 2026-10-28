/*
 * Unix SMB/CIFS implementation.
 *
 * Copyright (C) Stefan Metzmacher 2011-2012
 * Copyright (C) Michael Adam 2012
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

#include "replace.h"
#include "source3/smbd/smbXsrv_global_id.h"

NTSTATUS smbXsrv_global_id_allocate(uint32_t (*random_id)(void *private_data),
				    NTSTATUS (*try_id)(uint32_t id,
						       void *private_data),
				    void *private_data,
				    uint32_t *_id)
{
	uint32_t i;

	/*
	 * Here we just randomly try the whole 32-bit space
	 *
	 * We use just 32-bit, because we want to reuse the
	 * ID for SRVSVC.
	 */
	for (i = 0; i < UINT32_MAX; i++) {
		uint32_t id;
		NTSTATUS status;

		id = random_id(private_data);
		id = MAX(id, 1);
		id = MIN(id, UINT32_MAX - 1);

		status = try_id(id, private_data);
		if (NT_STATUS_IS_OK(status)) {
			*_id = id;
			return NT_STATUS_OK;
		}
		if (!NT_STATUS_EQUAL(status, NT_STATUS_OBJECTID_EXISTS)) {
			return status;
		}
	}

	/* should not be reached */
	return NT_STATUS_INTERNAL_ERROR;
}
