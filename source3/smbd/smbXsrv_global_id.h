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

#ifndef __SMBXSRV_GLOBAL_ID_H__
#define __SMBXSRV_GLOBAL_ID_H__

#include "replace.h"
#include "libcli/util/ntstatus.h"

/*
 * Allocate a global session, tcon or open id in [1, UINT32_MAX-1].
 *
 * random_id() returns the candidates. try_id() looks at the record for
 * "id" and returns NT_STATUS_OK if it claimed the id. It returns
 * NT_STATUS_OBJECTID_EXISTS for an id it can't use: one in use, one
 * whose record was left behind by a crashed smbd (try_id() removes
 * such a record, the id is not reused right away), or, in a cluster,
 * one whose record would live on another node. Every other status ends
 * the allocation.
 */
NTSTATUS smbXsrv_global_id_allocate(uint32_t (*random_id)(void *private_data),
				    NTSTATUS (*try_id)(uint32_t id,
						       void *private_data),
				    void *private_data,
				    uint32_t *_id);

#endif
