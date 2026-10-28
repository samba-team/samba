/*
 * Unix SMB/CIFS implementation.
 * Test the global session, tcon and open id allocation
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

#include "includes.h"
#include "torture/proto.h"
#include "source3/smbd/smbXsrv_global_id.h"

struct global_id_state {
	const uint32_t *random_ids;
	size_t num_random_ids;
	size_t next_random;

	/*
	 * try_id() reports these as not usable
	 */
	const uint32_t *unusable_ids;
	size_t num_unusable_ids;

	uint32_t tried_ids[16];
	size_t num_tried;

	NTSTATUS try_status;
};

static uint32_t global_id_random(void *private_data)
{
	struct global_id_state *state = private_data;
	uint32_t id = UINT32_MAX - 1;

	if (state->next_random < state->num_random_ids) {
		id = state->random_ids[state->next_random];
		state->next_random += 1;
	}
	return id;
}

static NTSTATUS global_id_try(uint32_t id, void *private_data)
{
	struct global_id_state *state = private_data;
	size_t i;

	if (state->num_tried < ARRAY_SIZE(state->tried_ids)) {
		state->tried_ids[state->num_tried] = id;
	}
	state->num_tried += 1;

	if (!NT_STATUS_IS_OK(state->try_status)) {
		return state->try_status;
	}

	for (i = 0; i < state->num_unusable_ids; i++) {
		if (state->unusable_ids[i] == id) {
			return NT_STATUS_OBJECTID_EXISTS;
		}
	}
	return NT_STATUS_OK;
}

static bool global_id_check(const char *name,
			    const uint32_t *random_ids,
			    size_t num_random_ids,
			    const uint32_t *unusable_ids,
			    size_t num_unusable_ids,
			    NTSTATUS try_status,
			    NTSTATUS expected_status,
			    uint32_t expected_id,
			    const uint32_t *expected_tries,
			    size_t num_expected_tries)
{
	struct global_id_state state = {
		.random_ids = random_ids,
		.num_random_ids = num_random_ids,
		.unusable_ids = unusable_ids,
		.num_unusable_ids = num_unusable_ids,
		.try_status = try_status,
	};
	uint32_t id = 0;
	NTSTATUS status;
	size_t i;

	status = smbXsrv_global_id_allocate(global_id_random,
					    global_id_try,
					    &state,
					    &id);
	if (!NT_STATUS_EQUAL(status, expected_status)) {
		fprintf(stderr,
			"%s: smbXsrv_global_id_allocate returned %s, "
			"expected %s\n",
			name,
			nt_errstr(status),
			nt_errstr(expected_status));
		return false;
	}
	if (NT_STATUS_IS_OK(status) && (id != expected_id)) {
		fprintf(stderr,
			"%s: got id %" PRIu32 ", expected %" PRIu32 "\n",
			name,
			id,
			expected_id);
		return false;
	}
	if (state.num_tried != num_expected_tries) {
		fprintf(stderr,
			"%s: %zu tries, expected %zu\n",
			name,
			state.num_tried,
			num_expected_tries);
		return false;
	}
	for (i = 0; i < num_expected_tries; i++) {
		if (state.tried_ids[i] != expected_tries[i]) {
			fprintf(stderr,
				"%s: try %zu was id %" PRIu32
				", expected %" PRIu32 "\n",
				name,
				i,
				state.tried_ids[i],
				expected_tries[i]);
			return false;
		}
	}
	return true;
}

bool run_smbxsrv_global_id(int dummy)
{
	bool ok;

	{
		/*
		 * 0 and UINT32_MAX are not valid ids
		 */
		const uint32_t random_ids[] = {0};
		const uint32_t tries[] = {1};

		ok = global_id_check("zero",
				     random_ids,
				     ARRAY_SIZE(random_ids),
				     NULL,
				     0,
				     NT_STATUS_OK,
				     NT_STATUS_OK,
				     1,
				     tries,
				     ARRAY_SIZE(tries));
		if (!ok) {
			return false;
		}
	}

	{
		const uint32_t random_ids[] = {UINT32_MAX};
		const uint32_t tries[] = {UINT32_MAX - 1};

		ok = global_id_check("max",
				     random_ids,
				     ARRAY_SIZE(random_ids),
				     NULL,
				     0,
				     NT_STATUS_OK,
				     NT_STATUS_OK,
				     UINT32_MAX - 1,
				     tries,
				     ARRAY_SIZE(tries));
		if (!ok) {
			return false;
		}
	}

	{
		/*
		 * Ids try_id() can't use are skipped: in use, removed
		 * records of crashed smbds, records on another node
		 */
		const uint32_t random_ids[] = {5, 6, 7};
		const uint32_t unusable_ids[] = {5, 6};
		const uint32_t tries[] = {5, 6, 7};

		ok = global_id_check("unusable",
				     random_ids,
				     ARRAY_SIZE(random_ids),
				     unusable_ids,
				     ARRAY_SIZE(unusable_ids),
				     NT_STATUS_OK,
				     NT_STATUS_OK,
				     7,
				     tries,
				     ARRAY_SIZE(tries));
		if (!ok) {
			return false;
		}
	}

	{
		/*
		 * An error from try_id() ends the allocation
		 */
		const uint32_t random_ids[] = {5};
		const uint32_t tries[] = {5};

		ok = global_id_check("error",
				     random_ids,
				     ARRAY_SIZE(random_ids),
				     NULL,
				     0,
				     NT_STATUS_INSUFFICIENT_RESOURCES,
				     NT_STATUS_INSUFFICIENT_RESOURCES,
				     0,
				     tries,
				     ARRAY_SIZE(tries));
		if (!ok) {
			return false;
		}
	}

	return true;
}
