# Check that discarded durable opens leave no byte-range lock record.
#
# Copyright (C) Anoop C S <anoopcs@samba.org> 2026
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

import os
from pathlib import Path
import shlex
import struct
import tempfile
import uuid

import tdb
from samba.tests import BINDIR, BlackboxTestCase


class DurableBrlockTests(BlackboxTestCase):
    def test_lock_removed_disconnected(self):
        filename = f"brlock-{uuid.uuid4()}.dat"
        path = Path(os.environ["LOCAL_PATH"]) / filename
        db_path = Path(os.environ["LOCK_DIR"]) / "brlock.tdb"

        with tempfile.TemporaryDirectory(dir=self.tempdir) as basedir:
            try:
                self.check_run(shlex.split(os.getenv("VALGRIND", "")) + [
                    os.path.join(BINDIR, "smbtorture"),
                    f"--basedir={basedir}",
                    f"//{os.environ['SERVER_IP']}/durable",
                    f"-U{os.environ['USERNAME']}%{os.environ['PASSWORD']}",
                    f"--option=torture:brlock-test-file={filename}",
                    "smb2.durable-v2-open.lock-removed-disconnected",
                ])
            finally:
                # Check even if the lease assertion failed. If the test
                # never created the file, retain the smbtorture error.
                if path.exists():
                    st = path.stat()
                    # brlock.tdb uses the native struct file_id as its key.
                    # The default VFS leaves the extended ID at zero.
                    key = struct.pack("=QQQ", st.st_dev, st.st_ino, 0)
                    db = tdb.Tdb(str(db_path), 0, tdb.DEFAULT, os.O_RDONLY)
                    try:
                        self.assertIsNone(
                            db.get(key), f"stale byte-range lock for {path}")
                    finally:
                        db.close()

        # Leave the file on failure so a leaked lock's ID cannot be reused.
        path.unlink()
