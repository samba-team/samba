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

"""Tests for nmbd's \\MAILSLOT\\BROWSE parsing.

nmbd writes the browse list it learns from announcements into
browse.dat in its cache directory, the tests look for their entries
there.

The NDR structures don't check the SMB data count against the data,
which lets us declare a payload shorter than what we send. nmbd must
not read beyond the declared payload.
"""

import shlex
import socket
import time

import samba.tests
from samba import param
from samba.dcerpc import nbt
from samba.ndr import ndr_pack

BROWSE_MAILSLOT = "\\MAILSLOT\\BROWSE"
MSBROWSE = "\x01\x02__MSBROWSE__\x02"

# nmbd writes browse.dat at most every 5 seconds. It only takes
# domain announcements once it is the local master browser, which
# takes about half a minute after startup.
TIMEOUT = 120


class NmbdBrowseTests(samba.tests.TestCase):

    def setUp(self):
        super().setUp()
        self.server = samba.tests.env_get_var_value("SERVER")
        self.server_ip = samba.tests.env_get_var_value("SERVER_IP")
        lp = param.LoadParm()
        lp.load(samba.tests.env_get_var_value("SERVERCONFFILE"))
        self.browse_dat = lp.cache_path("browse.dat")

    def send_browse(self, dest_name, dest_type, data, data_count=None):
        """Send data to \\MAILSLOT\\BROWSE on the server. data_count
        is the payload length to declare, by default len(data).
        """
        if data_count is None:
            data_count = len(data)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((self.server_ip, nbt.NBT_DGRAM_SERVICE_PORT))
            (src_addr, src_port) = sock.getsockname()

            src = nbt.name()
            src.name = "NMBDTEST"
            src.type = 0x00

            dst = nbt.name()
            dst.name = dest_name
            dst.type = dest_type

            trans = nbt.smb_trans_body()
            trans.total_data_count = data_count
            trans.timeout = 1000
            trans.data_count = data_count
            trans.data_offset = 70 + len(BROWSE_MAILSLOT)
            trans.opcode = 1  # write mailslot
            trans.priority = 1
            trans._class = 2
            trans.mailslot_name = BROWSE_MAILSLOT
            trans.data = data

            smb = nbt.dgram_smb_packet()
            smb.smb_command = nbt.SMB_TRANSACTION
            smb.body = trans

            msg = nbt.dgram_message()
            msg.length = 138 + len(BROWSE_MAILSLOT) + len(data)
            msg.offset = 0
            msg.source_name = src
            msg.dest_name = dst
            msg.dgram_body_type = nbt.DGRAM_SMB
            msg.body = smb

            pkt = nbt.dgram_packet()
            pkt.msg_type = nbt.DGRAM_DIRECT_UNIQUE
            pkt.flags = nbt.DGRAM_FLAG_FIRST | nbt.DGRAM_NODE_NBDD
            pkt.dgram_id = 1
            pkt.src_addr = src_addr
            pkt.src_port = src_port
            pkt.data = msg

            sock.send(ndr_pack(pkt))

    def browse_packet(self, opcode, payload):
        pkt = nbt.browse_packet()
        pkt.opcode = opcode
        pkt.payload = payload
        return ndr_pack(pkt)

    def host_announcement(self, name, server_type, comment):
        ann = nbt.browse_host_announcement()
        ann.UpdateCount = 0
        ann.Periodicity = 60000
        ann.ServerName = name
        ann.OSMajor = 4
        ann.OSMinor = 9
        ann.ServerType = server_type
        ann.BroMajorVer = 15
        ann.BroMinorVer = 1
        ann.Signature = 0xaa55
        ann.Comment = comment
        return self.browse_packet(nbt.HostAnnouncement, ann)

    def announce_host(self, name, comment, data_count=None):
        """Announce a server via our unicast name, see
        process_host_announce() for why that works.
        """
        data = self.host_announcement(name, 0x3, comment)

        def remove():
            data = self.host_announcement(name, 0, "")
            self.send_browse(self.server, 0x00, data)

        self.addCleanup(remove)
        self.send_browse(self.server, 0x00, data, data_count)

    def browse_list(self):
        """Return browse.dat as a dict of name -> [type, comment, workgroup]"""
        try:
            with open(self.browse_dat) as f:
                lines = f.readlines()
        except FileNotFoundError:
            return {}
        entries = {}
        for line in lines:
            fields = shlex.split(line)
            entries[fields[0]] = fields[1:]
        return entries

    def wait_for_entry(self, name, resend=None):
        """Wait for name to show up in browse.dat, calling resend every
        few seconds until it does.
        """
        deadline = time.monotonic() + TIMEOUT
        next_send = 0
        while time.monotonic() < deadline:
            entry = self.browse_list().get(name)
            if entry is not None:
                return entry
            if (resend is not None) and (time.monotonic() > next_send):
                resend()
                next_send = time.monotonic() + 5
            time.sleep(0.5)
        self.fail(f"{name} did not show up in {self.browse_dat}")

    def test_host_announcement(self):
        self.announce_host("NMBDHOST1", "a comment")
        self.announce_host("NMBDHOST2", "")
        # Declare 1 byte opcode and 27 bytes up to the server type:
        # The comment is sent, but not part of the payload.
        self.announce_host("NMBDHOST3", "LEAKED", data_count=28)

        entry = self.wait_for_entry("NMBDHOST1")
        self.assertEqual(entry[1], "a comment")
        entry = self.wait_for_entry("NMBDHOST2")
        self.assertEqual(entry[1], "")
        entry = self.wait_for_entry("NMBDHOST3")
        self.assertEqual(entry[1], "")

    def announce_domain(self, name, master_browser, data_count=None):
        """Announce a workgroup to __MSBROWSE__, wait for it to show
        up in browse.dat and return its entry.
        """
        ann = nbt.browse_domain_announcement()
        ann.UpdateCount = 0
        ann.Periodicity = 60000
        ann.ServerName = name
        ann.OSMajor = 4
        ann.OSMinor = 9
        ann.ServerType = 0x80001000
        ann.MysteriousField = 0xaa55010f
        ann.Comment = master_browser
        data = self.browse_packet(nbt.DomainAnnouncement, ann)

        return self.wait_for_entry(
            name,
            resend=lambda: self.send_browse(
                MSBROWSE, 0x01, data, data_count))

    def test_domain_announcement(self):
        """A short master browser name must be accepted, it is a
        NUL-terminated string and not a fixed 16-byte field.
        """
        entry = self.announce_domain("NMBDWG", "NMBDLMB")
        self.assertEqual(entry[1], "NMBDLMB")

    def test_domain_announcement_short(self):
        """Declare 1 byte opcode and 27 bytes up to the server type:
        The master browser name is sent, but not part of the payload.
        """
        entry = self.announce_domain("NMBDWG2", "LEAKED", data_count=28)
        self.assertEqual(entry[1], "")

    def test_truncated(self):
        """Packets too short for their fixed fields must not crash
        nmbd. We only send packets nmbd drops: complete ones would
        start elections or browser resets.
        """
        host = nbt.browse_host_announcement()
        host.UpdateCount = 0
        host.Periodicity = 60000
        host.ServerName = "NMBDTRUNC"
        host.OSMajor = 4
        host.OSMinor = 9
        host.ServerType = 0x3
        host.BroMajorVer = 15
        host.BroMinorVer = 1
        host.Signature = 0xaa55
        host.Comment = ""

        domain = nbt.browse_domain_announcement()
        domain.UpdateCount = 0
        domain.Periodicity = 60000
        domain.ServerName = "NMBDTRUNC"
        domain.OSMajor = 4
        domain.OSMinor = 9
        domain.ServerType = 0x80001000
        domain.MysteriousField = 0xaa55010f
        domain.Comment = "NMBDTRUNC"

        lmb = nbt.browse_local_master_announcement()
        lmb.UpdateCount = 0
        lmb.Periodicity = 60000
        lmb.ServerName = "NMBDTRUNC"
        lmb.OSMajor = 4
        lmb.OSMinor = 9
        lmb.ServerType = 0x3
        lmb.BroMajorVer = 15
        lmb.BroMinorVer = 1
        lmb.Signature = 0xaa55
        lmb.Comment = ""

        election = nbt.browse_election_request()
        election.Version = 1
        election.Criteria = 0
        election.UpTime = 0
        election.Reserved = 0
        election.ServerName = "NMBDTRUNC"

        backup = nbt.browse_backup_list_request()
        backup.ReqCount = 1
        backup.Token = 1

        reset = nbt.browse_reset_state()
        reset.Command = 0

        master = nbt.browse_master_announcement()
        master.ServerName = "NMBDTRUNC"

        # opcode, payload and the minimum payload length nmbd accepts
        packets = [
            (nbt.HostAnnouncement, host, 27),
            (nbt.DomainAnnouncement, domain, 27),
            (nbt.LocalMasterAnnouncement, lmb, 27),
            (nbt.Election, election, 13),
            (nbt.GetBackupListReq, backup, 5),
            (nbt.ResetBrowserState, reset, 1),
            (nbt.MasterAnnouncement, master, 1),
        ]

        for (opcode, payload, minimum) in packets:
            data = self.browse_packet(opcode, payload)
            # 1 byte opcode
            for length in range(1, 1 + minimum):
                self.send_browse(self.server, 0x00, data[:length])

        # Is nmbd still alive?
        self.announce_host("NMBDALIVE", "")
        self.wait_for_entry("NMBDALIVE")
