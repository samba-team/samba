# Tests of malformed DNS packets
# Copyright (C) Catalyst.NET ltd
#
# written by Douglas Bagnall <douglas.bagnall@catalyst.net.nz>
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

"""Sanity tests for DNS and NBT server parsing.

We don't use a proper client library so we can make improper packets.
"""

import os
import sys
import struct
import socket
import select
import time
import random
from samba.dcerpc import dns, nbt
from samba.tests import TestCase


def _msg_id():
    while True:
        for i in range(1, 0xffff):
            yield i


SERVER = os.environ['SERVER_IP']
SERVER_NAME = "%s.%s" % (os.environ['SERVER'], os.environ['REALM'])
NBT_NAME = 'EOGFGLGPCACACACACACACACACACACACA'  # "neko"
TIMEOUT = 0.5

VERBOSE = '-v' in sys.argv

# We use OK for rcode assertions when we don't known whether the query
# is DNS or NBT (not exactly coincidentally, OK is 0 in both cases).
OK = dns.DNS_RCODE_OK


def encode_netbios_bytes(chars):
    """RFC 1002 calls this "first-level encoding"."""
    out = []
    chars = (chars + b'                   ')[:16]
    for c in chars:
        out.append((c >> 4) + 65)
        out.append((c & 15) + 65)
    return bytes(out)


class TestDnsPacketBase(TestCase):
    msg_id = _msg_id()

    def tearDown(self):
        # we need to ensure the DNS server is responsive before
        # continuing. This will catch the return of any DoS problems
        # like CVE-2020-10745.
        ok = self._known_good_query()
        if not ok:
            self.fail("the server is STILL unresponsive")

    def decode_reply(self, data):
        header = data[:12]
        id, flags, n_q, n_a, n_rec, n_exta = struct.unpack('!6H',
                                                           header)
        return {
            'rcode': flags & 0xf
        }

    def construct_query(self, names):
        """Create a query packet containing one query record.

        *names* is either a single string name in the usual dotted
        form, or a list of names. In the latter case, each name can
        be a dotted string or a list of byte components, which allows
        dots in components. Where I say list, I mean non-string
        iterable.

        Examples:

        # these 3 are all the same
        "example.com"
        ["example.com"]
        [[b"example", b"com"]]

        # this is three names in the same request
        ["example.com",
         [b"example", b"com", b"..!"],
         (b"first component", b" 2nd component")]
        """
        header = struct.pack('!6H',
                             next(self.msg_id),
                             0x0100,       # query, with recursion
                             len(names),   # number of queries
                             0x0000,       # no answers
                             0x0000,       # no records
                             0x0000,       # no extra records
        )
        tail = struct.pack('!BHH',
                           0x00,         # root node
                           self.qtype,
                           0x0001,       # class IN-ternet
        )
        encoded_bits = []
        for name in names:
            if isinstance(name, str):
                bits = name.encode('utf8').split(b'.')
            else:
                bits = name

            for b in bits:
                encoded_bits.append(b'%c%s' % (len(b), b))
            encoded_bits.append(tail)

        return header + b''.join(encoded_bits)

    def _test_query(self, names=(), expected_rcode=None):
        if isinstance(names, str):
            names = [names]

        packet = self.construct_query(names)
        start = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(packet, self.server)
        r, _, _ = select.select([s], [], [], TIMEOUT)

        # For some queries Windows varies its response. In these
        # cases, we accept any of the known replies, or noreply if it
        # is an option.
        if (isinstance(expected_rcode, set) and
            None in expected_rcode and
            r == []):
            expected_rcode = None

        if expected_rcode is None:
            # we don't think the server should answer (the packet is
            # rubbish), but we also want to be sure that the reason
            # the server is not answering is not that it is stuck
            # doing work on the packet (c.f. CVE-2020-10745). So we
            # wait for a while, then immediately send another, easy
            # packet. If the reply to the easy packet comes back
            # quickly, we say the server is good.

            elapsed = time.time() - start
            if r:
                data, addr = s.recvfrom(16 * 1024)
                s.close()

                rcode = self.decode_reply(data)['rcode']
                self.fail(
                    "an answer was not expected "
                    "(timeout {}, elapsed {:.2f}, rcode {})".format(TIMEOUT,
                                                                    elapsed,
                                                                    rcode))

            s.close()

            self.assertTrue(self._known_good_query(),
                            "The query timed out (good), but the server is "
                            "still unresponsive.")

        else:
            if r != [s]:
                s.close()
                self.fail("an answer was expected within %s seconds)" % TIMEOUT)

            data, addr = s.recvfrom(16 * 1024)
            s.close()
            rcode = self.decode_reply(data)['rcode']

            if isinstance(expected_rcode, set):
                self.assertIn(rcode,
                              expected_rcode,
                              "expected RCODE %s, got %s" % (expected_rcode,
                                                             rcode))
            else:
                self.assertEqual(rcode,
                                 expected_rcode,
                                 "expected RCODE %s, got %s" % (expected_rcode,
                                                                rcode))

            if VERBOSE:
                print(data, len(data))
        if VERBOSE:
            print("succeeded in %f seconds" % (time.time() - start))

    def _known_good_query(self):
        if self.server[1] == 53:
            name = SERVER_NAME
            expected_rcode = dns.DNS_RCODE_OK
        else:
            name = [encode_netbios_bytes(b'nxdomain'), b'nxdomain']
            expected_rcode = nbt.NBT_RCODE_NAM

        packet = self.construct_query([name])
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(packet, self.server)
        r, _, _ = select.select([s], [], [], TIMEOUT)
        if r != [s]:
            s.close()
            return False

        data, addr = s.recvfrom(4096)
        s.close()
        rcode = self.decode_reply(data)['rcode']
        return expected_rcode == rcode

    def _test_empty_packet(self):

        packet = b""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(packet, self.server)
        s.close()

        # It is reasonable not to reply to an empty packet
        # but it is not reasonable to render the server
        # unresponsive.
        ok = self._known_good_query()
        self.assertTrue(ok, "the server is unresponsive")

    def _make_long_name(self, length, first_component=None):
        name = []
        if first_component is not None:
            name.append(first_component)
            length -= len(first_component) + 1
        while length > 33:
            name.append("x" * 30)
            length -= 31
        name.append("x" * length)
        return '.'.join(name)


class TestDnsPackets(TestDnsPacketBase):
    server = (SERVER, 53)
    qtype = 1     # dns type A

    def _test_many_repeated_components(self, label, n, expected_rcode=None):
        name = [label] * n
        self._test_query([name],
                         expected_rcode=expected_rcode)

    def test_127_very_dotty_components(self):
        label = b'.' * 63
        # Windows will refuse to reply, but we also accept format error
        self._test_many_repeated_components(label, 127,
                                            expected_rcode={None,
                                                            nbt.NBT_RCODE_FMT})

    def test_127_half_dotty_components(self):
        label = b'x.' * 31 + b'x'
        # Windows will refuse to reply
        self._test_many_repeated_components(label, 127,
                                            expected_rcode={None,
                                                            nbt.NBT_RCODE_FMT})

    def test_253_bytes(self):
        name = self._make_long_name(253)
        self._test_query(name,
                         expected_rcode=dns.DNS_RCODE_NXDOMAIN)

    def test_254_bytes(self):
        name = self._make_long_name(254)
        self._test_query(name,
                         expected_rcode=dns.DNS_RCODE_FORMERR)

    def test_empty_packet(self):
        self._test_empty_packet()


class TestNbtPackets(TestDnsPacketBase):
    server = (SERVER, 137)
    qtype = 0x20  # NBT_QTYPE_NETBIOS

    def _test_many_repeated_components(self, label, n,
                                       expected_rcode=None):
        name = [label] * n
        name[0] = encode_netbios_bytes(label)
        self._test_query([name],
                         expected_rcode=expected_rcode)

    def _test_nbt_encode_query(self, names, *args, **kwargs):
        if isinstance(names, str):
            names = [names]

        nbt_names = []
        for name in names:
            if isinstance(name, str):
                bits = name.encode('utf8').split(b'.')
            else:
                bits = name

            encoded = [encode_netbios_bytes(bits[0])]
            encoded.extend(bits[1:])
            nbt_names.append(encoded)

        self._test_query(nbt_names, *args, **kwargs)

    def test_127_very_dotty_components(self):
        label = b'.' * 63
        # Windows will refuse to reply
        self._test_many_repeated_components(label, 127,
                                            expected_rcode={None,
                                                            nbt.NBT_RCODE_FMT})

    def test_127_half_dotty_components(self):
        label = b'x.' * 31 + b'x'
        # Windows will refuse to reply
        self._test_many_repeated_components(label, 127,
                                            expected_rcode={None,
                                                            nbt.NBT_RCODE_FMT})

    def test_empty_packet(self):
        self._test_empty_packet()

    def test_253_bytes(self):
        name = self._make_long_name(253, NBT_NAME)
        self._test_query(name,
                         expected_rcode=nbt.NBT_RCODE_NAM)

    def test_254_bytes(self):
        # This works because we follow Windows, not RFC 1001/1002.
        # (see next test for a longer explanation).
        name = self._make_long_name(254, NBT_NAME)
        self._test_query(name,
                         expected_rcode=nbt.NBT_RCODE_NAM)

    def test_272_bytes(self):
        # This works because we (contra RFC, following Windows) treat
        # the 32 byte encoded Netbios name as if it were the 16 byte
        # un-encoded form (used in MS-WINSRA), AND add three bytes
        # because what kind of limit is 253 anyway? (matches 2012r2)
        name = self._make_long_name(272, NBT_NAME)
        self._test_query(name,
                         expected_rcode=nbt.NBT_RCODE_NAM)

    def test_273_bytes(self):
        # Finally we exhaust Windows' generosity toward long names.
        name = self._make_long_name(273, NBT_NAME)
        self._test_query(name,
                         expected_rcode={None, nbt.NBT_RCODE_FMT})


class TestWinsPackets(TestDnsPacketBase):
    """Requests that nbtd hands straight to the WINS server.

    Name release and multi-homed registration requests do not pass
    through nbtd_request_defense(), so the WINS server has to check the
    additional record itself before it uses it as a NetBIOS resource
    record.
    """
    server = (SERVER, 137)
    qtype = 0x20  # NBT_QTYPE_NETBIOS

    OPCODE_QUERY = 0x0
    OPCODE_REGISTER = 0x5
    OPCODE_RELEASE = 0x6
    OPCODE_WACK = 0x7
    OPCODE_MULTI_HOME_REG = 0xf
    QTYPE_NULL = 0x000a

    # Decoded as opaque data unless the record type is NBT_QTYPE_NETBIOS.
    OPAQUE_RDATA = b'\x00' * 8 + b'\x41' * 8

    def _wins_packet(self, opcode, rr_type=None, rdata=b'',
                     name=b'winspacket', scope=b''):
        name = b'\x20' + encode_netbios_bytes(name) + scope + b'\x00'
        arcount = 0 if rr_type is None else 1
        packet = struct.pack('!6H',
                             next(self.msg_id),
                             (opcode << 11) | 0x0100,
                             1,            # one question
                             0x0000,       # no answers
                             0x0000,       # no records
                             arcount)
        packet += name + struct.pack('!HH', self.qtype, 0x0001)
        if rr_type is not None:
            packet += name + struct.pack('!HHIH',
                                         rr_type,
                                         0x0001,       # class IN-ternet
                                         300,          # ttl
                                         len(rdata))
            packet += rdata
        return packet

    def _collect_replies(self, s, seconds, stop_at=None):
        """The (opcode, rcode), by transaction id, of the last reply
        from the server for each id that arrives on *s* within
        *seconds*. Stops early once a reply with the id *stop_at* has
        arrived that is not a WACK."""
        replies = {}
        wack = (self.OPCODE_WACK, nbt.NBT_RCODE_OK)
        end = time.time() + seconds
        while replies.get(stop_at, wack)[0] == self.OPCODE_WACK:
            remaining = end - time.time()
            if remaining <= 0:
                break
            r, _, _ = select.select([s], [], [], remaining)
            if r != [s]:
                break
            data, addr = s.recvfrom(4096)
            if addr != self.server or len(data) < 12:
                continue
            reply_id, flags = struct.unpack('!HH', data[:4])
            if not flags & 0x8000:
                continue
            replies[reply_id] = ((flags >> 11) & 0xf, flags & 0xf)
        return replies

    def _wins_exchange(self, packet):
        (packet_id,) = struct.unpack('!H', packet[:2])
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(packet, self.server)
        replies = self._collect_replies(s, TIMEOUT, stop_at=packet_id)
        s.close()
        return replies.get(packet_id)

    def _test_ignored(self, packet):
        # Send the packet and, directly behind it from the same socket,
        # an ordinary query. The packet must not be answered and the
        # query must be. In the runs this was written against, a query
        # queued behind a packet that crashed the nbt task was never
        # answered, even when the task was restarted at once. The test
        # relies on that; it cannot prove the order of processing.
        query = self.construct_query(
            [[encode_netbios_bytes(b'nxdomain'), b'nxdomain']])
        (packet_id,) = struct.unpack('!H', packet[:2])
        (query_id,) = struct.unpack('!H', query[:2])

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.sendto(packet, self.server)
        s.sendto(query, self.server)
        replies = self._collect_replies(s, 2 * TIMEOUT)

        self.assertNotIn(packet_id, replies,
                         "an answer was not expected "
                         "(opcode, rcode: %s)" % (replies.get(packet_id),))
        self.assertEqual(replies.get(query_id),
                         (self.OPCODE_QUERY, nbt.NBT_RCODE_NAM),
                         "the query sent behind the packet was not "
                         "answered")

    def _own_netbios_rdata(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(self.server)
        address = s.getsockname()[0]
        s.close()
        return struct.pack('!H', 0x0000) + socket.inet_aton(address)

    def test_release_without_additional_record(self):
        self._test_ignored(self._wins_packet(self.OPCODE_RELEASE))

    def test_release_with_non_netbios_record(self):
        self._test_ignored(self._wins_packet(self.OPCODE_RELEASE,
                                             self.QTYPE_NULL,
                                             self.OPAQUE_RDATA))

    def test_multi_homed_registration_with_non_netbios_record(self):
        self._test_ignored(self._wins_packet(self.OPCODE_MULTI_HOME_REG,
                                             self.QTYPE_NULL,
                                             self.OPAQUE_RDATA))

    def test_multi_homed_registration_with_short_netbios_record(self):
        # shorter than one 6 byte address entry
        self._test_ignored(self._wins_packet(self.OPCODE_MULTI_HOME_REG,
                                             self.qtype,
                                             b'\x00' * 3))

    def test_valid_multi_homed_registration_and_release(self):
        name = b'winspkt%07d' % random.randint(0, 9999999)
        rdata = self._own_netbios_rdata()
        registered = self._wins_exchange(
            self._wins_packet(self.OPCODE_MULTI_HOME_REG, self.qtype,
                              rdata, name))
        # release in any case, so that a failure leaves no name behind
        released = self._wins_exchange(
            self._wins_packet(self.OPCODE_RELEASE, self.qtype,
                              rdata, name))
        # both kinds of registration are answered with a registration
        # response; a WACK alone would not be an answer
        self.assertEqual(registered,
                         (self.OPCODE_REGISTER, nbt.NBT_RCODE_OK))
        self.assertEqual(released,
                         (self.OPCODE_RELEASE, nbt.NBT_RCODE_OK))

    def test_registration_when_challenge_cannot_be_sent(self):
        # A scope label that is a single dot is accepted when a name
        # is pulled from a packet but refused when it is pushed.
        # Registering such a name a second time with another address
        # makes the WINS server set up a challenge to the first
        # address, and setting it up fails. Neither request can be
        # answered, and the server has to carry on.
        #
        # The first registration uses our own address, because the
        # server only accepts a release from an address the record
        # holds.
        name = b'winsdot%07d' % random.randint(0, 9999999)
        scope = b'\x01.'
        first = self._own_netbios_rdata()
        second = struct.pack('!H', 0x0000) + socket.inet_aton('192.0.2.2')

        def release():
            # best effort; no reply can be sent for this name
            self._wins_exchange(
                self._wins_packet(self.OPCODE_RELEASE, self.qtype,
                                  first, name, scope))
        self.addCleanup(release)

        registered = self._wins_exchange(
            self._wins_packet(self.OPCODE_REGISTER, self.qtype,
                              first, name, scope))
        self.assertIsNone(registered)
        self._test_ignored(
            self._wins_packet(self.OPCODE_REGISTER, self.qtype,
                              second, name, scope))
