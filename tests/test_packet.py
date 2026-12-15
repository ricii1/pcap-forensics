import collections
import struct
import unittest

from pcaptools.packet import ETHERNET, LINUX_SLL, LINUX_SLL2, RAW, decode
from tests import builders as b


class PacketTest(unittest.TestCase):
    def test_link_types(self):
        ip = b.ipv4("10.0.0.1", "10.0.0.2", b.tcp(50000, 80, 1, b.ACK, b"hi"))
        cases = [
            (ETHERNET, b.ethernet(ip)),
            (ETHERNET, b.ethernet(ip, vlan=True)),
            (RAW, ip),
            (LINUX_SLL, bytes(14) + struct.pack("!H", 0x0800) + ip),
            (LINUX_SLL2, struct.pack("!H", 0x0800) + bytes(18) + ip),
        ]
        for linktype, frame in cases:
            stats = collections.Counter()
            seg = decode(linktype, frame, stats)
            self.assertIsNotNone(seg, linktype)
            self.assertEqual((seg.src, seg.sport, seg.dst, seg.dport, seg.payload),
                             ("10.0.0.1", 50000, "10.0.0.2", 80, b"hi"))
            self.assertEqual(len(stats), 0)

    def test_ipv6_with_and_without_extension_header(self):
        for ext in (False, True):
            stats = collections.Counter()
            pkt = b.ipv6("2001:db8::1", "2001:db8::2", b.tcp(1234, 443, 9, b.ACK, b"v6"), ext=ext)
            seg = decode(ETHERNET, b.ethernet(pkt, ethertype=0x86DD), stats)
            self.assertIsNotNone(seg)
            self.assertEqual((seg.src, seg.dst, seg.payload), ("2001:db8::1", "2001:db8::2", b"v6"))

    def test_fragment_is_counted(self):
        stats = collections.Counter()
        pkt = b.ipv4("10.0.0.1", "10.0.0.2", b.tcp(1, 2, 0, b.ACK, b"x"), frag=0x2000)
        self.assertIsNone(decode(RAW, pkt, stats))
        self.assertEqual(stats["IP fragment"], 1)

    def test_truncated_payload_is_counted(self):
        stats = collections.Counter()
        pkt = b.ipv4("10.0.0.1", "10.0.0.2", b.tcp(1, 2, 0, b.ACK, b"hello"), total=100)
        seg = decode(RAW, pkt, stats)
        self.assertEqual(seg.payload, b"hello")
        self.assertEqual(stats["truncated packet"], 1)

    def test_offload_total_length_zero_keeps_payload(self):
        stats = collections.Counter()
        pkt = b.ipv4("10.0.0.1", "10.0.0.2", b.tcp(1, 2, 0, b.ACK, b"tso"), total=0)
        seg = decode(RAW, pkt, stats)
        self.assertEqual(seg.payload, b"tso")
        self.assertEqual(stats["truncated packet"], 0)

    def test_unsupported_link_type_is_counted(self):
        stats = collections.Counter()
        self.assertIsNone(decode(999, b"0123456789", stats))
        self.assertEqual(stats["unsupported link type 999"], 1)

    def test_garbage_never_raises(self):
        stats = collections.Counter()
        for garbage in (b"", b"\x45", b"\x60\x00", b"\xff" * 64):
            self.assertIsNone(decode(ETHERNET, garbage, stats))
            self.assertIsNone(decode(RAW, garbage, stats))


if __name__ == "__main__":
    unittest.main()
