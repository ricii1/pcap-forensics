import collections
import os
import struct
import tempfile
import unittest

from pcaptools.capture import CUT_OFF, MAX_RECORD, CaptureError, read_packets
from tests import builders as b


class CaptureTest(unittest.TestCase):
    def _read(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sample.cap")
            with open(path, "wb") as handle:
                handle.write(raw)
            stats = collections.Counter()
            packets = list(read_packets(path, stats))
            return packets, stats

    def test_pcap_variants(self):
        frames = [b"alpha", b"beta12"]
        for order in ("<", ">"):
            for magic in (0xA1B2C3D4, 0xA1B23C4D):
                packets, stats = self._read(b.pcap(frames, order=order, magic=magic))
                self.assertEqual([f for _, _, f in packets], frames)
                self.assertEqual([lt for _, lt, _ in packets], [1, 1])
                self.assertEqual(stats[CUT_OFF], 0)

    def test_pcapng_both_byte_orders(self):
        frames = [b"one", b"two-three"]
        for order in ("<", ">"):
            packets, stats = self._read(b.pcapng(frames, order=order))
            self.assertEqual([f for _, _, f in packets], frames)
            self.assertAlmostEqual(packets[0][0], 1000.5, places=3)
            self.assertEqual(stats[CUT_OFF], 0)

    def test_not_a_capture(self):
        with self.assertRaises(CaptureError):
            self._read(b"definitely not a capture")

    def test_cut_off_capture_keeps_earlier_packets(self):
        raw = b.pcap([b"first", b"second"])
        packets, stats = self._read(raw[:-2])
        self.assertEqual([f for _, _, f in packets], [b"first"])
        self.assertEqual(stats[CUT_OFF], 1)

    def test_absurd_record_length_stops(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        bad_record = struct.pack("<IIII", 1000, 0, MAX_RECORD + 1, MAX_RECORD + 1)
        packets, stats = self._read(header + bad_record)
        self.assertEqual(packets, [])
        self.assertEqual(stats[CUT_OFF], 1)


if __name__ == "__main__":
    unittest.main()
