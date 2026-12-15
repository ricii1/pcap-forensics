import unittest

from pcaptools.packet import Segment
from pcaptools.reassembly import arrival_order, build_flows

C, S = ("10.0.0.1", 50000), ("10.0.0.2", 80)
SYN, ACK = 0x02, 0x10


def seg(seq, payload=b"", flags=ACK, src=C, dst=S):
    return Segment(src[0], src[1], dst[0], dst[1], seq & 0xFFFFFFFF, flags, payload)


def flows(*segments):
    return build_flows((float(i), s) for i, s in enumerate(segments))


def c2s(flow, max_gap=1 << 20):
    return flow.directions["c2s"].assemble(max_gap)


class ReassemblyTest(unittest.TestCase):
    def test_out_of_order_and_retransmission(self):
        flow, = flows(seg(100, flags=SYN), seg(104, b"def"), seg(101, b"abc"), seg(101, b"abc"))
        self.assertEqual(c2s(flow).data, b"abcdef")
        self.assertEqual((flow.client, flow.server, flow.guessed), (C, S, False))

    def test_overlap_first_arrival_wins(self):
        flow, = flows(seg(100, flags=SYN), seg(103, b"CD"), seg(101, b"abxxef"))
        self.assertEqual(c2s(flow).data, b"abCDef")

    def test_lost_segment_is_zero_filled_and_reported(self):
        flow, = flows(seg(100, flags=SYN), seg(101, b"ab"), seg(106, b"fg"))
        stream = c2s(flow)
        self.assertEqual(stream.data, b"ab\0\0\0fg")
        self.assertEqual(stream.gaps, [(2, 3)])
        self.assertEqual(stream.skipped, 0)

    def test_bogus_far_sequence_is_skipped(self):
        flow, = flows(seg(100, flags=SYN), seg(101, b"ab"), seg(2000000000, b"zz"), seg(103, b"cd"))
        stream = c2s(flow)
        self.assertEqual((stream.data, stream.skipped), (b"abcd", 2))

    def test_gap_budget_is_total_not_per_gap(self):
        flow, = flows(seg(100, flags=SYN), seg(101, b"a"), seg(108, b"b"), seg(115, b"c"))
        stream = c2s(flow, max_gap=8)
        self.assertEqual((stream.data, stream.skipped), (b"a" + bytes(6) + b"b", 1))

    def test_wraparound_with_and_without_syn(self):
        start = 0xFFFFFFFE
        data = [seg(start + 1, b"abc"), seg(start + 4, b"def")]
        for segments in ([seg(start, flags=SYN)] + data, data, data[::-1]):
            flow, = flows(*segments)
            self.assertEqual(c2s(flow).data, b"abcdef")

    def test_port_reuse_starts_new_flow(self):
        first, second = flows(seg(100, flags=SYN), seg(101, b"one"),
                              seg(9000, flags=SYN), seg(9001, b"two"))
        self.assertEqual((c2s(first).data, c2s(second).data), (b"one", b"two"))

    def test_repeated_syn_is_not_a_new_flow(self):
        self.assertEqual(len(flows(seg(100, flags=SYN), seg(100, flags=SYN), seg(101, b"a"))), 1)

    def test_direction_from_syn_ack_only(self):
        flow, = flows(seg(500, flags=SYN | ACK, src=S, dst=C), seg(101, b"hi"))
        self.assertEqual((flow.client, flow.guessed), (C, False))
        self.assertEqual(c2s(flow).data, b"hi")

    def test_no_handshake_is_marked_guessed(self):
        flow, = flows(seg(1, b"resp", src=S, dst=C), seg(1, b"req"))
        self.assertTrue(flow.guessed)
        self.assertEqual(flow.client, C)   # higher port is taken as client
        self.assertEqual(c2s(flow).data, b"req")

    def test_syn_payload(self):
        flow, = flows(seg(100, b"ab", flags=SYN), seg(103, b"cd"))
        self.assertEqual(c2s(flow).data, b"abcd")

    def test_arrival_order_tracks_first_seen_segment(self):
        # Packet 0: SYN, 1: c2s "hello", 2: s2c "world", 3: c2s retransmit "hello", 4: c2s "!"
        flow, = flows(
            seg(100, flags=SYN),
            seg(101, b"hello"),
            seg(501, b"world", src=S, dst=C),
            seg(101, b"hello"),
            seg(106, b"!"),
        )
        c2s_stream = c2s(flow)
        s2c_stream = flow.directions["s2c"].assemble()
        self.assertEqual(c2s_stream.data, b"hello!")
        self.assertEqual(arrival_order(c2s_stream, 0), 1)
        self.assertEqual(arrival_order(s2c_stream, 0), 2)
        self.assertEqual(arrival_order(c2s_stream, 5), 4)


if __name__ == "__main__":
    unittest.main()
