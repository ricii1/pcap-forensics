"""Group TCP segments into connections and rebuild each direction's byte stream."""
import bisect
import collections
import logging

logger = logging.getLogger(__name__)

SYN, ACK = 0x02, 0x10
DEFAULT_MAX_GAP = 64 * 1024 * 1024

# data: rebuilt bytes; gaps: [(offset, length)] zero-filled; skipped: bytes left out;
# spans: ((start, end, arrival_order), ...) mapping byte ranges to first-arrival packet order
Stream = collections.namedtuple("Stream", "data gaps skipped spans", defaults=((),))


def _signed32(value):
    return ((value + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def arrival_order(stream, offset):
    """Return the first-arrival packet index covering ``offset`` in ``stream``."""
    spans = stream.spans
    if not spans:
        return 0
    try:
        index = bisect.bisect_right(spans, (offset, float("inf"), float("inf"))) - 1
        if index >= 0:
            start, end, order = spans[index]
            if start <= offset < end:
                return order
        next_index = index + 1
        if 0 <= next_index < len(spans):
            return spans[next_index][2]
        return spans[-1][2]
    except (TypeError, ValueError) as error:
        logger.debug("Could not resolve arrival order at offset %r: %s", offset, error)
        return 0


class Direction:
    """The bytes sent by one side of a connection."""

    def __init__(self):
        self.isn = None            # sequence number of the SYN, if captured
        self._first_seq = None     # sequence number of the first data captured
        self._seen_data = False    # True once any payload was observed (even if skipped)
        self._chunks = []          # (position, payload, order) in arrival order
        self._last = None          # (sequence, position) used to unwrap the next one

    @property
    def has_data(self):
        return self._seen_data or bool(self._chunks)

    def starts_at(self, sequence):
        return self._first_seq == sequence

    def note_data(self, sequence):
        """Record data presence/start sequence without retaining payload bytes."""
        if self._first_seq is None:
            self._first_seq = sequence
        self._seen_data = True

    def add(self, sequence, payload, order=None):
        if self._last is None:
            self._first_seq = sequence
            position = 0
        else:
            position = self._last[1] + _signed32(sequence - self._last[0])
        self._last = (sequence, position)
        self._seen_data = True
        chunk_order = len(self._chunks) if order is None else order
        self._chunks.append((position, payload, chunk_order))

    def assemble(self, max_gap=DEFAULT_MAX_GAP):
        """Rebuild the stream, zero-filling at most ``max_gap`` bytes in total."""
        if not self._chunks:
            return Stream(b"", [], 0, ())
        if self.isn is None:
            origin = min(position for position, _, _ in self._chunks)
        else:
            origin = _signed32((self.isn + 1) - self._first_seq)

        starts, pieces, orders = [], [], []            # non-overlapping, sorted by start
        for position, payload, order in self._chunks:  # arrival order: first copy wins
            _insert(starts, pieces, orders, position - origin, payload, order)

        data, gaps, spans, filled, skipped = bytearray(), [], [], 0, 0
        for start, piece, order in zip(starts, pieces, orders):
            gap = start - len(data)
            if gap > 0:
                if filled + gap > max_gap:
                    skipped += len(piece)
                    continue
                gaps.append((len(data), gap))
                data += bytes(gap)
                filled += gap
            trimmed = piece[max(0, -gap):]
            if trimmed:
                begin = len(data)
                data += trimmed
                spans.append((begin, len(data), order))
        return Stream(bytes(data), gaps, skipped, tuple(spans))


def _insert(starts, pieces, orders, start, payload, order):
    """Add the parts of ``payload`` that no earlier piece covers."""
    if start < 0:                                # before the start of the stream
        payload, start = payload[-start:], 0
    end = start + len(payload)
    index = bisect.bisect_right(starts, start)
    cursor = start
    if index:
        cursor = max(cursor, starts[index - 1] + len(pieces[index - 1]))
    while cursor < end:
        next_start = starts[index] if index < len(starts) else end
        stop = min(end, next_start)
        if stop > cursor:
            starts.insert(index, cursor)
            pieces.insert(index, payload[cursor - start:stop - start])
            orders.insert(index, order)
            index += 1
        if index >= len(starts) or starts[index] >= end:
            break
        cursor = max(cursor, starts[index] + len(pieces[index]))
        index += 1


class Flow:
    """One TCP connection. ``client`` and ``server`` are (address, port)."""

    def __init__(self, client, server, guessed, timestamp, number=None):
        self.client, self.server, self.guessed = client, server, guessed
        self.first = self.last = timestamp
        self.number = number
        self.directions = {"c2s": Direction(), "s2c": Direction()}

    def direction_of(self, endpoint):
        return self.directions["c2s" if endpoint == self.client else "s2c"]

    def set_client(self, client):
        if client != self.client:
            self.client, self.server = client, self.client
            self.directions["c2s"], self.directions["s2c"] = (
                self.directions["s2c"], self.directions["c2s"])
        self.guessed = False


def build_flows(timed_segments, keep=None):
    """Turn ``(timestamp, Segment)`` pairs into Flows, in order of first appearance.

    Every Flow receives its 1-based global ``number`` across the entire capture.
    When ``keep`` is given (``keep(segment) -> bool``), non-matching flows are
    still counted for stable global numbering without buffering their payloads.
    """
    flows, current = [], {}
    next_number = 0
    for order, (timestamp, segment) in enumerate(timed_segments):
        source = (segment.src, segment.sport)
        target = (segment.dst, segment.dport)
        key = (source, target) if source <= target else (target, source)
        is_syn = bool(segment.flags & SYN)
        first_syn = is_syn and not segment.flags & ACK
        matched = True if keep is None else bool(keep(segment))

        flow = current.get(key)
        if flow is not None and first_syn and _is_new_connection(flow, source, segment.seq):
            flow = None
        if flow is None:
            next_number += 1
            flow = _new_flow(source, target, segment, timestamp, number=next_number)
            if matched:
                flows.append(flow)
            current[key] = flow

        if timestamp is not None:
            flow.first = timestamp if flow.first is None else flow.first
            flow.last = timestamp
        if is_syn:
            flow.set_client(source if first_syn else target)
            flow.direction_of(source).isn = segment.seq
        if segment.payload:
            # a SYN uses one sequence number before any data it carries
            sequence = (segment.seq + 1) & 0xFFFFFFFF if is_syn else segment.seq
            if matched:
                flow.direction_of(source).add(sequence, segment.payload, order)
            else:
                flow.direction_of(source).note_data(sequence)
    return flows


def _new_flow(source, target, segment, timestamp, number=None):
    if segment.flags & SYN:
        client = source if not segment.flags & ACK else target
        guessed = False
    else:                     # no handshake: assume the higher port is the client
        client = source if segment.sport >= segment.dport else target
        guessed = True
    server = target if client == source else source
    return Flow(client, server, guessed, timestamp, number=number)


def _is_new_connection(flow, source, sequence):
    direction = flow.direction_of(source)
    if direction.isn is not None:
        return direction.isn != sequence
    if not any(d.has_data for d in flow.directions.values()):
        return False
    # the SYN may simply have been captured after its first data
    return not direction.starts_at((sequence + 1) & 0xFFFFFFFF)
