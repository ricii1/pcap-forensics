"""Read packets from classic pcap and pcapng files, one record at a time.

``read_packets`` yields ``(timestamp, linktype, frame)``. The timestamp is None
when the format stores none. A damaged file ends the iteration and is counted in
``stats`` so earlier packets stay usable.
"""
import struct

MAX_RECORD = 64 * 1024 * 1024
CUT_OFF = "cut off record"

# magic bytes -> (byte order, timestamp units per second)
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class CaptureError(Exception):
    """The file is not a capture this tool can read."""


def read_packets(path, stats):
    with open(path, "rb") as handle:
        magic = handle.read(4)
        if magic in PCAP_MAGIC:
            yield from _read_pcap(handle, stats, *PCAP_MAGIC[magic])
        elif magic == PCAPNG_MAGIC:
            yield from _read_pcapng(handle, stats)
        else:
            raise CaptureError("%s is not a pcap or pcapng file" % path)


def _read_pcap(handle, stats, order, units):
    header = handle.read(20)
    if len(header) < 20:
        raise CaptureError("pcap file header is incomplete")
    linktype = struct.unpack(order + "I", header[16:])[0] & 0xFFFF
    while True:
        record = handle.read(16)
        if not record:
            return
        if len(record) == 16:
            seconds, fraction, length, _ = struct.unpack(order + "IIII", record)
            if length <= MAX_RECORD:
                data = handle.read(length)
                if len(data) == length:
                    yield seconds + fraction / units, linktype, data
                    continue
        stats[CUT_OFF] += 1
        return


def _read_pcapng(handle, stats):
    order = "<"
    interfaces = []                       # (linktype, timestamp units per second)
    kind_bytes = PCAPNG_MAGIC             # already consumed by read_packets
    while kind_bytes:
        size_bytes = handle.read(4)
        body = b""
        if kind_bytes == PCAPNG_MAGIC:    # section header: may change byte order
            body = handle.read(4)
            order = "<" if body == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        if len(kind_bytes) < 4 or len(size_bytes) < 4:
            stats[CUT_OFF] += 1
            return
        kind = struct.unpack(order + "I", kind_bytes)[0]
        size = struct.unpack(order + "I", size_bytes)[0]
        if size < 12 + len(body) or size % 4 or size > MAX_RECORD:
            stats[CUT_OFF] += 1
            return
        rest = handle.read(size - 8 - len(body))
        if len(rest) < size - 8 - len(body):
            stats[CUT_OFF] += 1
            return
        body = (body + rest)[:-4]         # drop the trailing length field

        if kind == 1 and len(body) >= 8:
            linktype = struct.unpack(order + "H", body[:2])[0]
            interfaces.append((linktype, _timestamp_units(body[8:], order)))
        elif kind in (2, 6) and len(body) >= 20:     # (obsolete) packet block
            if kind == 6:
                index = struct.unpack(order + "I", body[:4])[0]
            else:
                index = struct.unpack(order + "H", body[:2])[0]
            high, low, length = struct.unpack(order + "III", body[4:16])
            if index < len(interfaces):
                linktype, units = interfaces[index]
                yield ((high << 32) | low) / units, linktype, body[20:20 + length]
        elif kind == 3 and len(body) >= 4 and interfaces:   # simple packet block
            length = struct.unpack(order + "I", body[:4])[0]
            yield None, interfaces[0][0], body[4:4 + length]
        kind_bytes = handle.read(4)


def _timestamp_units(options, order):
    position = 0
    while position + 4 <= len(options):
        code, length = struct.unpack(order + "HH", options[position:position + 4])
        if code == 0:
            break
        if code == 9 and length >= 1 and position + 4 < len(options):   # if_tsresol
            value = options[position + 4]
            return float(2 ** (value & 0x7F) if value & 0x80 else 10 ** value)
        position += 4 + length + (-length % 4)
    return 1e6
