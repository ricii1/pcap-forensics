"""Build synthetic captures in memory, so the repo needs no capture files."""
import ipaddress
import struct

SYN, ACK, PSH = 0x02, 0x10, 0x08
CLIENT, SERVER = ("10.0.0.1", 50000), ("10.0.0.2", 80)


def tcp(sport, dport, seq, flags, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 8192, 0, 0) + payload


def ipv4(src, dst, segment, total=None, frag=0):
    total = 20 + len(segment) if total is None else total
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, frag, 64, 6, 0,
                       ipaddress.ip_address(src).packed,
                       ipaddress.ip_address(dst).packed) + segment


def ipv6(src, dst, segment, ext=False):
    body, nxt = segment, 6
    if ext:  # one 8-byte hop-by-hop header
        body, nxt = bytes([6, 0, 1, 4, 0, 0, 0, 0]) + segment, 0
    return (struct.pack("!IHBB", 6 << 28, len(body), nxt, 64)
            + ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + body)


def ethernet(packet, ethertype=0x0800, vlan=False):
    tag = struct.pack("!HH", 0x8100, 5) if vlan else b""
    return bytes(12) + tag + struct.pack("!H", ethertype) + packet


def frame(src, dst, seq, flags, payload=b""):
    return ethernet(ipv4(src[0], dst[0], tcp(src[1], dst[1], seq, flags, payload)))


def pcap(frames, order="<", magic=0xA1B2C3D4, linktype=1):
    out = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for i, data in enumerate(frames):
        out += struct.pack(order + "IIII", 1000 + i, 500000, len(data), len(data)) + data
    return out


def _block(order, kind, body):
    body += bytes(-len(body) % 4)
    size = struct.pack(order + "I", len(body) + 12)
    return struct.pack(order + "I", kind) + size + body + size


def pcapng(frames, order="<", linktype=1):
    out = _block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += _block(order, 1, struct.pack(order + "HHI", linktype, 0, 65535))
    for i, data in enumerate(frames):
        ticks = (1000 + i) * 1000000 + 500000
        head = struct.pack(order + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data))
        out += _block(order, 6, head + data)
    return out


def conversation(request, response, isn_c=1000, isn_s=5000):
    return [
        frame(CLIENT, SERVER, isn_c, SYN),
        frame(SERVER, CLIENT, isn_s, SYN | ACK),
        frame(CLIENT, SERVER, isn_c + 1, ACK | PSH, request),
        frame(SERVER, CLIENT, isn_s + 1, ACK | PSH, response),
    ]
