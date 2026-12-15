"""Decode one captured frame down to its TCP segment."""
import collections
import ipaddress
import struct

Segment = collections.namedtuple("Segment", "src sport dst dport seq flags payload")

ETHERNET, RAW, LINUX_SLL, IPV4_ONLY, IPV6_ONLY, LINUX_SLL2 = 1, 101, 113, 228, 229, 276
RAW_TYPES = (12, 14, RAW, IPV4_ONLY, IPV6_ONLY)
VLAN_TAGS = (0x8100, 0x88A8, 0x9100)
IP_ETHERTYPES = (0x0800, 0x86DD)
TCP = 6
IPV6_EXTENSIONS = (0, 43, 60)      # hop-by-hop, routing, destination options
IPV6_FRAGMENT, IPV6_AUTH = 44, 51


def decode(linktype, frame, stats):
    """Return the TCP Segment in ``frame``, or None. Never raises on bad bytes."""
    packet = _strip_link(linktype, frame, stats)
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        return _ipv4(packet, stats)
    if version == 6:
        return _ipv6(packet, stats)
    return None


def _strip_link(linktype, frame, stats):
    if linktype in RAW_TYPES:
        return frame
    if linktype == ETHERNET:
        offset, ethertype = 14, frame[12:14]
    elif linktype == LINUX_SLL:
        offset, ethertype = 16, frame[14:16]
    elif linktype == LINUX_SLL2:
        offset, ethertype = 20, frame[0:2]
    else:
        stats["unsupported link type %d" % linktype] += 1
        return None
    if len(frame) < offset:
        return None
    ethertype = int.from_bytes(ethertype, "big")
    while ethertype in VLAN_TAGS and len(frame) >= offset + 4:
        ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    return frame[offset:] if ethertype in IP_ETHERTYPES else None


def _ipv4(packet, stats):
    if len(packet) < 20 or packet[9] != TCP:
        return None
    header = (packet[0] & 0x0F) * 4
    if header < 20 or len(packet) < header:
        return None
    total, _, fragment = struct.unpack("!HHH", packet[2:8])
    if fragment & 0x3FFF:                      # more-fragments flag or an offset
        stats["IP fragment"] += 1
        return None
    if total == 0:                             # segmentation offload: use captured size
        total = len(packet)
    elif total > len(packet):
        stats["truncated packet"] += 1
    return _tcp(ipaddress.IPv4Address(packet[12:16]), ipaddress.IPv4Address(packet[16:20]),
                packet[header:total])


def _ipv6(packet, stats):
    if len(packet) < 40:
        return None
    length = int.from_bytes(packet[4:6], "big")
    next_header, offset = packet[6], 40
    end = 40 + length if length else len(packet)
    if end > len(packet):
        stats["truncated packet"] += 1
    while next_header != TCP:
        if next_header == IPV6_FRAGMENT:
            stats["IP fragment"] += 1
            return None
        if len(packet) < offset + 8:
            return None
        if next_header in IPV6_EXTENSIONS:
            size = (packet[offset + 1] + 1) * 8
        elif next_header == IPV6_AUTH:
            size = (packet[offset + 1] + 2) * 4
        else:
            return None
        next_header = packet[offset]
        offset += size
    return _tcp(ipaddress.IPv6Address(packet[8:24]), ipaddress.IPv6Address(packet[24:40]),
                packet[offset:end])


def _tcp(src, dst, data):
    if len(data) < 20:
        return None
    sport, dport, seq = struct.unpack("!HHI", data[:8])
    header = (data[12] >> 4) * 4
    if header < 20 or len(data) < header:
        return None
    return Segment(str(src), sport, str(dst), dport, seq, data[13], bytes(data[header:]))
