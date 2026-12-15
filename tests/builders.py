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


# ---------------------------------------------------------------- files to carve

def docx(text="Quarterly numbers: do not share.", extra_members=0):
    """A small, valid Word document built with zipfile (no real evidence needed)."""
    import io
    import zipfile
    body = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body>%s</w:body></w:document>') % "".join(
                "<w:p><w:r><w:t>%s</w:t></w:r></w:p>" % line for line in text.split("\n"))
    members = [("[Content_Types].xml", '<?xml version="1.0"?><Types/>'),
               ("_rels/.rels", '<?xml version="1.0"?><Relationships/>'),
               ("word/document.xml", body)]
    members += [("word/media/extra%d.xml" % i, "<x>%d</x>" % i) for i in range(extra_members)]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members:                  # fixed timestamp: same bytes every run
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
    return buffer.getvalue()


def png(width=4, height=3):
    """A valid RGB PNG with correct CRCs."""
    import zlib

    def chunk(kind, body):
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))
    rows = b"".join(b"\x00" + b"".join(bytes((x * 40 % 256, y * 60 % 256, 120))
                                       for x in range(width)) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b""))


def jpeg(width=8, height=8):
    """A structurally valid baseline JPEG skeleton (SOI .. SOS data .. EOI)."""
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    dqt = b"\xff\xdb" + struct.pack(">H", 67) + b"\x00" + bytes(range(1, 65))
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    sos = b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00\x00\x3f\x00"
    scan = b"\x12\x34\xff\x00\x56\xff\xd0\x78"          # stuffed 0xFF and a restart marker
    return b"\xff\xd8" + app0 + dqt + sof + sos + scan + b"\xff\xd9"


def pdf():
    return (b"%PDF-1.4\n1 0 obj <</Type /Catalog>> endobj\n"
            b"trailer <</Root 1 0 R>>\n%%EOF\n")


def nbfx_bytes(payload, split=None):
    """Wrap ``payload`` as MC-NBFX byte records, split like WCF does for long arrays.

    ``split`` is the size of the first record; the rest goes in a
    Bytes8TextWithEndElement record (at most 255 bytes) or Bytes32Text records.
    """
    split = len(payload) if split is None else split
    first, rest = payload[:split], payload[split:]
    out = bytearray()
    if len(first) <= 0xFFFF:
        out += b"\xa0" + struct.pack("<H", len(first)) + first
    else:
        out += b"\xa2" + struct.pack("<I", len(first)) + first
    if rest:
        if len(rest) <= 0xFF:
            out += b"\x9f" + bytes([len(rest)]) + rest
        else:
            out += b"\xa3" + struct.pack("<I", len(rest)) + rest
    else:
        out += b"\x01"                                   # EndElement
    return bytes(out)


def nbfx_text(text, tag=b"E\x05"):
    encoded = text.encode("utf-8")
    return tag + b"\x99" + bytes([len(encoded)]) + encoded


def stream_frames(data, src=CLIENT, dst=SERVER, isn_c=1000, isn_s=5000, mss=1460,
                  response=b"\x01"):
    """A full TCP conversation carrying ``data`` from client to server in MSS-sized segments."""
    frames = [frame(src, dst, isn_c, SYN), frame(dst, src, isn_s, SYN | ACK)]
    for start in range(0, len(data), mss):
        frames.append(frame(src, dst, isn_c + 1 + start, ACK | PSH, data[start:start + mss]))
    frames.append(frame(dst, src, isn_s + 1, ACK | PSH, response))
    return frames
