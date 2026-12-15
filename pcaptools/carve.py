"""Carve whole files (ZIP/OOXML, PNG, JPEG, PDF) out of a rebuilt byte stream.

Carving is signature based: every file magic found in the stream is a
candidate, and a per-format parser walks the file's own structure to find
where it ends (ZIP end-of-central-directory record, PNG IEND chunk, JPEG EOI
marker, PDF ``%%EOF``).

Many .NET programs, RedLine Stealer included, send files over WCF net.tcp as
.NET Binary XML (MC-NBFX).  A ``byte[]`` is written there as one or more
``BytesNText`` records, each with a type byte and a length in front of it, and
a long array is split over several records.  Cutting from the first magic to
the last end marker would keep those record headers inside the file.  When a
file starts right after such a header, the carver joins the records first, so
the carved file is byte-for-byte the one that was sent.
"""
import collections
import hashlib
import io
import logging
import re
import struct
import xml.etree.ElementTree as ElementTree
import zipfile
import zlib

from .extract import find_strings

logger = logging.getLogger(__name__)

DEFAULT_MAX_SIZE = 64 * 1024 * 1024     # most bytes kept for a file with no end found
NAME_LOOKBACK = 1024                     # bytes searched before a file for its name
MAX_MEMBER_BYTES = 32 * 1024 * 1024      # biggest ZIP member read for --text
MAX_TESTZIP_BYTES = 256 * 1024 * 1024    # biggest uncompressed ZIP checked with testzip()
MAX_PNG_PIXELS_BYTES = 256 * 1024 * 1024 # biggest decoded PNG image data checked

SIGNATURES = (
    (b"PK\x03\x04", "zip"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"%PDF-", "pdf"),
)
FORMATS = tuple(name for _, name in SIGNATURES)

# MC-NBFX byte-array text records: type -> (size of length field, ends element)
NBFX_BYTES_RECORDS = {
    0x9E: (1, False), 0x9F: (1, True),     # Bytes8Text, Bytes8TextWithEndElement
    0xA0: (2, False), 0xA1: (2, True),     # Bytes16Text, ...WithEndElement
    0xA2: (4, False), 0xA3: (4, True),     # Bytes32Text, ...WithEndElement
}
NBFX_RECORD_NAMES = {
    0x9E: "Bytes8Text", 0x9F: "Bytes8TextWithEndElement",
    0xA0: "Bytes16Text", 0xA1: "Bytes16TextWithEndElement",
    0xA2: "Bytes32Text", 0xA3: "Bytes32TextWithEndElement",
}

# File-name extensions accepted as a name hint for each carved type.
NAME_EXTENSIONS = {
    "docx": ("docx", "docm", "dotx"),
    "xlsx": ("xlsx", "xlsm", "xltx"),
    "pptx": ("pptx", "pptm", "potx"),
    "odt": ("odt",), "ods": ("ods",), "odp": ("odp",),
    "jar": ("jar",), "apk": ("apk",),
    "zip": ("zip",),
    "png": ("png",),
    "jpeg": ("jpg", "jpeg"),
    "pdf": ("pdf",),
}
EXTENSIONS = {
    "docx": "docx", "xlsx": "xlsx", "pptx": "pptx", "odt": "odt", "ods": "ods", "odp": "odp",
    "jar": "jar", "apk": "apk", "zip": "zip", "png": "png", "jpeg": "jpg", "pdf": "pdf",
}
ODF_MIMETYPES = {
    b"application/vnd.oasis.opendocument.text": "odt",
    b"application/vnd.oasis.opendocument.spreadsheet": "ods",
    b"application/vnd.oasis.opendocument.presentation": "odp",
}

OK, DAMAGED, INCOMPLETE, INVALID = "ok", "damaged", "incomplete", "invalid"

# end: exclusive end inside the buffer, or None when no end was found
_Parsed = collections.namedtuple("_Parsed", "end status details notes")


class Carved:
    """One carved file and what is known about it."""

    def __init__(self, kind, offset, end, content, status, framing="raw", records=(),
                 details="", notes=(), name_hint=None, members=None):
        self.kind = kind                # docx, xlsx, zip, png, jpeg, pdf, ...
        self.offset = offset            # stream offset of the first byte of the file
        self.end = end                  # stream offset just past the last byte used
        self.content = content          # the carved bytes (empty when invalid)
        self.status = status            # ok, damaged, incomplete or invalid
        self.framing = framing          # "raw" or "nbfx"
        self.records = list(records)    # [(offset, record type, length)] for nbfx
        self.details = details
        self.notes = list(notes)
        self.name_hint = name_hint
        self.members = members
        self.text = None                # filled by add_text()
        self.path = None                # filled when written to disk

    @property
    def extension(self):
        return EXTENSIONS.get(self.kind, "bin")

    @property
    def size(self):
        return len(self.content)

    @property
    def sha256(self):
        return hashlib.sha256(self.content).hexdigest()

    @property
    def md5(self):
        return hashlib.md5(self.content).hexdigest()

    @property
    def writable(self):
        return self.status != INVALID and bool(self.content)

    def file_name(self, prefix=""):
        """Output name: prefix, stream offset, then the name seen in the stream if any."""
        stem = "%soff%08d" % (prefix, self.offset)
        if self.name_hint:
            return "%s_%s" % (stem, self.name_hint)
        return "%s.%s" % (stem, self.extension)

    def add_text(self):
        """Pull readable document text out of an OOXML/ODF file."""
        if self.writable and self.kind in ("docx", "xlsx", "pptx", "odt", "ods", "odp"):
            self.text = document_text(self.content, self.kind)
        return self.text

    def to_dict(self):
        return {
            "type": self.kind,
            "offset": self.offset,
            "end": self.end,
            "size": self.size,
            "status": self.status,
            "framing": self.framing,
            "nbfx_records": [
                {"offset": o, "record": NBFX_RECORD_NAMES[t], "length": n}
                for o, t, n in self.records
            ],
            "name_hint": self.name_hint,
            "details": self.details,
            "notes": self.notes,
            "members": self.members,
            "sha256": self.sha256 if self.content else None,
            "md5": self.md5 if self.content else None,
            "text": self.text,
            "path": self.path,
        }


# --------------------------------------------------------------------------- formats

def _zip_kind(archive, names):
    if "word/document.xml" in names:
        return "docx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "ppt/presentation.xml" in names:
        return "pptx"
    if "mimetype" in names:
        try:
            mimetype = archive.read("mimetype").strip()
        except Exception:                                   # noqa: BLE001 - damaged member
            mimetype = b""
        if mimetype in ODF_MIMETYPES:
            return ODF_MIMETYPES[mimetype]
    if "AndroidManifest.xml" in names and "classes.dex" in names:
        return "apk"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    return "zip"


def check_zip(content):
    """Open ``content`` as a ZIP: return (kind, members, status, details, notes)."""
    notes = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
        infos = archive.infolist()
        names = [info.filename for info in infos]
        kind = _zip_kind(archive, names)
        unpacked = sum(info.file_size for info in infos)
        status = OK
        if unpacked > MAX_TESTZIP_BYTES:
            notes.append("CRC check skipped: %d bytes uncompressed" % unpacked)
            check = "CRC not checked"
        else:
            bad = archive.testzip()
            if bad is None:
                check = "all CRCs OK"
            else:
                status = DAMAGED
                check = "CRC error in %s" % bad
        details = "%d member(s), %d bytes uncompressed, %s" % (len(names), unpacked, check)
        return kind, names, status, details, notes
    except Exception as error:                              # noqa: BLE001 - any zipfile failure
        logger.debug("ZIP check failed: %s", error)
        return "zip", None, DAMAGED, "cannot be opened as ZIP: %s" % error, notes


def _parse_zip(buf, start, limit):
    if len(buf) < start + 30:
        return _Parsed(None, INCOMPLETE, "local file header cut off", [])
    name_len, extra_len = struct.unpack_from("<HH", buf, start + 26)
    name = bytes(buf[start + 30:start + 30 + name_len])
    if not 0 < name_len <= 1024 or b"\x00" in name:
        return _Parsed(None, INVALID, "not a ZIP local file header", [])

    fallback = None
    position = start
    while True:
        eocd = buf.find(b"PK\x05\x06", position, limit)
        if eocd < 0 or eocd + 22 > len(buf):
            break
        cd_size, cd_offset, comment_len = struct.unpack_from("<IIH", buf, eocd + 12)
        if eocd - cd_size - cd_offset == start:      # central directory points back here
            return _zip_end(buf, eocd, comment_len, [])
        if fallback is None:
            fallback = (eocd, comment_len)
        position = eocd + 4

    if fallback is not None:
        eocd, comment_len = fallback
        return _zip_end(buf, eocd, comment_len,
                        ["central directory offsets do not match this start offset"])
    return _Parsed(None, INCOMPLETE, "no end-of-central-directory record found", [])


def _zip_end(buf, eocd, comment_len, notes):
    end = eocd + 22 + comment_len
    if end > len(buf):
        notes = notes + [
            "end record claims a %d-byte comment but only %d byte(s) follow; cut after the "
            "22-byte end record (bytes inside the ZIP may have been changed by framing)"
            % (comment_len, len(buf) - eocd - 22)]
        end = eocd + 22
    return _Parsed(end, OK, "", notes)


_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_PNG_COLOURS = {0: "greyscale", 2: "RGB", 3: "palette", 4: "greyscale+alpha", 6: "RGBA"}


def _parse_png(buf, start, limit):
    position = start + 8
    header, idat, notes = None, [], []
    chunks = crc_errors = 0
    while True:
        if position + 12 > len(buf):
            return _Parsed(None, INCOMPLETE, "cut off after %d chunk(s)" % chunks, notes)
        length = struct.unpack_from(">I", buf, position)[0]
        kind = bytes(buf[position + 4:position + 8])
        if not re.match(rb"^[A-Za-z]{4}$", kind) or length > limit - position:
            if chunks == 0:
                return _Parsed(None, INVALID, "no valid first chunk", notes)
            marker = buf.find(b"IEND\xaeB`\x82", position, limit)
            notes.append("chunk structure broken at offset +%d" % (position - start))
            if marker < 0:
                return _Parsed(None, INCOMPLETE, "chunk structure broken", notes)
            return _Parsed(marker + 8, DAMAGED, "chunk structure broken", notes)
        body_end = position + 8 + length
        if body_end + 4 > len(buf):
            return _Parsed(None, INCOMPLETE, "cut off inside %s chunk" % kind.decode(), notes)
        body = bytes(buf[position + 8:body_end])
        crc = struct.unpack_from(">I", buf, body_end)[0]
        if zlib.crc32(kind + body) & 0xFFFFFFFF != crc:
            crc_errors += 1
        chunks += 1
        if kind == b"IHDR" and length >= 13:
            header = struct.unpack(">IIBBBBB", body[:13])
        elif kind == b"IDAT":
            idat.append(body)
        position = body_end + 4
        if kind == b"IEND":
            break

    details = ["%d chunks" % chunks]
    status = OK
    if header:
        width, height, depth, colour, _, _, interlace = header
        details.insert(0, "%dx%d %d-bit %s" % (width, height, depth,
                                               _PNG_COLOURS.get(colour, "colour %d" % colour)))
        image_note = _png_image_data(header, idat)
        if image_note:
            details.append(image_note)
            if "stops" in image_note or "short" in image_note:
                status = DAMAGED
    if crc_errors:
        status = DAMAGED
        details.append("%d CRC error(s)" % crc_errors)
    else:
        details.append("all CRCs OK")
    return _Parsed(position, status, ", ".join(details), notes)


def _png_image_data(header, idat):
    width, height, depth, colour, _, _, interlace = header
    channels = _PNG_CHANNELS.get(colour)
    if channels is None or interlace != 0:
        return None
    expected = height * (1 + (width * depth * channels + 7) // 8)
    if expected > MAX_PNG_PIXELS_BYTES:
        return None
    inflater = zlib.decompressobj()
    produced = 0
    try:
        for body in idat:
            produced += len(inflater.decompress(body, expected + 1 - produced))
            if produced > expected:
                break
        produced += len(inflater.flush())
    except zlib.error:
        return "image data stops decoding after %d of %d bytes (%d%%)" % (
            produced, expected, 100 * produced // expected if expected else 0)
    if produced < expected:
        return "image data short: %d of %d bytes" % (produced, expected)
    return "image data complete"


_JPEG_SOF = set(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}


def _parse_jpeg(buf, start, limit):
    position = start + 2
    size = None
    while position + 2 <= limit:
        if buf[position] != 0xFF:
            if size is None:
                return _Parsed(None, INVALID, "no JPEG marker after SOI", [])
            return _Parsed(position, DAMAGED, "marker expected at +%d" % (position - start), [])
        marker = buf[position + 1]
        if marker == 0xFF:                      # fill byte
            position += 1
            continue
        if marker == 0xD9:                      # EOI
            details = "%dx%d" % size if size else ""
            return _Parsed(position + 2, OK, details, [])
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            position += 2
            continue
        if position + 4 > limit:
            break
        length = struct.unpack_from(">H", buf, position + 2)[0]
        if length < 2:
            return _Parsed(None, INVALID, "bad JPEG segment length", [])
        if marker in _JPEG_SOF and position + 9 <= limit:
            height, width = struct.unpack_from(">HH", buf, position + 5)
            size = (width, height)
        elif size is None and marker not in range(0xE0, 0xF0) and marker not in (
                0xDB, 0xC4, 0xDD, 0xFE, 0xDA, 0xCC):
            return _Parsed(None, INVALID, "unexpected JPEG marker 0x%02X" % marker, [])
        position += 2 + length
        if marker == 0xDA:                      # scan data runs until the next real marker
            while position + 1 < limit:
                if buf[position] == 0xFF:
                    following = buf[position + 1]
                    if following != 0x00 and following != 0xFF and not 0xD0 <= following <= 0xD7:
                        break
                position += 1
    return _Parsed(None, INCOMPLETE, "no end-of-image marker", [])


def _parse_pdf(buf, start, limit):
    if not re.match(rb"%PDF-\d\.\d", bytes(buf[start:start + 8])):
        return _Parsed(None, INVALID, "no PDF version after %PDF-", [])
    version = bytes(buf[start + 5:start + 8]).decode("ascii")
    next_pdf = buf.find(b"%PDF-", start + 5, limit)
    stop = next_pdf if next_pdf >= 0 else limit
    marker = buf.rfind(b"%%EOF", start, stop)
    if marker < 0:
        return _Parsed(None, INCOMPLETE, "PDF %s, no %%%%EOF" % version, [])
    end = marker + 5
    if buf[end:end + 2] == b"\r\n":
        end += 2
    elif buf[end:end + 1] in (b"\n", b"\r"):
        end += 1
    revisions = buf.count(b"%%EOF", start, end)
    details = "PDF %s" % version
    if revisions > 1:
        details += ", %d revisions (incremental updates)" % revisions
    return _Parsed(end, OK, details, [])


PARSERS = {"zip": _parse_zip, "png": _parse_png, "jpeg": _parse_jpeg, "pdf": _parse_pdf}


# --------------------------------------------------------------------------- NBFX

def _nbfx_header(data, offset):
    """Start of an MC-NBFX bytes record whose payload begins at ``offset``, or None."""
    for size in (4, 2, 1):
        header = offset - 1 - size
        if header < 0:
            continue
        record = data[header]
        if NBFX_BYTES_RECORDS.get(record, (None,))[0] != size:
            continue
        length = int.from_bytes(data[header + 1:offset], "little")
        if length >= 4:
            return header
    return None


def _nbfx_join(data, header):
    """Join consecutive bytes records from ``header``.

    Returns (payload, records, pieces) where pieces maps payload ranges back to
    stream offsets: [(payload_start, stream_start, length)].
    """
    position, payload, records, pieces = header, bytearray(), [], []
    while position < len(data) and data[position] in NBFX_BYTES_RECORDS:
        record = data[position]
        size, ends = NBFX_BYTES_RECORDS[record]
        body = position + 1 + size
        if body > len(data):
            break
        length = int.from_bytes(data[position + 1:body], "little")
        piece = data[body:body + length]
        records.append((position, record, length))
        pieces.append((len(payload), body, len(piece)))
        payload += piece
        position = body + length
        if len(piece) < length or ends:
            break
    return bytes(payload), records, pieces


def _stream_offset(pieces, payload_offset):
    """Map an offset in the joined NBFX payload back to the stream."""
    for start, stream_start, length in pieces:
        if payload_offset <= start + length:
            return stream_start + max(0, payload_offset - start)
    start, stream_start, length = pieces[-1]
    return stream_start + length


# --------------------------------------------------------------------------- names

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._()\[\] -]+")


def _name_hint(data, start, kind):
    extensions = NAME_EXTENSIONS.get(kind)
    if not extensions or start <= 0:
        return None
    window = bytes(data[max(0, start - NAME_LOOKBACK):start])
    pattern = re.compile(r"([^\\/:*?\"<>|\x00-\x1f]{1,200}\.(?:%s))" % "|".join(extensions),
                         re.IGNORECASE)
    best = None
    for _, _, text in find_strings(window, min_len=5, encoding="both"):
        for match in pattern.finditer(text):
            best = match.group(1)
    if not best:
        return None
    name = _SAFE_NAME.sub("_", best.strip()).strip(" .")
    return name[-120:] or None


# --------------------------------------------------------------------------- carving

def _hits(data, kinds):
    found = []
    for magic, kind in SIGNATURES:
        if kind not in kinds:
            continue
        position = data.find(magic)
        while position >= 0:
            found.append((position, kind))
            position = data.find(magic, position + 1)
    found.sort()
    return found


_STATUS_RANK = {OK: 0, DAMAGED: 1, INCOMPLETE: 2, INVALID: 3}


def _carve_one(data, offset, kind, nbfx, max_size):
    """Carve at ``offset``; with ``nbfx``, try record joining first and keep the better cut.

    Returns (Carved, first stream offset used).  A byte before the signature can look
    like an MC-NBFX record header by chance, so the joined result is only kept when it
    is at least as good as a plain cut.
    """
    header = _nbfx_header(data, offset) if nbfx else None
    joined = _carve_nbfx(data, offset, kind, header, max_size) if header is not None else None
    if joined is not None and joined.status == OK:
        return joined, header
    plain = _carve_raw(data, offset, kind, max_size)
    if joined is not None and _STATUS_RANK[joined.status] <= _STATUS_RANK[plain.status]:
        return joined, header
    return plain, offset


def _carve_nbfx(data, offset, kind, header, max_size):
    """Join the MC-NBFX byte records starting at ``header`` and carve from the result."""
    payload, records, pieces = _nbfx_join(data, header)
    parsed = PARSERS[kind](payload, 0, min(len(payload), max_size))
    if parsed.status == INVALID:
        return None
    end = parsed.end if parsed.end is not None else min(len(payload), max_size)
    notes = list(parsed.notes)
    used = records[:sum(1 for start, _, _ in pieces if start < end) or 1]
    if len(used) > 1:
        notes.insert(0, "joined %d MC-NBFX byte records; dropped %d framing byte(s) between "
                        "them" % (len(used), sum(1 + NBFX_BYTES_RECORDS[t][0]
                                                 for _, t, _ in used[1:])))
    if parsed.end is not None and end < len(payload):
        notes.append("%d byte(s) after the file end left in the record" % (len(payload) - end))
    return Carved(kind, offset, _stream_offset(pieces, end), payload[:end], parsed.status,
                  "nbfx", used, parsed.details, notes)


def _carve_raw(data, offset, kind, max_size):
    limit = min(len(data), offset + max_size)
    parsed = PARSERS[kind](data, offset, limit)
    if parsed.status == INVALID:
        return Carved(kind, offset, offset, b"", INVALID, details=parsed.details)
    end = parsed.end if parsed.end is not None else limit
    return Carved(kind, offset, end, bytes(data[offset:end]), parsed.status,
                  details=parsed.details, notes=parsed.notes)


def carve(data, kinds=FORMATS, nbfx=True, max_size=DEFAULT_MAX_SIZE, text=False):
    """Find and cut out every file of ``kinds`` in ``data``.

    Signatures that fall inside a file already carved (ZIP members, a JPEG
    thumbnail inside a PDF, ...) are not reported again.  Returns a list of
    :class:`Carved`, invalid candidates included so they can be listed.
    """
    data = bytes(data)
    results, covered_until = [], -1
    for offset, kind in _hits(data, set(kinds)):
        if offset < covered_until:
            continue
        item, used_from = _carve_one(data, offset, kind, nbfx, max_size)
        if item.status == INVALID:
            results.append(item)
            continue
        if kind == "zip":
            item.kind, item.members, status, zip_details, zip_notes = check_zip(item.content)
            if status != OK and item.status == OK:
                item.status = status
            item.details = "; ".join(part for part in (zip_details, item.details) if part)
            item.notes.extend(zip_notes)
        item.name_hint = _name_hint(data, used_from, item.kind)
        if text:
            item.add_text()
        results.append(item)
        covered_until = max(covered_until, item.end)
    return results


# --------------------------------------------------------------------------- text

def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _xml_paragraphs(xml_bytes):
    try:
        root = ElementTree.fromstring(xml_bytes)
    except ElementTree.ParseError as error:
        logger.debug("XML parse failed: %s", error)
        return []
    lines = []
    for element in root.iter():
        if _local(element.tag) not in ("p", "si", "h"):
            continue
        parts = []
        for child in element.iter():
            name = _local(child.tag)
            if name == "t" and child.text:
                parts.append(child.text)
            elif name == "tab":
                parts.append("\t")
        if not parts and element.text and _local(element.tag) in ("p", "h"):
            parts.append("".join(element.itertext()))   # ODF keeps text directly in <p>
        line = "".join(parts).strip()
        if line:
            lines.append(line)
    return lines


def _slide_number(name):
    match = re.search(r"(\d+)\.xml$", name)
    return int(match.group(1)) if match else 0


def document_text(content, kind):
    """Return the visible text lines of an OOXML/ODF document, or None."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
        names = archive.namelist()
        if kind == "docx":
            parts = ["word/document.xml"]
        elif kind == "xlsx":
            parts = ["xl/sharedStrings.xml"]
        elif kind == "pptx":
            parts = sorted((n for n in names if re.match(r"ppt/slides/slide\d+\.xml$", n)),
                           key=_slide_number)
        else:
            parts = ["content.xml"]
        lines = []
        for part in parts:
            if part not in names or archive.getinfo(part).file_size > MAX_MEMBER_BYTES:
                continue
            lines.extend(_xml_paragraphs(archive.read(part)))
        return lines
    except Exception as error:                              # noqa: BLE001 - any zipfile failure
        logger.debug("Text extraction failed: %s", error)
        return None


def format_carved(item, index, indent="  "):
    """Text block describing one carved file."""
    label = item.kind.upper()
    head = "%s#%-2d %-5s @%d" % (indent, index, label, item.offset)
    if item.status == INVALID:
        return "%s  not a real %s (%s)\n" % (head, label, item.details)
    lines = ["%s..%d  %d bytes  %s  [%s]" % (
        head, item.end, item.size, item.status.upper(),
        "MC-NBFX framed" if item.framing == "nbfx" else "raw")]
    pad = indent + "     "
    if item.name_hint:
        lines.append("%sname   : %s (seen in stream before the file)" % (pad, item.name_hint))
    if item.details:
        lines.append("%sdetails: %s" % (pad, item.details))
    if item.members:
        lines.append("%smembers: %s" % (pad, ", ".join(item.members)))
    for note in item.notes:
        lines.append("%snote   : %s" % (pad, note))
    lines.append("%ssha256 : %s" % (pad, item.sha256))
    lines.append("%smd5    : %s" % (pad, item.md5))
    if item.text is not None:
        if item.text:
            for number, line in enumerate(item.text):
                lines.append("%s%s %s" % (pad, "text   :" if number == 0 else "         ", line))
        else:
            lines.append("%stext   : (no text found)" % pad)
    if item.path:
        lines.append("%ssaved  : %s" % (pad, item.path))
    return "\n".join(lines) + "\n"
