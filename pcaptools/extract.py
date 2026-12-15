"""Find readable ASCII and UTF-16 (LE/BE) text in a byte stream."""
import bisect
import logging
import re

logger = logging.getLogger(__name__)

VALID_ENCODINGS = ("ascii", "utf16le", "utf16be", "utf16", "both")
UTF16_SPECS = {
    "utf16le": (rb"(?:[\x20-\x7e\t]\x00){%d,}", "utf-16le", b"\xff\xfe"),
    "utf16be": (rb"(?:\x00[\x20-\x7e\t]){%d,}", "utf-16be", b"\xfe\xff"),
}


def _find_ascii(data, min_len, trim):
    """Extract readable ASCII strings with optional 1-byte length-prefix trimming."""
    matches = []
    pattern = rb"[\x20-\x7e\t]{%d,}" % min_len
    for match in re.finditer(pattern, data):
        offset = match.start()
        text = match.group().decode("ascii")
        if trim and len(text) > 1 and ord(text[0]) == len(text) - 1:
            offset += 1
            text = text[1:]
        matches.append((offset, "ascii", text))
    return matches


def _find_utf16_candidates(data, min_len, endian):
    """Extract raw UTF-16 matches for a single endianness ('utf16le' or 'utf16be')."""
    pattern_tpl, codec, _ = UTF16_SPECS[endian]
    candidates = []
    for match in re.finditer(pattern_tpl % min_len, data):
        try:
            text = match.group().decode(codec)
        except UnicodeDecodeError as error:
            logger.debug("Skipping undecodable %s slice at %d: %s", endian, match.start(), error)
            continue
        candidates.append((match.start(), match.end(), endian, text))
    return candidates


def _utf16_priority(data, start, end, encoding):
    """Rank overlapping UTF-16LE/BE candidates so the true encoding wins.

    Longer matches win first (a 1-byte shifted opposite-endian match is usually
    one character shorter). Ties are broken by BOM, UTF-16 null terminator
    (``\\x00\\x00``), preference for LE, and earlier offset.
    """
    _, _, bom = UTF16_SPECS[encoding]
    has_bom = start >= 2 and data[start - 2:start] == bom
    has_null_term = data[end:end + 2] == b"\x00\x00"
    is_le = encoding == "utf16le"
    return (end - start, has_bom, has_null_term, is_le, -start)


def _resolve_utf16_overlaps(data, candidates):
    """Keep non-overlapping UTF-16 matches with highest priority."""
    ranked = sorted(
        candidates,
        key=lambda item: _utf16_priority(data, item[0], item[1], item[2]),
        reverse=True,
    )
    accepted_starts, accepted_ends = [], []
    selected = []
    for start, end, encoding, text in ranked:
        index = bisect.bisect_left(accepted_starts, start)
        overlaps_prev = index > 0 and accepted_ends[index - 1] > start
        overlaps_next = index < len(accepted_starts) and accepted_starts[index] < end
        if overlaps_prev or overlaps_next:
            logger.debug(
                "Dropped overlapping %s candidate at %d..%d (%r)",
                encoding, start, end, text,
            )
            continue
        accepted_starts.insert(index, start)
        accepted_ends.insert(index, end)
        selected.append((start, encoding, text))
    return selected


def _find_utf16(data, min_len, encoding):
    """Extract UTF-16 strings for 'utf16le', 'utf16be', or auto-detected 'utf16'."""
    if encoding in UTF16_SPECS:
        return [
            (start, enc, text)
            for start, _, enc, text in _find_utf16_candidates(data, min_len, encoding)
        ]
    candidates = (
        _find_utf16_candidates(data, min_len, "utf16le")
        + _find_utf16_candidates(data, min_len, "utf16be")
    )
    return _resolve_utf16_overlaps(data, candidates)


def find_strings(data, min_len=6, encoding="both", trim=True):
    """Return ``[(offset, 'ascii'|'utf16le'|'utf16be', text)]`` sorted by offset.

    ``encoding`` accepts ``'ascii'``, ``'utf16le'``, ``'utf16be'``, ``'utf16'``
    (auto-detects LE and BE while deduplicating 1-byte shifted overlaps), or
    ``'both'`` (ASCII + auto-detected UTF-16).

    With ``trim``, a first ASCII character whose code equals the length of the
    rest is dropped: binary protocols often store such a 1-byte length prefix.
    """
    if encoding not in VALID_ENCODINGS:
        raise ValueError("unsupported encoding %r; expected one of %s" % (
            encoding, ", ".join(VALID_ENCODINGS)))
    if min_len < 1:
        raise ValueError("min_len must be at least 1, got %r" % (min_len,))

    try:
        found = []
        if encoding in ("ascii", "both"):
            found.extend(_find_ascii(data, min_len, trim))
        if encoding in ("utf16le", "utf16be", "utf16", "both"):
            utf16_mode = "utf16" if encoding == "both" else encoding
            found.extend(_find_utf16(data, min_len, utf16_mode))
        found.sort()
        logger.debug("Extracted %d string(s) with encoding=%s min_len=%d",
                     len(found), encoding, min_len)
        return found
    except TypeError as error:
        logger.error("Invalid data passed to find_strings: %s", error)
        raise ValueError("data must be a bytes-like object") from error
