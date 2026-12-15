"""Lightweight triage helpers for rebuilt TCP streams: signatures, entropy, preview."""
import collections
import logging
import math

from .extract import find_strings

logger = logging.getLogger(__name__)

HIGH_ENTROPY_THRESHOLD = 7.2
HIGH_ENTROPY_MIN_BYTES = 64
ENTROPY_SAMPLE_BYTES = 4096
PREVIEW_SCAN_BYTES = 512

HTTP_PREFIXES = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ",
    b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
    b"HTTP/1.", b"HTTP/2",
)
MAGIC_PREFIXES = (
    (b"SSH-", "SSH"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x1f\x8b", "GZIP"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"%PDF-", "PDF"),
    (b"\x7fELF", "ELF"),
)
TEXT_SIGNATURES = {"HTTP", "SSH"}

StreamProfile = collections.namedtuple(
    "StreamProfile", "signature entropy high_entropy preview"
)


def shannon_entropy(data, sample_size=ENTROPY_SAMPLE_BYTES):
    """Compute Shannon entropy (bits/byte, 0.0..8.0) on a prefix of ``data``."""
    try:
        sample = data[:sample_size]
        total = len(sample)
        if total == 0:
            return 0.0
        counts = collections.Counter(sample)
        entropy = 0.0
        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)
        return entropy
    except (TypeError, ValueError) as error:
        logger.debug("Entropy calculation failed: %s", error)
        return 0.0


def detect_signature(data):
    """Identify a common protocol or file magic at the start of ``data``, or None."""
    if not data:
        return None
    try:
        head = bytes(data[:64])
        if head.startswith(HTTP_PREFIXES):
            return "HTTP"
        if len(head) >= 3 and head[0] == 0x16 and head[1] == 0x03 and head[2] <= 0x04:
            return "TLS"
        if len(head) >= 8 and head[0] == 0x00 and head[4:8] in (b"\xffSMB", b"\xfeSMB"):
            return "SMB"
        for prefix, label in MAGIC_PREFIXES:
            if head.startswith(prefix):
                return label
        if head.startswith(b"MZ") and len(data) >= 64:
            probe = bytes(data[:1024])
            if b"PE\x00\x00" in probe or b"DOS mode" in probe:
                return "PE"
        return None
    except (TypeError, ValueError) as error:
        logger.debug("Signature detection failed: %s", error)
        return None


def preview_text(data, max_chars=48):
    """Return a short single-line readable preview from the start of ``data``, or None."""
    if not data:
        return None
    try:
        found = find_strings(bytes(data[:PREVIEW_SCAN_BYTES]), min_len=4, encoding="both")
        if not found:
            return None
        snippet = " ".join(found[0][2].split())
        if not snippet:
            return None
        if len(snippet) > max_chars:
            return snippet[:max_chars - 3] + "..."
        return snippet
    except (TypeError, ValueError) as error:
        logger.debug("Preview extraction failed: %s", error)
        return None


def describe_stream(data):
    """Build a StreamProfile (signature, entropy, high_entropy, preview) for ``data``."""
    if not data:
        return StreamProfile(None, 0.0, False, None)
    signature = detect_signature(data)
    entropy = shannon_entropy(data)
    high_entropy = len(data) >= HIGH_ENTROPY_MIN_BYTES and entropy >= HIGH_ENTROPY_THRESHOLD
    if high_entropy or (signature is not None and signature not in TEXT_SIGNATURES):
        preview = None
    else:
        preview = preview_text(data)
    return StreamProfile(signature, entropy, high_entropy, preview)


def format_profile(profile):
    """Format a StreamProfile as a compact suffix for the ``flows`` listing."""
    tags = []
    if profile.signature:
        tags.append(profile.signature)
    if profile.high_entropy:
        tags.append("high-entropy %.2f" % profile.entropy)

    parts = []
    if tags:
        parts.append("[%s]" % ", ".join(tags))
    if profile.preview:
        parts.append('"%s"' % profile.preview)
    return " ".join(parts)
