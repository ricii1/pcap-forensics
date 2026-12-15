"""Group and extract RedLine Stealer C2 stream artifacts and exfiltration targets.

Supports three input forms:
  1. Reassembled TCP stream bytes from ``pcaptools`` (pcap/pcapng).
  2. Extracted strings JSON produced by ``pcaptools strings --json``.
  3. Raw or Wireshark "Follow TCP Stream" ASCII/raw exports.

This module uses heuristic pattern and .NET Binary Format (MC-NBFX) framing
extraction rather than a full WCF/NMF parser; always verify critical findings
against the raw stream.
"""
import collections
import json
import logging
import re

from .capture import CaptureError
from .extract import find_strings

logger = logging.getLogger(__name__)

# Known WCF/RedLine C2 schema or obfuscated RPC markers used for flow auto-detection.
REDLINE_CONFIG_TAGS = (
    "ScanningArgs", "ScanResult", "ScanBrowsers", "ScanFiles", "ScanFilesPaths",
    "ScanWallets", "ScanChromeBrowsersPaths", "ScanGeckoBrowsersPaths",
    "ScanFTP", "ScanSteam", "ScanTelegram", "ScanDiscord", "ScanVPN",
    "ScanScreen", "ScanDetails", "BlockedCountry", "BlockedIP",
    "HardType", "SystemHardwares", "InstalledBrowsers", "InstalledSoftwares",
    "ScannedFiles", "ScannedWallets", "Credentials", "Autofills", "CreditCards",
)

KNOWN_DESKTOP_WALLETS = (
    "Armory", "Atomic", "Binance", "Bitcoin", "Bytecoin", "Coinomi", "Dash",
    "Dogecoin", "Electrum", "Ethereum", "Exodus", "Guarda", "Jaxx", "Litecoin",
    "Monero", "Zcash",
)

KNOWN_ANTIVIRUS = (
    "Windows Defender", "Windows Security", "Kaspersky", "Avast", "AVG",
    "Bitdefender", "ESET", "McAfee", "Norton", "Malwarebytes", "Sophos",
    "CrowdStrike", "SentinelOne", "Symantec", "Trend Micro", "Avira",
)

GECKO_AND_OTHER_BROWSERS = (
    "firefox", "waterfox", "k-meleon", "icedragon", "cyberfox", "blackhaw",
    "pale moon", "opera software", "seamonkey", "basilisk", "librewolf",
    "ghostbrowser", "falkon", "colibribrowser", "lulumi-browser",
    "kingpinbrowser", "ghostery browser", "undetectable", "sielo",
    "conkeror", "netscape", "slimbrowser", "avant profiles", "flock",
)

CHROMIUM_EXTRA_HINTS = (
    "user data", "chromiumviewer", "cryptotab browser", "chromium_profile",
)

STANDALONE_BROWSER_NAMES = (
    "Firefox", "Chrome", "Edge", "Brave", "Opera", "Opera GX", "Vivaldi",
    "Yandex", "Chromium", "Waterfox", "Pale Moon", "Thunderbird",
)

SUSPICIOUS_PROC_RE = re.compile(
    r"powershell|\.ps1|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32"
    r"|certutil|bitsadmin|-enc(?:odedcommand)?",
    re.IGNORECASE,
)

# XML/WCF boilerplate URIs to exclude from victim network indicators.
WCF_NOISE_DOMAINS = (
    "tempuri.org",
    "schemas.microsoft.com",
    "www.w3.org",
    "schemas.datacontract.org",
    "schemas.xmlsoap.org",
)

_NBFX_TAIL_RE = re.compile(r"(?:[DEF][#%'\";)!?\-\.,\s]?){1,3}")
_ENV_KEY_RE = re.compile(
    r"^(?:[A-Z][A-Z0-9_]{3,}|[a-z][a-z0-9_]*_(?:api|secret|token|key|password|user|login))$",
)
_KNOWN_ENV_ANCHORS = (
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_ID",
    "GH_TOKEN", "STRIPE_API_KEY", "SLACK_TOKEN", "DOCKER_PASSWORD",
    "GOOGLE_API_KEY", "VAULT_TOKEN", "TWILIO_ACCOUNT_SID",
)
_STOLEN_FILE_RE = re.compile(
    r"[A-Za-z]:\\Users\\[^\x00-\x1f\"<>|?*]{3,180}?"
    r"\.(?:docx?|xlsx?|pptx?|txt|pdf|kdbx|json|wallet|key|pem|csv|zip|7z|rar|sql|db|ini|conf|env|ps1)",
    re.IGNORECASE,
)
_URL_RE = re.compile(
    r"https?://(?:(?!\.\.|[DEF]\.\.)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]){4,240}"
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_%+-])"
    r"[A-Za-z0-9_%+-]{2,64}(?:\.[A-Za-z0-9_%+-]{1,32})*"
    r"@[A-Za-z0-9-]{2,63}(?:\.[A-Za-z0-9-]{2,63})*"
    r"\.[a-z]{2,12}"
    r"(?![a-z0-9.-])"
)
_FRAMING_JUNK_RE = re.compile(r"^(?:[DEF][#%'\";)!?\-\.,\sDEF]{0,6}|E[A-Z0-9]E?)$")
_WALLET_EXT_RE = re.compile(r"([a-p]{32})\|([A-Za-z0-9 _-]{2,36})")
_FILE_GRABBER_RE = re.compile(
    r"(%(?:userprofile|appdata|localappdata|desktop|documents)%\\[^|\x00-\x1f\r\n<>]{1,120})"
    r"\|([^|\x00-\x1f\r\n<>]{1,200})\|(\d+)",
    re.IGNORECASE,
)


def _dedupe(items):
    """Return unique items preserving first-seen order."""
    return list(dict.fromkeys(items))


def _strip_nbfx_framing(text):
    """Strip .NET Binary Format (MC-NBFX) 1-byte length prefix and tag suffix if present.

    In MC-NBFX, ``0x98``/``0x99`` is followed by a 1-byte string length and the
    string bytes, then immediately by the next element tag (commonly ``0x45`` 'E',
    ``0x46`` 'F', or ``0x44`` 'D'). When the length byte is printable ASCII and
    the next tag is also printable, ``find_strings`` merges them into one token.
    """
    if not text or len(text) < 2:
        return text
    length = ord(text[0])
    if 2 <= length <= len(text) - 1 and len(text) - (1 + length) <= 5:
        body = text[1:1 + length]
        tail = text[1 + length:]
        if tail == "" or _NBFX_TAIL_RE.fullmatch(tail):
            return body
    return text


def _extract_nbfx_tokens(data):
    """Scan raw MC-NBFX bytes for length-prefixed UTF-8/ASCII text records.

    Handles Chars8Text (0x98/0x99) and Chars16Text (0x9A/0x9B). Returns a list
    of ``(offset, text)`` pairs for records whose payload is printable text.
    """
    tokens = []
    size = len(data)
    pos = 0
    try:
        while pos < size - 2:
            marker = data[pos]
            if marker in (0x98, 0x99):
                length = data[pos + 1]
                start = pos + 2
            elif marker in (0x9A, 0x9B) and pos + 3 < size:
                length = data[pos + 1] | (data[pos + 2] << 8)
                start = pos + 3
            else:
                pos += 1
                continue

            end = start + length
            if length < 2 or length > 4096 or end > size:
                pos += 1
                continue

            chunk = data[start:end]
            if all(0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D) for b in chunk):
                # Verify next byte looks like a plausible NBFX record marker or end.
                if end == size or data[end] in (
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                    0x0B, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x5E,
                    0x5F, 0x80, 0x86, 0x98, 0x99, 0x9A, 0x9B, 0xA8, 0xA9,
                ):
                    try:
                        tokens.append((start, chunk.decode("ascii")))
                        pos = end
                        continue
                    except UnicodeDecodeError:
                        pass
            pos += 1
    except (TypeError, ValueError) as error:
        logger.debug("NBFX scan failed: %s", error)
    return tokens


def _is_soap_xml(text):
    """Return True if ``text`` carries RedLine WCF SOAP/XML envelopes."""
    return "<s:Envelope" in text or "SOAPAction:" in text or "<b:string>" in text


def _strip_large_xml_blobs(text):
    """Replace large base64 XML bodies (<a:Monitor>, <a:Body>) before regex scans."""
    if not text or "<" not in text:
        return text
    cleaned = re.sub(
        r"(<[a-zA-Z0-9_]+:(?:Monitor|Body)>)[A-Za-z0-9+/=\s]{64,}(</[a-zA-Z0-9_]+:(?:Monitor|Body)>)",
        r"\1[BASE64_BLOB]\2",
        text,
    )
    return cleaned


def _xml_tag_value(text, tag_name):
    """Return the first non-empty text value of XML tag ``<*:tag_name>...</*:tag_name>``."""
    match = re.search(
        r"<(?:[A-Za-z0-9_]+:)?%s(?:\s[^>]*)?>([^<]+)</(?:[A-Za-z0-9_]+:)?%s>"
        % (re.escape(tag_name), re.escape(tag_name)),
        text,
    )
    return match.group(1).strip() if match else None


def _xml_string_items(text):
    """Extract inner text values from XML ``<*:string>...</*:string>`` elements."""
    return [
        m.group(1).strip()
        for m in re.finditer(r"<(?:[A-Za-z0-9_]+:)?string>([^<]+)</(?:[A-Za-z0-9_]+:)?string>", text)
        if m.group(1).strip()
    ]


def _tokens_from_bytes(data):
    """Extract clean ordered string tokens from raw TCP stream bytes."""
    if not data:
        return []
    text_view = data.decode("latin-1")
    if _is_soap_xml(text_view):
        xml_strings = _xml_string_items(_strip_large_xml_blobs(text_view))
        if xml_strings:
            return xml_strings

    nbfx = _extract_nbfx_tokens(data)
    nbfx_ranges = [(start, start + len(text)) for start, text in nbfx]
    items = [(start, text) for start, text in nbfx]

    for offset, _enc, text in find_strings(data, min_len=3, encoding="both", trim=True):
        cleaned = _strip_nbfx_framing(text)
        # Skip raw find_strings entries already covered by an exact NBFX token
        # (offset may start 1-2 bytes earlier if find_strings included the length byte).
        covered = any(
            s - 2 <= offset and offset + len(cleaned) <= e + 3
            for s, e in nbfx_ranges
        )
        if not covered and cleaned:
            items.append((offset, cleaned))
    items.sort(key=lambda pair: pair[0])
    return [text for _, text in items]


def _tokens_from_string_list(strings):
    """Clean extracted string tuples/dicts from ``pcaptools strings --json``."""
    raw_texts = [item["text"] if isinstance(item, dict) else item[2] for item in strings]
    joined = "\n".join(raw_texts)
    if _is_soap_xml(joined):
        xml_strings = _xml_string_items(_strip_large_xml_blobs(joined))
        if xml_strings:
            return xml_strings

    tokens = []
    for text in raw_texts:
        cleaned = _strip_nbfx_framing(text)
        if cleaned:
            tokens.append(cleaned)
    return tokens


def _blob_from_bytes(data):
    """Decode raw bytes losslessly to latin-1 for framing-agnostic regex matching."""
    return data.decode("latin-1") if data else ""


def _blob_from_tokens(tokens):
    """Join extracted string tokens with newlines for regex matching."""
    return "\n".join(tokens)


def looks_like_redline(c2s_bytes=b"", s2c_bytes=b"", c2s_tokens=None, s2c_tokens=None):
    """Return True if a flow contains strong RedLine-family C2 indicators.

    Requires both WCF C2 framing and stealer-specific payload/config indicators
    (or overwhelming stealer artifacts on partial captures) to avoid false
    positives on benign enterprise .NET WCF services and HTTP GET downloads.
    """
    try:
        # RedLine C2 uses net.tcp:// or HTTP POST, never HTTP GET.
        if c2s_bytes and c2s_bytes.lstrip().startswith(b"GET "):
            return False

        haystack = "\n".join(part for part in (
            _blob_from_bytes(c2s_bytes),
            _blob_from_bytes(s2c_bytes),
            _blob_from_tokens(c2s_tokens or ()),
            _blob_from_tokens(s2c_tokens or ()),
        ) if part)
        if not haystack:
            return False

        has_wcf = (
            "net.tcp://" in haystack
            or "http://tempuri.org/" in haystack
            or "SOAPAction:" in haystack
            or "<s:Envelope" in haystack
        )

        stealer_score = 0
        if _FILE_GRABBER_RE.search(haystack):
            stealer_score += 2
        if _WALLET_EXT_RE.search(haystack):
            stealer_score += 2
        if any(tag in haystack for tag in (
            "ScanningArgs", "ScanFilesPaths",
            "ScanChromeBrowsersPaths", "ScanGeckoBrowsersPaths",
        )):
            stealer_score += 2
        if "ScanBrowsers" in haystack and "ScanWallets" in haystack:
            stealer_score += 2
        if re.search(r"%USERPROFILE%\\AppData\\(?:Local|Roaming)\\", haystack, re.IGNORECASE):
            stealer_score += 1
        if "ID: " in haystack and "CommandLine: " in haystack:
            stealer_score += 1

        return (has_wcf and stealer_score >= 2) or stealer_score >= 4
    except Exception as error:
        logger.debug("RedLine detection check failed: %s", error)
        return False


def _extract_c2_channel(combined_text, tokens):
    """Extract C2 transport, endpoint, WCF RPC calls, auth token, and config tags."""
    is_soap = _is_soap_xml(combined_text)
    transport = "HTTP SOAP/XML" if is_soap else (
        "net.tcp (MC-NBFX)" if "net.tcp://" in combined_text else "unknown"
    )

    endpoint = None
    match = re.search(r"net\.tcp://([A-Za-z0-9._:\[\]-]+):(\d+)/", combined_text)
    if match:
        endpoint = "%s:%s" % (match.group(1), match.group(2))
    else:
        host_match = re.search(r"(?im)^Host:\s*([A-Za-z0-9._:\[\]-]+(?::\d+)?)\s*$", combined_text)
        if host_match:
            endpoint = host_match.group(1).strip()

    calls = re.findall(
        r"http://tempuri\.org/[A-Za-z0-9_]+/([A-Za-z][A-Za-z0-9_]*?)(?=[^A-Za-z0-9_]|$)",
        combined_text,
    )
    if not calls:
        calls = re.findall(
            r"Contract/([A-Za-z][A-Za-z0-9_]*?)(?=[^A-Za-z0-9_]|$)",
            combined_text,
        )
    rpc_calls = _dedupe([
        call for call in calls if not call.endswith("Response")
    ])

    auth = None
    auth_match = re.search(r"Authorization.{0,24}?([0-9a-f]{32})", combined_text, re.DOTALL)
    if auth_match:
        auth = auth_match.group(1)
    else:
        for idx, tok in enumerate(tokens):
            if tok.strip() == "Authorization" and idx + 1 < len(tokens):
                cand = re.search(r"([0-9a-f]{32})", tokens[idx + 1])
                if cand:
                    auth = cand.group(1)
                    break

    config_tags = [tag for tag in REDLINE_CONFIG_TAGS if tag in combined_text]
    enabled_modules = _dedupe([
        m.group(1)
        for m in re.finditer(
            r"<(?:[A-Za-z0-9_]+:)?(Scan[A-Za-z0-9_]+)>true</(?:[A-Za-z0-9_]+:)?\1>",
            combined_text,
        )
    ])

    return {
        "transport": transport,
        "endpoint": endpoint,
        "rpc_calls": rpc_calls,
        "authorization": auth,
        "config_tags": config_tags,
        "enabled_modules": enabled_modules,
    }


def _extract_victim_fingerprint(c2s_text, c2s_tokens, c2s_bytes):
    """Extract victim host metadata reported during C2 check-in/upload."""
    is_soap = _is_soap_xml(c2s_text)
    scan_text = _strip_large_xml_blobs(c2s_text) if is_soap else c2s_text

    hwid = _xml_tag_value(scan_text, "Hardware") if is_soap else None
    if not hwid:
        m = re.search(r"([0-9A-F]{32})[DEF]?\W{1,12}\(UTC", scan_text)
        if m:
            hwid = m.group(1)
        else:
            for idx, tok in enumerate(c2s_tokens):
                m_tok = re.match(r"^\s*([0-9A-F]{32})[DEF]?$", tok)
                if m_tok and idx + 1 < len(c2s_tokens) and "(UTC" in c2s_tokens[idx + 1]:
                    hwid = m_tok.group(1)
                    break

    timezone = _xml_tag_value(scan_text, "TimeZone") if is_soap else None
    if not timezone:
        tz_match = re.search(r"\((UTC[^)\r\n<]*)\)\s+([A-Za-z ]+?Time)", scan_text)
        timezone = tz_match.group(0) if tz_match else None

    os_name = _xml_tag_value(scan_text, "OSVersion") if is_soap else None
    if not os_name:
        os_match = re.search(r"(Windows \d+ [A-Za-z0-9 ]+? x(?:64|86))", scan_text)
        os_name = os_match.group(1).strip() if os_match else None

    screen = _xml_tag_value(scan_text, "ScreenSize") if is_soap else None
    if not screen:
        screen_match = re.search(r"\{Width=\d+,\s*Height=\d+\}", scan_text)
        screen = screen_match.group(0) if screen_match else None

    cpu_match = re.search(
        r"(Intel\(R\)[^\x00-\x1f\r\n<]*?GHz|AMD [^\x00-\x1f\r\n<]*?(?:Processor|Core|GHz))",
        scan_text,
    )
    cpu = cpu_match.group(1).strip() if cpu_match else None

    ram = None
    if is_soap:
        ram_xml = re.search(
            r"<(?:[A-Za-z0-9_]+:)?Counter>(\d+(?:\.\d+)?\s*[MG]B)[^<]*</(?:[A-Za-z0-9_]+:)?Counter>"
            r"(?:(?!</(?:[A-Za-z0-9_]+:)?SystemHardware>).){0,200}?Total of RAM",
            scan_text,
            re.IGNORECASE | re.DOTALL,
        )
        if ram_xml:
            ram = ram_xml.group(1)
    if not ram:
        ram_match = re.search(
            r"Total of RAM.{0,24}?(\d+(?:\.\d+)?\s*[MG]B)",
            scan_text,
            re.IGNORECASE | re.DOTALL,
        )
        ram = ram_match.group(1) if ram_match else None

    antivirus = []
    if is_soap:
        sec_block = re.search(
            r"<(?:[A-Za-z0-9_]+:)?SecurityUtils[^>]*>(.*?)</(?:[A-Za-z0-9_]+:)?SecurityUtils>",
            scan_text,
            re.DOTALL,
        )
        if sec_block:
            antivirus = _dedupe(_xml_string_items(sec_block.group(1)))
    if not antivirus:
        antivirus = [av for av in KNOWN_ANTIVIRUS if av in scan_text]

    language = _xml_tag_value(scan_text, "Language") if is_soap else None
    if not language:
        lang_match = re.search(r"\b([A-Z][a-z]+ \([A-Z][A-Za-z ]+\))", scan_text)
        language = lang_match.group(1) if lang_match else None

    user_counts = collections.Counter(
        re.findall(r"Users\\([^\\/:*?\"<>|\r\n.\x00-\x1f]{2,32})\\", scan_text)
    )
    users_from_paths = [[name, count] for name, count in user_counts.most_common(5)]

    user_field = _xml_tag_value(scan_text, "MachineName") if is_soap else None
    if not user_field:
        # Check raw framing (ASCII export or binary) right before OS string.
        uf_match = re.search(
            r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{3,32})E#[^A-Za-z0-9]{1,4}#?Windows \d+",
            scan_text,
        )
        if uf_match:
            user_field = uf_match.group(1)
        else:
            for idx, tok in enumerate(c2s_tokens):
                if idx + 1 < len(c2s_tokens) and re.search(r"Windows \d+", c2s_tokens[idx + 1]):
                    cand = re.sub(r"[DEF][#%'\";)]*$", "", tok).strip()
                    if re.fullmatch(r"[A-Za-z0-9_-]{2,32}", cand) and cand.upper() != "UNKNOWN":
                        user_field = cand
                        break

    hostname = None
    for tok in c2s_tokens:
        hm = re.fullmatch(r"((?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{5,14})", tok.strip())
        if hm:
            hostname = hm.group(1)
            break
    if not hostname:
        host_match = re.search(
            r"\b((?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{5,14}?)(?=E[%\x00-\x1f.#]|\b|[^A-Z0-9-])",
            scan_text,
        )
        hostname = host_match.group(1) if host_match else None

    has_png_magic = b"\x89PNG\r\n\x1a\n" in c2s_bytes if c2s_bytes else False
    has_png_chunks = ("IHDR" in scan_text and "IEND" in scan_text) or "IDATx" in scan_text
    has_b64_png = bool(re.search(r"<(?:[A-Za-z0-9_]+:)?Monitor>iVBORw0KGgo", c2s_text))
    screenshot_present = has_png_magic or has_png_chunks or has_b64_png

    file_location = _xml_tag_value(scan_text, "FileLocation") if is_soap else None
    if not file_location:
        # In MC-NBFX, FileLocation (e.g. hollowed RegSvcs.exe) sits right after PNG IEND.
        iend_pos = scan_text.find("IEND")
        probe = scan_text[iend_pos:iend_pos + 300] if iend_pos != -1 else scan_text[:2000]
        fl_match = re.search(r"([A-Za-z]:\\[^\x00-\x1f\"<>|?*]{4,160}?\.exe)", probe, re.IGNORECASE)
        if fl_match:
            file_location = fl_match.group(1)

    external_ip = _xml_tag_value(scan_text, "IPv4") if is_soap else None
    country = _xml_tag_value(scan_text, "Country") if is_soap else None
    zip_code = _xml_tag_value(scan_text, "ZipCode") if is_soap else None
    release_id = _xml_tag_value(scan_text, "ReleaseID") if is_soap else None

    return {
        "hardware_id": hwid,
        "timezone": timezone,
        "os": os_name,
        "screen": screen,
        "cpu": cpu,
        "ram": ram,
        "antivirus": antivirus,
        "language": language,
        "user_field": user_field,
        "users_from_paths": users_from_paths,
        "hostname": hostname,
        "screenshot_present": screenshot_present,
        "file_location": file_location,
        "external_ip": external_ip,
        "country": country,
        "zip_code": zip_code,
        "release_id": release_id,
    }


def _clean_appdata_path(path, strip_trailing_f=False):
    """Normalize an extracted AppData relative target path."""
    cleaned = path.strip(" .")
    if strip_trailing_f and len(cleaned) > 2 and cleaned.endswith("F"):
        if cleaned[-2].islower() or cleaned[-2] in ("\\", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"):
            cleaned = cleaned[:-1]
    return cleaned.strip(" .")


def _extract_file_grabber(s2c_text):
    """Extract C2 file-grabber rules (directory, glob patterns, recursion depth)."""
    rules = []
    seen = set()
    for match in _FILE_GRABBER_RE.finditer(s2c_text):
        directory = match.group(1).strip()
        raw_patterns = match.group(2).strip()
        depth = int(match.group(3))
        patterns = [p.strip() for p in raw_patterns.split(",") if p.strip()]
        key = (directory.lower(), tuple(patterns), depth)
        if key not in seen:
            seen.add(key)
            rules.append({
                "directory": directory,
                "patterns": patterns,
                "depth": depth,
            })
    return rules


def _extract_appdata_targets(s2c_text, s2c_tokens, is_ascii_export):
    """Extract and group Chromium browsers, Gecko/other browsers, and other apps."""
    raw_paths = []
    if is_ascii_export and not _is_soap_xml(s2c_text):
        for match in re.finditer(
            r"(?i:%USERPROFILE%\\AppData\\(Local|Roaming)\\)(.+?)(?=F\.\.|E[#%'!;)?.\x00-\x1f]?\.|\r|\n|$)",
            s2c_text,
        ):
            rel = match.group(2).strip(".")
            if 0 < len(rel) < 120:
                raw_paths.append((match.group(1), rel))
    else:
        # Prefer token-level extraction (clean NBFX, XML <b:string>, or JSON tokens).
        token_hits = []
        for tok in s2c_tokens:
            m = re.search(
                r"%USERPROFILE%\\AppData\\(Local|Roaming)\\([^\x00-\x1f\r\n<]{1,120})",
                tok,
                re.IGNORECASE,
            )
            if m:
                token_hits.append((m.group(1), m.group(2)))
        if token_hits:
            f_ratio = sum(1 for _, p in token_hits if p.endswith("F")) / len(token_hits)
            strip_f = f_ratio >= 0.5
            raw_paths = [(scope, _clean_appdata_path(p, strip_f)) for scope, p in token_hits]
        else:
            for match in re.finditer(
                r"%USERPROFILE%\\AppData\\(Local|Roaming)\\([^\x00-\x1f\r\n<]{1,120})",
                s2c_text,
                re.IGNORECASE,
            ):
                raw_paths.append((match.group(1), _clean_appdata_path(match.group(2), True)))

    unique_paths = _dedupe([p for _, p in raw_paths if p])
    chromium = []
    gecko_browsers = []
    other_apps = []

    for path in unique_paths:
        lower = path.lower()
        if any(hint in lower for hint in CHROMIUM_EXTRA_HINTS):
            label = re.sub(r"\\User Data$", "", path, flags=re.IGNORECASE)
            chromium.append(label)
        elif any(name in lower for name in GECKO_AND_OTHER_BROWSERS):
            gecko_browsers.append(path)
        else:
            other_apps.append(path)

    chromium = _dedupe(chromium)
    gecko_browsers = _dedupe(gecko_browsers)
    known_browsers_lower = {b.lower() for b in chromium} | {b.lower() for b in gecko_browsers}
    other_apps = _dedupe([a for a in other_apps if a.lower() not in known_browsers_lower])
    return chromium, gecko_browsers, other_apps


def _extract_desktop_wallets(s2c_text, s2c_tokens):
    """Extract desktop crypto wallet targets and any structured wallet rules."""
    wallets = []
    wallet_rules = []
    seen_rules = set()

    # Detect structured rules: <WalletName>, <%appdata%|%localappdata%|%userprofile%...>, <subpath>, [pattern]
    cleaned_tokens = []
    for tok in s2c_tokens:
        stripped = re.sub(r"(?:[DEF][#%'\";)]*)+$", "", tok).strip()
        if stripped and not _FRAMING_JUNK_RE.fullmatch(stripped):
            if not cleaned_tokens or cleaned_tokens[-1] != stripped:
                cleaned_tokens.append(stripped)

    for idx, clean_tok in enumerate(cleaned_tokens):
        if clean_tok.lower().startswith(("%appdata%", "%localappdata%", "%userprofile%")) and idx > 0:
            name_cand = cleaned_tokens[idx - 1]
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9 ._ -]{1,30}", name_cand):
                continue
            subpath = None
            pattern = None
            if idx + 1 < len(cleaned_tokens):
                nxt = cleaned_tokens[idx + 1]
                if nxt and not nxt.startswith("%") and "|" not in nxt:
                    subpath = nxt
            if idx + 2 < len(cleaned_tokens):
                nxt2 = cleaned_tokens[idx + 2]
                if "*" in nxt2 and len(nxt2) <= 32:
                    pattern = nxt2
            if name_cand in KNOWN_DESKTOP_WALLETS or (subpath and ("wallet" in subpath.lower() or pattern)):
                wallets.append(name_cand)
                rule_key = (name_cand, clean_tok, subpath, pattern)
                if rule_key not in seen_rules:
                    seen_rules.add(rule_key)
                    wallet_rules.append({
                        "name": name_cand,
                        "root": clean_tok,
                        "subpath": subpath,
                        "pattern": pattern,
                    })

    # Fallback zone scan (works on Wireshark ASCII exports and truncated captures).
    zone_start = s2c_text.find("Pale Moon")
    ext_match = _WALLET_EXT_RE.search(s2c_text)
    if zone_start != -1 and ext_match and ext_match.start() > zone_start:
        wallet_zone = s2c_text[zone_start:ext_match.start()]
    else:
        wallet_zone = s2c_text
    existing_lower = [w.lower() for w in wallets]
    for name in KNOWN_DESKTOP_WALLETS:
        if any(name.lower() in existing for existing in existing_lower):
            continue
        if re.search(r"(?<![A-Za-z])" + re.escape(name) + r"(?![a-z])", wallet_zone):
            wallets.append(name)
            existing_lower.append(name.lower())

    return _dedupe(wallets), wallet_rules


def _extract_wallet_extensions(s2c_text, s2c_tokens):
    """Extract browser crypto wallet extensions (32-char Chromium extension ID | name)."""
    entries = []
    seen = set()
    sources = s2c_tokens if s2c_tokens else [s2c_text]
    for src in sources:
        for match in _WALLET_EXT_RE.finditer(src):
            ext_id = match.group(1)
            name = match.group(2).strip()
            # In ASCII exports or unstripped tokens, a trailing NBFX marker may stick.
            if name.endswith("F") and len(name) > 3 and name[-2].islower():
                name = name[:-1]
            pair = (ext_id, name)
            if name and pair not in seen:
                seen.add(pair)
                entries.append({"id": ext_id, "name": name})

    if not entries and s2c_tokens:
        for match in _WALLET_EXT_RE.finditer(s2c_text):
            ext_id = match.group(1)
            name = match.group(2).strip()
            pair = (ext_id, name)
            if name and pair not in seen:
                seen.add(pair)
                entries.append({"id": ext_id, "name": name})

    unique_ids = len({item["id"] for item in entries})
    return entries, unique_ids


def _extract_env_vars(s2c_text, s2c_tokens, is_ascii_export):
    """Extract targeted environment variables / cloud & API secret names."""
    if is_ascii_export:
        anchor_pos = -1
        for anchor in _KNOWN_ENV_ANCHORS:
            anchor_pos = s2c_text.find(anchor)
            if anchor_pos != -1:
                break
        if anchor_pos == -1:
            return []
        end_pos = s2c_text.find("tempuri", anchor_pos)
        zone = s2c_text[anchor_pos:end_pos if end_pos != -1 else None]
        envs = []
        for piece in re.split(r"F\.{2,}", zone):
            mm = re.match(r"\W*([A-Za-z][A-Za-z0-9_]{3,})", piece)
            if mm:
                envs.append(mm.group(1))
        return _dedupe(envs)

    # Token-based extraction (raw PCAP NBFX tokens or JSON extracted strings).
    start_idx = None
    for idx, tok in enumerate(s2c_tokens):
        base = tok[:-1] if tok.endswith("F") and len(tok) > 4 else tok
        if base in _KNOWN_ENV_ANCHORS:
            start_idx = idx
            break

    candidates = []
    if start_idx is not None:
        for tok in s2c_tokens[start_idx:]:
            if "tempuri" in tok or "MSValue" in tok:
                break
            token = tok.strip()
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,64}", token):
                candidates.append(token)
    else:
        # Generic fallback: gather tokens matching secret/API env-var naming conventions.
        for tok in s2c_tokens:
            token = tok.strip()
            if _ENV_KEY_RE.fullmatch(token) and "_" in token:
                candidates.append(token)

    if not candidates:
        return []

    # In JSON-only mode without raw bytes, NBFX 'F' (0x46) often stays appended
    # to every array item except the final one.
    f_count = sum(1 for c in candidates if c.endswith("F") and len(c) > 4)
    strip_f = (f_count / len(candidates)) >= 0.6
    cleaned = []
    for cand in candidates:
        if strip_f and cand.endswith("F") and len(cand) > 4:
            cand = cand[:-1]
        if cand:
            cleaned.append(cand)
    return _dedupe(cleaned)


def _extract_exfiltration_targets(s2c_text, s2c_tokens, is_ascii_export):
    """Group all exfiltration targets instructed by the C2 server."""
    file_grabber = _extract_file_grabber(s2c_text)
    chromium, gecko, other_apps = _extract_appdata_targets(
        s2c_text, s2c_tokens, is_ascii_export,
    )
    desktop_wallets, wallet_rules = _extract_desktop_wallets(s2c_text, s2c_tokens)
    wallet_extensions, unique_ext_ids = _extract_wallet_extensions(s2c_text, s2c_tokens)
    env_vars = _extract_env_vars(s2c_text, s2c_tokens, is_ascii_export)

    target_patterns = []
    for rule in file_grabber:
        target_patterns.extend(rule["patterns"])
    for rule in wallet_rules:
        if rule["pattern"] and rule["pattern"].strip() != "*":
            target_patterns.append(rule["pattern"])

    return {
        "file_grabber": file_grabber,
        "target_file_patterns": _dedupe(target_patterns),
        "chromium_browsers": chromium,
        "gecko_browsers": gecko,
        "other_apps": other_apps,
        "desktop_wallets": desktop_wallets,
        "desktop_wallet_rules": wallet_rules,
        "browser_wallet_extensions": wallet_extensions,
        "unique_wallet_extension_ids": unique_ext_ids,
        "env_vars": env_vars,
    }


def _extract_processes(c2s_text, c2s_tokens, is_ascii_export):
    """Extract running process list and flag suspicious command lines."""
    processes = []
    seen = set()

    if not is_ascii_export and c2s_tokens:
        proc_re = re.compile(r"ID:\s*(\d+),\s*Name:\s*([^,]+),\s*CommandLine:\s*(.*)")
        for tok in c2s_tokens:
            m = proc_re.search(tok)
            if not m:
                continue
            pid = int(m.group(1))
            name = m.group(2).strip()
            cmd = re.sub(r"F-$", "", m.group(3)).strip()
            key = (pid, name, cmd)
            if key not in seen:
                seen.add(key)
                processes.append({"pid": pid, "name": name, "command_line": cmd})

    if not processes:
        matches = list(re.finditer(r"ID:\s*(\d+),\s*Name:\s*([^,\r\n]+),\s*CommandLine:\s*", c2s_text))
        for idx, m in enumerate(matches):
            pid = int(m.group(1))
            name = m.group(2).strip()
            seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else m.end() + 600
            seg = c2s_text[m.end():seg_end]
            cmd = re.split(
                r"F-\.|F-[\x00-\x1f]|\.{3,}|Total of RAM|\x00|\r|\n",
                seg,
                maxsplit=1,
            )[0].strip(". ")
            key = (pid, name, cmd)
            if key not in seen:
                seen.add(key)
                processes.append({"pid": pid, "name": name, "command_line": cmd})

    suspicious = [
        proc for proc in processes
        if SUSPICIOUS_PROC_RE.search(proc["name"] + " " + proc["command_line"])
    ]
    return processes, suspicious


def _extract_credentials(c2s_text, c2s_tokens, is_ascii_export):
    """Extract saved browser credential records without bleeding into stolen files."""
    creds = []
    seen = set()
    standalone_alt = "|".join(re.escape(name) for name in STANDALONE_BROWSER_NAMES)
    browser_re = re.compile(
        r"([A-Za-z0-9]+_\[[A-Za-z0-9 ]+\]|(?<![A-Za-z0-9_\\])(?:%s)(?=[DEF]|\b))" % standalone_alt
    )

    if not is_ascii_export and c2s_tokens:
        idx = 0
        while idx < len(c2s_tokens):
            tok_clean = re.sub(r"[DEF][#%'\";)]*$", "", c2s_tokens[idx]).strip()
            bm = browser_re.fullmatch(tok_clean) or re.search(r"([A-Za-z0-9]+_\[[A-Za-z0-9 ]+\])", tok_clean)
            if not bm:
                idx += 1
                continue
            browser = bm.group(1)
            window = []
            for nxt in c2s_tokens[idx + 1:idx + 10]:
                if _FRAMING_JUNK_RE.fullmatch(nxt.strip()):
                    continue
                cleaned = re.sub(r"(?:E[0-9#%'\";)]+E?|[DEF][#%'\";)]*)$", "", nxt).strip()
                if not cleaned or _FRAMING_JUNK_RE.fullmatch(cleaned):
                    continue
                if _STOLEN_FILE_RE.search(cleaned) or browser_re.fullmatch(cleaned):
                    break
                if re.search(r"\.(?:docx?|xlsx?|pptx?|pdf|kdbx|zip)$", cleaned, re.IGNORECASE):
                    break
                window.append(cleaned)
                if len(window) >= 5:
                    break

            url = next((w for w in window if w.startswith(("http://", "https://"))), None)
            if url:
                url_i = window.index(url)
                profile = window[url_i - 1] if url_i > 0 else None
                username = window[url_i + 1] if url_i + 1 < len(window) else None
                password = window[url_i + 2] if url_i + 2 < len(window) else None
                key = (browser, profile, url, username, password)
                if key not in seen:
                    seen.add(key)
                    creds.append({
                        "browser": browser,
                        "profile": profile,
                        "url": url,
                        "username": username,
                        "password": password,
                    })
                idx += 1 + url_i + 1
                continue
            idx += 1

    if not creds:
        for bm in browser_re.finditer(c2s_text):
            tail = c2s_text[bm.end():bm.end() + 400]
            parts = [
                re.sub(r"[DEF][#%'\";)]*$", "", p).strip(". ")
                for p in re.split(r"E?\.{2,}[^\w]?|E[#%'!;)]?\.|[\x00-\x1f]+", tail)
                if p and re.search(r"[A-Za-z0-9@_/.:-]{3,}", p)
            ]
            # Filter out stolen file names that immediately follow the credentials block.
            filtered = []
            for part in parts:
                if _STOLEN_FILE_RE.search(part) or re.search(
                    r"\.(?:docx?|xlsx?|pptx?|pdf|kdbx|zip)$", part, re.IGNORECASE
                ):
                    break
                filtered.append(part)
            url = next((p for p in filtered if p.startswith(("http://", "https://"))), None)
            if url:
                url_i = filtered.index(url)
                entry = {
                    "browser": bm.group(1),
                    "profile": filtered[url_i - 1] if url_i > 0 else None,
                    "url": url,
                    "username": filtered[url_i + 1] if url_i + 1 < len(filtered) else None,
                    "password": filtered[url_i + 2] if url_i + 2 < len(filtered) else None,
                }
                key = (entry["browser"], entry["profile"], entry["url"], entry["username"], entry["password"])
                if key not in seen:
                    seen.add(key)
                    creds.append(entry)

    return creds


def _extract_nbfx_cookies(c2s_bytes):
    """Count exfiltrated cookies per browser/profile in binary MC-NBFX streams."""
    if not c2s_bytes:
        return {}
    cookie_re = re.compile(
        rb"E;E\x05\x99.([A-Za-z0-9._-]{3,80})E\x0b[\x84-\x87]E\x0f\x99.([^\x00-\x1f]{1,64})E\)",
        re.DOTALL,
    )
    matches = list(cookie_re.finditer(c2s_bytes))
    if not matches:
        return {}

    # Locate browser/profile headers (E9 E\x05 \x99<len><browser> E\x0b \x99<len><profile>)
    header_re = re.compile(rb"E9E\x05\x99")
    headers = []
    size = len(c2s_bytes)
    for hm in header_re.finditer(c2s_bytes):
        pos = hm.end()
        if pos >= size:
            continue
        blen = c2s_bytes[pos]
        bstart = pos + 1
        bend = bstart + blen
        if blen < 2 or bend + 4 >= size or c2s_bytes[bend:bend + 3] != b"E\x0b\x99":
            continue
        plen = c2s_bytes[bend + 3]
        pstart = bend + 4
        pend = pstart + plen
        if pend > size:
            continue
        try:
            browser = c2s_bytes[bstart:bend].decode("ascii").strip()
            profile = c2s_bytes[pstart:pend].decode("ascii").strip()
            label = "%s (%s)" % (browser, profile) if profile else browser
            headers.append((hm.start(), label))
        except UnicodeDecodeError:
            continue

    counts = collections.Counter()
    for cm in matches:
        pos = cm.start()
        owner = "Unknown browser"
        for hpos, hlabel in headers:
            if hpos < pos:
                owner = hlabel
            else:
                break
        counts[owner] += 1
    return dict(counts)


def _extract_network_indicators(c2s_text, c2s_tokens):
    """Extract non-WCF URLs and email addresses observed in victim upload."""
    source = "\n".join(c2s_tokens) if c2s_tokens else c2s_text
    urls = []
    for raw_url in _URL_RE.findall(source):
        # Strip trailing NBFX element marker 'E'/'F' glued onto trailing slash.
        url = re.sub(r"(?<=/)([DEF])$", "", raw_url)
        if any(noise in url for noise in WCF_NOISE_DOMAINS):
            continue
        urls.append(url)

    emails = []
    for raw_email in _EMAIL_RE.findall(source):
        # Strip trailing single uppercase NBFX marker if glued onto lowercase TLD (e.g. .comE).
        email = re.sub(r"(\.[a-z]{2,8})[DEF]$", r"\1", raw_email)
        emails.append(email)

    return {
        "urls": _dedupe(urls),
        "emails": _dedupe(emails),
    }


def _extract_xml_credentials_and_cookies(c2s_text):
    """Extract saved logins and cookie counts from SOAP/XML <a:ScannedBrowser> blocks."""
    creds = []
    cookie_counts = collections.Counter()
    for bm in re.finditer(
        r"<(?:[A-Za-z0-9_]+:)?ScannedBrowser>(.*?)</(?:[A-Za-z0-9_]+:)?ScannedBrowser>",
        c2s_text,
        re.DOTALL,
    ):
        block = bm.group(1)
        browser = _xml_tag_value(block, "BrowserName") or "Unknown"
        profile = _xml_tag_value(block, "BrowserProfile")
        cookies = len(re.findall(r"<(?:[A-Za-z0-9_]+:)?ScannedCookie>", block))
        if cookies:
            label = "%s (%s)" % (browser, profile) if profile else browser
            # Avoid double-counting if SetEnvironment and GetUpdates both carry the same upload.
            cookie_counts[label] = max(cookie_counts[label], cookies)

        for lm in re.finditer(
            r"<(?:[A-Za-z0-9_]+:)?LoginPair>(.*?)</(?:[A-Za-z0-9_]+:)?LoginPair>",
            block,
            re.DOTALL,
        ):
            lblock = lm.group(1)
            entry = {
                "browser": browser,
                "profile": profile,
                "url": _xml_tag_value(lblock, "Host"),
                "username": _xml_tag_value(lblock, "Login"),
                "password": _xml_tag_value(lblock, "Password"),
            }
            if entry["url"] or entry["username"]:
                if entry not in creds:
                    creds.append(entry)
    return creds, dict(cookie_counts)


def _extract_embedded_files(c2s_text, c2s_bytes):
    """Detect embedded file content markers inside the exfiltrated upload."""
    embedded = []
    has_zip = (b"PK\x03\x04" in c2s_bytes) if c2s_bytes else ("PK\x03\x04" in c2s_text or "PK" in c2s_text)
    if "word/document.xml" in c2s_text:
        embedded.append("ZIP/OOXML Word document (word/document.xml)")
    elif "xl/workbook.xml" in c2s_text:
        embedded.append("ZIP/OOXML Excel workbook (xl/workbook.xml)")
    elif "ppt/presentation.xml" in c2s_text:
        embedded.append("ZIP/OOXML PowerPoint presentation (ppt/presentation.xml)")
    elif has_zip and ("_rels/.rels" in c2s_text or (c2s_bytes and b"PK\x03\x04" in c2s_bytes)):
        embedded.append("ZIP archive (PK\\x03\\x04)")

    if re.search(r"<(?:[A-Za-z0-9_]+:)?Body>UEsDB", c2s_text):
        embedded.append("Base64-encoded ZIP/OOXML archive (UEsDB...)")
    if (c2s_bytes and b"%PDF-" in c2s_bytes) or "%PDF-" in c2s_text or re.search(
        r"<(?:[A-Za-z0-9_]+:)?Body>JVBERi0", c2s_text
    ):
        embedded.append("PDF document (%PDF-)")
    return _dedupe(embedded)


def _extract_victim_upload(c2s_text, c2s_tokens, c2s_bytes, is_ascii_export):
    """Extract exfiltrated processes, credentials, cookies, network indicators, and stolen files."""
    is_soap = _is_soap_xml(c2s_text)
    scan_text = _strip_large_xml_blobs(c2s_text) if is_soap else c2s_text

    processes, suspicious = _extract_processes(scan_text, c2s_tokens, is_ascii_export and not is_soap)
    xml_creds, stolen_cookies = _extract_xml_credentials_and_cookies(scan_text) if is_soap else ([], {})
    if not stolen_cookies and c2s_bytes and not is_ascii_export:
        stolen_cookies = _extract_nbfx_cookies(c2s_bytes)
    credentials = xml_creds or _extract_credentials(scan_text, c2s_tokens, is_ascii_export)
    network = _extract_network_indicators(scan_text, c2s_tokens)

    # Paths appearing inside process CommandLine entries (e.g., loader scripts)
    # should not be misclassified as exfiltrated files unless seen elsewhere too.
    proc_cmd_paths = set()
    for proc in processes:
        for match in _STOLEN_FILE_RE.findall(proc["command_line"]):
            proc_cmd_paths.add(match.lower())

    stolen_files = []
    if is_soap:
        for sf in re.finditer(
            r"<(?:[A-Za-z0-9_]+:)?ScannedFile>(.*?)</(?:[A-Za-z0-9_]+:)?ScannedFile>",
            scan_text,
            re.DOTALL,
        ):
            path = _xml_tag_value(sf.group(1), "PathOfFile")
            if path:
                stolen_files.append(path)
    if not stolen_files:
        for tok in (c2s_tokens or ()):
            if "CommandLine:" in tok:
                continue
            for match in _STOLEN_FILE_RE.findall(tok):
                stolen_files.append(match)
    if not stolen_files:
        for match in _STOLEN_FILE_RE.findall(scan_text):
            if match.lower() not in proc_cmd_paths:
                stolen_files.append(match)
    stolen_files = _dedupe(stolen_files)

    embedded = _extract_embedded_files(c2s_text, c2s_bytes)

    return {
        "process_count": len(processes),
        "suspicious_processes": suspicious,
        "credentials": credentials,
        "stolen_cookies": stolen_cookies,
        "network_indicators": network,
        "stolen_files": stolen_files,
        "embedded_files": embedded,
    }


def analyze_streams(c2s_bytes=b"", s2c_bytes=b"", c2s_strings=None, s2c_strings=None,
                    metadata=None, is_ascii_export=False):
    """Analyze one RedLine C2 stream (split by direction or combined) and return a report dict."""
    try:
        if c2s_strings is not None or s2c_strings is not None:
            c2s_tokens = _tokens_from_string_list(c2s_strings or [])
            s2c_tokens = _tokens_from_string_list(s2c_strings or [])
            c2s_text = _blob_from_tokens(c2s_tokens)
            s2c_text = _blob_from_tokens(s2c_tokens)
        else:
            c2s_text = _blob_from_bytes(c2s_bytes)
            s2c_text = _blob_from_bytes(s2c_bytes)
            if is_ascii_export:
                c2s_tokens = []
                s2c_tokens = []
            else:
                c2s_tokens = _tokens_from_bytes(c2s_bytes)
                s2c_tokens = _tokens_from_bytes(s2c_bytes)

        # For combined single-file exports (no c2s/s2c split), search the whole text.
        if not s2c_text and c2s_text:
            s2c_text = c2s_text
            s2c_tokens = c2s_tokens

        combined_text = c2s_text + "\n" + s2c_text if c2s_text != s2c_text else c2s_text
        combined_tokens = c2s_tokens + s2c_tokens if c2s_tokens is not s2c_tokens else c2s_tokens

        report = {
            "source": metadata or {},
            "c2": _extract_c2_channel(combined_text, combined_tokens),
            "victim": _extract_victim_fingerprint(c2s_text, c2s_tokens, c2s_bytes),
            "targets": _extract_exfiltration_targets(s2c_text, s2c_tokens, is_ascii_export),
            "upload": _extract_victim_upload(c2s_text, c2s_tokens, c2s_bytes, is_ascii_export),
        }
        logger.debug(
            "Analyzed RedLine stream: endpoint=%s grabber=%d chromium=%d wallets=%d exts=%d envs=%d",
            report["c2"]["endpoint"],
            len(report["targets"]["file_grabber"]),
            len(report["targets"]["chromium_browsers"]),
            len(report["targets"]["desktop_wallets"]),
            len(report["targets"]["browser_wallet_extensions"]),
            len(report["targets"]["env_vars"]),
        )
        return report
    except Exception as error:
        logger.error("Failed to analyze RedLine stream: %s", error)
        raise CaptureError("RedLine stream analysis failed: %s" % error) from error


def load_json_reports(path):
    """Load a ``pcaptools strings --json`` file into stream dicts ready for analysis."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        logger.error("Could not read JSON input %s: %s", path, error)
        raise CaptureError("invalid JSON file %s: %s" % (path, error)) from error

    if not isinstance(payload, dict) or not isinstance(payload.get("flows"), list):
        raise CaptureError("%s is not a pcaptools strings --json report" % path)

    streams = []
    for entry in payload["flows"]:
        if not isinstance(entry, dict):
            continue
        c2s_strings, s2c_strings = [], []
        if "interleaved" in entry and isinstance(entry["interleaved"], list):
            for item in entry["interleaved"]:
                if item.get("direction") == "c2s":
                    c2s_strings.append(item)
                elif item.get("direction") == "s2c":
                    s2c_strings.append(item)
        else:
            for direction in entry.get("directions", []):
                name = direction.get("direction")
                items = direction.get("strings", [])
                if name == "c2s":
                    c2s_strings.extend(items)
                elif name == "s2c":
                    s2c_strings.extend(items)

        streams.append({
            "flow": entry.get("flow"),
            "client": entry.get("client"),
            "server": entry.get("server"),
            "c2s_strings": c2s_strings,
            "s2c_strings": s2c_strings,
        })
    return streams


def detect_input_kind(path):
    """Detect whether ``path`` is a pcap/pcapng capture, JSON report, or raw/ASCII stream."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(4096)
    except OSError as error:
        logger.error("Cannot open input file %s: %s", path, error)
        raise CaptureError("cannot open %s: %s" % (path, error)) from error

    magic = head[:4]
    if magic in (
        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ):
        return "capture"

    stripped = head.lstrip()
    if stripped.startswith(b"{"):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                obj = json.load(handle)
            if isinstance(obj, dict) and isinstance(obj.get("flows"), list):
                return "json"
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass

    # Distinguish Wireshark ASCII export (printable text with '.' replacements) from raw binary.
    non_printable = sum(1 for b in head if b < 0x20 and b not in (0x09, 0x0A, 0x0D) or b > 0x7E)
    if head and (non_printable / len(head)) < 0.02:
        return "ascii_stream"
    return "raw_stream"


def format_report(report):
    """Format one RedLine analysis report into a readable text summary."""
    lines = []
    src = report.get("source") or {}
    if src.get("title"):
        lines.append("=" * 78)
        lines.append(src["title"])

    c2 = report["c2"]
    lines.append("\n======== C2 channel ========")
    lines.append("Transport         : %s" % c2.get("transport", "unknown"))
    lines.append("C2 endpoint       : %s" % (c2["endpoint"] or "not found"))
    lines.append("RPC calls (order) : %s" % (", ".join(c2["rpc_calls"]) or "not found"))
    lines.append("Authorization     : %s" % (c2["authorization"] or "not found"))
    if c2.get("enabled_modules"):
        lines.append("Enabled modules   : %s" % ", ".join(c2["enabled_modules"]))
    if c2["config_tags"]:
        lines.append("Config tags       : %s" % ", ".join(c2["config_tags"]))

    v = report["victim"]
    lines.append("\n======== Victim fingerprint ========")
    lines.append("Hardware ID       : %s" % (v["hardware_id"] or "not found"))
    lines.append("Time zone         : %s" % (v["timezone"] or "not found"))
    lines.append("OS                : %s" % (v["os"] or "not found"))
    lines.append("Screen            : %s" % (v["screen"] or "not found"))
    lines.append("CPU               : %s" % (v["cpu"] or "not found"))
    lines.append("RAM               : %s" % (v["ram"] or "not found"))
    lines.append("Antivirus         : %s" % (", ".join(v["antivirus"]) or "not found"))
    if v["language"]:
        lines.append("Language          : %s" % v["language"])
    users_text = (
        ", ".join("%s (%d)" % (name, count) for name, count in v["users_from_paths"])
        if v["users_from_paths"] else "not found"
    )
    lines.append("User (from paths) : %s" % users_text)
    lines.append("User (field)      : %s" % (v["user_field"] or "not found"))
    lines.append("Hostname in stream: %s" % (
        v["hostname"] if v["hostname"]
        else "NO - not sent in this stream; check DHCP / NBNS / Kerberos"
    ))
    if v.get("file_location"):
        lines.append("File location     : %s" % v["file_location"])
    if v.get("external_ip"):
        loc = " (%s)" % ", ".join(p for p in (v.get("country"), v.get("zip_code")) if p) if (
            v.get("country") or v.get("zip_code")
        ) else ""
        lines.append("External IPv4     : %s%s" % (v["external_ip"], loc))
    if v.get("release_id"):
        lines.append("Release ID        : %s" % v["release_id"])
    lines.append("Screenshot (PNG)  : %s" % (
        "present" if v["screenshot_present"] else "not found"
    ))

    t = report["targets"]
    lines.append("\n======== Exfiltration targets sent by C2 ========")
    if t["file_grabber"]:
        for rule in t["file_grabber"]:
            lines.append("File grabber      : %s  patterns=%s  depth=%d" % (
                rule["directory"], ",".join(rule["patterns"]), rule["depth"],
            ))
    else:
        lines.append("File grabber      : none found")

    if t["target_file_patterns"]:
        lines.append("Target patterns   : %s" % ", ".join(t["target_file_patterns"]))

    if t["chromium_browsers"]:
        lines.append("\nChromium browser profiles (%d):" % len(t["chromium_browsers"]))
        lines.append("  " + "; ".join(t["chromium_browsers"]))

    if t["gecko_browsers"]:
        lines.append("\nGecko / other browsers (%d):" % len(t["gecko_browsers"]))
        lines.append("  " + "; ".join(t["gecko_browsers"]))

    if t["other_apps"]:
        lines.append("\nOther targeted applications (%d):" % len(t["other_apps"]))
        lines.append("  " + "; ".join(t["other_apps"]))

    if t["desktop_wallets"]:
        lines.append("\nDesktop crypto wallets (%d):" % len(t["desktop_wallets"]))
        lines.append("  " + ", ".join(t["desktop_wallets"]))

    if t["browser_wallet_extensions"]:
        lines.append(
            "\nCrypto wallet browser extensions (%d entries, %d unique extension IDs):"
            % (len(t["browser_wallet_extensions"]), t["unique_wallet_extension_ids"])
        )
        lines.append("  " + ", ".join(item["name"] for item in t["browser_wallet_extensions"]))

    if t["env_vars"]:
        lines.append("\nEnvironment variables / API keys targeted (%d):" % len(t["env_vars"]))
        lines.append("  " + ", ".join(t["env_vars"]))

    u = report["upload"]
    lines.append("\n======== Victim upload / exfiltrated data ========")
    lines.append("Running processes : %d" % u["process_count"])
    for proc in u["suspicious_processes"]:
        lines.append("  SUSPICIOUS: pid %d %s: %s" % (
            proc["pid"], proc["name"], proc["command_line"],
        ))

    if u["credentials"]:
        for cred in u["credentials"]:
            parts = [p for p in (cred["profile"], cred["url"], cred["username"], cred["password"]) if p]
            lines.append("Saved credentials (%s): %s" % (cred["browser"], " | ".join(parts)))
    else:
        lines.append("Saved credentials : none found")

    if u.get("stolen_cookies"):
        cookie_summary = ", ".join(
            "%s: %d" % (browser, count) for browser, count in u["stolen_cookies"].items()
        )
        lines.append("Stolen cookies    : %s" % cookie_summary)

    if u["network_indicators"]["urls"]:
        lines.append("URLs in upload    : %s" % ", ".join(u["network_indicators"]["urls"]))
    if u["network_indicators"]["emails"]:
        lines.append("Emails in upload  : %s" % ", ".join(u["network_indicators"]["emails"]))

    if u["stolen_files"]:
        for path in u["stolen_files"]:
            lines.append("Stolen file path  : %s" % path)
    else:
        lines.append("Stolen file path  : none found")

    for emb in u["embedded_files"]:
        lines.append("Embedded content  : %s" % emb)

    return "\n".join(lines) + "\n"
