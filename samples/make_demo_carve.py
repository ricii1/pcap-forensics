#!/usr/bin/env python3
"""Rebuild samples/demo_carve.pcap (synthetic data only, safe to share).

FLOW 1  HTTP download of a small PDF (carved straight from the response).
FLOW 2  RedLine-style net.tcp C2 upload: a screenshot PNG and a DOCX sent as
        .NET binary XML byte records, each split in two records like the real
        malware does, so the carver must join them to get the original files.

Run from the repository root:  python3 samples/make_demo_carve.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests import builders as b  # noqa: E402

DOC_TEXT = "Demo plan for Q3.\nThis file is synthetic test data."
HTTP_CLIENT, HTTP_SERVER = ("10.0.0.10", 51000), ("10.0.0.20", 80)
C2_CLIENT, C2_SERVER = ("10.0.0.10", 51100), ("198.51.100.77", 12432)


def http_flow():
    body = b.pdf()
    request = b"GET /files/report.pdf HTTP/1.1\r\nHost: files.example.test\r\n\r\n"
    response = (b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: %d\r\n\r\n"
                % len(body)) + body
    return b.stream_frames(request, HTTP_CLIENT, HTTP_SERVER, response=response)


def _credential(browser, url, user, password):
    def text(value):
        value = value.encode()
        return b"\x99" + bytes([len(value)]) + value
    return (b"E9E\x05" + text(browser) + b"E\x0b" + text("Default") + b"E\x0fE;E\x05" + text(url)
            + b"E\x0b" + text(user) + b"E\x0f" + text(password) + b"\x01")


def c2_upload():
    document, screenshot = b.docx(DOC_TEXT, extra_members=2), b.png(96, 64)
    return b"".join([
        b"\x00\x01\x02\x02\x1fnet.tcp://198.51.100.77:12432/\x03\x08\x0c",
        b"http://tempuri.org/Contract/MSValue3\x00",
        b.nbfx_text("0DE40123456789ABCDEF0123456789AB", b"E\x05"),
        b.nbfx_text("(UTC) Coordinated Universal Time", b"E\x17"),
        b"E\x1b" + b.nbfx_bytes(screenshot, split=len(screenshot) - 1),
        b.nbfx_text("demo", b"E\x21"),
        b"E#\x99\x12Windows 10 Pro x64",
        _credential("Microsoft_[Edge]", "https://shop.example.test/", "demo@example.test",
                    "Demo-Pass-123"),
        b.nbfx_text("q3-plan.docx", b"E\x05"),
        b.nbfx_text("C:\\Users\\demo\\Documents\\q3-plan.docx", b"E\x0b"),
        b"E\x0f" + b.nbfx_bytes(document, split=len(document) - 2),
        b"\x01\x01\x01",
    ])


def c2_config():
    return b"".join([
        b"http://tempuri.org/Contract/MSValue1Response\x00",
        b.nbfx_text("ScanFilesPaths", b"E\x01"),
        b.nbfx_text("%userprofile%\\Documents|*.txt,*.doc*|0", b"E\x03"),
        b.nbfx_text("%USERPROFILE%\\AppData\\Local\\Google\\Chrome\\User Data", b"E\x05"),
        b.nbfx_text("%USERPROFILE%\\AppData\\Roaming\\Mozilla\\Firefox", b"E\x05"),
        b.nbfx_text("Electrum", b"E#"), b.nbfx_text("%appdata%", b"E%"),
        b.nbfx_text("Electrum\\wallets", b"E#"),
        b.nbfx_text("nkbihfbeogaeaoehlefnkodbefgpgknn|Metamask", b"E\x05"),
        b.nbfx_text("AWS_ACCESS_KEY_ID", b"E\x05"),
        b.nbfx_text("GH_TOKEN", b"E\x05"),
        b"\x01\x01",
    ])


def main():
    frames = http_flow() + b.stream_frames(c2_upload(), C2_CLIENT, C2_SERVER,
                                           isn_c=70000, isn_s=90000, response=c2_config())
    path = os.path.join(ROOT, "samples", "demo_carve.pcap")
    with open(path, "wb") as handle:
        handle.write(b.pcap(frames))
    print("wrote %s (%d frames)" % (path, len(frames)))


if __name__ == "__main__":
    main()
