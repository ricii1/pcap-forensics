#!/usr/bin/env python3
"""Shortcut for ``python3 -m pcaptools carve --types zip`` (DOCX/XLSX/PPTX and other ZIPs).

Usage: python3 carve_docx.py INPUT [--out-dir DIR] [--text] [--port N] [--direction c2s] ...
INPUT is a pcap/pcapng capture or a raw stream file such as c2_upload.bin.
Pass --types to carve other formats too, e.g. --types zip,png.
"""
import sys

from pcaptools.cli import main

if __name__ == "__main__":
    sys.exit(main(["carve", "--types", "zip"] + sys.argv[1:]))
