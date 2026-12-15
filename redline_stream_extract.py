#!/usr/bin/env python3
"""Shortcut for ``python3 -m pcaptools redline``.

Usage: python3 redline_stream_extract.py INPUT [--ip A] [--port N] [--flow SPEC] [--json] ...
"""
import sys

from pcaptools.cli import main

if __name__ == "__main__":
    sys.exit(main(["redline"] + sys.argv[1:]))
