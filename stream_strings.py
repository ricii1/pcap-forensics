#!/usr/bin/env python3
"""Shortcut for ``python3 -m pcaptools strings``.

Usage: python3 stream_strings.py CAPTURE [--ip A] [--port N] [--min-len N] ...
"""
import sys

from pcaptools.cli import main

if __name__ == "__main__":
    sys.exit(main(["strings"] + sys.argv[1:]))
