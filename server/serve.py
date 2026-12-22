#!/usr/bin/env python3
"""Standalone launcher for the ShellStream encrypted payload server."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "builder"))

from shellstream.payload_server import main

if __name__ == "__main__":
    raise SystemExit(main())
