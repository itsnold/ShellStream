#!/usr/bin/env python3
"""Convenience launcher for the ShellStream builder without installing it."""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "builder"))

from shellstream.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
