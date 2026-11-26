#!/usr/bin/env python3
"""Stable entrypoint for the shared Nosh installation operation."""
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / 'lib'))
from nosh.install import cli

if __name__ == '__main__':
    raise SystemExit(cli(source_root=REPO))
