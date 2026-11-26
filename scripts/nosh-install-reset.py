#!/usr/bin/env python3
"""Reset a development installation without resetting its project files."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'lib'))
from nosh.install_reset import cli

if __name__ == '__main__':
    raise SystemExit(cli(source_root=REPO))
