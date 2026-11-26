#!/usr/bin/env python3
"""Host entrypoint for a fresh, recoverable standalone Nosh reinstall."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.reinstall import cli

if __name__ == '__main__':
    raise SystemExit(cli(source_root=ROOT))
