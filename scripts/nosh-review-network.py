#!/usr/bin/env python3
"""Allocate review bridges inside an explicitly reserved pool."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.review_network import main

if __name__ == '__main__':
    sys.exit(main())
