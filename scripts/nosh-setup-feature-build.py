#!/usr/bin/env python3
"""Build a project Dockerfile with its selected image features."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.setup.feature_build import main

if __name__ == '__main__':
    raise SystemExit(main())
