#!/usr/bin/env python3
"""Compose a Nosh image from the selected capabilities."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.configuration.compose import main

if __name__ == '__main__':
    main()
