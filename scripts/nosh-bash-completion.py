#!/usr/bin/env python3
"""System completion helper; privileged operations have one fixed destination."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.bash_completion import cli

if __name__ == '__main__':
    raise SystemExit(cli())
