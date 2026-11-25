#!/usr/bin/env python3
"""Compatibility entrypoint for the Docker smoke runner."""
from pathlib import Path
import runpy

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).resolve().parent / 'smoke' / 'tool-policy-docker-smoke.py'), run_name='__main__')
