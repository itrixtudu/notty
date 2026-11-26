#!/usr/bin/env python3
"""Launch the localhost-only setup service without third-party host packages."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'lib'))
from nosh.setup.web_host import main

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as error:
        print(f'nosh setup: {error}', file=sys.stderr)
        raise SystemExit(2)
