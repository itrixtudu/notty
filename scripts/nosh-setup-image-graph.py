#!/usr/bin/env python3
"""Compose a reusable image and its prerequisites from the saved Setup graph."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.setup.image_graph_build import main

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('Image composition interrupted; completed images were retained.', file=sys.stderr)
        raise SystemExit(130)
    except (ValueError, OSError) as error:
        print(f'nosh images: {error}', file=sys.stderr)
        raise SystemExit(2)
