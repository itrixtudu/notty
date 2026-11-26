#!/usr/bin/env python3
"""Print the initialized home of a selected local container image."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'lib'))
from nosh.image_home import image_home

if __name__ == '__main__':
    try:
        print(image_home(sys.argv[1]))
    except (OSError, ValueError, IndexError) as error:
        print(f'nosh: {error}', file=sys.stderr)
        sys.exit(1)
