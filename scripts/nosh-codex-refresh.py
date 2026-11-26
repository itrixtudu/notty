#!/usr/bin/env python3
"""Reject the obsolete unconditional config-refresh entrypoint."""
import sys


def main(argv=None):
    print('Config changes are reviewed automatically when you run Nosh. '
          'Use nosh refresh installation for reinstall workflows.', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
