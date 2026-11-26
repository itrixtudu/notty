#!/usr/bin/env python3
"""Render a host shell refusal without writing to the launch result stream."""

from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.diagnostics import emit


if __name__ == '__main__':
    emit(ValueError(sys.argv[1] if len(sys.argv) > 1 else 'The launcher stopped without a reason.'),
         operation='launch',
         next_steps=('Resolve the condition above. Run nosh status --no-prompt in this workspace to inspect configuration, or nosh --help to check command options.',))
