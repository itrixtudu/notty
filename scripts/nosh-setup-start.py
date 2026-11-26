#!/usr/bin/env python3
"""Check the selected Guard deployment and offer recovery before guarded startup."""

import argparse
from pathlib import Path
import json
import subprocess
import sys

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'lib'))
from nosh.setup.admission import start
from nosh.diagnostics import emit, LaunchDiagnostic


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workdir', required=True, type=Path)
    parser.add_argument('--phase', required=True, choices=('dev', 'run'))
    parser.add_argument('--workload-json', required=True)
    args = parser.parse_args()
    return start(REPO, args.workdir.resolve(), args.phase, json.loads(args.workload_json))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, EOFError, subprocess.SubprocessError) as error:
        emit(error, operation='guarded startup',
             next_steps=('Run nosh status --no-prompt and docker ps -a to inspect the selected deployment and any containers already created before retrying.',))
        sys.exit(1)
    except KeyboardInterrupt:
        emit(LaunchDiagnostic('Guarded startup interrupted',
                              found=('Received Ctrl+C; final container state has not been verified.',),
                              why='The caller stopped waiting for startup; this does not establish whether Guard created a container.',
                              next_steps=('Run nosh status --no-prompt and docker ps -a to inspect the previous launch before retrying.',),
                              expected='The previous launch state is known before another attempt.'))
        sys.exit(130)
