#!/usr/bin/env python3
"""Execute a planned DEV session, or expose personal argv to the Bash launcher."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'lib'))
from nosh.setup import actions, aliases, defaults
from nosh.diagnostics import emit, LaunchDiagnostic


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--default-json', action='store_true')
    parser.add_argument('--resume-json', action='store_true')
    parser.add_argument('--shell', action='store_true')
    parser.add_argument('--attach-only', action='store_true')
    parser.add_argument('--run-json')
    parser.add_argument('--session-json')
    parser.add_argument('--inspection-json', type=json.loads)
    parser.add_argument('--workdir', type=Path)
    args = parser.parse_args()
    if args.resume_json:
        command = ['/bin/bash', '-c',
                   'if [[ -n "${NOSH_TOOL_POLICY_REVISION:-}" ]]; then exec codex resume; '
                   'fi; exec codex resume --dangerously-bypass-approvals-and-sandbox']
        print(json.dumps(defaults.session_command(command, 'project',
                         aliases=aliases.effective(args.workdir))))
        return 0
    if args.default_json:
        command, source = defaults.resolve({}, shell=args.shell)
        print(json.dumps(defaults.session_command(command, source,
                         aliases=aliases.effective(args.workdir))))
        return 0
    if args.inspection_json and args.run_json and args.workdir and not args.session_json:
        return actions.run_ordinary_inspected(json.loads(args.run_json), args.workdir, args.inspection_json).returncode
    if not args.run_json or not args.session_json or not args.workdir:
        parser.error('session execution requires a workload and working directory')
    result = actions.run_dev_session(json.loads(args.run_json), args.workdir,
                                     json.loads(args.session_json), attach_only=args.attach_only,
                                     inspection=args.inspection_json)
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        emit(LaunchDiagnostic('Session startup interrupted',
                              found=('Received Ctrl+C; final container state has not been verified.',),
                              why='The caller stopped waiting for startup.',
                              next_steps=('Run docker ps -a to inspect any container already created before retrying.',),
                              expected='The previous launch state is known before another attempt.'))
        sys.exit(130)
    except (OSError, ValueError) as error:
        emit(error, next_steps=('Run nosh status --no-prompt in this workspace to inspect its current launch configuration.',))
        sys.exit(1)
