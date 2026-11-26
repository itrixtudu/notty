#!/usr/bin/env python3
"""Resolve and check the ordinary Docker launcher's inspection selection."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh import inspection
from nosh.setup import model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('resolve', 'check'))
    parser.add_argument('--workdir', required=True)
    parser.add_argument('--phase', choices=('dev', 'run'), required=True)
    parser.add_argument('--provider', choices=('none', 'mitmproxy', 'burp'))
    parser.add_argument('--failure-mode', choices=('best-effort', 'required'))
    parser.add_argument('--container')
    args = parser.parse_args()
    document = model.load_document(args.workdir, create=False)
    config = dict((document or {}).get('workloads', {}).get(args.phase, {}).get('runtimeHttpInspection', {}))
    if args.provider is not None:
        config['provider'] = args.provider
    if args.failure_mode is not None:
        config['failureMode'] = args.failure_mode
    config = inspection.normalize(config)
    enabled = config['provider'] != 'none'
    if args.action == 'resolve':
        if enabled:
            print(inspection.fingerprint(config))
            print(json.dumps(config, separators=(',', ':')))
        return
    result = subprocess.run(['docker', 'container', 'inspect', '--', args.container], check=True,
                            capture_output=True, text=True)
    container = json.loads(result.stdout)[0]
    labels = container['Config'].get('Labels') or {}
    if labels.get(inspection.CONFIG_LABEL) != (inspection.fingerprint(config) if enabled else None):
        raise ValueError(f'HTTP inspection settings differ from capture {labels.get(inspection.CAPTURE_LABEL, "disabled")}. '
                         'Reattach with the same settings or preserve needed files and recreate the workload.')
    if enabled:
        capture = labels.get(inspection.CAPTURE_LABEL)
        receipt = inspection.command(['status', '--id', capture])
        if receipt.get('containerId') != container['Id'] or not container['State'].get('Running'):
            raise ValueError(f'Capture {capture} has ended. Recreate the workload to start a new inspection session.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
