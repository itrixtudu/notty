#!/usr/bin/env python3
"""Explicitly register a verified local Burp image with the trusted Guard."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='immutable local sha256 image ID')
    parser.add_argument('--jar-sha256', required=True)
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error('run as your ordinary Docker-authorized user; only receipt installation uses sudo')
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', args.image) or not re.fullmatch(r'[a-f0-9]{64}', args.jar_sha256):
        parser.error('expected an immutable image ID and JAR checksum')
    images = json.loads(subprocess.check_output(['docker', 'image', 'inspect', args.image], text=True))
    if len(images) != 1 or images[0].get('Id') != args.image:
        raise ValueError('image identity mismatch')
    labels = images[0].get('Config', {}).get('Labels') or {}
    if labels.get('io.notty.burp.ui-abi') != '1' or labels.get('io.notty.burp.version') != '2026.11.1' or labels.get('io.notty.burp.jar-sha256') != args.jar_sha256:
        raise ValueError('image does not match the expected Burp contract and JAR identity')
    with tempfile.TemporaryDirectory(prefix='nosh-burp-receipt-') as directory:
        receipt = Path(directory) / 'burp-image.json'
        receipt.write_text(json.dumps({'imageId': args.image, 'jarSha256': args.jar_sha256}) + '\n')
        receipt.chmod(0o600)
        # No arbitrary destination or command is accepted. Standard sudo approval
        # covers installation; no sudoers authorization is added by this helper.
        subprocess.run(['sudo', 'install', '-d', '-o', 'root', '-g', 'root', '-m', '0755', '/etc/nosh-guard'], check=True)
        subprocess.run(['sudo', 'install', '-o', 'root', '-g', 'root', '-m', '0644', str(receipt), '/etc/nosh-guard/burp-image.json'], check=True)
    print('Registered local Burp image: ' + args.image)

if __name__ == '__main__':
    main()
