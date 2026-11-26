#!/usr/bin/env python3
"""Read only root-owned Burp receipts from the fixed Guard state directory."""
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path('/var/lib/nosh-guard/burp')
CAPTURE = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z')

def inventory(root=ROOT, owner=0):
    # root/owner arguments exist solely for isolated fixture tests, not the CLI.
    parents = (root, *root.parents) if root == ROOT else (root, root.parent)
    for parent in reversed(parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            return []
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & (0o077 if parent == root else 0o022):
            raise ValueError('unsafe Burp inventory directory: ' + str(parent))
    records = []
    for directory in sorted(root.iterdir()):
        if not CAPTURE.fullmatch(directory.name):
            raise ValueError('unexpected Burp inventory entry: ' + str(directory))
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077:
            raise ValueError('unsafe Burp capture directory: ' + str(directory))
        descriptor = os.open(directory / 'session.json', os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 1024 * 1024:
                raise ValueError('unsafe Burp ownership receipt: ' + str(directory))
            record = json.load(stream)
        if (not isinstance(record, dict) or record.get('schemaVersion') != 1 or record.get('provider') != 'burp'
                or record.get('captureId') != directory.name or record.get('root') != str(directory)
                or type(record.get('ownerUid')) is not int or record['ownerUid'] < 0):
            raise ValueError('invalid Burp ownership receipt: ' + str(directory))
        records.append(record)
    return records

if __name__ == '__main__':
    if len(sys.argv) != 1 or os.getuid() != 0:
        raise SystemExit('root read-only inventory takes no arguments')
    try:
        print(json.dumps({'captures': inventory()}))
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
