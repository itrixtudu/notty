#!/usr/bin/env python3
"""Offline Docker acceptance using tiny fixture distributions, never upstream tools."""
import argparse
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'lib'))
from nosh import tool_cache as cache
from nosh.configuration import compose

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--real', action='store_true', help='verify existing real bundles without downloading')
args = parser.parse_args()
image = os.environ.get('NOSH_CACHE_SMOKE_IMAGE', 'nosh-dev:latest')
# Inspection must succeed before any build, preventing acquisition of a missing image.
user = subprocess.check_output(['docker', 'image', 'inspect', '--format', '{{.Config.User}}', image], text=True).strip()
if not user or user.isdigit():
    raise SystemExit('Provide a local Nosh image with a named user via NOSH_CACHE_SMOKE_IMAGE.')
with tempfile.TemporaryDirectory(prefix='nosh-tool-cache-smoke-') as temporary:
    root = Path(temporary)
    if not args.real:
        os.environ.update(XDG_CACHE_HOME=str(root / 'cache'), XDG_CONFIG_HOME=str(root / 'config'),
                          NOSH_TOOL_CACHE_MODE='cache-only')
        with cache.locked() as directory:
            for tool, executable in (('codex', 'codex'), ('antigravity', 'agy'), ('ollama', 'ollama')):
                identifier = uuid.uuid4().hex
                files = directory / identifier / 'files'
                (files / 'bin').mkdir(parents=True)
                binary = files / 'bin' / executable
                binary.write_text('#!/bin/sh\necho "' + tool + ' fixture-1"\n')
                binary.chmod(0o755)
                (files / 'version.txt').write_text('fixture-1')
                if tool == 'codex':
                    relative = 'packages/standalone/releases/fixture/bin/codex'
                    installed = files / 'opt/codex' / relative
                    installed.parent.mkdir(parents=True)
                    installed.write_bytes(binary.read_bytes())
                    installed.chmod(0o755)
                    (files / 'entrypoint.txt').write_text(relative)

                extra = files / ('opt/codex/packages' if tool == 'codex' else 'lib/ollama')
                extra.mkdir(parents=True, exist_ok=True)
                (extra / 'fixture.txt').write_text('fixture')
                cache.atomic_json(files.parent / 'receipt.json', {'format': 1, 'tool': tool,
                    'platform': cache.target_platform(), 'version': 'fixture-1', 'files': cache.inventory(files)})
                cache.atomic_json(directory / (tool + '-' + cache.target_platform().replace('/', '-') + '.json'), {'id': identifier})
    os.environ['NOSH_TOOL_CACHE_MODE'] = 'cache-only'
    expected = {}
    with cache.locked() as directory:
        for tool in cache.TOOLS:
            entry = cache.current(directory, tool, cache.target_platform())
            if entry is None:
                raise SystemExit(f'Provide cached {tool} first with nosh cache fetch {tool}.')
            expected[tool] = entry[1]['version'] if args.real else tool + ' fixture-1'
    dockerfile = root / 'Dockerfile'
    checks = ' && '.join('test "$(' + executable + ' --version)" = ' + shlex.quote(expected[tool])
                         for tool, executable in (('codex', 'codex'), ('antigravity', 'agy'), ('ollama', 'ollama')))
    dockerfile.write_text(compose.project_recipe(REPO, 'FROM ' + image + '\n', list(cache.TOOLS))
                          + '\nRUN ' + checks + '\n')
    tag = 'nosh-cache-smoke:' + uuid.uuid4().hex
    try:
        for _ in range(2):
            status = cache.run_build(dockerfile, 'nosh-composed', ['docker', 'buildx', 'build',
                '--builder', 'default', '--load', '--pull=false', '--network=none', '--no-cache',
                '--build-arg', 'USERNAME=' + user, '--file', str(dockerfile), '--target', 'nosh-composed',
                '--tag', tag, str(root)])
            if status:
                raise SystemExit(status)
        print('PASS: cache-only feature composition and repeat rebuild with installer networking disabled')
    finally:
        subprocess.run(['docker', 'image', 'rm', tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
