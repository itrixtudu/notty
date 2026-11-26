"""Materialize a project feature build only while its build process runs."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from nosh.configuration import compose
from nosh.setup import docker, image_metadata


def execute(repo, workspace, phase, workload, *, observed=False, run=subprocess.run):
    repo, workspace = Path(repo).resolve(), Path(workspace).resolve()
    image = workload['image']
    dockerfile = docker._project_path(workspace, image['dockerfile'], 'Dockerfile', directory=False)
    context = docker._project_path(workspace, image.get('context') or '.', 'build context', directory=True)
    with dockerfile.open('rb') as stream:
        encoded = stream.read(docker.MAX_DOCKERFILE_SIZE + 1)
    if len(encoded) > docker.MAX_DOCKERFILE_SIZE:
        raise ValueError('Dockerfile exceeded the composition limit')
    composed = compose.project_recipe(repo, encoded.decode('utf-8'),
                                      image_metadata.parse(encoded), image.get('target', ''))
    # Resolve the Nosh account before execution, including the selected base override.
    arguments = docker._derived_username_arguments(dockerfile, image.get('baseImage', ''))
    if not any(value.startswith('USERNAME=') for value in arguments):
        raise ValueError('Project features require a named Nosh base via ARG NOSH_IMAGE and FROM ${NOSH_IMAGE}')
    reference = docker._reference(image, tag=True)
    with tempfile.TemporaryDirectory(prefix='nosh-features-') as temporary:
        generated = Path(temporary) / 'Dockerfile'
        generated.write_text(composed)
        # Dockerfile-specific exclusions override the context's .dockerignore.
        ignore = Path(str(dockerfile) + '.dockerignore')
        if ignore.is_file():
            shutil.copyfile(ignore, Path(str(generated) + '.dockerignore'))
        resource_option = f'--build-context=nosh-feature-resources={repo}'
        if observed:
            argv = [str(repo / 'scripts/nosh.sh'), 'build', 'net', 'learn',
                    '--file', str(generated), '--tag', reference, '--target', 'nosh-composed',
                    *docker._http_capture_arguments(workload), *arguments, str(context), '--', resource_option]
        else:
            argv = ['docker', 'buildx', 'build', '--load', '--pull=false',
                    '--file', str(generated), '--tag', reference, '--target', 'nosh-composed',
                    *arguments, resource_option, str(context)]
        from nosh.tool_cache import required_tools
        if required_tools(generated, 'nosh-composed'):
            import sys
            argv = [sys.executable, '-I', '-S', str(repo / 'scripts/nosh-cache.py'),
                    'run', '--file', str(generated), '--target', 'nosh-composed',
                    *(('--observed',) if observed else ()), '--', *argv]
        return run(argv, cwd=workspace, check=False).returncode


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--workdir', required=True)
    parser.add_argument('--phase', required=True, choices=('dev', 'build', 'run'))
    parser.add_argument('--workload-json', required=True)
    parser.add_argument('--observed', action='store_true')
    args = parser.parse_args()
    try:
        return execute(args.repo, args.workdir, args.phase, json.loads(args.workload_json),
                       observed=args.observed)
    except (OSError, ValueError) as error:
        parser.exit(2, f'nosh features: {error}\n')
