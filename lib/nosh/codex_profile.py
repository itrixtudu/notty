"""Direct host Codex profile mounts, without copied state or input snapshots."""
import os
import json
from pathlib import Path

from nosh import codex_resources as resources

RESOURCES = json.loads((Path(__file__).resolve().parents[2] / 'config/codex-resources.json').read_text())['resources']


def policy(home, codex, workspace, modes=None, *, uid=None, target_home=None):
    uid = os.getuid() if uid is None else uid
    roots = {key: resources.canonical(value, uid) for key, value in
             [('home', home), ('codex', codex), ('workspace', workspace)]}
    profile = roots['codex']
    profile_info = resources.identity(profile, uid, 'directory')
    if roots['workspace'] == roots['home'] or roots['workspace'] in roots['home'].parents:
        raise ValueError('sharing the home directory or its ancestors as a workspace is refused')
    topology = resources.mount_topology()
    if resources.backing_overlap(roots['workspace'], profile, topology):
        raise ValueError('workspace must not overlap or alias the Codex profile')
    options = modes or {}
    modes = {key: options.get(key, default) for key, default in
             [('skills', 'ro'), ('settings', 'rw'), ('plugins', 'rw')]}
    if modes['skills'] not in ('ro', 'rw'):
        raise ValueError('external agent skills access must be ro or rw')
    if modes['settings'] != 'rw' or modes['plugins'] != 'rw':
        raise ValueError('Codex mounts the full host profile read/write; settings and plugins must be rw')
    target_home = Path(os.path.abspath(target_home or home))
    if any(c in str(target_home) for c in ':,\n\r\0\t'):
        raise ValueError('invalid workload home')
    mounts = [resources._resource(profile, target_home / '.codex', 'rw', 'profile', uid,
                                  enforcement='read-write-bind')]
    for entry in RESOURCES:
        root, relative = entry['root'], entry['path']
        source = resources.canonical(roots[root] / relative, uid)
        if not source.exists():
            continue
        resources.identity(source, uid, 'directory')
        if resources.backing_overlap(source, profile, topology):
            raise ValueError('external skills must not alias the Codex profile')
        target_base = target_home if root == 'home' else roots['workspace']
        mounts.append(resources._resource(source, target_base / relative, modes['skills'],
                                          'skills', uid, authority='host-operator',
                                          enforcement='read-only-bind' if modes['skills'] == 'ro' else 'read-write-bind'))
    return dict(version=3, home=str(roots['home']), codex=str(profile),
                workspace=str(roots['workspace']), target_home=str(target_home),
                modes=modes, resources=mounts,
                profile_identity={key: profile_info[key] for key in ('dev', 'ino', 'uid')},
                generation=resources._digest({'resources': mounts, 'workspace': str(roots['workspace'])}))


def validate_binds(manifest, binds):
    allowed = {(r['source'], r['target'], r['mode']) for r in manifest['resources']}
    workspace = manifest['workspace']
    allowed.update((workspace, workspace, mode) for mode in ('ro', 'rw'))
    for relative in ('.codex', '.agents', 'AGENTS.md', 'AGENTS.override.md'):
        source = str(Path(workspace) / relative)
        allowed.add((source, source, 'ro'))
    topology = resources.mount_topology()
    for bind in binds:
        fields = bind.split(':')
        if len(fields) not in (2, 3):
            raise ValueError('invalid bind mount')
        source, target = fields[:2]
        mode = fields[2] if len(fields) == 3 else 'rw'
        if (source, target, mode) in allowed:
            continue
        source, target = resources.canonical(source), Path(target)
        if resources.backing_overlap(source, Path(manifest['codex']), topology):
            raise ValueError('additional mount aliases the Codex profile')
        for entry in manifest['resources']:
            destination = Path(entry['target'])
            if target == destination or target in destination.parents or destination in target.parents:
                raise ValueError('additional mount overlaps a Codex resource')
