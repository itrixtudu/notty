import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import sys
sys.dont_write_bytecode = True
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('policy', Path(__file__).parents[1] / 'scripts/nosh-tool-policy.py')
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.live_mock = patch.object(policy, 'verify_live_mounts')
        self.live_mock.start()
        self.addCleanup(self.live_mock.stop)
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / 'work'
        self.workspace.mkdir()
        self.store = policy.Store(self.root / 'authority', os.getuid())
        self.environment = dict(kind='NoshEnvironmentPolicy', schemaVersion=1, snapshotDigest='sha256:' + 'a' * 64,
            proposalDigest='sha256:' + 'b' * 64, workspace=str(self.workspace), workload='dev', allowImplementation=True,
            defaultMode='read-only', policyReadOnly=True, toolSelectionsInformational=True,
            limitations=list(policy.LIMITATIONS), reviewer='Reviewer', acknowledged=True, approvedAt='2026-10-04T00:00:00Z')
        self.data = policy.encoded(self.environment)
        self.revision = policy.digest(self.data)
        self.store.activate(self.workspace, self.environment, self.data, self.revision)

    def tearDown(self):
        self.temporary.cleanup()

    def base(self):
        return {'Env': ['HOME=/home/agent'], 'HostConfig': {'Binds': [f'{self.workspace}:{self.workspace}:rw']}}

    def test_deactivate_preserves_revision_and_missing_selector_is_disabled(self):
        planned = self.store.deactivate(self.workspace, dry_run=True)
        self.assertTrue(planned['changed'])
        self.assertEqual(self.store.load(self.workspace)['revision'], self.revision)
        result = self.store.deactivate(self.workspace)
        self.assertTrue(result['changed'])
        self.assertIsNone(self.store.load(self.workspace))
        self.assertEqual(self.store.load(self.workspace, revision=self.revision)['revision'], self.revision)
        self.assertFalse(self.store.deactivate(self.workspace)['changed'])

    def test_tool_activity_proposal_migration_preserves_legacy_provenance(self):
        legacy = {'kind': 'NoshToolReviewProposal', 'schemaVersion': 1, 'enforcing': False,
                  'snapshotDigest': 'sha256:' + 'a' * 64, 'reviewer': 'Reviewer', 'acknowledged': True,
                  'completedAt': '2026-10-07T00:00:00.000Z',
                  'decisions': {'one': {'choice': 'read-only', 'note': ''},
                                'two': {'choice': 'exclude', 'note': 'inspect'}}}
        migrated = policy.normalize_tool_proposal(legacy)
        self.assertEqual(migrated['schemaVersion'], 2)
        self.assertEqual(migrated['decisions']['one'],
                         {'choice': 'expected', 'note': '', 'legacyChoice': 'read-only'})
        self.assertEqual(migrated['decisions']['two'],
                         {'choice': 'investigate', 'note': 'inspect', 'legacyChoice': 'exclude'})
        with self.assertRaises(ValueError):
            policy.normalize_tool_proposal({**legacy, 'schemaVersion': 2,
                                            'decisions': {'one': {'choice': 'exclude', 'note': ''}}})
        with self.assertRaises(ValueError):
            policy.normalize_tool_proposal({**legacy, 'schemaVersion': 2,
                                            'decisions': {'one': {'choice': 'expected',
                                                                  'legacyChoice': 'exclude',
                                                                  'note': ''}}})

    def adapted(self, mode=None):
        return policy.adapt_spec(self.base(), self.workspace, mode, self.store)

    def codex_spec(self):
        home = self.root / 'home'
        profile = home / '.codex'
        profile.mkdir(parents=True, mode=0o700)
        for name, content in [('auth.json', '{"synthetic":true}'),
                              ('config.toml', '# synthetic settings'),
                              ('planning.config.toml', '# synthetic planning settings'),
                              ('history.jsonl', '{"syntheticHistory":true}\n')]:
            (profile / name).write_text(content)
            (profile / name).chmod(0o600)
        (profile / 'skills').mkdir(mode=0o700)
        (profile / 'sessions').mkdir(mode=0o700)
        (self.workspace / '.agents/skills').mkdir(parents=True, mode=0o700)
        planned = policy.codex_profile.policy(home, profile, self.workspace, {'skills': 'rw'})
        manifest = policy.codex_profile.policy(home, profile, self.workspace,
            {'skills': 'rw'}, target_home='/home/agent')
        spec = self.base()
        spec['Env'].append('CODEX_HOME=/home/agent/.codex')
        spec['Labels'] = {'io.notty.codex.' + key: value for key, value in {
            'version': '3', 'profile': manifest['codex'], 'host-home': manifest['home'],
            'target-home': manifest['target_home'], 'generation': manifest['generation'],
            'resources': ','.join(manifest['modes'][key] for key in ('skills', 'settings', 'plugins')),
        }.items()}
        spec['HostConfig']['Binds'].extend(
            f'{item["source"]}:{item["target"]}:{item["mode"]}' for item in manifest['resources'])
        return spec, manifest

    def audit_spec(self):
        directory = Path(tempfile.mkdtemp(prefix='forwarded-audit-', dir=self.root))
        source = directory / 'audit.sock'
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(source))
        source.chmod(0o600)
        self.addCleanup(listener.close)
        self.addCleanup(source.unlink, missing_ok=True)
        workspace_key = hashlib.sha256(str(self.workspace.resolve()).encode()).hexdigest()
        spec = self.base()
        spec['Env'].extend([
            'NOSH_AUDIT_SOCKET=/run/nosh-audit.sock',
            'NOSH_AUDIT_RUN_ID=qemu-fixture',
            f'NOSH_AUDIT_WORKSPACE_KEY={workspace_key}',
            'NOSH_AUDIT_REQUIRED=true',
        ])
        spec['Labels'] = {'io.notty.audit.transport': 'ssh-streamlocal-v1'}
        spec['HostConfig']['Binds'].append(f'{source}:/run/nosh-audit.sock:ro')
        return spec, source

    def inspected(self, spec):
        return {'Config': {key: spec[key] for key in ('Env', 'Labels', 'User')}, 'HostConfig': spec['HostConfig'],
            'Mounts': [dict(Type='bind', Source=s, Destination=t, RW=m == 'rw') for s, t, m in
                       (value.split(':') for value in spec['HostConfig']['Binds'])]}

    def test_modes_keep_policy_readonly_and_isolate_agent_state(self):
        for mode in ('read-only', 'implementation'):
            spec = self.adapted(mode)
            inspected = self.inspected(spec)
            self.assertTrue(policy.verify_container(inspected, self.workspace, mode, self.store)['verified'])
            self.assertIn(f'{self.workspace}:{self.workspace}:' + ('ro' if mode == 'read-only' else 'rw'), spec['HostConfig']['Binds'])
            mount = next(m for m in inspected['Mounts'] if m['Destination'] == policy.DESTINATION)
            self.assertFalse(mount['RW'])
            self.assertTrue(spec['HostConfig']['ReadonlyRootfs'])
            self.assertEqual(spec['Healthcheck'], {'Test': ['NONE']})
            self.assertEqual(spec['HostConfig']['CapDrop'], ['ALL'])
            self.assertIn('CODEX_HOME=' + policy.RUNTIME + '/codex', spec['Env'])

    def test_applied_policy_preserves_composed_codex_inputs_and_mutable_state(self):
        original, manifest = self.codex_spec()
        extra = self.root / 'extra'
        extra.mkdir()
        original['HostConfig']['Binds'].append(f'{extra}:/extra:rw')
        expected = {f'{item["source"]}:{item["target"]}:{item["mode"]}' for item in manifest['resources']}
        for mode in ('read-only', 'implementation'):
            with self.subTest(mode=mode):
                adapted = policy.adapt_spec(copy.deepcopy(original), self.workspace, mode, self.store)
                self.assertTrue(expected.issubset(set(adapted['HostConfig']['Binds'])))
                self.assertIn('CODEX_HOME=/home/agent/.codex', adapted['Env'])
                self.assertIn(f'{extra}:/extra:ro', adapted['HostConfig']['Binds'])
                self.assertFalse(any(policy.RUNTIME + '/codex' in bind or 'empty-auth.json' in bind
                                     or 'empty-config.toml' in bind for bind in adapted['HostConfig']['Binds']))
                self.assertEqual((Path(manifest['codex']) / 'history.jsonl').read_text(),
                                 '{"syntheticHistory":true}\n')
                (Path(manifest['codex']) / 'new-state').write_text('mutable')
                self.assertTrue(policy.verify_container(self.inspected(adapted), self.workspace,
                                                       mode, self.store)['verified'])

    def test_applied_policy_preserves_full_writable_profile(self):
        original, manifest = self.codex_spec()
        shared = f"{manifest['codex']}:/home/agent/.codex:rw"
        for mode in ('read-only', 'implementation'):
            adapted = policy.adapt_spec(copy.deepcopy(original), self.workspace, mode, self.store)
            self.assertIn(shared, adapted['HostConfig']['Binds'])
            self.assertTrue(policy.verify_container(self.inspected(adapted), self.workspace,
                                                   mode, self.store)['verified'])
        original['Labels']['io.notty.codex.version'] = '2'
        with self.assertRaises(ValueError):
            policy.adapt_spec(original, self.workspace, 'read-only', self.store)

    def test_applied_policy_rejects_changed_or_aliased_codex_resources(self):
        original, manifest = self.codex_spec()
        auth = next(item for item in manifest['resources'] if item['category'] == 'profile')
        auth_bind = f'{auth["source"]}:{auth["target"]}:rw'
        for mutation in ('missing', 'writable', 'profile-alias', 'state-alias', 'wrong-home', 'missing-host-home'):
            spec = copy.deepcopy(original)
            if mutation == 'missing':
                spec['HostConfig']['Binds'].remove(auth_bind)
            elif mutation == 'writable':
                spec['HostConfig']['Binds'][spec['HostConfig']['Binds'].index(auth_bind)] = auth_bind[:-2] + 'ro'
            elif mutation == 'profile-alias':
                spec['HostConfig']['Binds'].append(f'{manifest["codex"]}:/alias:rw')
            elif mutation == 'state-alias':
                spec['HostConfig']['Binds'].append(f'{manifest["codex"]}:/alias:rw')
            elif mutation == 'wrong-home':
                spec['Env'][-1] = 'CODEX_HOME=/elsewhere'
            else:
                del spec['Labels']['io.notty.codex.host-home']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                policy.adapt_spec(spec, self.workspace, store=self.store)
        adapted = policy.adapt_spec(copy.deepcopy(original), self.workspace, store=self.store)
        inspected = self.inspected(adapted)
        inspected['Mounts'].append(dict(Type='bind', Source=manifest['codex'], Destination='/alias', RW=True))
        inspected['Config']['Labels'][policy.LABEL + 'mount-digest'] = policy.digest(policy.encoded(sorted(
            f'{item["Source"]}:{item["Destination"]}:' + ('rw' if item['RW'] else 'ro') for item in inspected['Mounts'])))
        with self.assertRaises(ValueError):
            policy.verify_container(inspected, self.workspace, store=self.store)
        Path(auth['source']).rename(Path(auth['source']).with_name('old-profile'))
        Path(auth['source']).mkdir()
        with self.assertRaisesRegex(ValueError, 'generation|identity'):
            policy.verify_container(self.inspected(adapted), self.workspace, store=self.store)

    def test_protected_launches_use_gate_without_an_applied_tool_policy(self):
        empty = policy.Store(self.root / 'empty', os.getuid())
        for marker in ('io.notty.codex.version=2',
                       'NOSH_CODEX_QEMU_PROJECTION=/run/nosh-codex-projection.json'):
            flag = '--label' if marker.startswith('io.') else '--env'
            arguments = ['run', '-d', '--name', 'test', flag, marker, 'image', 'sleep', '10']
            with self.subTest(marker=marker), patch.object(policy.codex_launch, 'gated_launch', return_value='protected') as gate:
                with patch.object(policy, 'docker', side_effect=AssertionError('ungated launch')):
                    self.assertEqual(policy.launch_container(arguments, self.workspace, store=empty), 'protected')
                gate.assert_called_once()
                self.assertEqual(gate.call_args.args[:2], (arguments, self.workspace))

    def test_qemu_contract_preserves_exact_host_projection_and_rejects_aliases(self):
        from nosh import runtime_pair
        resources = (
            ('/run/nosh-codex-state', '/home/agent/.codex', 'rw'),
            ('/run/nosh-codex-inputs/auth.json', '/home/agent/.codex/auth.json', 'ro'),
            ('/run/nosh-codex-inputs/config.toml', '/home/agent/.codex/config.toml', 'ro'),
        )
        config = {'Labels': {policy.codex_launch.GATE_LABEL: '1'}, 'Env': [
            'CODEX_HOME=/home/agent/.codex',
            'NOSH_CODEX_QEMU_PROJECTION=/run/nosh-codex-projection.json',
            'NOSH_CODEX_INPUT_GENERATION=' + 'a' * 64,
        ]}
        binds = [':'.join(entry) for entry in resources]
        # The projection reader has separate root-owner/generation validation;
        # this fixture exercises its contract at the tool-policy boundary.
        with patch.object(runtime_pair, '_qemu_projection', return_value=resources):
            self.assertEqual(policy.codex_mount_contract(config, self.workspace, os.getuid(), binds), set(resources))
            for extra in ('/run/nosh-codex-inputs:/alias:ro',
                          '/run/nosh-codex-state:/alias:rw',
                          '/tmp:/home/agent/.codex/config.toml:ro'):
                with self.subTest(extra=extra), self.assertRaises(ValueError):
                    policy.codex_mount_contract(config, self.workspace, os.getuid(), [*binds, extra])
            with self.assertRaises(ValueError):
                policy.codex_mount_contract(config, self.workspace, os.getuid(), binds[:-1])

    def test_applied_codex_launch_verifies_generation_before_releasing_gate(self):
        source, manifest = self.codex_spec()
        arguments = ['run', '-d', '--name', 'test']
        for bind in source['HostConfig']['Binds']:
            arguments.extend(('--volume', bind))
        for entry in source['Env']:
            arguments.extend(('--env', entry))
        for key, value in source['Labels'].items():
            arguments.extend(('--label', key + '=' + value))
        arguments.extend(('image', 'sleep', '10'))
        adapted = policy.adapt_spec(copy.deepcopy(source), self.workspace, store=self.store)
        adapted['Labels'][policy.codex_launch.GATE_LABEL] = '1'
        called = []
        def docker(*args):
            called.append(args)
            if args[:2] == ('image', 'inspect'): return json.dumps([{'Config': {}}])
            if args[0] == 'create': return 'protected-id'
            if args[0] == 'inspect': return json.dumps([self.inspected(adapted)])
            return ''
        with patch.object(policy, 'docker', docker):
            self.assertEqual(policy.launch_container(arguments, self.workspace, store=self.store), 'protected-id')
        self.assertEqual([call[0] for call in called], ['image', 'create', 'start', 'inspect', 'exec'])
        self.assertIn('io.notty.codex.release-gate=1', called[1])
        auth = next(item for item in manifest['resources'] if item['category'] == 'profile')
        called.clear()
        def changed_docker(*args):
            result = docker(*args)
            if args[0] == 'start':
                Path(auth['source']).rename(Path(auth['source']).with_name('old-profile'))
                Path(auth['source']).mkdir()
            return result
        with patch.object(policy, 'docker', changed_docker):
            with self.assertRaisesRegex(ValueError, 'generation|identity'):
                policy.launch_container(arguments, self.workspace, store=self.store)
        self.assertEqual(called[-1], ('rm', '--force', 'protected-id'))
        self.assertFalse(any(call[0] == 'exec' for call in called))

    def test_applied_policy_accepts_setup_bind_mounts_and_safe_container_options(self):
        from nosh.setup import docker as setup_docker
        _, manifest = self.codex_spec()
        workload = {'image': {'source': 'existing', 'reference': 'fixture-image'},
                    'mode': 'unmanaged', 'agentState': ['codex'], 'command': ['sleep', '10']}
        with patch('pathlib.Path.home', return_value=Path(manifest['home'])), \
                patch.object(setup_docker, 'image_home', return_value='/home/agent'):
            arguments = list(setup_docker._plain_run_argv(self.workspace, 'dev', workload))[1:]
        arguments[1:1] = ['--detach', '--init', '--user', f'{os.getuid()}:{os.getgid()}']
        calls, adapted = [], []
        adapt_spec = policy.adapt_spec
        def adapt(*args, **kwargs):
            result = adapt_spec(*args, **kwargs)
            adapted.append(result)
            return result
        def docker(*args):
            calls.append(args)
            if args[:2] == ('image', 'inspect'): return json.dumps([{'Config': {}}])
            if args[0] == 'create': return 'setup-id'
            if args[0] == 'inspect': return json.dumps([self.inspected(adapted[0])])
            return ''
        with patch.object(policy, 'docker', docker), patch.object(policy, 'adapt_spec', adapt):
            self.assertEqual(policy.launch_container(arguments, self.workspace, store=self.store), 'setup-id')
        create = next(call for call in calls if call[0] == 'create')
        for flag in ('--rm', '-i', '--init'):
            self.assertIn(flag, create)
        self.assertEqual(create.count('--user'), 1)
        self.assertEqual(create[create.index('--user') + 1], f'{os.getuid()}:{os.getgid()}')
        self.assertIn(f'{self.workspace}:{self.workspace}:ro', create)
        self.assertIn(f'{manifest["codex"]}:/home/agent/.codex:rw', create)
        self.assertNotIn(f'{manifest["codex"]}/auth.json:/home/agent/.codex/auth.json:ro', create)
        self.assertEqual(calls[-1][:2], ('exec', '--user'))

    def test_policy_mount_parser_preserves_readonly_and_refuses_extra_mount_permissions(self):
        self.assertEqual(policy.policy_bind_mount('type=bind,source=/host,target=/guest,readonly'), '/host:/guest:ro')
        self.assertEqual(policy.policy_bind_mount('type=bind,src=/host,dst=/guest,readonly=true'), '/host:/guest:ro')
        self.assertEqual(policy.policy_bind_mount('type=bind,src=/host,destination=/guest,readonly=false'), '/host:/guest:rw')
        for mount in ('type=volume,source=name,target=/guest',
                      'type=bind,source=/host,src=/other,target=/guest',
                      'type=bind,source=/host,target=/guest,bind-propagation=rshared',
                      'type=bind,source=/host,target=/guest,readonly=unknown'):
            with self.subTest(mount=mount), self.assertRaises(ValueError):
                policy.policy_bind_mount(mount)
        for flag, value in (('--user', '0:0'), ('--device', '/dev/dri'), ('--group-add', '0')):
            with self.subTest(flag=flag), patch.object(policy, 'docker') as docker:
                with self.assertRaises(ValueError):
                    policy.launch_container(['run', '--name', 'test', flag, value, 'image'], self.workspace, store=self.store)
                docker.assert_not_called()

    def test_exact_forwarded_audit_capability_is_preserved_and_verified(self):
        source, socket_path = self.audit_spec()
        adapted = policy.adapt_spec(source, self.workspace, store=self.store)
        self.assertIn(f'{socket_path}:/run/nosh-audit.sock:ro', adapted['HostConfig']['Binds'])
        inspected = self.inspected(adapted)
        self.assertTrue(policy.verify_container(
            inspected, self.workspace, store=self.store)['verified'])

        tampered = copy.deepcopy(inspected)
        tampered['Config']['Env'] = [
            'NOSH_AUDIT_RUN_ID=invalid/run' if entry.startswith('NOSH_AUDIT_RUN_ID=') else entry
            for entry in tampered['Config']['Env']
        ]
        with self.assertRaisesRegex(ValueError, 'bound run/workspace'):
            policy.verify_container(tampered, self.workspace, store=self.store)

    def test_pair_sockets_preserve_policy_and_only_allow_exact_broker_write_mount(self):
        spec = self.adapted()
        spec['Labels']['io.notty.pair.role'] = 'workload'
        directory = self.root / 'pair'
        directory.mkdir(mode=0o700)
        contract = {}
        for name, writable in (('workload', True), ('client', False), ('collab', False)):
            source = directory / name
            source.mkdir(mode=0o700)
            target = '/run/notty-' + name
            contract[target] = {'source': str(source), 'writable': writable}
            spec['HostConfig']['Binds'].append(f'{source}:{target}:' + ('rw' if writable else 'ro'))
        spec['Labels'][policy.LABEL + 'mount-digest'] = policy.digest(policy.encoded(sorted(spec['HostConfig']['Binds'])))
        inspected = self.inspected(spec)
        self.assertTrue(policy.verify_container(inspected, self.workspace, store=self.store, pair_mounts=contract)['verified'])
        altered = copy.deepcopy(inspected)
        next(m for m in altered['Mounts'] if m['Destination'] == '/run/notty-client')['RW'] = True
        with self.assertRaisesRegex(ValueError, 'socket mount'):
            policy.verify_container(altered, self.workspace, store=self.store, pair_mounts=contract)
        with self.assertRaisesRegex(ValueError, 'socket contract'):
            policy.verify_container(inspected, self.workspace, store=self.store,
                                    pair_mounts={**contract, '/var/lib/notty': contract['/run/notty-workload']})

    def test_forwarded_audit_capability_rejects_broader_socket_access(self):
        for mutation in ('writable', 'other-target', 'broad-mode', 'missing-label',
                         'wrong-workspace', 'dot-run'):
            source, socket_path = self.audit_spec()
            if mutation == 'writable':
                source['HostConfig']['Binds'][-1] = f'{socket_path}:/run/nosh-audit.sock:rw'
            elif mutation == 'other-target':
                source['HostConfig']['Binds'][-1] = f'{socket_path}:/run/other.sock:ro'
            elif mutation == 'broad-mode':
                socket_path.chmod(0o660)
            elif mutation == 'missing-label':
                source['Labels'].clear()
            elif mutation == 'wrong-workspace':
                source['Env'] = [
                    'NOSH_AUDIT_WORKSPACE_KEY=' + 'f' * 64
                    if entry.startswith('NOSH_AUDIT_WORKSPACE_KEY=') else entry
                    for entry in source['Env']
                ]
            else:
                source['Env'] = [
                    'NOSH_AUDIT_RUN_ID=..'
                    if entry.startswith('NOSH_AUDIT_RUN_ID=') else entry
                    for entry in source['Env']
                ]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                policy.adapt_spec(source, self.workspace, store=self.store)

    def test_tampered_live_mount_and_privileges_rejected(self):
        for mutation in ('policy-write', 'workspace-write', 'privileged', 'extra-volume', 'extra-tmpfs'):
            inspected = self.inspected(self.adapted())
            if mutation == 'policy-write':
                next(m for m in inspected['Mounts'] if m['Destination'] == policy.DESTINATION)['RW'] = True
            elif mutation == 'workspace-write': inspected['Mounts'][0]['RW'] = True
            elif mutation == 'privileged': inspected['HostConfig']['Privileged'] = True
            elif mutation == 'extra-volume': inspected['Mounts'].append(dict(Type='volume', Destination='/escape', RW=True))
            else: inspected['Mounts'].append(dict(Type='tmpfs', Destination=policy.DESTINATION, RW=True))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                policy.verify_container(inspected, self.workspace, store=self.store)

    def test_unsupported_privileges_and_aliases_rejected(self):
        for key, value in [('Privileged', True), ('CapAdd', ['SYS_ADMIN']), ('NetworkMode', 'host'),
                           ('Devices', [{}]), ('DeviceRequests', [{}]), ('VolumesFrom', ['other']),
                           ('SecurityOpt', ['seccomp=unconfined'])]:
            spec = self.base()
            spec['HostConfig'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                policy.adapt_spec(spec, self.workspace, store=self.store)
        for source, target in [(self.store.root, '/alias'), (self.workspace, '/etc/nosh'),
                               (self.workspace, policy.RUNTIME), (self.workspace, '/bin'),
                               (self.workspace, '/run/nosh-tool-policy-ready'), (self.workspace, '/run/nosh-guard')]:
            spec = self.base()
            spec['HostConfig']['Binds'].append(f'{source}:{target}:rw')
            with self.assertRaises(ValueError): policy.adapt_spec(spec, self.workspace, store=self.store)

    def test_old_container_remains_pinned_and_explicit_mode_change_fails(self):
        old = self.inspected(self.adapted('implementation'))
        changed = {**self.environment, 'allowImplementation': False}
        data = policy.encoded(changed)
        self.store.activate(self.workspace, changed, data, policy.digest(data))
        verified = policy.verify_container(old, self.workspace, store=self.store)
        self.assertEqual(verified['revision'], self.revision)
        self.assertEqual(verified['activeRevision'], policy.digest(data))
        with self.assertRaises(ValueError): policy.verify_container(old, self.workspace, 'read-only', self.store)
        with self.assertRaises(ValueError): self.adapted('implementation')
        self.store.activate(self.workspace, self.environment, self.data, self.revision)
        self.assertEqual(self.store.load(self.workspace)['revision'], self.revision)

    def test_modified_authority_or_workspace_identity_fails(self):
        applied = self.store.load(self.workspace)
        target = Path(applied['directory']) / 'environment-policy.json'
        target.chmod(0o644)
        target.write_bytes(self.data + b' ')
        with self.assertRaises(ValueError): self.store.load(self.workspace)
        target.write_bytes(self.data)
        self.workspace.rename(self.root / 'old-work')
        self.workspace.mkdir()
        with self.assertRaises(ValueError): self.store.load(self.workspace)

    def test_protected_configuration_aliases_rejected(self):
        config = self.workspace / '.codex'
        config.mkdir()
        original = config / 'config.toml'
        original.write_text('')
        os.link(original, self.workspace / 'alias')
        with self.assertRaises(ValueError): self.adapted('implementation')
        (self.workspace / 'alias').unlink()
        original.unlink()
        original.symlink_to(self.workspace / 'elsewhere')
        with self.assertRaises(ValueError): self.adapted('implementation')

    def test_new_policy_requires_recreate_and_missing_policy_rejects_mode(self):
        with self.assertRaisesRegex(ValueError, 'recreate'):
            policy.verify_container({'Config': {}, 'HostConfig': {}}, self.workspace, store=self.store)
        empty = policy.Store(self.root / 'empty', os.getuid())
        with self.assertRaises(ValueError): policy.adapt_spec(self.base(), self.workspace, 'read-only', empty)
        base = self.base()
        self.assertEqual(base, policy.adapt_spec(copy.deepcopy(base), self.workspace, store=empty))

    def test_live_mount_identity_rejects_a_different_inode(self):
        self.live_mock.stop()
        inspected = self.inspected(self.adapted())
        inspected['State'] = {'Running': True, 'Pid': os.getpid()}
        # This process has no policy bind mounts at the declared targets.
        with self.assertRaises(ValueError): policy.verify_live_mounts(inspected)

    def test_launch_verifies_before_release_and_removes_failed_container(self):
        called = []
        def docker(*args):
            called.append(args)
            if args[:2] == ('image', 'inspect'): return json.dumps([{'Config': {}}])
            if args[0] == 'create': return 'container-id'
            if args[0] == 'inspect': return '[{}]'
            return ''
        with patch.object(policy, 'docker', docker), patch.object(policy, 'verify_container', side_effect=ValueError('drift')):
            with self.assertRaisesRegex(ValueError, 'drift'):
                policy.launch_container(['run', '-d', '--name', 'test', '-v', f'{self.workspace}:{self.workspace}', 'image', 'sleep', '10'],
                                        self.workspace, store=self.store)
        self.assertEqual(called[-1], ('rm', '--force', 'container-id'))
        self.assertFalse(any(call[0] == 'exec' for call in called))


if __name__ == '__main__':
    unittest.main()
