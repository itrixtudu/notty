#!/usr/bin/env python3
"""Guard status and recovery must never turn enforced startup into a plain run."""

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup import actions, admission, model

IMAGE = 'sha256:' + 'a' * 64
DIGEST = 'sha256:' + 'b' * 64
DECISION = 'sha256:' + 'c' * 64


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name).resolve()
        environment = patch.dict(os.environ, {'XDG_CONFIG_HOME': str(self.workspace / 'config')})
        environment.start()
        self.addCleanup(environment.stop)
        document = model.default_document(self.workspace)
        self.workload = document['workloads']['dev']
        self.workload.update(mode='enforce', agentState=[], networkReview={
            'revision': 'review-1', 'deploymentDigest': DIGEST})
        self.workload['image']['reference'] = 'dev-image'
        self.document = model.save_document(self.workspace, document, expected_revision=0)
        self.workload = copy.deepcopy(self.document['workloads']['dev'])
        info = self.workspace.stat()
        self.active = {
            'leafBundleDigest': DIGEST, 'learnRevision': 'review-1', 'imageDigest': IMAGE,
            'workspaceKey': hashlib.sha256(str(self.workspace).encode()).hexdigest(),
            'workspaceIdentity': {'canonicalPath': str(self.workspace),
                                  'dev': str(info.st_dev), 'ino': str(info.st_ino)},
        }
        self.ready = True
        self.statuses = [self.active]
        self.launches = []
        self.status_roles = []
        self.session = self.workspace / 'review'
        (self.session / 'runtime').mkdir(parents=True)
        (self.session / 'runtime/review-session.json').write_text(json.dumps({
            'revision': 'review-1', 'workdir': str(self.workspace), 'imageDigest': IMAGE}))

    def fake_run(self, argv, **kwargs):
        if '--check-json' in argv:
            output = {'guardReady': self.ready, 'guardPrefix': '/opt/notty'}
        elif argv[:3] == ['docker', 'image', 'inspect']:
            output = [{'Id': IMAGE}]
        elif 'ebpf' in argv:
            self.status_roles.append(argv[argv.index('--role') + 1] if '--role' in argv else None)
            active = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            output = {'kind': 'NoshGuardEbpfActivationStatus', 'schemaVersion': 1, 'activation': active}
        elif argv[1:3] == ['net', 'enforce']:
            self.launches.append(argv)
            return subprocess.CompletedProcess(argv, 0)
        else:
            self.fail(f'unexpected command: {argv}')
        return subprocess.CompletedProcess(argv, 0, json.dumps(output), '')

    def start(self, ask=None, interactive=True):
        return admission.start(ROOT, self.workspace, 'dev', self.workload,
                               run=self.fake_run, ask=ask or Mock(side_effect=AssertionError('unexpected prompt')),
                               interactive=interactive)

    def test_planner_routes_enforced_start_through_check(self):
        command, = actions.plan_actions(ROOT, self.workspace, 'dev', self.workload, 'start')
        self.assertIn(str(ROOT / 'scripts/nosh-setup-start.py'), command)
        self.workload['mode'] = 'unmanaged'
        command, = actions.plan_actions(ROOT, self.workspace, 'dev', self.workload, 'start')
        self.assertEqual(command[:2], ('docker', 'run'))

    def test_matching_policy_launches_without_prompt(self):
        self.assertEqual(self.start(), 0)
        self.assertEqual(len(self.launches), 1)
        self.assertIn(DIGEST, self.launches[0])

    def test_paired_start_requires_both_matching_role_activations(self):
        self.workload['image']['features'] = ['collab']
        pair_digest = 'sha256:' + 'e' * 64
        workload = {**self.active, 'roleBinding': {'role': 'workload', 'pairDigest': pair_digest}}
        service = {**self.active, 'roleBinding': {'role': 'service', 'pairDigest': pair_digest}}
        self.statuses = [workload, service]
        self.assertEqual(self.start(), 0)
        self.assertEqual(self.status_roles, ['workload', 'service'])
        self.launches.clear()
        for companion in (None, {**service, 'roleBinding': {'role': 'service', 'pairDigest': DIGEST}},
                          {**service, 'imageDigest': DIGEST}):
            self.statuses = [workload, companion]
            with self.assertRaisesRegex(ValueError, 'matching service-role policy'):
                self.start()
        self.assertFalse(self.launches)

    def test_missing_guard_stops_before_launch(self):
        self.ready = False
        with self.assertRaisesRegex(ValueError, 'nosh install'):
            self.start()
        self.assertFalse(self.launches)

    def test_mismatched_deployment_image_or_workspace_never_offers_replacement(self):
        for field in ('leafBundleDigest', 'imageDigest', 'workspaceKey', 'learnRevision', 'workspaceIdentity'):
            with self.subTest(field=field):
                self.statuses = [{**self.active, field: 'different'}]
                with self.assertRaisesRegex(ValueError, 'different policy'):
                    self.start()
        self.assertFalse(self.launches)

    def test_declining_and_noninteractive_missing_policy_never_launch(self):
        self.statuses = [None]
        with self.assertRaisesRegex(ValueError, 'declined'):
            self.start(Mock(return_value='n'))
        with self.assertRaisesRegex(ValueError, 'nosh setup activate dev'):
            self.start(interactive=False)
        self.assertFalse(self.launches)

    def test_successful_recovery_rechecks_guard_and_uses_new_digest(self):
        new_digest = 'sha256:' + 'd' * 64
        self.statuses = [None, {**self.active, 'leafBundleDigest': new_digest}]
        def activate(*args, **kwargs):
            self.assertNotIn('yes', kwargs)
            document = model.load_document(self.workspace, create=False)
            document['workloads']['dev']['networkReview']['deploymentDigest'] = new_digest
            model.save_document(self.workspace, document, document['revision'])
            return 0
        with patch.object(admission.workflow, 'activate_review', side_effect=activate) as apply:
            self.assertEqual(self.start(Mock(side_effect=['y', str(self.session), DECISION])), 0)
            self.assertEqual(apply.call_args.args[3:5], (self.session, DECISION))
        self.assertIn(new_digest, self.launches[0])
        self.assertNotIn(DIGEST, self.launches[0])

    def test_failed_activation_never_launches(self):
        self.statuses = [None]
        with patch.object(admission.workflow, 'activate_review', return_value=1):
            with self.assertRaisesRegex(ValueError, 'Policy activation failed'):
                self.start(Mock(side_effect=['yes', str(self.session), DECISION]))
        self.assertFalse(self.launches)

    def test_applied_receipt_supplies_decision_digest(self):
        self.statuses = [None, self.active]
        (self.session / 'decisions').mkdir()
        receipt = self.session / 'decisions/applied.json'
        receipt.write_text(json.dumps({**self.active, 'decisionDigest': DECISION}))
        receipt.chmod(0o600)
        with patch.object(admission.workflow, 'activate_review', return_value=0) as apply:
            self.assertEqual(self.start(Mock(side_effect=['y', str(self.session)])), 0)
            self.assertEqual(apply.call_args.args[4], DECISION)

    def test_explicit_enforce_override_can_recover_saved_unmanaged_workload(self):
        document = model.load_document(self.workspace, create=False)
        document['workloads']['dev']['mode'] = 'unmanaged'
        model.save_document(self.workspace, document, document['revision'])
        self.statuses = [None, self.active]
        with patch.object(admission.workflow, 'activate_review', return_value=0):
            self.assertEqual(self.start(Mock(side_effect=['y', str(self.session), DECISION])), 0)
        self.assertEqual(len(self.launches), 1)

    def test_malformed_status_is_not_treated_as_missing_policy(self):
        def malformed(argv, **kwargs):
            if 'ebpf' in argv:
                return subprocess.CompletedProcess(argv, 0, '{}')
            return self.fake_run(argv, **kwargs)
        with self.assertRaisesRegex(ValueError, 'invalid policy status'):
            admission.start(ROOT, self.workspace, 'dev', self.workload, run=malformed)
        self.assertFalse(self.launches)

    def test_successful_apply_without_matching_guard_status_never_launches(self):
        self.statuses = [None]
        with patch.object(admission.workflow, 'activate_review', return_value=0):
            with self.assertRaisesRegex(ValueError, 'did not confirm'):
                self.start(Mock(side_effect=['y', str(self.session), DECISION]))
        self.assertFalse(self.launches)

    def test_wrong_review_revision_is_rejected_before_apply(self):
        self.statuses = [None]
        (self.session / 'runtime/review-session.json').write_text('{}')
        with patch.object(admission.workflow, 'activate_review') as apply:
            with self.assertRaisesRegex(ValueError, 'does not match'):
                self.start(Mock(side_effect=['y', str(self.session)]))
            apply.assert_not_called()
        self.assertFalse(self.launches)

    def test_status_failure_is_not_treated_as_missing_policy(self):
        def failed(argv, **kwargs):
            if 'ebpf' in argv:
                return subprocess.CompletedProcess(argv, 1, '')
            return self.fake_run(argv, **kwargs)
        with self.assertRaisesRegex(ValueError, 'status check failed'):
            admission.start(ROOT, self.workspace, 'dev', self.workload, run=failed)
        self.assertFalse(self.launches)


if __name__ == '__main__':
    unittest.main()
