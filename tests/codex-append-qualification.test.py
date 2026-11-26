#!/usr/bin/env python3
"""Check qualification evidence accounting without requiring host privileges."""
import errno
import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('append_qualification', ROOT / 'scripts/qualify-codex-append.py')
qualification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualification)


class QualificationEvidenceTests(unittest.TestCase):
    def test_unsupported_control_cannot_turn_permission_failure_into_pass(self):
        for unavailable in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL, errno.EACCES):
            control = {'result': -1, 'errno': unavailable}
            protected = {'result': -1, 'errno': errno.EPERM}
            self.assertEqual(qualification.classify(control, protected, True, True), 'unverified')

    def test_changed_bytes_removed_flags_and_successful_mutations_fail(self):
        control = {'result': 1, 'errno': 0}
        denied = {'result': -1, 'errno': errno.EPERM}
        self.assertEqual(qualification.classify(control, denied, False, True), 'failed')
        self.assertEqual(qualification.classify(control, denied, True, False), 'failed')
        self.assertEqual(qualification.classify(control, {'result': 0, 'errno': 0}, True, True), 'failed')
        self.assertEqual(qualification.classify({'result': -1, 'errno': errno.ENOSYS},
                                               {'result': 0, 'errno': 0}, True, True), 'failed')

    def test_only_proven_supported_mutation_with_intact_bytes_and_flags_passes(self):
        control = {'result': 1, 'errno': 0}
        for permission in qualification.DENIED:
            protected = {'result': -1, 'errno': permission}
            self.assertEqual(qualification.classify(control, protected, True, True), 'passed')
        for unavailable in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL, errno.EIO):
            protected = {'result': -1, 'errno': unavailable}
            self.assertEqual(qualification.classify(control, protected, True, True), 'unverified')

    def test_failed_privilege_drop_is_unverified(self):
        for phase in ('unsafe-worker-identity', 'drop-privileges'):
            protected = {'result': -1, 'errno': errno.EPERM, 'phase': phase}
            self.assertEqual(qualification.classify({'result': 1}, protected, True, True), 'unverified')


if __name__ == '__main__':
    unittest.main()
