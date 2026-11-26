import importlib.util
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('web_reviews', ROOT / 'lib/nosh/setup/web_reviews.py')
reviews = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reviews)


class ReviewRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.registry = self.root / 'state' / 'reviews'
        self.registry.mkdir(mode=0o700, parents=True)
        self.environment = mock.patch.dict(os.environ, {
            'NOSH_SETUP_SESSION_DIR': str(self.registry), 'NOSH_SETUP_ORIGIN': 'http://127.0.0.1:43210'})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def network(self, name):
        source = self.root / name
        (source / 'runtime').mkdir(mode=0o700, parents=True)
        source.chmod(0o700)
        (source / 'decisions').mkdir(mode=0o700)
        digest = 'sha256:' + 'a' * 64
        reviews.json_write(source / 'runtime/review-session.json', {
            'kind': 'NoshPolicyReviewSession', 'schemaVersion': 1, 'graphContentDigest': digest})
        reviews.json_write(source / 'runtime/review.graph.json', {'contentDigest': digest})
        return source, reviews.register('network', source)

    def test_two_reviews_keep_outputs_isolated_and_binding_outside_mount(self):
        source, first = self.network('one')
        other, second = self.network('two')
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual(len(reviews.list_reviews()), 2)
        self.assertTrue((self.registry.parent / 'review-bindings' / (first['id'] + '.json')).exists())
        output = self.registry / first['id'] / 'output' / 'decisions.json'
        reviews.json_write(output, {'graphContentDigest': first['digest'], 'decision': 'first'})
        self.assertEqual(reviews.resolve_review(first['id']), source)
        self.assertEqual(json.loads((source / 'decisions/decisions.json').read_text())['decision'], 'first')
        self.assertFalse((other / 'decisions/decisions.json').exists())
        # UI context data cannot redirect host writes.
        reviews.json_write(self.registry / first['id'] / 'context.json', {**first, 'source': str(other)})
        reviews.resolve_review(first['id'])
        self.assertFalse((other / 'decisions/decisions.json').exists())

    def test_stale_original_and_symlink_outputs_are_rejected(self):
        source, item = self.network('one')
        reviews.json_write(self.registry / item['id'] / 'output/draft.json', {'graphContentDigest': item['digest']})
        reviews.json_write(source / 'runtime/review.graph.json', {'contentDigest': 'sha256:' + 'b' * 64})
        with self.assertRaisesRegex(ValueError, 'changed'):
            reviews.resolve_review(item['id'])
        reviews.json_write(source / 'runtime/review.graph.json', {'contentDigest': item['digest']})
        target = self.registry / item['id'] / 'output/draft.json'
        target.unlink()
        target.symlink_to(source / 'runtime/review.graph.json')
        with self.assertRaisesRegex(ValueError, 'symlinks'):
            reviews.resolve_review(item['id'])
        with self.assertRaisesRegex(ValueError, 'identifier'):
            reviews.resolve_review('../one')

    def test_tool_snapshot_changes_cannot_reuse_saved_decisions(self):
        source = self.root / 'tools'
        source.mkdir(mode=0o700)
        for name in reviews.TOOL_INPUTS:
            reviews.write(source / name, b'{}' if name.endswith('.json') else b'sandbox_mode="read-only"')
        item = reviews.register('tools', source)
        self.assertEqual(reviews.register('tools', source)['id'], item['id'])
        reviews.write(source / 'allow.json', b'{"changed":true}')
        with self.assertRaisesRegex(ValueError, 'changed'):
            reviews.resolve_review(item['id'])
        with self.assertRaisesRegex(ValueError, 'changed'):
            reviews.register('tools', source)

    def test_failed_evidence_copy_leaves_no_partial_registered_session(self):
        source = self.root / 'tools'
        source.mkdir(mode=0o700)
        for name in reviews.TOOL_INPUTS:
            reviews.write(source / name, b'{}' if name.endswith('.json') else b'profile')
        evidence = b'private request evidence'
        descriptor = {'file': 'requests.sqlite3', 'bytes': len(evidence),
                      'digest': 'sha256:' + hashlib.sha256(evidence).hexdigest()}
        reviews.json_write(source / 'allow.json', {'request_evidence': descriptor})
        reviews.write(source / 'requests.sqlite3', b'changed request evidence')
        with self.assertRaises(ValueError):
            reviews.register('tools', source)
        self.assertEqual(list(self.registry.iterdir()), [])
        reviews.write(source / 'requests.sqlite3', evidence)
        item = reviews.register('tools', source)
        self.assertEqual((self.registry / item['id'] / 'input/requests.sqlite3').read_bytes(), evidence)


if __name__ == '__main__':
    unittest.main()
