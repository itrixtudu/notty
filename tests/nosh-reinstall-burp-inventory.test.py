import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('burp_inventory', ROOT / 'scripts/nosh-reinstall-burp-inventory.py')
helper = importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'burp'; self.root.mkdir(mode=0o700)
        self.capture = '33333333-3333-4333-8333-333333333333'
        self.directory = self.root / self.capture; self.directory.mkdir(mode=0o700)
        self.path = self.directory / 'session.json'
        self.record = {'schemaVersion':1,'provider':'burp','captureId':self.capture,'root':str(self.directory),'ownerUid':1001}
        self.path.write_text(json.dumps(self.record)); self.path.chmod(0o600)
    def inventory(self):
        return helper.inventory(self.root, os.getuid())
    def test_valid_read_is_side_effect_free(self):
        before = self.path.read_bytes()
        self.assertEqual(self.inventory(), [self.record])
        self.assertEqual(self.path.read_bytes(), before)
    def test_symlink_receipt_rejected(self):
        saved = self.directory / 'saved'; self.path.rename(saved); self.path.symlink_to(saved)
        with self.assertRaises(OSError): self.inventory()
    def test_writable_record_and_redirected_directory_rejected(self):
        self.path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, 'unsafe'): self.inventory()
        self.path.chmod(0o600)
        saved = self.root.parent / 'saved'; self.directory.rename(saved); self.directory.symlink_to(saved)
        with self.assertRaisesRegex(ValueError, 'unsafe'): self.inventory()
    def test_receipt_identity_mismatch_rejected(self):
        self.record['captureId'] = 'other'; self.path.write_text(json.dumps(self.record))
        with self.assertRaisesRegex(ValueError, 'invalid'): self.inventory()

if __name__ == '__main__': unittest.main()
