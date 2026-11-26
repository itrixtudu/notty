#!/usr/bin/env python3
"""Local source-binding identity, adoption, and safe-storage regression tests."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import nosh.setup.state as STATE


class SetupStateTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / "project"
        self.repo = self.root / "checkout"
        self.installed = self.root / "installed"
        for path in (self.workspace, self.repo, self.installed):
            path.mkdir()
        self.state = self.root / "state"
        environment = patch.dict(os.environ, {
            "XDG_STATE_HOME": str(self.state), "NOSH_SOURCE_KIND": "development",
        })
        environment.start()
        self.addCleanup(environment.stop)

    def test_status_is_read_only_and_first_use_binds_outside_project(self):
        status = STATE.source_binding_status(self.workspace, self.repo)
        self.assertEqual(status["status"], "unbound")
        self.assertFalse(self.state.exists())
        status = STATE.check_source_binding(self.workspace, self.repo)
        self.assertEqual(status["status"], "bound")
        binding = Path(status["bindingPath"])
        self.assertTrue(binding.is_relative_to(self.state))
        self.assertEqual(binding.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.workspace.iterdir()), [])
        self.assertEqual(STATE.source_binding_status(self.workspace, self.repo), status)
        before = binding.stat().st_mtime_ns
        STATE.check_source_binding(self.workspace, self.repo)
        self.assertEqual(binding.stat().st_mtime_ns, before)

    def test_changed_source_requires_explicit_adoption(self):
        initial = STATE.check_source_binding(self.workspace, self.repo)
        before = Path(initial["bindingPath"]).read_bytes()
        with patch.dict(os.environ, {"NOSH_SOURCE_KIND": "installed"}):
            status = STATE.source_binding_status(self.workspace, self.installed)
            self.assertEqual(status["status"], "mismatch")
            self.assertEqual(status["source"]["kind"], "installed")
            with self.assertRaisesRegex(STATE.SourceBindingError, "adopt-source"):
                STATE.check_source_binding(self.workspace, self.installed)
            self.assertEqual(Path(initial["bindingPath"]).read_bytes(), before)
            adopted = STATE.check_source_binding(self.workspace, self.installed, adopt=True)
            self.assertEqual(adopted["status"], "bound")
        with self.assertRaisesRegex(STATE.SourceBindingError, "adopt-source"):
            STATE.check_source_binding(self.workspace, self.repo)

    def test_directory_replacement_requires_adoption_and_aliases_share_identity(self):
        STATE.check_source_binding(self.workspace, self.repo)
        alias = self.root / "alias"
        alias.symlink_to(self.workspace, target_is_directory=True)
        self.assertEqual(STATE.check_source_binding(alias, self.repo)["status"], "bound")
        self.workspace.rename(self.root / "original")
        self.workspace.mkdir()
        self.assertEqual(STATE.source_binding_status(self.workspace, self.repo)["status"], "mismatch")
        with self.assertRaises(STATE.SourceBindingError):
            STATE.check_source_binding(self.workspace, self.repo)

    def test_replacing_source_at_same_path_requires_adoption(self):
        STATE.check_source_binding(self.workspace, self.repo)
        self.repo.rename(self.root / "previous-checkout")
        self.repo.mkdir()
        with self.assertRaises(STATE.SourceBindingError):
            STATE.check_source_binding(self.workspace, self.repo)

    def test_concurrent_first_use_never_silently_rebinds(self):
        def bind(repo):
            try:
                return STATE.check_source_binding(self.workspace, repo)["status"]
            except STATE.SourceBindingError:
                return "refused"
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(bind, (self.repo, self.installed)))
        self.assertCountEqual(outcomes, ["bound", "refused"])

    def test_invalid_or_linked_state_never_gets_adopted(self):
        initial = STATE.check_source_binding(self.workspace, self.repo)
        binding = Path(initial["bindingPath"])
        binding.write_text("not json")
        with self.assertRaisesRegex(STATE.SourceBindingError, "Invalid"):
            STATE.check_source_binding(self.workspace, self.repo, adopt=True)
        binding.unlink()
        outside = self.root / "outside"
        outside.write_text(json.dumps(initial["bound"]))
        binding.symlink_to(outside)
        with self.assertRaises(STATE.SourceBindingError):
            STATE.source_binding_status(self.workspace, self.repo)

    def test_symlinked_state_directory_is_rejected(self):
        self.state.mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        (self.state / "nosh").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(STATE.SourceBindingError):
            STATE.check_source_binding(self.workspace, self.repo)

    def test_status_repairs_owned_shared_directory_without_creating_binding(self):
        directory = self.state / "nosh"
        directory.mkdir(parents=True)
        directory.chmod(0o775)
        status = STATE.source_binding_status(self.workspace, self.repo)
        self.assertEqual(status["status"], "unbound")
        self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
        self.assertFalse((directory / "setup").exists())

    def test_owned_shared_directories_are_repaired_without_changing_binding(self):
        initial = STATE.check_source_binding(self.workspace, self.repo)
        binding = Path(initial["bindingPath"])
        before = binding.read_bytes()
        directories = [self.state / "nosh", self.state / "nosh/setup", binding.parent]
        for directory in directories:
            directory.chmod(0o777)
        self.assertEqual(STATE.check_source_binding(self.workspace, self.repo), initial)
        for directory in directories:
            self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
        self.assertEqual(binding.read_bytes(), before)

    def test_other_owner_directory_is_rejected_without_permission_changes(self):
        directory = self.state / "nosh"
        directory.mkdir(parents=True)
        directory.chmod(0o775)
        with patch.object(STATE.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaisesRegex(STATE.SourceBindingError, str(directory)):
                STATE.source_binding_status(self.workspace, self.repo)
        self.assertEqual(directory.stat().st_mode & 0o777, 0o775)


if __name__ == "__main__":
    unittest.main()
