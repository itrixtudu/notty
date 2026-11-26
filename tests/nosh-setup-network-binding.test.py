#!/usr/bin/env python3
"""New workload labels/review bindings stay portable and do not claim live state."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import nosh.setup.model as model
class NetworkBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name)
        self.review = {"revision": "review-2026_1", "deploymentDigest": "sha256:" + "a" * 64}

    def test_old_documents_get_optional_defaults_without_changing_modes(self):
        document = model.default_document(self.workspace)
        for workload in document["workloads"].values():
            workload.pop("networkReview")
            workload.pop("displayName")
        validated = model.validate_document(document, self.workspace)
        for workload in validated["workloads"].values():
            self.assertEqual(workload["displayName"], "")
            self.assertIsNone(workload["networkReview"])
            self.assertEqual(workload["mode"], "unmanaged")

    def test_dev_run_bindings_roundtrip_without_mode_or_workload_reclassification(self):
        document = model.default_document(self.workspace)
        document["workloads"]["dev"].update({"displayName": "NOTTY-RUN-DEV", "networkReview": self.review})
        document["workloads"]["run"].update({"displayName": "GHOSTTY-RUN", "networkReview": self.review})
        reference = model.to_ref(document, workspace=self.workspace)
        self.assertEqual(reference.as_dict(), document)
        self.assertEqual(reference.workload("dev").mode, "unmanaged")
        saved = model.save_document(self.workspace, document, 0)
        self.assertEqual(model.load_document(self.workspace), saved)
        document["workloads"]["dev"]["networkReview"]["revision"] = "changed"
        self.assertEqual(reference.as_dict()["workloads"]["dev"]["networkReview"]["revision"], "review-2026_1")

    def test_build_binding_and_untrusted_status_fields_are_rejected(self):
        document = model.default_document(self.workspace)
        document["workloads"]["build"]["networkReview"] = self.review
        with self.assertRaisesRegex(model.DocumentValidationError, "BUILD network activation"):
            model.validate_document(document)
        for extra in ({"liveEnforced": True}, {"approval": "trusted"}, {"signingKey": "private"}):
            document = model.default_document(self.workspace)
            document["workloads"]["run"]["networkReview"] = {**self.review, **extra}
            with self.assertRaises(model.DocumentValidationError):
                model.validate_document(document)

    def test_exact_revision_and_deployment_digest_required(self):
        for change in ({"revision": "../review"}, {"revision": ""}, {"revision": 2},
                       {"deploymentDigest": "latest"}, {"deploymentDigest": "sha256:" + "A" * 64},
                       {"deploymentDigest": None}):
            with self.subTest(change=change):
                document = model.default_document(self.workspace)
                document["workloads"]["run"]["networkReview"] = {**self.review, **change}
                with self.assertRaises(model.DocumentValidationError):
                    model.validate_document(document)

    def test_labels_are_bounded_printable_names(self):
        for label in ("a" * 129, "line\nbreak", None):
            document = model.default_document(self.workspace)
            document["workloads"]["dev"]["displayName"] = label
            with self.assertRaises(model.DocumentValidationError):
                model.validate_document(document)


if __name__ == "__main__":
    unittest.main()
