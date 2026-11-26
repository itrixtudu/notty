#!/usr/bin/env python3
"""Network handoffs preserve pins and strip local authority from CI exports."""
import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import nosh.setup.model as model
import nosh.setup.policy_library as library
import nosh.setup.workflow as workflow
IMAGE_ID = "sha256:" + "a" * 64
DEPLOYMENT_DIGEST = "sha256:" + "b" * 64
DECISION_DIGEST = "sha256:" + "c" * 64


def net_input(name="NOSH-DEV-AGENTS-NET", revision="1", action="allow", includes=None):
    return {"type": "net", "name": name, "revision": revision,
            "rules": [{"destination": "api.example.test", "protocol": "tcp", "ports": [443], "action": action}],
            "includes": includes or [], "provenance": [{"kind": "manual"}]}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name) / "project"
        self.workspace.mkdir()
        self.root = Path(self.temporary.name) / "library"
        self.inspect_calls = []
        document = model.default_document(self.workspace)
        for phase, workload in document["workloads"].items():
            workload["image"].update({"source": "existing", "reference": "example:" + phase,
                                      "target": "", "features": []})
        model.save_document(self.workspace, document, 0)
        self.session = Path(self.temporary.name) / "review"
        (self.session / "runtime").mkdir(parents=True)
        self.candidate = self.session / "candidate"
        self.candidate.mkdir()
        self.session_metadata = {"kind": "NoshPolicyReviewSession", "schemaVersion": 1,
                                 "directory": str(self.session), "workdir": str(self.workspace),
                                 "imageDigest": IMAGE_ID, "revision": "review-1",
                                 "runtimeCandidate": str(self.candidate)}
        (self.session / "runtime/review-session.json").write_text(json.dumps(self.session_metadata))
        self.candidate_profile = {"kind": "NoshEgressProfile", "metadata": {"revision": "review-1"}, "spec": {
            "workspace": {"canonicalPath": str(self.workspace)}, "target": {"imageDigest": IMAGE_ID},
            "launch": {"config": {"workload": "run", "networkInputDigest": None, "networkInputs": []}}}}
        (self.candidate / "egress-profile.json").write_text(json.dumps(self.candidate_profile))

    def put(self, value):
        return library.put(value, self.root)

    def save_json(self, value, filename="candidate.json"):
        path = self.workspace / filename
        path.write_text(json.dumps(value))
        return path

    def fake_inspect(self, argv, **options):
        self.inspect_calls.append((argv, options))
        return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([
            {"Id": IMAGE_ID, "RepoDigests": ["registry.example.test/application@" + IMAGE_ID]}]))

    def activation_receipt(self, **changes):
        return {"schemaVersion": 1, "workspace": str(self.workspace), "session": str(self.session),
                "decisionDigest": DECISION_DIGEST, "revision": "review-1",
                "activation": {"leafBundleDigest": DEPLOYMENT_DIGEST, "imageDigest": IMAGE_ID,
                               "learnRevision": "review-1"}, **changes}

    def activation_runner(self, receipt=None, returncode=0):
        def run(argv, **options):
            if argv[:3] == ["docker", "image", "inspect"]:
                return self.fake_inspect(argv, **options)
            if returncode == 0:
                value = receipt if receipt is not None else self.activation_receipt()
                Path(argv[argv.index("--result-json") + 1]).write_text(json.dumps(value))
            return SimpleNamespace(returncode=returncode)
        return run

    def test_runtime_candidate_import_retains_evidence_digest_without_authority(self):
        path = self.save_json({"kind": "NoshEgressPolicy", "activation": {"secret": "activation-value"},
                              "credentials": {"token": "credential-value"}, "spec": {
            "targetImageDigest": IMAGE_ID,
            "egress": [{"destination": "api.example.test", "protocol": "tcp", "ports": [443],
                        "observations": [{"authorization": "sensitive-observation"}]}]}})
        reference = workflow.import_network(path, name="NOSH-DEV-AGENTS-NET", revision="1",
                                            kind="agent-runtime", root=self.root)
        record = library.get(reference, self.root)
        self.assertEqual(record["provenance"], [{"kind": "agent-runtime", "imageDigest": IMAGE_ID,
                         "evidenceDigest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}])
        serialized = json.dumps(record)
        for secret in ("activation-value", "credential-value", "sensitive-observation"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(library.compose([reference], self.root)["authority"], "review-only")

    def test_build_candidate_import_is_separate_image_build_provenance(self):
        path = self.save_json({"kind": "NoshBuildNetworkCandidate", "spec": {
            "outputImageDigest": IMAGE_ID, "observations": {"destinations": [
                {"fqdn": "registry.npmjs.org", "ip": "192.0.2.1", "protocol": "tcp", "port": 443}]}}})
        reference = workflow.import_network(path, name="NOSH-BUILD-NET", revision="1", root=self.root)
        record = library.get(reference, self.root)
        self.assertEqual(record["provenance"][0]["kind"], "image-build")
        self.assertEqual(record["rules"][0]["destination"], "registry.npmjs.org")
        command = workflow.import_network(path, name="GHOSTTY-BUILD-NET", revision="1",
                                          kind="build-runtime", root=self.root)
        self.assertEqual(library.get(command, self.root)["provenance"][0]["kind"], "build-runtime")

    def test_malformed_capture_reports_validation_error_without_partial_input(self):
        for value in (
            {"kind": "NoshEgressPolicy", "spec": []},
            {"kind": "NoshBuildNetworkCandidate", "spec": {"observations": []}},
            {"kind": "NoshBuildNetworkCandidate", "spec": {"observations": {"destinations": [{}]}}},
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                workflow.import_network(self.save_json(value), name="invalid", revision="1", root=self.root)
        self.assertFalse(self.root.exists())

    def test_runtime_import_rejects_deny_or_ingress_instead_of_weakening_it(self):
        for change in ({"action": "deny"}, {"direction": "ingress"}):
            with self.subTest(change=change):
                path = self.save_json({"kind": "NoshEgressPolicy", "spec": {"egress": [
                    {"destination": "api.example.test", "protocol": "tcp", "ports": [443], **change}]}})
                with self.assertRaisesRegex(ValueError, "only allow/egress"):
                    workflow.import_network(path, name="deny-must-not-be-allow", revision="1", root=self.root)
        self.assertFalse(self.root.exists())

    def test_includes_and_attachment_pin_exact_revision(self):
        first = self.put(net_input())
        self.put(net_input(revision="2"))
        includes = workflow.selected_includes([first["name"] + "@1"], root=self.root)
        self.assertEqual(includes, [first])
        with self.assertRaisesRegex(ValueError, "NAME@REVISION"):
            workflow.selected_includes([first["name"]], root=self.root)
        with self.assertRaisesRegex(ValueError, "exact input revision"):
            workflow.selected_includes([first["name"] + "@latest"], root=self.root)
        child = self.put(net_input("GHOSTTY-DEV-NET", includes=includes))
        saved = workflow.attach_input(self.workspace, "dev", child, root=self.root)
        self.assertEqual(saved["workloads"]["dev"]["policyInputs"], [child])
        self.assertEqual(library.get(child, self.root)["includes"], [first])
        second = self.put(net_input("GHOSTTY-DEV-NET", revision="2", includes=includes))
        saved = workflow.attach_input(self.workspace, "dev", second, root=self.root)
        self.assertEqual(saved["workloads"]["dev"]["policyInputs"], [second])
        self.assertEqual(saved["workloads"]["dev"]["mode"], "unmanaged")

    def test_mcp_defaults_off_and_services_independent_with_explicit_topology(self):
        empty = workflow.mcp_input("NOSH-DEV-MCP-NET", "1")
        self.assertEqual(empty["rules"], [])
        for collab, notty, ports in ((True, False, [1337]), (False, True, [3000]),
                                      (True, True, [1337, 3000])):
            with self.subTest(collab=collab, notty=notty):
                result = workflow.mcp_input("NOSH-DEV-MCP-NET", "1", collab=collab, notty=notty,
                                            destination="10.0.0.5", topology="host", direction="egress")
                self.assertEqual(sorted(p for r in result["rules"] for p in r["ports"]), ports)
                for rule in result["rules"]:
                    self.assertEqual(rule["destination"], "10.0.0.5/32")
                    self.assertEqual(rule["topology"], "host")
                    self.assertEqual(rule["direction"], "egress")
                self.assertNotIn("publish", json.dumps(result))

    def test_export_strips_local_state_and_pins_inspected_images_and_artifacts(self):
        reference = self.put(net_input())
        workflow.attach_input(self.workspace, "dev", reference, root=self.root)
        document = model.load_document(self.workspace)
        document["workloads"]["dev"].update({"agentState": ["codex", "claude"], "hostMounts": ["zig"],
            "networkReview": {"revision": "review-1", "deploymentDigest": DEPLOYMENT_DIGEST}})
        artifact = self.workspace / "ghostty"
        artifact.write_bytes(b"compiled-artifact")
        document["workloads"]["build"]["artifactPaths"] = ["ghostty"]
        model.save_document(self.workspace, document, document["revision"])
        before = model.document_path(self.workspace).read_bytes()
        exported = workflow.export_composition(self.workspace, ROOT, root=self.root, run=self.fake_inspect)
        self.assertEqual(exported["authority"], "review-only")
        for workload in exported["project"]["workloads"].values():
            self.assertEqual(workload["agentState"], [])
            self.assertEqual(workload["hostMounts"], [])
            self.assertIsNone(workload["networkReview"])
        serialized = json.dumps(exported)
        self.assertNotIn(DEPLOYMENT_DIGEST, serialized)
        self.assertNotIn(str(self.workspace), serialized)
        self.assertIn(hashlib.sha256(b"compiled-artifact").hexdigest(), serialized)
        self.assertEqual(set(exported["images"]), {"dev", "build", "run"})
        self.assertTrue(all(image["imageId"] == IMAGE_ID for image in exported["images"].values()))
        self.assertEqual(len(self.inspect_calls), 3)
        self.assertTrue(all(argv[:3] == ["docker", "image", "inspect"] for argv, _ in self.inspect_calls))
        self.assertEqual(before, model.document_path(self.workspace).read_bytes())

    def test_export_is_new_private_file_and_never_overwrites(self):
        path = self.workspace / "ci-export.json"
        workflow.write_export(path, {"authority": "review-only"})
        original = path.read_bytes()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            workflow.write_export(path, {"authority": "changed"})
        self.assertEqual(path.read_bytes(), original)
        symlink = self.workspace / "linked.json"
        symlink.symlink_to(path)
        with self.assertRaises(OSError):
            workflow.write_export(symlink, {})
        self.assertEqual(path.read_bytes(), original)

    def test_cross_phase_allow_deny_does_not_conflict_but_same_phase_does(self):
        allow = self.put(net_input("allow"))
        deny = self.put(net_input("deny", action="deny"))
        workflow.attach_input(self.workspace, "dev", allow, root=self.root)
        workflow.attach_input(self.workspace, "run", deny, root=self.root)
        exported = workflow.export_composition(self.workspace, ROOT, root=self.root, run=self.fake_inspect)
        self.assertEqual(len(exported["policyLibrary"]["inputs"]), 2)
        before = model.document_path(self.workspace).read_bytes()
        with self.assertRaisesRegex(ValueError, "conflicts"):
            workflow.attach_input(self.workspace, "dev", deny, root=self.root)
        self.assertEqual(before, model.document_path(self.workspace).read_bytes())
        document = model.load_document(self.workspace)
        document["workloads"]["dev"]["policyInputs"].append(deny)
        model.save_document(self.workspace, document, document["revision"])
        with self.assertRaisesRegex(ValueError, "conflicting DEV"):
            workflow.export_composition(self.workspace, ROOT, root=self.root, run=self.fake_inspect)

    def test_bad_image_identity_blocks_portable_export(self):
        def invalid_inspect(argv, **options):
            return SimpleNamespace(returncode=0, stderr="", stdout='[{"Id":"latest"}]')
        with self.assertRaisesRegex(ValueError, "immutable image"):
            workflow.export_composition(self.workspace, ROOT, root=self.root, run=invalid_inspect)

    def test_activation_receipt_wrong_workspace_or_decision_keeps_config_unchanged(self):
        before = model.document_path(self.workspace).read_bytes()
        for change in ({"workspace": "/different/workspace"}, {"decisionDigest": "sha256:" + "d" * 64}):
            with self.subTest(change=change):
                run = self.activation_runner(self.activation_receipt(**change))
                with self.assertRaisesRegex(ValueError, "does not match"):
                    workflow.activate_review(ROOT, self.workspace, "run", self.session,
                                              DECISION_DIGEST, yes=True, run=run)
                self.assertEqual(before, model.document_path(self.workspace).read_bytes())

    def test_failed_activation_does_not_record_replay_binding_or_change_mode(self):
        before = model.document_path(self.workspace).read_bytes()
        result = workflow.activate_review(ROOT, self.workspace, "run", self.session,
                                           DECISION_DIGEST, run=self.activation_runner(returncode=7))
        self.assertEqual(result, 7)
        self.assertEqual(before, model.document_path(self.workspace).read_bytes())

    def test_successful_activation_records_binding_without_claiming_live_enforcement(self):
        self.assertEqual(workflow.activate_review(ROOT, self.workspace, "run", self.session,
                                                 DECISION_DIGEST, run=self.activation_runner()), 0)
        run_workload = model.load_document(self.workspace)["workloads"]["run"]
        self.assertEqual(run_workload["networkReview"], {"revision": "review-1", "deploymentDigest": DEPLOYMENT_DIGEST})
        self.assertEqual(run_workload["mode"], "unmanaged")

    def test_saved_review_wrong_image_or_workspace_stops_before_activation(self):
        before = model.document_path(self.workspace).read_bytes()
        for change in ({"workdir": "/other/workspace"}, {"imageDigest": "sha256:" + "f" * 64},
                       {"directory": "/other/session"}, {"schemaVersion": True}, {"revision": "../unsafe"}):
            with self.subTest(change=change):
                (self.session / "runtime/review-session.json").write_text(json.dumps({**self.session_metadata, **change}))
                def inspect_only(argv, **options):
                    self.assertEqual(argv[:3], ["docker", "image", "inspect"])
                    return self.fake_inspect(argv, **options)
                with self.assertRaisesRegex(ValueError, "activation not attempted"):
                    workflow.activate_review(ROOT, self.workspace, "dev", self.session, DECISION_DIGEST, run=inspect_only)
                self.assertEqual(before, model.document_path(self.workspace).read_bytes())

    def test_receipt_schema_session_image_and_revision_must_match_preflight(self):
        before = model.document_path(self.workspace).read_bytes()
        default_activation = self.activation_receipt()["activation"]
        changes = [{"schemaVersion": True}, {"schemaVersion": 2}, {"session": "/other/session"},
                   {"revision": "review-2"}, {"activation": None},
                   {"activation": {**default_activation, "imageDigest": "sha256:" + "f" * 64}},
                   {"activation": {**default_activation, "learnRevision": "review-2"}},
                   {"activation": {**default_activation, "leafBundleDigest": "latest"}}]
        for change in changes:
            with self.subTest(change=change):
                run = self.activation_runner(self.activation_receipt(**change))
                with self.assertRaisesRegex(ValueError, "receipt does not match"):
                    workflow.activate_review(ROOT, self.workspace, "run", self.session, DECISION_DIGEST, run=run)
                self.assertEqual(before, model.document_path(self.workspace).read_bytes())

    def test_activation_requires_configured_project_and_selected_image(self):
        def no_execution(*args, **kwargs):
            self.fail("must not execute before validating project selection")
        unconfigured = Path(self.temporary.name) / "unconfigured"
        unconfigured.mkdir()
        with self.assertRaisesRegex(ValueError, "configure the project"):
            workflow.activate_review(ROOT, unconfigured, "run", self.session, DECISION_DIGEST, run=no_execution)
        document = model.load_document(self.workspace)
        document["workloads"]["run"]["image"]["reference"] = ""
        model.save_document(self.workspace, document, document["revision"])
        with self.assertRaisesRegex(ValueError, "select and build"):
            workflow.activate_review(ROOT, self.workspace, "run", self.session, DECISION_DIGEST, run=no_execution)

    def test_activation_refuses_added_removed_or_changed_net_input_selection(self):
        first = self.put(net_input("GHOSTTY-RUN-NET"))
        second = self.put(net_input("GHOSTTY-RUN-NET", revision="2"))
        combinations = (([], [first]), ([first], []), ([first], [second]))
        for reviewed, selected in combinations:
            with self.subTest(reviewed=reviewed, selected=selected):
                self.candidate_profile["spec"]["launch"]["config"].update({
                    "networkInputDigest": library.snapshot(reviewed, self.root).rsplit("@", 1)[1] if reviewed else None,
                    "networkInputs": reviewed})
                (self.candidate / "egress-profile.json").write_text(json.dumps(self.candidate_profile))
                document = model.load_document(self.workspace)
                document["workloads"]["run"]["policyInputs"] = selected
                model.save_document(self.workspace, document, document["revision"])
                before = model.document_path(self.workspace).read_bytes()
                def inspect_only(argv, **options):
                    self.assertEqual(argv[:3], ["docker", "image", "inspect"], "must not apply changed inputs")
                    return self.fake_inspect(argv, **options)
                with self.assertRaisesRegex(ValueError, "selected NET inputs changed"):
                    workflow.activate_review(ROOT, self.workspace, "run", self.session, DECISION_DIGEST,
                                              run=inspect_only, root=self.root)
                self.assertEqual(before, model.document_path(self.workspace).read_bytes())

    def test_activation_accepts_exact_reviewed_net_inputs_and_records_only_replay_binding(self):
        reference = self.put(net_input("GHOSTTY-RUN-NET"))
        workflow.attach_input(self.workspace, "run", reference, root=self.root)
        self.candidate_profile["spec"]["launch"]["config"].update({
            "networkInputDigest": library.snapshot([reference], self.root).rsplit("@", 1)[1],
            "networkInputs": [reference]})
        (self.candidate / "egress-profile.json").write_text(json.dumps(self.candidate_profile))
        self.assertEqual(workflow.activate_review(ROOT, self.workspace, "run", self.session, DECISION_DIGEST,
                                                 run=self.activation_runner(), root=self.root), 0)
        workload = model.load_document(self.workspace)["workloads"]["run"]
        self.assertEqual(workload["policyInputs"], [reference])
        self.assertEqual(workload["mode"], "unmanaged")

    def test_activation_rejects_unbound_or_wrong_workload_candidate_before_apply(self):
        before = model.document_path(self.workspace).read_bytes()
        for change in ({"workload": "dev", "networkInputDigest": None, "networkInputs": []},
                       {"workload": "run"}):
            with self.subTest(change=change):
                self.candidate_profile["spec"]["launch"]["config"] = change
                (self.candidate / "egress-profile.json").write_text(json.dumps(self.candidate_profile))
                def inspect_only(argv, **options):
                    self.assertEqual(argv[:3], ["docker", "image", "inspect"])
                    return self.fake_inspect(argv, **options)
                with self.assertRaisesRegex(ValueError, "activation not attempted|no pinned NET input selection"):
                    workflow.activate_review(ROOT, self.workspace, "run", self.session, DECISION_DIGEST,
                                              run=inspect_only, root=self.root)
                self.assertEqual(before, model.document_path(self.workspace).read_bytes())


if __name__ == "__main__":
    unittest.main()
