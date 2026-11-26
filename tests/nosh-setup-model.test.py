#!/usr/bin/env python3
"""Unit coverage for the versioned Nosh setup project model."""

import copy
from dataclasses import FrozenInstanceError
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import nosh.setup.model as MODEL


class SetupModelTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name)

    def default(self):
        return MODEL.default_document(self.workspace)

    def test_host_mounts_roundtrip_and_validation(self):
        document = self.default()
        document['workloads']['dev']['hostMounts'] = ['arduino-packages', 'arduino-sketchbook',
            'node-modules', 'zig', 'durdraw', 'notty-settings']
        saved = MODEL.save_document(self.workspace, document, 0)
        self.assertEqual(MODEL.load_document(self.workspace), saved)
        self.assertEqual(MODEL.to_ref(saved).as_dict(), saved)
        for value in (None, 'zig', ['unknown'], ['zig', 'zig'], [{}]):
            invalid = self.default()
            invalid['workloads']['dev']['hostMounts'] = value
            with self.subTest(value=value), self.assertRaisesRegex(MODEL.DocumentValidationError, 'hostMounts'):
                MODEL.validate_document(invalid)
        for phase, mode in (('build', 'unmanaged'), ('run', 'unmanaged'),
                            ('dev', 'observe'), ('dev', 'audit'), ('dev', 'enforce')):
            invalid = self.default()
            invalid['workloads'][phase].update(mode=mode, hostMounts=['zig'])
            with self.subTest(phase=phase, mode=mode), self.assertRaisesRegex(
                    MODEL.DocumentValidationError, 'hostMounts require unmanaged DEV'):
                MODEL.validate_document(invalid)

    def test_http_capture_defaults_roundtrip_and_rejects_unknown_modes(self):
        document = self.default()
        for phase in ('dev', 'build', 'run'):
            self.assertEqual(document['workloads'][phase]['httpCapture'], 'none')
            document['workloads'][phase]['httpCapture'] = 'mitmproxy'
        saved = MODEL.save_document(self.workspace, document, 0)
        self.assertEqual(MODEL.to_ref(saved).as_dict(), saved)
        self.assertEqual(MODEL.load_document(self.workspace), saved)
        for value in ('unknown', '', None, True, []):
            invalid = self.default()
            invalid['workloads']['dev']['httpCapture'] = value
            with self.subTest(value=value), self.assertRaisesRegex(MODEL.DocumentValidationError, 'httpCapture'):
                MODEL.validate_document(invalid)

    def test_runtime_inspection_is_separate_from_profile_capture(self):
        doc = self.default()
        runtime = doc['workloads']['dev']['runtimeHttpInspection']
        self.assertEqual(runtime, {'provider': 'none', 'failureMode': 'best-effort', 'archive': False, 'rules': []})
        runtime.update(provider='burp', failureMode='required', rules=[{'id': 'sample', 'keyword': 'snow'}])
        saved = MODEL.save_document(self.workspace, doc, 0)
        self.assertEqual(MODEL.to_ref(saved).as_dict(), saved)
        self.assertEqual(saved['workloads']['dev']['httpCapture'], 'none')
        for bad in ({'provider': 'other'}, {'failureMode': 'ignore'}, {'archive': 'yes'},
                    {'rules': [{'id': 'same', 'keyword': 'snow'}] * 2},
                    {'rules': [{'id': 'k', 'keyword': 'a' * 257}]}):
            invalid = self.default()
            invalid['workloads']['run']['runtimeHttpInspection'] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(MODEL.DocumentValidationError, 'runtimeHttpInspection'):
                MODEL.validate_document(invalid)
        doc['workloads']['build']['runtimeHttpInspection'] = runtime
        with self.assertRaisesRegex(MODEL.DocumentValidationError, 'DEV and RUN'):
            MODEL.validate_document(doc)

    def test_codex_profile_has_no_storage_mode(self):
        document = self.default()
        document['workloads']['dev']['agentState'] = ['codex']
        saved = MODEL.save_document(self.workspace, document, 0)
        self.assertNotIn('codexSessions', saved['workloads']['dev'])
        self.assertEqual(MODEL.to_ref(saved).as_dict(), saved)

    def test_dri_roundtrip_and_validation(self):
        document = self.default()
        self.assertFalse(MODEL.validate_document(document)['workloads']['dev']['dri'])
        for phase in ('dev', 'run'):
            document['workloads'][phase]['dri'] = True
        saved = MODEL.save_document(self.workspace, document, 0)
        self.assertEqual(MODEL.to_ref(saved).as_dict(), saved)
        self.assertTrue(MODEL.load_document(self.workspace)['workloads']['run']['dri'])
        for phase, mode, enabled in (('build', 'unmanaged', True), ('dev', 'audit', True),
                                     ('run', 'enforce', True), ('dev', 'unmanaged', 'true')):
            invalid = self.default()
            invalid['workloads'][phase].update(mode=mode, dri=enabled)
            with self.assertRaises(MODEL.DocumentValidationError):
                MODEL.validate_document(invalid)

    def test_host_ipc_defaults_and_roundtrip(self):
        document = self.default()
        self.assertFalse(MODEL.validate_document(document)['workloads']['dev']['hostIpc'])
        for phase in ('dev', 'run'):
            document['workloads'][phase]['hostIpc'] = True
        saved = MODEL.save_document(self.workspace, document, 0)
        self.assertEqual(MODEL.to_ref(saved).as_dict(), saved)
        self.assertTrue(MODEL.load_document(self.workspace)['workloads']['run']['hostIpc'])

    def test_host_ipc_rejects_invalid_types_and_unsupported_workloads(self):
        for phase, mode, enabled in (('build', 'unmanaged', True), ('dev', 'observe', True),
                                     ('run', 'enforce', True), ('dev', 'unmanaged', 'true')):
            document = self.default()
            document['workloads'][phase].update(mode=mode, hostIpc=enabled)
            with self.assertRaises(MODEL.DocumentValidationError):
                MODEL.validate_document(document)

    def test_base_image_override_survives_validation_and_refs(self):
        document = self.default()
        image = document["workloads"]["dev"]["image"]
        image.update(source="dockerfile", dockerfile="Dockerfile", baseImage="nosh-dev:latest")
        result = MODEL.to_ref(document).as_dict()
        self.assertEqual(result["workloads"]["dev"]["image"]["baseImage"], "nosh-dev:latest")

    def test_fresh_document_has_exact_schema_and_defaults(self):
        document = self.default()
        self.assertEqual(
            set(document), {"kind", "schemaVersion", "revision", "workloads"}
        )
        self.assertEqual(document["kind"], "NoshSetupProject")
        self.assertEqual(document["schemaVersion"], 1)
        self.assertEqual(document["revision"], 1)
        self.assertEqual(list(document["workloads"]), ["dev", "build", "run"])
        for name, workload in document["workloads"].items():
            self.assertEqual(
                set(workload), {"mode", "image", "command", "policyInputs", "workingDirectory", "agentState", "hostMounts", "artifactPaths", "displayName", "networkReview", "x11", "hostIpc", "dri", "httpCapture"}
                | ({"runtimeHttpInspection"} if name != "build" else set())
            )
            self.assertEqual(workload["mode"], "unmanaged")
            self.assertEqual(workload["command"], [])
            self.assertEqual(workload["policyInputs"], [])
            self.assertEqual(workload["workingDirectory"], "")
            self.assertEqual(workload["agentState"], [])
            self.assertEqual(workload["hostMounts"], [])
            self.assertEqual(workload["artifactPaths"], [])
            self.assertEqual(
                set(workload["image"]),
                {"source", "reference", "dockerfile", "context", "target", "features"},
            )
            self.assertEqual(workload["image"]["context"], ".")
            self.assertEqual(workload["image"]["features"], [])
            if name == "dev":
                self.assertEqual(workload["image"]["source"], "recipe")
                self.assertEqual(workload["image"]["reference"], "nosh-dev")
                self.assertEqual(workload["image"]["target"], "feature-base")
            else:
                self.assertEqual(workload["image"]["source"], "existing")
                self.assertEqual(workload["image"]["reference"], "")
                self.assertEqual(workload["image"]["target"], "")
        self.assertEqual(
            MODEL.document_path(self.workspace), self.workspace / ".nosh/setup.json"
        )

    def test_validation_returns_a_detached_document_and_immutable_status_ref(self):
        document = self.default()
        dev = document["workloads"]["dev"]
        dev["mode"] = "enforce"
        dev["command"] = ["node", "server.js"]
        dev["image"]["features"] = ["zig", "durdraw"]
        dev["policyInputs"] = [
            {
                "type": "net",
                "name": "runtime-egress",
                "revision": "review-7",
                "digest": "sha256:" + "a" * 64,
            }
        ]
        validated = MODEL.validate_document(document, workspace=self.workspace)
        document["workloads"]["dev"]["command"].append("changed")
        self.assertEqual(validated["workloads"]["dev"]["command"], ["node", "server.js"])

        reference = MODEL.to_ref(validated, workspace=self.workspace)
        self.assertEqual(reference.workload("dev").mode, "enforce")
        self.assertTrue(reference.workload("dev").managed)
        self.assertEqual(reference.workload("dev").command, ("node", "server.js"))
        self.assertEqual(reference.workload("dev").image.features, ("zig", "durdraw"))
        self.assertEqual(reference.workload("dev").policy_inputs[0].name, "runtime-egress")
        self.assertEqual(reference.as_dict(), validated)
        with self.assertRaises(FrozenInstanceError):
            reference.revision = 9
        with self.assertRaises(KeyError):
            reference.workload("unknown")

    def test_container_image_is_optional_build_only_and_roundtrips(self):
        document = self.default()
        self.assertNotIn('containerImage', document['workloads']['build'])
        document['workloads']['build']['containerImage'] = {'enabled':True, 'backend':'qemu'}
        normalized = MODEL.validate_document(document, workspace=self.workspace)
        output = normalized['workloads']['build']['containerImage']
        self.assertEqual(output['context'], '.')
        self.assertEqual(output['dockerfile'], 'Dockerfile')
        self.assertEqual(output['network'], 'none')
        self.assertEqual(output['limits']['cpus'], 4)
        self.assertEqual(MODEL.to_ref(normalized).as_dict(), normalized)
        saved = MODEL.save_document(self.workspace, document, expected_revision=0)
        self.assertEqual(MODEL.load_document(self.workspace), saved)
        for phase in ('dev', 'run'):
            invalid = self.default()
            invalid['workloads'][phase]['containerImage'] = {'enabled':False}
            with self.assertRaisesRegex(MODEL.DocumentValidationError, 'only for BUILD'):
                MODEL.validate_document(invalid)

    def test_container_image_rejects_extra_authority_and_path_escape(self):
        for proposal in ({'allowedBackends':['qemu']}, {'context':'../other'},
                         {'dockerfile':'/etc/passwd'}, {'network':'allowlist'},
                         {'backend':'docker'}, {'enabled':'yes'},
                         {'limits':{'hostPath':'/var/run/docker.sock'}}):
            with self.subTest(proposal=proposal):
                document = self.default()
                document['workloads']['build']['containerImage'] = {'enabled':True, **proposal}
                with self.assertRaises(MODEL.DocumentValidationError):
                    MODEL.validate_document(document)

    def test_modes_are_workload_specific(self):
        for workload in ("dev", "run"):
            for mode in ("unmanaged", "observe", "audit", "enforce"):
                with self.subTest(workload=workload, mode=mode):
                    document = self.default()
                    document["workloads"][workload]["mode"] = mode
                    self.assertEqual(
                        MODEL.validate_document(document)["workloads"][workload]["mode"],
                        mode,
                    )
        for mode in ("unmanaged", "observe"):
            document = self.default()
            document["workloads"]["build"]["mode"] = mode
            MODEL.validate_document(document)
        for mode in ("audit", "enforce"):
            document = self.default()
            document["workloads"]["build"]["mode"] = mode
            with self.assertRaisesRegex(MODEL.DocumentValidationError, "build.mode"):
                MODEL.validate_document(document)

    def test_optional_workload_fields_normalize_old_v1_documents(self):
        document = self.default()
        for workload in document["workloads"].values():
            for key in ("workingDirectory", "agentState", "artifactPaths"):
                del workload[key]
        self.assertEqual(MODEL.validate_document(document), self.default())

    def test_workload_options_preserve_arguments_and_roundtrip(self):
        document = self.default()
        document["workloads"]["dev"].update({
            "agentState": ["codex", "claude"], "workingDirectory": "/workspace/source",
            "command": ["printf", "%s", " hello ", ""],
        })
        document["workloads"]["build"]["artifactPaths"] = ["zig-out/bin/ghostty"]
        reference = MODEL.to_ref(document, workspace=self.workspace)
        self.assertEqual(reference.as_dict(), document)
        self.assertEqual(reference.workload("dev").agent_state, ("codex", "claude"))
        self.assertEqual(reference.workload("build").artifact_paths, ("zig-out/bin/ghostty",))

    def test_workload_options_reject_authority_and_escaping_paths(self):
        cases = (
            ("run", "agentState", ["codex"]),
            ("build", "agentState", ["claude"]),
            ("dev", "agentState", ["unknown"]),
            ("dev", "agentState", ["codex", "codex"]),
            ("dev", "agentState", [3]),
            ("dev", "workingDirectory", "relative"),
            ("run", "workingDirectory", "/workspace/../etc"),
            ("build", "artifactPaths", ["../outside"]),
            ("build", "artifactPaths", ["/absolute"]),
            ("build", "artifactPaths", ["."]),
            ("build", "artifactPaths", [""]),
            ("build", "artifactPaths", ["output", "output"]),
            ("dev", "artifactPaths", ["output"]),
        )
        for phase, key, value in cases:
            with self.subTest(phase=phase, key=key, value=value):
                document = self.default()
                document["workloads"][phase][key] = value
                with self.assertRaises(MODEL.DocumentValidationError):
                    MODEL.validate_document(document, workspace=self.workspace)
        outside = self.workspace.parent / (self.workspace.name + "-artifacts")
        outside.mkdir()
        self.addCleanup(outside.rmdir)
        (self.workspace / "escape").symlink_to(outside, target_is_directory=True)
        document = self.default()
        document["workloads"]["build"]["artifactPaths"] = ["escape/result"]
        with self.assertRaisesRegex(MODEL.DocumentValidationError, "outside"):
            MODEL.validate_document(document, workspace=self.workspace)

    def test_target_is_optional_except_for_recipe_source(self):
        for source in ("existing", "dockerfile"):
            with self.subTest(source=source):
                document = self.default()
                image = document["workloads"]["run"]["image"]
                image["source"] = source
                image["reference"] = "example:latest"
                image["dockerfile"] = "Dockerfile" if source == "dockerfile" else ""
                image["target"] = ""
                validated = MODEL.validate_document(document)
                self.assertEqual(validated["workloads"]["run"]["image"]["target"], "")
        document = self.default()
        document["workloads"]["dev"]["image"]["target"] = ""
        with self.assertRaisesRegex(MODEL.DocumentValidationError, "target"):
            MODEL.validate_document(document)

    def test_rejects_unknown_or_missing_fields_at_every_level(self):
        mutations = []
        document = self.default()
        document["extra"] = True
        mutations.append(document)
        document = self.default()
        del document["workloads"]["run"]
        mutations.append(document)
        document = self.default()
        document["workloads"]["dev"]["extra"] = True
        mutations.append(document)
        document = self.default()
        document["workloads"]["dev"]["image"]["extra"] = True
        mutations.append(document)
        document = self.default()
        document["workloads"]["dev"]["policyInputs"] = [
            {
                "type": "net",
                "name": "one",
                "revision": "r1",
                "digest": "sha256:" + "a" * 64,
                "extra": True,
            }
        ]
        mutations.append(document)
        for mutation in mutations:
            with self.subTest(document=mutation), self.assertRaises(
                MODEL.DocumentValidationError
            ):
                MODEL.validate_document(mutation)
        document = self.default()
        document[1] = "non-string field"
        with self.assertRaisesRegex(MODEL.DocumentValidationError, "field names"):
            MODEL.validate_document(document)

    def test_rejects_invalid_scalars_lists_and_policy_inputs(self):
        changes = (
            (("revision",), True),
            (("kind",), "NoshProject"),
            (("schemaVersion",), 2),
            (("workloads", "dev", "command"), ["ok", 3]),
            (("workloads", "dev", "image", "features"), ["zig", "zig"]),
            (("workloads", "dev", "image", "source"), "remote"),
            (("workloads", "dev", "image", "reference"), ""),
        )
        for keys, value in changes:
            with self.subTest(keys=keys, value=value):
                document = self.default()
                target = document
                for key in keys[:-1]:
                    target = target[key]
                target[keys[-1]] = value
                with self.assertRaises(MODEL.DocumentValidationError):
                    MODEL.validate_document(document)

        for input_type in ("net", "agent-tools", "exec", "filesystem"):
            document = self.default()
            document["workloads"]["run"]["policyInputs"] = [
                {
                    "type": input_type,
                    "name": input_type + "-policy",
                    "revision": "r1",
                    "digest": "sha256:" + "b" * 64,
                }
            ]
            MODEL.validate_document(document)
        document["workloads"]["run"]["policyInputs"][0]["digest"] = "sha256:ABC"
        with self.assertRaisesRegex(MODEL.DocumentValidationError, "sha256"):
            MODEL.validate_document(document)

        document = self.default()
        document["workloads"]["run"]["image"].update({
            "source": "dockerfile",
            "dockerfile": "Dockerfile.nosh-app",
            "reference": "",
            "target": "",
        })
        with self.assertRaisesRegex(MODEL.DocumentValidationError, "built image"):
            MODEL.validate_document(document)

    def test_paths_must_be_relative_and_remain_inside_workspace(self):
        outside = self.workspace.parent / (self.workspace.name + "-outside")
        outside.mkdir()
        self.addCleanup(outside.rmdir)
        (self.workspace / "escape").symlink_to(outside, target_is_directory=True)
        (self.workspace / "loop").symlink_to("loop")
        cases = (
            ("dockerfile", "/tmp/Dockerfile"),
            ("dockerfile", "../Dockerfile"),
            ("dockerfile", "."),
            ("context", "/tmp"),
            ("context", "parent/../../outside"),
            ("context", "escape"),
            ("context", "loop"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                document = self.default()
                image = document["workloads"]["dev"]["image"]
                image["source"] = "dockerfile"
                image["reference"] = "local-image"
                image["dockerfile"] = "Dockerfile"
                image[field] = value
                with self.assertRaisesRegex(MODEL.DocumentValidationError, field):
                    MODEL.validate_document(document, workspace=self.workspace)

    def test_load_missing_and_create_default(self):
        self.assertIsNone(MODEL.load_document(self.workspace))
        created = MODEL.load_document(self.workspace, create=True)
        self.assertEqual(created, self.default())
        self.assertEqual(MODEL.load_document(self.workspace), created)
        self.assertTrue(MODEL.document_path(self.workspace).is_file())
        self.assertEqual(
            json.loads(MODEL.document_path(self.workspace).read_text()), created
        )

    def test_save_stamps_revision_and_rejects_stale_writer(self):
        first = MODEL.save_document(self.workspace, self.default(), expected_revision=0)
        self.assertEqual(first["revision"], 1)
        draft = copy.deepcopy(first)
        draft["revision"] = 99
        draft["workloads"]["run"]["mode"] = "audit"
        second = MODEL.save_document(self.workspace, draft, expected_revision=1)
        self.assertEqual(second["revision"], 2)
        self.assertEqual(second["workloads"]["run"]["mode"], "audit")

        stale = copy.deepcopy(first)
        stale["workloads"]["run"]["mode"] = "enforce"
        with self.assertRaises(MODEL.RevisionConflictError) as raised:
            MODEL.save_document(self.workspace, stale, expected_revision=1)
        self.assertEqual(raised.exception.expected_revision, 1)
        self.assertEqual(raised.exception.actual_revision, 2)
        self.assertEqual(MODEL.load_document(self.workspace), second)
        self.assertEqual(list((self.workspace / ".nosh").glob(".setup.*.tmp")), [])

    def test_concurrent_creators_have_one_winner(self):
        barrier = threading.Barrier(2)

        def create():
            barrier.wait()
            try:
                return MODEL.save_document(
                    self.workspace, self.default(), expected_revision=0
                )["revision"]
            except MODEL.RevisionConflictError as error:
                return (error.expected_revision, error.actual_revision)

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: create(), range(2)))
        self.assertEqual(results.count(1), 1)
        self.assertEqual(results.count((0, 1)), 1)
        self.assertEqual(MODEL.load_document(self.workspace)["revision"], 1)

    def test_load_rejects_symlinked_store_document_and_hard_link(self):
        with self.subTest(kind="store"):
            outside = self.workspace / "outside"
            outside.mkdir()
            (self.workspace / ".nosh").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(MODEL.UnsafeProjectPathError):
                MODEL.load_document(self.workspace)

        for kind in ("document", "hard-link"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                workspace = Path(directory)
                store = workspace / ".nosh"
                store.mkdir()
                outside = workspace / "outside.json"
                outside.write_text(json.dumps(MODEL.default_document(workspace)))
                target = store / "setup.json"
                if kind == "document":
                    target.symlink_to(outside)
                else:
                    target.hardlink_to(outside)
                with self.assertRaises(MODEL.UnsafeProjectPathError):
                    MODEL.load_document(workspace)

    def test_load_rejects_duplicate_json_fields(self):
        store = self.workspace / ".nosh"
        store.mkdir()
        (store / "setup.json").write_text(
            '{"kind":"NoshSetupProject","kind":"NoshSetupProject"}'
        )
        with self.assertRaisesRegex(MODEL.DocumentValidationError, "duplicate"):
            MODEL.load_document(self.workspace)


if __name__ == "__main__":
    unittest.main()
