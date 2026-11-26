#!/usr/bin/env python3
"""Policy inputs are portable review material, never launch authority."""
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import nosh.setup.policy_library as LIB


def record(name="NOSH-DEV-AGENTS-NET", rules=None, includes=None, revision="1"):
    return {"type": "net", "name": name, "revision": revision,
            "rules": rules if rules is not None else [rule()],
            "includes": includes or [],
            "provenance": [{"kind": "agent-runtime", "imageDigest": "sha256:" + "a" * 64,
                            "evidenceDigest": "sha256:" + "b" * 64,
                            "agentVersions": {"codex": "1.2.3"}}]}


def rule(destination="api.example.test", ports=None, action="allow", **kwargs):
    return {"destination": destination, "protocol": "tcp", "ports": ports or [443],
            "action": action, **kwargs}


class LibraryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / "library"

    def put(self, value):
        return LIB.put(value, self.root)

    def test_portable_roundtrip_and_no_authority(self):
        reference = self.put(record())
        stored = LIB.get(reference, self.root)
        self.assertEqual(LIB.reference_for(stored), reference)
        self.assertEqual(LIB.list_inputs(self.root), [reference])
        exported = LIB.export_inputs([reference], self.root)
        self.assertEqual(exported["authority"], "review-only")
        destination = Path(self.directory.name) / "imported"
        imported = LIB.put(exported["inputs"][0], destination)
        self.assertEqual(imported, reference)
        self.assertEqual(LIB.compose([imported], destination)["authority"], "review-only")
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(next(self.root.glob("*.json")).stat().st_mode), 0o600)

    def test_canonical_hash_ignores_rule_order_and_duplicates(self):
        first = record(rules=[rule("EXAMPLE.TEST", [443, 80, 443]), rule("1.2.3.4")])
        second = record(rules=[rule("1.2.3.4/32"), rule("example.test", [80, 443]),
                               rule("1.2.3.4")])
        self.assertEqual(self.put(first), self.put(second))
        self.assertEqual(len(LIB.list_inputs(self.root)), 1)

    def test_revision_cannot_be_overwritten_but_next_revision_can(self):
        reference = self.put(record())
        changed = record(rules=[rule("other.example.test")])
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "already exists"):
            self.put(changed)
        changed["revision"] = "2"
        self.put(changed)
        self.assertEqual(LIB.get(reference, self.root)["rules"][0]["destination"], "api.example.test")
        self.assertEqual(len(LIB.list_inputs(self.root)), 2)

    def test_digest_tampering_and_reference_substitution_rejected(self):
        reference = self.put(record())
        wrong = {**reference, "digest": "sha256:" + "c" * 64}
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "pinned reference"):
            LIB.get(wrong, self.root)
        path = next(self.root.glob("*.json"))
        value = json.loads(path.read_text())
        value["rules"][0]["destination"] = "evil.example.test"
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "digest"):
            LIB.get(reference, self.root)
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "digest"):
            LIB.list_inputs(self.root)

    def test_includes_pin_revisions_deduplicate_and_preserve_sources(self):
        base = self.put(record("base"))
        child = self.put(record("child", includes=[base, base]))
        self.put(record("base", revision="2", rules=[rule("other.example.test")]))
        composed = LIB.compose([base, child], self.root)
        self.assertEqual(len(composed["rules"]), 1)
        self.assertEqual(len(composed["rules"][0]["sources"]), 2)
        self.assertEqual(len(composed["provenance"]), 2)
        self.assertEqual({r["revision"] for r in composed["inputs"]}, {"1"})
        exported = LIB.export_inputs([child], self.root)
        self.assertEqual(len(exported["inputs"]), 2)

    def test_missing_include_rejected_without_partial_write(self):
        missing = {"type": "net", "name": "missing", "revision": "1", "digest": "sha256:" + "1" * 64}
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "cannot read"):
            self.put(record(includes=[missing]))
        self.assertFalse(self.root.exists())

    def test_cycle_in_include_graph_is_rejected(self):
        a = {"type": "net", "name": "a", "revision": "1", "digest": "sha256:" + "1" * 64}
        b = {**a, "name": "b", "digest": "sha256:" + "2" * 64}
        nodes = {"a": {**record("a", includes=[b]), "digest": a["digest"]},
                 "b": {**record("b", includes=[a]), "digest": b["digest"]}}
        # Inject a reader to exercise graph validation independent of hash validation.
        with patch.object(LIB, "get", side_effect=lambda ref, root: nodes[ref["name"]]):
            with self.assertRaisesRegex(LIB.PolicyLibraryError, "cycle"):
                LIB.compose([a], self.root)

    def test_cidr_dns_and_port_overlap_surface_conflicts(self):
        reference = self.put(record(rules=[
            rule("10.0.0.0/8", [80, 443]), rule("10.1.2.3", [443], "deny"),
            rule("*.example.test"), rule("api.example.test", action="deny"),
            rule("api.example.test", [8443], "deny"),
        ]))
        result = LIB.compose([reference], self.root)
        self.assertEqual(len(result["conflicts"]), 2)
        self.assertTrue(all(c["allow"]["sources"] == [reference] for c in result["conflicts"]))

    def test_icmp_fields_and_direction_remain_distinct(self):
        reference = self.put(record(rules=[
            {"destination": "::1", "protocol": "icmpv6", "icmpType": 128},
            {"destination": "::1/128", "protocol": "icmpv6", "icmpType": 129, "action": "deny"},
            rule("collab", [1337], topology="container"),
            rule("collab", [1337], "deny", topology="host", direction="ingress"),
        ]))
        self.assertEqual(LIB.compose([reference], self.root)["conflicts"], [])

    def test_topology_labels_cannot_hide_a_packet_match_conflict(self):
        reference = self.put(record(rules=[
            rule("10.0.0.1", topology="host"),
            rule("10.0.0.1", action="deny", topology="external"),
        ]))
        self.assertEqual(len(LIB.compose([reference], self.root)["conflicts"]), 1)

    def test_unknown_fields_authority_and_secrets_rejected(self):
        for key in ("credentials", "activation", "signingKey", "status", "authority"):
            with self.subTest(key=key):
                with self.assertRaises(LIB.PolicyLibraryError):
                    self.put({**record(), key: "secret"})
        value = record()
        value["provenance"][0]["token"] = "secret"
        with self.assertRaises(LIB.PolicyLibraryError):
            self.put(value)
        value = record()
        value["rules"][0]["observations"] = [{"headers": {"authorization": "secret"}}]
        with self.assertRaises(LIB.PolicyLibraryError):
            self.put(value)

    def test_ports_destinations_and_types_are_validated(self):
        invalid = [rule("https://example.test"), rule("any"), rule(ports=[True]),
                   rule(ports=[0]), rule(ports=[65536]), rule(direction="any"),
                   {"destination": "example.test", "protocol": "tcp"}]
        for candidate in invalid:
            with self.subTest(candidate=candidate):
                with self.assertRaises(LIB.PolicyLibraryError):
                    self.put(record(rules=[candidate]))
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "only NET"):
            self.put({**record(), "type": "exec"})

    def test_symlink_directory_and_input_are_not_followed(self):
        outside = Path(self.directory.name) / "outside"
        outside.mkdir(mode=0o700)
        self.root.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(LIB.PolicyLibraryError):
            self.put(record())
        self.assertEqual(list(outside.iterdir()), [])
        self.root.unlink()
        reference = self.put(record())
        target = next(self.root.glob("*.json"))
        backup = outside / "input.json"
        target.rename(backup)
        target.symlink_to(backup)
        with self.assertRaises(LIB.PolicyLibraryError):
            LIB.get(reference, self.root)
        with self.assertRaises(LIB.PolicyLibraryError):
            self.put(record())

    def test_missing_list_is_read_only_and_shared_root_rejected(self):
        self.assertEqual(LIB.list_inputs(self.root), [])
        self.assertFalse(self.root.exists())
        self.root.mkdir(mode=0o755)
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "private"):
            self.put(record())

    def test_xdg_default_and_path_like_names_do_not_escape_library(self):
        with patch.dict(os.environ, {"XDG_DATA_HOME": self.directory.name}):
            reference = LIB.put(record("../../named input"))
            self.assertEqual(LIB.get(reference)["name"], "../../named input")
            self.assertEqual(len(LIB.list_inputs()), 1)
        self.assertTrue((Path(self.directory.name) / "nosh/policy-library").is_dir())

    def test_readonly_export_contains_no_local_paths_or_authority(self):
        base = self.put(record("base"))
        child = self.put(record("child", includes=[base]))
        before = {p.name: p.stat().st_mtime_ns for p in self.root.iterdir()}
        serialized = json.dumps(LIB.export_inputs([child], self.root))
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn("activated", serialized)
        self.assertEqual(before, {p.name: p.stat().st_mtime_ns for p in self.root.iterdir()})

    def test_snapshot_is_stable_pinned_private_and_tamper_checked(self):
        base = self.put(record("base"))
        child = self.put(record("child", includes=[base]))
        selection = LIB.snapshot([child, base, child], self.root)
        self.assertEqual(selection, LIB.snapshot([base, child], self.root))
        path, digest = selection.rsplit("@", 1)
        content = Path(path).read_bytes()
        self.assertEqual(digest, "sha256:" + hashlib.sha256(content).hexdigest())
        self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), 0o600)
        self.assertEqual(json.loads(content)["kind"], "NoshNetworkReviewInput")
        Path(path).write_text("tampered")
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "snapshot has changed"):
            LIB.snapshot([base, child], self.root)

    def test_snapshot_refuses_conflicts_before_creating_snapshot(self):
        reference = self.put(record(rules=[rule(), rule(action="deny")]))
        with self.assertRaisesRegex(LIB.PolicyLibraryError, "conflicting"):
            LIB.snapshot([reference], self.root)
        self.assertFalse((self.root / "snapshots").exists())

    def test_import_export_resolves_includes_before_parent_and_is_idempotent(self):
        base = self.put(record('base'))
        parent = self.put(record('parent', includes=[base]))
        bundle = LIB.export_inputs([parent], self.root)
        bundle['inputs'].sort(key=lambda item: item['name'], reverse=True)
        destination = self.root.parent / 'destination'
        self.assertEqual(LIB.import_inputs(bundle, destination), [base, parent])
        self.assertEqual(LIB.import_inputs(bundle, destination), [base, parent])
        self.assertEqual(LIB.compose([parent], destination), LIB.compose([parent], self.root))

    def test_import_rejects_missing_and_tampered_inputs_without_writing(self):
        base = self.put(record('base'))
        parent = self.put(record('parent', includes=[base]))
        bundle = LIB.export_inputs([parent], self.root)
        destination = self.root.parent / 'destination'
        missing = {**bundle, 'inputs': [LIB.get(parent, self.root)]}
        with self.assertRaisesRegex(LIB.PolicyLibraryError, 'missing'):
            LIB.import_inputs(missing, destination)
        bundle['inputs'][0]['rules'][0]['ports'] = [8443]
        with self.assertRaisesRegex(LIB.PolicyLibraryError, 'digest'):
            LIB.import_inputs(bundle, destination)
        self.assertFalse(destination.exists())

    def test_import_preflights_all_existing_slots_before_any_new_record(self):
        base = self.put(record('base'))
        parent = self.put(record('parent', includes=[base]))
        destination = self.root.parent / 'destination'
        LIB.put(record('parent', rules=[rule('other.example.test')]), destination)
        before = {path.name: path.read_bytes() for path in destination.iterdir()}
        with self.assertRaisesRegex(LIB.PolicyLibraryError, 'different content'):
            LIB.import_inputs(LIB.export_inputs([parent], self.root), destination)
        self.assertEqual(before, {path.name: path.read_bytes() for path in destination.iterdir()})

    def test_leaf_first_overdeep_export_is_rejected_before_any_writes(self):
        records, includes = [], []
        for index in range(LIB.MAX_DEPTH + 2):
            normalized = LIB.normalize_record(record(f'node-{index}', includes=includes))
            records.append(normalized)
            includes = [LIB.reference_for(normalized)]
        bundle = {'kind': 'NoshPolicyLibraryExport', 'schemaVersion': 1,
                  'authority': 'review-only', 'inputs': records}
        destination = self.root.parent / 'destination'
        with self.assertRaisesRegex(LIB.PolicyLibraryError, 'limits'):
            LIB.import_inputs(bundle, destination)
        self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()
