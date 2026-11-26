#!/usr/bin/env python3
"""Unit tests for setup Docker discovery and command construction."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import nosh.setup.docker as MODULE


class FakeRunner:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((tuple(argv), kwargs))
        if not self.responses:
            raise AssertionError(f"unexpected command: {argv}")
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


def completed(stdout="", stderr="", status=0):
    return subprocess.CompletedProcess([], status, stdout, stderr)


def image_id(letter):
    return "sha256:" + letter * 64


def image_row(repository, tag, identity):
    return json.dumps({"Repository": repository, "Tag": tag, "ID": identity})


@dataclass(frozen=True)
class ImageRef:
    source: str
    reference: str
    dockerfile: str = ""
    context: str = "."
    target: str = ""
    features: tuple[str, ...] = ()


@dataclass(frozen=True)
class WorkloadRef:
    mode: str
    image: ImageRef
    command: tuple[str, ...] = ()
    policy_inputs: object = ()
    agent_state: tuple[str, ...] = ()
    working_directory: str = ""
    http_capture: str = "none"


@dataclass(frozen=True)
class PolicyInputRef:
    type: str
    name: str
    revision: str
    digest: str


class LocalImageTests(unittest.TestCase):
    def test_discovers_all_tags_groups_ids_and_inspects_each_id_once(self):
        first = image_id("a")
        second = image_id("b")
        listing = "\n".join((
            image_row("nosh", "latest", first),
            image_row("nosh", "dev", first),
            image_row("nosh", "dev", first),
            image_row("other", "v1", second),
            image_row("<none>", "<none>", image_id("c")),
        ))
        runner = FakeRunner([
            completed(listing),
            completed(json.dumps({MODULE.RUNNER_ABI_LABEL: "1", "purpose": "dev"})),
            completed(json.dumps({MODULE.RUNNER_ABI_LABEL: "2"})),
        ])

        images = MODULE.discover_local_images(run=runner)

        self.assertEqual(len(images), 2)
        by_id = {image.image_id: image for image in images}
        self.assertEqual(by_id[first].references, ("nosh:dev", "nosh:latest"))
        self.assertTrue(by_id[first].compatible)
        self.assertEqual(by_id[second].status, "incompatible")
        self.assertIn("expected 1, found 2", by_id[second].reason)
        self.assertEqual(runner.calls[0][0], (
            "docker", "image", "ls", "--no-trunc", "--format", "{{json .}}",
        ))
        self.assertEqual(len(runner.calls), 3)
        for _, kwargs in runner.calls:
            self.assertEqual(kwargs["timeout"], MODULE.DISCOVERY_TIMEOUT_SECONDS)
            self.assertFalse(kwargs["check"])

    def test_retains_missing_and_incompatible_reasons(self):
        present = image_id("a")
        vanished = image_id("b")
        runner = FakeRunner([
            completed("\n".join((
                image_row("bad", "id", "short"),
                image_row("plain", "latest", present),
                image_row("gone", "latest", vanished),
            ))),
            completed("null"),
            completed(stderr="No such image", status=1),
        ])

        images = MODULE.discover_local_images(run=runner)

        by_ref = {image.reference: image for image in images}
        self.assertEqual(by_ref["bad:id"].status, "missing")
        self.assertIn("exact sha256", by_ref["bad:id"].reason)
        self.assertEqual(by_ref["plain:latest"].status, "incompatible")
        self.assertIn("missing required label", by_ref["plain:latest"].reason)
        self.assertEqual(by_ref["gone:latest"].status, "missing")
        self.assertIn("No such image", by_ref["gone:latest"].reason)

    def test_conflicting_duplicate_reference_is_retained_once_as_missing(self):
        first = image_id("a")
        second = image_id("b")
        runner = FakeRunner([completed("\n".join((
            image_row("moving", "latest", first),
            image_row("moving", "latest", second),
            image_row("moving", "latest", second),
        )))])

        images = MODULE.discover_local_images(run=runner)

        self.assertEqual(len(images), 1)
        self.assertEqual(images[0].reference, "moving:latest")
        self.assertEqual(images[0].status, "missing")
        self.assertIn("changed identity", images[0].reason)
        self.assertEqual(len(runner.calls), 1)

    def test_rejects_unbounded_or_invalid_listing(self):
        runner = FakeRunner([completed("{" + "x" * 65536)])
        with self.assertRaisesRegex(MODULE.DockerDiscoveryError, "row 1 exceeded"):
            MODULE.discover_local_images(run=runner)

        runner = FakeRunner([completed(stderr="daemon unavailable", status=1)])
        with self.assertRaisesRegex(MODULE.DockerDiscoveryError, "daemon unavailable"):
            MODULE.discover_local_images(run=runner)


class DockerfileTests(unittest.TestCase):
    def test_discovers_docker_subdirectory_with_project_root_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / 'docker'
            directory.mkdir()
            dockerfile = directory / 'Dockerfile.nosh-tool'
            dockerfile.write_text('ARG NOSH_IMAGE\nFROM ${NOSH_IMAGE}\n')
            (directory / 'Dockerfile.nosh-link').symlink_to(dockerfile)
            found = MODULE.discover_project_dockerfiles(root)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].dockerfile, dockerfile)
            self.assertEqual(found[0].context, root)
            self.assertEqual(found[0].reference, 'nosh-tool')
            self.assertTrue(found[0].derived)
            directory.rename(root / 'actual')
            directory.symlink_to(root / 'actual', target_is_directory=True)
            self.assertEqual(MODULE.discover_project_dockerfiles(root), ())

    def test_discovers_base_derived_and_standalone_project_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Dockerfile.nosh").write_text("FROM debian\n", encoding="utf-8")
            (root / "Dockerfile.nosh-zig").write_text(
                "ARG NOSH_IMAGE\nFROM ${NOSH_IMAGE}\nRUN true\n", encoding="utf-8")
            (root / "Dockerfile.nosh-tool").write_text("FROM alpine\n", encoding="utf-8")
            (root / "Dockerfile.nosh-link").symlink_to(root / "Dockerfile.nosh-tool")
            (root / "Dockerfile.other").write_text("FROM busybox\n", encoding="utf-8")

            found = MODULE.discover_project_dockerfiles(root)

            self.assertEqual([item.reference for item in found],
                             ["nosh", "nosh-tool", "nosh-zig"])
            statuses = {item.reference: item.status for item in found}
            self.assertEqual(statuses, {
                "nosh": "standalone",
                "nosh-tool": "standalone",
                "nosh-zig": "derived",
            })
            self.assertIn("does not derive", found[1].reason)


class CommandTests(unittest.TestCase):
    def setUp(self):
        image_home = patch.object(MODULE, 'image_home', return_value='/home/notty')
        image_home.start()
        self.addCleanup(image_home.stop)
        terminal = patch.dict(MODULE.os.environ, {"TERM": ""})
        terminal.start()
        self.addCleanup(terminal.stop)
        self.stdin = patch.object(MODULE.sys.stdin, "isatty", return_value=False)
        self.stdout = patch.object(MODULE.sys.stdout, "isatty", return_value=False)
        self.stdin.start()
        self.stdout.start()
        self.addCleanup(self.stdin.stop)
        self.addCleanup(self.stdout.stop)

    def test_recipe_build_uses_build_nosh_with_features_and_target(self):
        workload = WorkloadRef("unmanaged", ImageRef(
            "recipe", "nosh-dev-zig", target="local", features=("zig",),
        ))
        argv = MODULE.build_argv(ROOT, ROOT, "BUILD", workload)
        self.assertEqual(argv, (
            "env", "IMAGE_NAME=nosh-dev-zig", f"NOSH_HOME={ROOT}", "bash",
            str(ROOT / "scripts/build-nosh.sh"), "--capabilities", "zig",
            "--target", "local",
        ))

    def test_project_build_uses_an_argv_and_safe_workspace_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            dockerfile = workspace / "Dockerfile.nosh-app"
            dockerfile.write_text("FROM alpine\n", encoding="utf-8")
            workload = {"mode": "unmanaged", "image": {
                "source": "dockerfile", "reference": "app:local",
                "dockerfile": "Dockerfile.nosh-app", "context": ".", "target": "runtime",
            }}
            argv = MODULE.build_argv(ROOT, workspace, "build", workload)
            self.assertEqual(argv, (
                "docker", "buildx", "build", "--load", "--pull=false", "-f", str(dockerfile),
                "--target", "runtime", "-t", "app:local", str(workspace),
            ))

    def test_build_rejects_existing_and_missing_references(self):
        existing = WorkloadRef("unmanaged", ImageRef("existing", "nosh:latest"))
        with self.assertRaisesRegex(ValueError, "set a BUILD command"):
            MODULE.build_argv(ROOT, ROOT, "build", existing)
        missing = {"image": {"source": "recipe", "reference": ""}}
        with self.assertRaisesRegex(ValueError, "no usable reference"):
            MODULE.build_argv(ROOT, ROOT, "build", missing)

    def test_derived_build_modes_use_base_user_instead_of_host_or_default(self):
        sources = (
            ('FROM nosh\n', 'nosh'),
            ('FROM nosh:dev AS tools\nFROM tools\n', 'nosh:dev'),
            ('ARG NOSH_IMAGE=nosh:latest\nFROM ${NOSH_IMAGE}\n', 'nosh:latest'),
            ('ARG NOSH_IMAGE=local-base:dev\nFROM $NOSH_IMAGE AS tools\n', 'local-base:dev'),
            ('ARG NOSH_IMAGE=nosh:latest\nFROM --platform=linux/amd64 ${NOSH_IMAGE}\n'
             'ARG NOSH_IMAGE=ignored\n', 'nosh:latest'),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            dockerfile = workspace / 'Dockerfile.nosh-app'
            for source, base in sources:
                dockerfile.write_text(source + 'ARG USERNAME=notty\nUSER ${USERNAME}\n')
                for mode in ('unmanaged', 'observe'):
                    for configured in ('imageowner', 'imageowner:builders'):
                        with self.subTest(source=source, mode=mode, configured=configured):
                            runner = FakeRunner([completed(json.dumps(configured))])
                            workload = WorkloadRef(mode, ImageRef(
                                'dockerfile', 'app:local', dockerfile=str(dockerfile)))
                            with patch.object(MODULE.subprocess, 'run', runner), patch.dict(
                                    MODULE.os.environ, {'USERNAME': 'hostowner', 'USER': 'hostowner'}):
                                argv = MODULE.build_argv(ROOT, workspace, 'build', workload)
                            self.assertEqual(argv[argv.index('--build-arg') + 1],
                                             'USERNAME=imageowner')
                            self.assertEqual(argv.count('--build-arg'), 1)
                            self.assertEqual(argv[-1], str(workspace))
                            self.assertEqual(runner.calls[0][0], (
                                'docker', 'image', 'inspect', '--format',
                                '{{json .Config.User}}', '--', base))
                            self.assertEqual(runner.calls[0][1]['timeout'],
                                             MODULE.DISCOVERY_TIMEOUT_SECONDS)

    def test_base_override_is_used_for_inspection_and_both_build_modes(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            dockerfile = workspace / "Dockerfile.nosh-app"
            dockerfile.write_text("ARG NOSH_IMAGE=nosh:latest\nFROM ${NOSH_IMAGE}\n")
            self.assertIn("ARG NOSH_IMAGE=nosh:latest",
                          MODULE.base_image_help(workspace, dockerfile.name))
            for mode in ("unmanaged", "observe"):
                runner = FakeRunner([completed('"developer"')])
                workload = {"mode": mode, "command": [], "image": {
                    "source": "dockerfile", "reference": "app:local",
                    "dockerfile": dockerfile.name, "context": ".",
                    "baseImage": "nosh-dev:latest"}}
                with patch.object(MODULE.subprocess, "run", runner):
                    argv = MODULE.build_argv(ROOT, workspace, "build", workload)
                self.assertEqual(runner.calls[0][0][-1], "nosh-dev:latest")
                self.assertIn("NOSH_IMAGE=nosh-dev:latest", argv)
                self.assertIn("USERNAME=developer", argv)

    def test_override_rejects_literal_from_before_inspection(self):
        with tempfile.TemporaryDirectory() as temporary:
            dockerfile = Path(temporary) / "Dockerfile"
            dockerfile.write_text("FROM nosh:latest\n")
            with patch.object(MODULE.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "override requires"):
                    MODULE._derived_username_arguments(dockerfile, "nosh-dev:latest")
                run.assert_not_called()

    def test_derived_build_fails_before_build_when_user_cannot_be_resolved(self):
        responses = [
            completed(stderr='No such image', status=1),
            OSError('Docker unavailable'),
            subprocess.TimeoutExpired('docker', 5),
            completed('not-json'),
            *(completed(json.dumps(value)) for value in
              (None, '', 'root', 'root:root', '1000', '1000:1000', 'bad\nuser')),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            dockerfile = workspace / 'Dockerfile.nosh-app'
            dockerfile.write_text('FROM nosh\nARG USERNAME=notty\n')
            for mode in ('unmanaged', 'observe'):
                workload = WorkloadRef(mode, ImageRef(
                    'dockerfile', 'app:local', dockerfile=str(dockerfile)))
                for response in responses:
                    with self.subTest(mode=mode, response=response):
                        runner = FakeRunner([response])
                        with patch.object(MODULE.subprocess, 'run', runner):
                            with self.assertRaises(MODULE.DockerDiscoveryError):
                                MODULE.build_argv(ROOT, workspace, 'build', workload)
                        self.assertEqual(len(runner.calls), 1)

    def test_derived_build_requires_literal_global_base_default(self):
        with tempfile.TemporaryDirectory() as temporary:
            dockerfile = Path(temporary) / 'Dockerfile.nosh-app'
            for source in ('ARG NOSH_IMAGE\nFROM ${NOSH_IMAGE}\n',
                           'ARG NOSH_IMAGE=${OTHER}\nFROM ${NOSH_IMAGE}\n',
                           'FROM ${NOSH_IMAGE}\nARG NOSH_IMAGE=nosh\n'):
                dockerfile.write_text(source)
                with patch.object(MODULE.subprocess, 'run') as run:
                    with self.assertRaisesRegex(ValueError, 'literal ARG NOSH_IMAGE'):
                        MODULE._derived_username_arguments(dockerfile)
                    run.assert_not_called()

    def test_standalone_and_stage_named_nosh_do_not_inspect_a_base(self):
        with tempfile.TemporaryDirectory() as temporary:
            dockerfile = Path(temporary) / 'Dockerfile.nosh-app'
            for source in ('FROM alpine\n', 'FROM alpine AS nosh\nFROM nosh\n'):
                dockerfile.write_text(source)
                with patch.object(MODULE.subprocess, 'run') as run:
                    self.assertEqual(MODULE._derived_username_arguments(dockerfile), ())
                    run.assert_not_called()

    def test_multiple_nosh_bases_must_agree_on_username(self):
        with tempfile.TemporaryDirectory() as temporary:
            dockerfile = Path(temporary) / 'Dockerfile.nosh-app'
            dockerfile.write_text('FROM nosh:build AS build\nFROM nosh:run\n')
            runner = FakeRunner([completed('"builder"'), completed('"runtime"')])
            with patch.object(MODULE.subprocess, 'run', runner):
                with self.assertRaisesRegex(MODULE.DockerDiscoveryError, 'different usernames'):
                    MODULE._derived_username_arguments(dockerfile)

    def test_runtime_unmanaged_plans_named_workspace_container(self):
        workload = WorkloadRef("unmanaged", ImageRef("existing", "nosh:latest"))
        argv = MODULE.action_argv(ROOT, ROOT, "DEV", workload, "start")
        self.assertEqual(argv, (
            "docker", "run", "--rm", "-i", "--name", ROOT.name, "--hostname", ROOT.name,
            "--label", f"io.notty.setup.workspace={ROOT}",
            "--label", "io.notty.setup.workload=dev",
            "--label", "io.notty.setup.image=nosh:latest",
            "--label", "io.notty.setup.mode=unmanaged", "--mount",
            f"type=bind,source={ROOT},target={ROOT}",
            "--workdir", str(ROOT), "nosh:latest",
        ))
        self.assertEqual(argv[argv.index("--name") + 1], ROOT.name)
        self.assertNotIn("--env", argv)
        self.assertEqual(argv.count("--mount"), 1)

    def test_external_checkout_keeps_host_path_for_mount_and_agent_working_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "project with spaces $(literal)"
            workspace.mkdir()
            for phase in ("dev", "build"):
                workload = WorkloadRef("unmanaged", ImageRef("existing", "nosh"), command=("pwd",))
                argv = MODULE.action_argv(ROOT, workspace, phase, workload, "start")
                with self.subTest(phase=phase):
                    self.assertEqual(argv[argv.index("--mount") + 1],
                                     f"type=bind,source={workspace},target={workspace}")
                    self.assertEqual(argv[argv.index("--workdir") + 1], str(workspace))
                    self.assertNotIn("/workspace", argv)
            for mode in ("observe", "audit"):
                workload = WorkloadRef(mode, ImageRef("existing", "nosh"), command=("pwd",))
                argv = MODULE.action_argv(ROOT, workspace, "dev", workload, "start")
                with self.subTest(mode=mode):
                    self.assertEqual(argv[argv.index("--workdir") + 1], str(workspace))
                    self.assertEqual(json.loads(argv[-1])["workingDirectory"], str(workspace))

    def test_runtime_modes_use_existing_net_commands(self):
        image = ImageRef("existing", image_id("a"))
        observe = MODULE.action_argv(
            ROOT, ROOT, "dev", WorkloadRef("observe", image), "start",
        )
        profile = MODULE.action_argv(
            ROOT, ROOT, "dev", WorkloadRef("unmanaged", image), "profile",
        )
        audit = MODULE.action_argv(
            ROOT, ROOT, "dev", WorkloadRef("audit", image), "start",
        )
        self.assertEqual(observe[1:3], ("net", "learn"))
        self.assertEqual(profile[1:3], ("net", "learn"))
        self.assertEqual(audit[1:3], ("net", "audit"))
        for argv in (observe, profile, audit):
            self.assertIn("--workdir", argv)
            self.assertIn("--workload", argv)
            self.assertIn("--image", argv)
            self.assertEqual(argv[argv.index("--agents") + 1], "none")
            self.assertEqual(json.loads(argv[-1]), {"command": [], "workingDirectory": str(ROOT)})

    def test_http_capture_is_forwarded_only_to_runtime_observation(self):
        image = ImageRef('existing', image_id('a'))
        for phase in ('dev', 'run'):
            for mode, operation in (('unmanaged', 'profile'), ('observe', 'start'),
                                     ('unmanaged', 'start'), ('audit', 'start')):
                with self.subTest(phase=phase, mode=mode, operation=operation):
                    workload = WorkloadRef(mode, image, http_capture='mitmproxy')
                    argv = MODULE.action_argv(ROOT, ROOT, phase, workload, operation)
                    observed = mode == 'observe' or operation == 'profile'
                    self.assertEqual('--http-capture' in argv, observed)
                    if observed:
                        self.assertEqual(argv[argv.index('--http-capture') + 1], 'mitmproxy')
                    else:
                        self.assertFalse(any('PROXY=' in value or 'CA_CERT' in value for value in argv))

    def test_http_capture_reaches_recipe_and_custom_build_profiles(self):
        recipe = WorkloadRef('observe', ImageRef('recipe', 'nosh-dev', target='local'),
                             http_capture='mitmproxy')
        argv = MODULE.action_argv(ROOT, ROOT, 'build', recipe, 'profile')
        self.assertEqual(argv[-2:], ('--http-capture', 'mitmproxy'))
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            dockerfile = workspace / 'Dockerfile.app'
            dockerfile.write_text('FROM alpine\n')
            workload = WorkloadRef('observe', ImageRef('dockerfile', 'app:local',
                                     dockerfile=str(dockerfile), context=str(workspace)),
                                   http_capture='mitmproxy')
            argv = MODULE.action_argv(ROOT, workspace, 'build', workload, 'profile')
            self.assertEqual(argv[argv.index('--http-capture') + 1], 'mitmproxy')
            self.assertEqual(argv[-1], str(workspace))

    def test_build_observe_uses_each_supported_capture_path(self):
        recipe = WorkloadRef("observe", ImageRef(
            "recipe", "nosh-dev", target="local",
        ))
        recipe_argv = MODULE.action_argv(ROOT, ROOT, "build", recipe, "start")
        self.assertEqual(recipe_argv[-3:], ("net", "learn", "--no-review"))

        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            dockerfile = workspace / "Dockerfile.nosh-app"
            dockerfile.write_text("FROM alpine\n", encoding="utf-8")
            project = WorkloadRef("observe", ImageRef(
                "dockerfile", "app:local", dockerfile=str(dockerfile), context=str(workspace),
            ))
            project_argv = MODULE.action_argv(ROOT, workspace, "build", project, "profile")
            self.assertEqual(project_argv[:4], (
                str(ROOT / "scripts/nosh.sh"), "build", "net", "learn",
            ))
            self.assertEqual(project_argv[-1], str(workspace))

    def test_build_audit_and_enforce_are_explicitly_unavailable(self):
        image = ImageRef("recipe", "nosh-dev")
        for mode, operation in (("audit", "start"), ("enforce", "start"),
                                ("unmanaged", "audit"), ("unmanaged", "enforce")):
            with self.subTest(mode=mode, operation=operation):
                with self.assertRaisesRegex(ValueError, "Build .* unavailable"):
                    MODULE.action_argv(
                        ROOT, ROOT, "build", WorkloadRef(mode, image), operation,
                    )

    def test_custom_command_uses_plain_unmanaged_docker_run_only(self):
        workload = WorkloadRef(
            "unmanaged", ImageRef("existing", "nosh:latest"),
            command=("node", "server.js", "--port", "3001"),
        )
        argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "start")
        self.assertEqual(argv[:4], ("docker", "run", "--rm", "-i"))
        self.assertNotIn("--mount", argv)
        self.assertEqual(argv[-5:], ("nosh:latest", "node", "server.js", "--port", "3001"))

        managed = WorkloadRef(
            "observe", ImageRef("existing", "nosh:latest"), command=("sh",),
        )
        argv = MODULE.action_argv(ROOT, ROOT, "dev", managed, "start")
        self.assertEqual(json.loads(argv[-1])["command"], ["sh"])

    def test_policy_revision_is_never_enforced_without_digest_verification(self):
        workload = {
            "mode": "enforce",
            "image": {"source": "existing", "reference": "nosh:latest"},
            "command": [],
            "policyInputs": [{
                "type": "net",
                "name": "run-network",
                "revision": "approved-9",
                "digest": image_id("e"),
            }],
        }
        with self.assertRaisesRegex(ValueError, "content digests"):
            MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")

        immutable = WorkloadRef(
            "enforce",
            ImageRef("existing", "nosh:latest"),
            policy_inputs=(PolicyInputRef(
                "net", "dev-network", "approved-10", image_id("d"),
            ),),
        )
        with self.assertRaisesRegex(ValueError, "content digests"):
            MODULE.action_argv(ROOT, ROOT, "dev", immutable, "start")

    def test_exact_policy_inputs_reject_unmappable_or_unpinned_actions(self):
        base = {
            "image": {"source": "existing", "reference": "nosh:latest"},
            "command": [],
        }
        with self.assertRaisesRegex(ValueError, "content digests"):
            MODULE.action_argv(ROOT, ROOT, "dev", {
                **base, "mode": "enforce", "policyInputs": [],
            }, "start")
        policy = {
            "type": "net", "name": "dev-network", "revision": "rev-1",
            "digest": image_id("f"),
        }
        with self.assertRaisesRegex(ValueError, "cannot honor an exact"):
            MODULE.action_argv(ROOT, ROOT, "dev", {
                **base, "mode": "audit", "policyInputs": [policy],
            }, "start")
        unsupported = {
            "type": "exec", "name": "dev-exec", "revision": "rev-2",
            "digest": image_id("a"),
        }
        with self.assertRaisesRegex(ValueError, "cannot apply.*exec"):
            MODULE.action_argv(ROOT, ROOT, "dev", {
                **base, "mode": "audit", "policyInputs": [policy, unsupported],
            }, "start")
        unmanaged = MODULE.action_argv(ROOT, ROOT, "dev", {
            **base, "mode": "unmanaged", "policyInputs": [policy],
        }, "start")
        self.assertEqual(unmanaged[:3], ("docker", "run", "--rm"))
        self.assertNotIn("--revision", unmanaged)

    def test_references_are_validated_for_their_use(self):
        for reference in ("-bad", "bad\nname", "repository@sha256:" + "a" * 64):
            with self.subTest(reference=reference):
                workload = WorkloadRef("unmanaged", ImageRef("existing", reference))
                with self.assertRaisesRegex(ValueError, "no usable reference"):
                    MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
        digest = image_id("d")
        argv = MODULE.action_argv(
            ROOT, ROOT, "dev", WorkloadRef("unmanaged", ImageRef("existing", digest)), "start",
        )
        self.assertEqual(argv[-1], digest)
        with self.assertRaisesRegex(ValueError, "no usable reference"):
            MODULE.build_argv(
                ROOT, ROOT, "build", WorkloadRef("unmanaged", ImageRef("recipe", digest)),
            )

    def test_invalid_phase_mode_and_cross_mode_operation_are_rejected(self):
        image = ImageRef("existing", "nosh:latest")
        with self.assertRaisesRegex(ValueError, "unsupported phase"):
            MODULE.action_argv(ROOT, ROOT, "deploy", WorkloadRef("unmanaged", image), "start")
        with self.assertRaisesRegex(ValueError, "unsupported dev mode"):
            MODULE.action_argv(ROOT, ROOT, "dev", WorkloadRef("magic", image), "start")
        with self.assertRaisesRegex(ValueError, "cannot run enforce"):
            MODULE.action_argv(ROOT, ROOT, "dev", WorkloadRef("audit", image), "enforce")

    def test_run_preserves_image_cmd_workdir_and_has_no_credential_mounts(self):
        workload = WorkloadRef("unmanaged", ImageRef("existing", "ghostty:runtime"))
        argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "start")
        self.assertEqual(argv[-1], "ghostty:runtime")
        self.assertNotIn("--workdir", argv)
        self.assertNotIn("--env", argv)
        self.assertNotIn("-t", argv)
        self.assertEqual(argv.count("--mount"), 0)
        self.assertNotIn("bash", argv)
        self.assertNotIn("npm", argv)

    def test_only_nosh_recipe_dev_defaults_to_bash(self):
        for source in ("recipe", "existing", "dockerfile"):
            workload = WorkloadRef("unmanaged", ImageRef(source, "nosh"))
            with patch('nosh.setup.image_metadata.read', return_value=[]):
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
            with self.subTest(source=source):
                self.assertEqual(argv[-1], "/bin/bash" if source == "recipe" else "nosh")
                self.assertEqual(argv[argv.index("--workdir") + 1], str(ROOT))
            with patch('nosh.setup.image_metadata.read', return_value=[]):
                run_argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "start")
            self.assertEqual(run_argv[-1], "nosh")
            self.assertNotIn("--workdir", run_argv)
        explicit = WorkloadRef("unmanaged", ImageRef("recipe", "nosh"), command=("zsh",))
        self.assertEqual(MODULE.action_argv(ROOT, ROOT, "dev", explicit, "start")[-1], "zsh")

    def test_build_observation_does_not_drop_saved_policy_inputs(self):
        workload = WorkloadRef("observe", ImageRef("recipe", "nosh"), policy_inputs=(
            PolicyInputRef("net", "build-net", "rev-1", image_id("a")),
        ))
        with self.assertRaisesRegex(ValueError, "cannot honor an exact"):
            MODULE.build_argv(ROOT, ROOT, "build", workload)

    def test_explicit_workdir_and_command_argv_are_preserved(self):
        workload = {
            "mode": "unmanaged", "image": {"source": "existing", "reference": "app"},
            "workingDirectory": "/opt/my app", "command": ["printf", "%s", " hello ", ""],
        }
        argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "start")
        self.assertEqual(argv[-7:], (
            "--workdir", "/opt/my app", "app", "printf", "%s", " hello ", "",
        ))

    def test_build_command_uses_selected_image_without_agents_or_tty(self):
        workload = {
            "mode": "unmanaged", "image": {"source": "existing", "reference": "zig-dev"},
            "command": ["zig", "build"], "artifactPaths": ["zig-out/bin/ghostty"],
        }
        argv = MODULE.build_argv(ROOT, ROOT, "build", workload)
        self.assertEqual(argv, (
            "docker", "run", "--rm", "--mount",
            f"type=bind,source={ROOT},target={ROOT}", "--workdir", str(ROOT),
            "zig-dev", "zig", "build",
        ))
        self.assertEqual(argv, MODULE.action_argv(ROOT, ROOT, "build", workload, "start"))
        self.assertNotIn("--env", argv)

    def test_build_command_and_image_acquisition_are_separate(self):
        workload = WorkloadRef("unmanaged", ImageRef("recipe", "zig-dev", features=("zig",)),
                               command=("zig", "build"))
        image_argv = MODULE.build_image_argv(ROOT, ROOT, "build", workload)
        self.assertIn(str(ROOT / "scripts/build-nosh.sh"), image_argv)
        self.assertEqual(MODULE.build_argv(ROOT, ROOT, "build", workload)[-3:],
                         ("zig-dev", "zig", "build"))

    def test_selected_services_select_pairs_without_wrapping_guard_workloads(self):
        for mode in ("unmanaged", "observe", "audit", "enforce"):
            for services in (["collab"], ["notty-mcp"], ["collab", "notty-mcp"]):
                workload = {"mode": mode, "image": {"source": "recipe", "reference": "services", "features": services},
                            "command": ["printf", "literal ; $argument"]}
                if mode == "enforce":
                    workload["networkReview"] = {"revision": "learn-fixture", "deploymentDigest": image_id("b")}
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
                if mode == "unmanaged":
                    command = argv[argv.index("services") + 1:]
                    self.assertEqual(list(command), ["node", "/app/scripts/nosh-services.mjs", "--services",
                                                    ",".join(services), "--", "printf", "literal ; $argument"])
                else:
                    command = json.loads(argv[argv.index("--application-launch") + 1])["command"]
                    self.assertEqual(command, ["printf", "literal ; $argument"])
                    self.assertEqual(argv[argv.index("--services") + 1], ",".join(services))
                    self.assertIn("--service-image", argv)
                    self.assertNotIn("/app/scripts/nosh-services.mjs", argv)
                self.assertNotIn("NOTTY_MCP_SPAWN_OTP=", " ".join(argv))
        workload["image"]["source"] = "existing"
        with self.assertRaisesRegex(ValueError, "Nosh-derived"):
            MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")

    def test_inherits_terminal_type(self):
        workload = WorkloadRef("unmanaged", ImageRef("existing", "nosh:latest"))
        for term in ("xterm-kitty", "xterm-256color", "screen-256color"):
            with patch.dict(MODULE.os.environ, {"TERM": term}):
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
                self.assertIn(f"TERM={term}", argv)
        with patch.dict(MODULE.os.environ, {"TERM": ""}):
            argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
            self.assertFalse(any(arg.startswith("TERM=") for arg in argv))

    def test_shared_codex_sessions_planned_for_unmanaged_and_managed_dev(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / '.codex/sessions').mkdir(parents=True)
            (home / '.codex/auth.json').write_text('synthetic')
            workload = {'mode': 'unmanaged', 'image': {'source': 'existing', 'reference': 'nosh'},
                        'agentState': ['codex']}
            with patch.object(MODULE.Path, 'home', return_value=home):
                argv = MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')
                self.assertIn(f'type=bind,source={home}/.codex,target=/home/notty/.codex', argv)
                self.assertIn('io.notty.codex.version=3', argv)
                workload['mode'] = 'observe'
                argv = MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')
                self.assertNotIn('--codex-sessions', argv)

    def test_only_explicit_agent_directories_are_mounted(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            for agent in ("codex", "claude", "gemini"):
                (home / f".{agent}").mkdir()
            (home / ".claude.json").write_text("{}", encoding="utf-8")
            (home / ".codex/auth.json").write_text("synthetic credential")
            workload = {
                "mode": "unmanaged", "image": {"source": "existing", "reference": "nosh"},
                "agentState": ["codex"],
            }
            with patch.object(MODULE.Path, "home", return_value=home):
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
                self.assertEqual(argv.count("--mount"), 2)
                self.assertIn(f"type=bind,source={home}/.codex,target=/home/notty/.codex", argv)
                self.assertIn("HOME=/home/notty", argv)
                self.assertIn("CODEX_HOME=/home/notty/.codex", argv)
                self.assertNotIn(".claude", " ".join(argv))
                self.assertNotIn(".gemini", " ".join(argv))
                workload["agentState"] = ["claude"]
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
                self.assertEqual(argv.count("--mount"), 3)
                self.assertIn(f"type=bind,source={home}/.claude.json,target=/home/notty/.claude.json", argv)
                workload["agentState"] = []
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
                self.assertEqual(argv.count("--mount"), 1)
                self.assertNotIn("--env", argv)

    def test_build_and_run_reject_agent_state_in_every_mode(self):
        for phase in ("build", "run"):
            for mode in ("unmanaged", "observe"):
                with self.subTest(phase=phase, mode=mode):
                    workload = {
                        "mode": mode, "image": {"source": "recipe", "reference": "nosh"},
                        "agentState": ["codex"],
                    }
                    with self.assertRaisesRegex(ValueError, "cannot mount agent state"):
                        MODULE.action_argv(ROOT, ROOT, phase, workload, "start")

    def test_host_folder_mounts_are_explicit_and_keep_their_access_modes(self):
        expected = {'arduino-packages': ('.arduino15', True), 'arduino-sketchbook': ('Arduino', True),
                    'node-modules': ('node_modules', True), 'zig': ('zig-x86_64', True),
                    'durdraw': ('.durdraw', False), 'notty-settings': ('.config/notty', False)}
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary) / 'home with spaces'
            for suffix, _ in expected.values():
                (home / suffix).mkdir(parents=True)
            workload = {'mode': 'unmanaged', 'image': {'source': 'existing', 'reference': 'nosh'},
                        'hostMounts': list(expected)}
            with patch.object(MODULE.Path, 'home', return_value=home):
                argv = MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')
                self.assertEqual(argv.count('--mount'), 7)
                self.assertIn('HOME=/home/notty', argv)
                self.assertFalse(any(arg.startswith('CODEX_HOME=') for arg in argv))
                for suffix, readonly in expected.values():
                    self.assertIn(f'type=bind,source={home}/{suffix},target=/home/notty/{suffix}'
                                  + (',readonly' if readonly else ''), argv)
                workload['hostMounts'] = []
                argv = MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')
                self.assertEqual(argv.count('--mount'), 1)
                self.assertNotIn(f'HOME={home}', argv)

    def test_selected_host_folders_must_exist_and_not_use_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            workload = {'mode': 'unmanaged', 'image': {'source': 'existing', 'reference': 'nosh'},
                        'hostMounts': ['zig']}
            with patch.object(MODULE.Path, 'home', return_value=home):
                with self.assertRaisesRegex(ValueError, 'missing or not a directory'):
                    MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')
                self.assertFalse((home / 'zig-x86_64').exists())
                (home / 'zig-x86_64').write_text('not a directory')
                with self.assertRaisesRegex(ValueError, 'missing or not a directory'):
                    MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')
                (home / 'elsewhere').mkdir()
                (home / '.config').symlink_to(home / 'elsewhere', target_is_directory=True)
                (home / 'elsewhere/notty').mkdir()
                workload['hostMounts'] = ['notty-settings']
                with self.assertRaisesRegex(ValueError, 'symlink'):
                    MODULE.action_argv(ROOT, ROOT, 'dev', workload, 'start')

    def test_host_mounts_reject_unsupported_launches_including_profile_override(self):
        for phase, mode, operation in (('build', 'unmanaged', 'build'), ('run', 'unmanaged', 'start'),
                ('dev', 'observe', 'start'), ('dev', 'audit', 'start'), ('dev', 'enforce', 'start'),
                ('dev', 'unmanaged', 'profile')):
            workload = {'mode': mode, 'image': {'source': 'existing', 'reference': 'nosh'},
                        'hostMounts': ['zig']}
            with self.subTest(phase=phase, mode=mode, operation=operation), self.assertRaisesRegex(
                    ValueError, 'hostMounts require unmanaged DEV'):
                MODULE.action_argv(ROOT, ROOT, phase, workload, operation)

    def test_antigravity_mount_is_narrow_and_cannot_overlap_gemini(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / ".gemini/antigravity-cli").mkdir(parents=True)
            workload = {"mode": "unmanaged", "image": {"source": "existing", "reference": "nosh"},
                        "agentState": ["antigravity"]}
            with patch.object(MODULE.Path, "home", return_value=home):
                argv = MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")
                self.assertIn(f"type=bind,source={home}/.gemini/antigravity-cli,target=/home/notty/.gemini/antigravity-cli", argv)
                self.assertNotIn(f"type=bind,source={home}/.gemini,target={home}/.gemini", argv)
                workload["agentState"] = ["gemini", "antigravity"]
                with self.assertRaisesRegex(ValueError, "overlap"):
                    MODULE.action_argv(ROOT, ROOT, "dev", workload, "start")

    def test_managed_options_that_cannot_be_honored_are_rejected(self):
        image = ImageRef("existing", "nosh")
        for mode in ("observe", "audit"):
            argv = MODULE.action_argv(ROOT, ROOT, "run", WorkloadRef(mode, image), "start")
            self.assertEqual(json.loads(argv[-1]), {"command": [], "workingDirectory": ""})
        argv = MODULE.action_argv(ROOT, ROOT, "dev", WorkloadRef(
            "observe", image, working_directory="/app"), "start")
        self.assertEqual(json.loads(argv[-1])["workingDirectory"], "/app")
        for operation in ("start", "profile", "build"):
            with self.assertRaisesRegex(ValueError, "BUILD command observation is unavailable"):
                MODULE.action_argv(ROOT, ROOT, "build", WorkloadRef(
                    "observe", image, command=("zig", "build")), operation)
        argv = MODULE.action_argv(ROOT, ROOT, "dev", WorkloadRef(
            "observe", image, agent_state=("codex", "claude")), "start")
        self.assertEqual(argv[argv.index("--agents") + 1], "codex,claude")

    def test_enforce_requires_exact_signed_deployment_expectation(self):
        workload = {"mode": "enforce", "image": {"source": "existing", "reference": image_id("a")},
                    "networkReview": {"revision": "learn-1", "deploymentDigest": image_id("b")}}
        argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "start")
        self.assertEqual(argv[argv.index("--revision") + 1], "learn-1")
        self.assertEqual(argv[argv.index("--expected-deployment") + 1], image_id("b"))
        self.assertEqual(json.loads(argv[-1]), {"command": [], "workingDirectory": ""})
        workload["policyInputs"] = [{"type": "net", "name": "library", "revision": "one", "digest": image_id("c")}]
        with self.assertRaisesRegex(ValueError, "cannot honor an exact"):
            MODULE.action_argv(ROOT, ROOT, "run", workload, "start")

    def test_invalid_mount_and_workdir_are_rejected(self):
        workload = {"mode": "unmanaged", "image": {"source": "existing", "reference": "nosh"}}
        with self.assertRaisesRegex(ValueError, "bind mount"):
            MODULE.action_argv(ROOT, "/tmp/invalid,mount", "dev", workload, "start")
        with self.assertRaisesRegex(ValueError, "absolute container path"):
            MODULE.action_argv(ROOT, ROOT, "run", {**workload, "workingDirectory": "relative"}, "start")

    def test_pinned_network_snapshot_passes_only_as_review_input_then_exact_expectation(self):
        digest = image_id("c")
        workload = {"mode": "observe", "image": {"source": "existing", "reference": "app"},
                    "policyInputs": [{"type": "net", "name": "RUN-NET", "revision": "one", "digest": image_id("a")}],
                    "_netInput": "/private/snapshot.json@" + digest, "_netInputDigest": digest,
                    "_observationSeconds": 30}
        argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "profile")
        self.assertEqual(argv[argv.index("--net-input") + 1], workload["_netInput"])
        self.assertEqual(argv[-2:], ("--duration", "30"))
        self.assertNotIn("--expected-net-input-digest", argv)
        workload.pop("_observationSeconds")
        workload.update(mode="enforce", networkReview={"revision": "learn-1", "deploymentDigest": image_id("b")})
        argv = MODULE.action_argv(ROOT, ROOT, "run", workload, "start")
        self.assertEqual(argv[argv.index("--expected-net-input-digest") + 1], digest)
        self.assertNotIn("--net-input", argv)
        self.assertIn("--expected-deployment", argv)

    def test_runtime_allocates_tty_only_when_both_streams_are_terminals(self):
        workload = WorkloadRef("unmanaged", ImageRef("existing", "nosh"))
        with patch.object(MODULE.sys.stdin, "isatty", return_value=True):
            self.assertNotIn("-t", MODULE.action_argv(ROOT, ROOT, "dev", workload, "start"))
            with patch.object(MODULE.sys.stdout, "isatty", return_value=True):
                self.assertIn("-t", MODULE.action_argv(ROOT, ROOT, "dev", workload, "start"))


class DriTests(unittest.TestCase):
    def test_device_groups_are_numeric_sorted_and_unique(self):
        devices = [Mock(), Mock(), Mock(), Mock()]
        for device, mode, gid in zip(devices,
                                    [MODULE.stat.S_IFCHR] * 3 + [MODULE.stat.S_IFDIR],
                                    [992, 44, 992, 1000]):
            device.stat.return_value = Mock(st_mode=mode, st_gid=gid)
        with patch.object(MODULE.Path, 'iterdir', return_value=iter(devices)):
            self.assertEqual(MODULE._dri_group_ids(), (44, 992))

    def test_missing_or_unreadable_devices_fail(self):
        for error in (FileNotFoundError('missing'), PermissionError('denied')):
            with patch.object(MODULE.Path, 'iterdir', side_effect=error):
                with self.assertRaisesRegex(ValueError, 'Cannot inspect host DRI'):
                    MODULE._dri_group_ids()
        with patch.object(MODULE.Path, 'iterdir', return_value=iter([])):
            with self.assertRaisesRegex(ValueError, 'No character devices'):
                MODULE._dri_group_ids()
        device = Mock()
        device.stat.side_effect = PermissionError('denied')
        with patch.object(MODULE.Path, 'iterdir', return_value=iter([device])):
            with self.assertRaisesRegex(ValueError, 'Cannot inspect host DRI'):
                MODULE._dri_group_ids()

    def test_disabled_dri_does_not_inspect_devices(self):
        with patch.object(MODULE, '_dri_group_ids') as groups:
            self.assertEqual(MODULE._dri_arguments({}, 'dev'), ())
            groups.assert_not_called()

    def test_dri_is_explicit_and_independent_of_desktop_options(self):
        for phase in ('dev', 'run'):
            workload = {'mode': 'unmanaged', 'image': {'source': 'existing', 'reference': 'app'}}
            self.assertNotIn('--device=/dev/dri', MODULE.action_argv(ROOT, ROOT, phase, workload, 'start'))
            workload['dri'] = True
            with patch.object(MODULE, '_dri_group_ids', return_value=(44, 992)):
                argv = MODULE.action_argv(ROOT, ROOT, phase, workload, 'start')
            self.assertEqual([arg for arg in argv if arg.startswith('--group-add=')],
                             ['--group-add=44', '--group-add=992'])
            self.assertLess(argv.index('--group-add=992'), argv.index('app'))
            self.assertLess(argv.index('--device=/dev/dri'), argv.index('app'))
            self.assertNotIn('--ipc=host', argv)
            self.assertNotIn('GDK_BACKEND=x11', argv)
            with self.assertRaisesRegex(ValueError, 'DRI'):
                MODULE.action_argv(ROOT, ROOT, phase, workload, 'profile')


class HostIpcTests(unittest.TestCase):
    def test_host_ipc_is_explicit_and_independent_of_x11(self):
        for phase in ('dev', 'run'):
            workload = {'mode': 'unmanaged', 'image': {'source': 'existing', 'reference': 'app'}}
            self.assertNotIn('--ipc=host', MODULE.action_argv(ROOT, ROOT, phase, workload, 'start'))
            workload['hostIpc'] = True
            with patch.dict(MODULE.os.environ, {}, clear=True):
                argv = MODULE.action_argv(ROOT, ROOT, phase, workload, 'start')
            self.assertIn('--ipc=host', argv)
            self.assertNotIn('GDK_BACKEND=x11', argv)
            self.assertLess(argv.index('--ipc=host'), argv.index('app'))
            with self.assertRaisesRegex(ValueError, 'Host IPC'):
                MODULE.action_argv(ROOT, ROOT, phase, workload, 'profile')


class X11Tests(unittest.TestCase):
    def test_disabled_needs_no_desktop(self):
        with patch.dict(MODULE.os.environ, {}, clear=True):
            self.assertEqual(MODULE._x11_arguments({}, "dev"), ())

    def test_local_display_and_authority_are_forwarded_read_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            authority = Path(temporary) / "authority"
            authority.write_bytes(b"test-cookie")
            with patch.dict(MODULE.os.environ, {"DISPLAY": ":2", "XAUTHORITY": str(authority)}, clear=True), patch.object(Path, "is_socket", return_value=True):
                argv = MODULE._x11_arguments({"x11": True}, "dev")
            self.assertIn("DISPLAY=:2", argv)
            self.assertIn("GDK_BACKEND=x11", argv)
            mounts = [argv[index + 1] for index, arg in enumerate(argv) if arg == "--mount"]
            self.assertEqual(len(mounts), 2)
            self.assertTrue(all(value.endswith(",readonly") for value in mounts))
            self.assertIn(str(authority), mounts[1])
            self.assertNotIn("test-cookie", " ".join(argv))

    def test_rejects_remote_display_and_managed_modes(self):
        with patch.dict(MODULE.os.environ, {"DISPLAY": "localhost:10.0"}, clear=True):
            with self.assertRaisesRegex(ValueError, "local DISPLAY"):
                MODULE._x11_arguments({"x11": True}, "dev")
        for phase, mode in (("build", "unmanaged"), ("dev", "observe"), ("run", "enforce")):
            with self.assertRaisesRegex(ValueError, "unmanaged DEV or RUN"):
                MODULE._x11_arguments({"x11": True, "mode": mode}, phase)

    def test_missing_socket_is_actionable(self):
        with patch.dict(MODULE.os.environ, {"DISPLAY": ":0"}, clear=True), patch.object(Path, "is_socket", return_value=False):
            with self.assertRaisesRegex(ValueError, "socket is missing"):
                MODULE._x11_arguments({"x11": True}, "dev")


if __name__ == "__main__":
    unittest.main()
