#!/usr/bin/env python3
"""Rootless image backend boundaries and failure cleanup, without host daemons."""

from contextlib import ExitStack
import csv
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from nosh.image_build import rootless


class Process:
    def __init__(self, kind):
        self.kind = kind
        self.stopped = False

    def poll(self):
        return 0 if self.stopped else None


class Execution:
    def __init__(self, root):
        self.root = root
        self.commands = []
        self.processes = []
        self.mounted = False
        self.socket = None
        self.build_failure = None
        self.archive = b"inert-image-archive"
        self.log_path = root / "build.log"

    def remaining(self):
        return 30

    def check_cancelled(self):
        pass

    def run(self, argv, **kwargs):
        self.commands.append((argv, kwargs))
        if "--output" in argv:
            if self.build_failure:
                raise self.build_failure
            output = argv[argv.index("--output") + 1]
            filename = output.split("dest=", 1)[1].split(",", 1)[0]
            Path(filename).write_bytes(self.archive)

    def start(self, argv, **kwargs):
        self.commands.append((argv, kwargs))
        kind = "fuse" if Path(argv[0]).name == "fuse2fs" else "daemon"
        process = Process(kind)
        self.processes.append(process)
        if kind == "fuse":
            self.mounted = True
        else:
            runtime = Path(argv[argv.index("--state-dir") + 1]).parent
            self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.socket.bind(str(runtime / "socket/buildkitd.sock"))
        return process

    def stop(self, process):
        process.stopped = True
        if process.kind == "daemon" and self.socket:
            self.socket.close()
            self.socket = None


class RootlessTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.context = self.root / "context"
        self.context.mkdir(mode=0o700)
        (self.context / "Dockerfile").write_text("FROM scratch\n")
        self.run_dir = self.root / "run"
        self.run_dir.mkdir(mode=0o700)
        self.runtime = self.root / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.request = dict(backend="rootless-buildkit", format="oci", platform=rootless.native_platform(),
                            target="", tag="example:dev", network="none", maxSeconds=30,
                            limits=dict(scratchBytes=64 * 1024 * 1024, artifactBytes=1024))
        self.execution = Execution(self.root)
        self.tools = {name: "/usr/bin/" + name for name in (*rootless.TOOLS, "fusermount", "slirp4netns")}

    def simulated_host(self):
        stack = ExitStack()
        stack.enter_context(mock.patch.object(rootless, "doctor", return_value={
            "available": True, "reasons": [], "tools": self.tools}))
        stack.enter_context(mock.patch.object(rootless, "_runtime_root", return_value=self.runtime))
        stack.enter_context(mock.patch.object(rootless.os.path, "ismount", side_effect=lambda path: self.execution.mounted))
        stack.enter_context(mock.patch.object(rootless.os, "statvfs", return_value=mock.Mock(f_blocks=16384, f_frsize=4096)))
        stack.enter_context(mock.patch.object(rootless.shutil, "which", return_value="/usr/bin/fusermount"))
        stack.enter_context(mock.patch.object(rootless, "_unmount", side_effect=lambda *_: setattr(self.execution, "mounted", False)))
        return stack

    def test_success_exports_without_host_docker_and_removes_private_worker(self):
        with self.simulated_host():
            artifact = rootless.run(self.request, self.context, self.run_dir, self.execution)
        self.assertEqual(artifact.read_bytes(), self.execution.archive)
        self.assertTrue(all(process.stopped for process in self.execution.processes))
        self.assertFalse((self.run_dir / rootless.SCRATCH_NAME).exists())
        self.assertFalse((self.run_dir / rootless.STATE_NAME).exists())
        self.assertEqual(list(self.runtime.iterdir()), [])
        daemon = next(argv for argv, _ in self.execution.commands if Path(argv[0]).name == "rootlesskit")
        self.assertIn("--net=none", daemon)
        self.assertIn("--proc", daemon)
        self.assertIn("--oci-worker-snapshotter=native", daemon)
        self.assertNotIn("--oci-worker-no-process-sandbox", " ".join(daemon))
        self.assertFalse(any("docker.sock" in word for word in daemon))
        self.assertFalse(any(word in ("--load", "--push", "--allow", "--privileged") for word in daemon))
        for _, options in self.execution.commands:
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", options.get("env", {}))
            self.assertNotIn("DOCKER_HOST", options.get("env", {}))

    def test_builder_failure_preserves_original_error_and_stops_both_processes(self):
        self.execution.build_failure = RuntimeError("builder crashed")
        with self.simulated_host(), self.assertRaisesRegex(RuntimeError, "builder crashed"):
            rootless.run(self.request, self.context, self.run_dir, self.execution)
        self.assertTrue(all(process.stopped for process in self.execution.processes))
        self.assertEqual(list(self.run_dir.iterdir()), [])

    def test_oversized_export_is_rejected_without_leaking_worker(self):
        self.execution.archive = b"x" * 1025
        with self.simulated_host(), self.assertRaisesRegex(ValueError, "bounded regular artifact"):
            rootless.run(self.request, self.context, self.run_dir, self.execution)
        self.assertTrue(all(process.stopped for process in self.execution.processes))
        self.assertFalse((self.run_dir / "backend-image.oci.tar").exists())

    def test_cancelled_transfer_removes_partial_artifact(self):
        source = self.root / "export.tar"
        destination = self.root / "retained.tar"
        source.write_bytes(b"archive")
        with mock.patch.object(self.execution, "check_cancelled", side_effect=RuntimeError("cancelled")):
            with self.assertRaisesRegex(RuntimeError, "cancelled"):
                rootless._copy_artifact(source, destination, 1024, self.execution)
        self.assertFalse(destination.exists())

    def test_transfer_rejects_links_and_preserves_existing_destination(self):
        source = self.root / "export.tar"
        source.write_bytes(b"archive")
        destination = self.root / "retained.tar"
        destination.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            rootless._copy_artifact(source, destination, 1024, self.execution)
        self.assertEqual(destination.read_bytes(), b"existing")
        link = self.root / "link"
        link.symlink_to(source)
        with self.assertRaises(OSError):
            rootless._copy_artifact(link, self.root / "next.tar", 1024, self.execution)
        os.link(source, self.root / "hardlink")
        with self.assertRaisesRegex(ValueError, "bounded regular artifact"):
            rootless._copy_artifact(source, self.root / "next.tar", 1024, self.execution)

    def test_backend_rejects_path_and_exporter_argument_injection(self):
        for field, value in (("dockerfile", "../Dockerfile"), ("dockerfile", "/etc/shadow"),
                             ("dockerfile", "Dockerfile,unsafe"), ("tag", "safe,push=true"),
                             ("target", "good\n--allow"), ("network", "host")):
            with self.subTest(field=field, value=value):
                request = {**self.request, field: value}
                with self.assertRaises(ValueError):
                    rootless._request(request)

    def test_explicit_unrestricted_network_remains_isolated_from_host_loopback(self):
        argv = rootless._daemon_command({**self.request, "network": "unrestricted"},
                                        self.tools, self.root / "mount", self.runtime, self.root / "config")
        self.assertIn("--net=slirp4netns", argv)
        self.assertIn("--disable-host-loopback", argv)
        self.assertNotIn("--net=host", argv)

    def test_docker_exports_uncompressed_layers_and_quotes_output_path(self):
        output = self.root / "folder,not-an-option" / "image.tar"
        argv = rootless._build_command({**self.request, "format": "docker"}, self.tools,
                                        self.context, self.runtime, output)
        fields = next(csv.reader([argv[argv.index("--output") + 1]]))
        self.assertIn("dest=" + str(output), fields)
        self.assertIn("compression=uncompressed", fields)
        self.assertIn("force-compression=true", fields)
        self.assertEqual(len(fields), 5)

    def test_readiness_retries_command_failures_but_not_cancellation(self):
        with mock.patch.object(self.execution, "run", side_effect=[ValueError("not ready"), None]) as command:
            rootless._wait_for_workers(self.tools, self.root / "socket", Process("daemon"), self.execution, {})
        self.assertEqual(command.call_count, 2)
        with mock.patch.object(self.execution, "run", side_effect=ValueError("cancelled")), \
             mock.patch.object(self.execution, "check_cancelled", side_effect=[None, ValueError("cancelled")]):
            with self.assertRaisesRegex(ValueError, "cancelled"):
                rootless._wait_for_workers(self.tools, self.root / "socket", Process("daemon"), self.execution, {})

    def test_doctor_reports_exact_prerequisites_without_auto_installing(self):
        with mock.patch.object(rootless.shutil, "which", return_value=None), \
             mock.patch.object(rootless, "_read", return_value=""), \
             mock.patch.object(rootless.os, "access", return_value=False), \
             mock.patch.object(rootless, "_runtime_root", return_value=self.root / "missing"):
            result = rootless.doctor({"network": "unrestricted"})
        self.assertFalse(result["available"])
        errors = " ".join(result["reasons"])
        for name in ("rootlesskit", "newuidmap", "newgidmap", "/etc/subuid", "/etc/subgid",
                     "/dev/fuse", "user_allow_other", "cgroup v2", "slirp4netns"):
            self.assertIn(name, errors)
        self.assertEqual(result["networks"], ["none"])

    def test_subordinate_mapping_requires_full_valid_range(self):
        self.assertTrue(rootless._subids("alice:100000:65536\n", 1000, "alice"))
        self.assertTrue(rootless._subids("1000:100000:65536\n", 1000, "alice"))
        for source in ("bob:100000:65536", "alice:0:65536", "alice:100000:100", "alice:no:65536"):
            self.assertFalse(rootless._subids(source, 1000, "alice"))

    def test_namespace_probe_reports_runtime_policy_failure_and_cleans_temporary_state(self):
        process = mock.Mock(returncode=1)
        process.communicate.return_value = (None, b"RootlessKit: unshare: operation not permitted\n")
        process.poll.return_value = 1
        with mock.patch.object(rootless, "_runtime_root", return_value=self.runtime), \
             mock.patch.object(rootless.subprocess, "Popen", return_value=process) as spawn:
            failure = rootless._namespace_probe(self.tools)
        self.assertIn("operation not permitted", failure)
        command = spawn.call_args.args[0]
        self.assertIn("--net=none", command)
        self.assertEqual(command[-2:], ["/usr/bin/buildkitd", "--version"])
        self.assertEqual(list(self.runtime.iterdir()), [])

    def test_cleanup_rejects_runtime_path_outside_owned_root(self):
        victim = self.root / "victim"
        victim.mkdir(mode=0o700)
        (victim / "keep").write_text("keep")
        (self.run_dir / rootless.STATE_NAME).write_text(json.dumps({"runtime": str(victim)}))
        with mock.patch.object(rootless, "_runtime_root", return_value=self.runtime):
            with self.assertRaisesRegex(ValueError, "outside the private runtime root"):
                rootless.cleanup(self.run_dir)
        self.assertTrue((victim / "keep").exists())

    def test_cleanup_never_deletes_a_mount_that_cannot_be_detached(self):
        scratch = self.run_dir / rootless.SCRATCH_NAME
        scratch.mkdir(mode=0o700)
        (scratch / "mount").mkdir(mode=0o700)
        marker = scratch / "mount" / "keep"
        marker.write_text("keep")
        with mock.patch.object(rootless.os.path, "ismount", return_value=True), \
             mock.patch.object(rootless.shutil, "which", return_value="/usr/bin/fusermount"), \
             mock.patch.object(rootless, "_unmount", side_effect=RuntimeError("busy")):
            with self.assertRaisesRegex(RuntimeError, "busy"):
                rootless.cleanup(self.run_dir)
        self.assertTrue(marker.exists())

    def test_environment_does_not_forward_credentials_or_builder_controls(self):
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "test-value", "DOCKER_HOST": "tcp://host:2375",
                                         "BUILDKIT_HOST": "unix:///host.sock", "SSH_AUTH_SOCK": "/ssh.sock"}):
            env = rootless._environment(self.root / "home", self.runtime)
        self.assertEqual(set(env), {"PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "DOCKER_CONFIG", "TMPDIR", "LANG"})


if __name__ == "__main__":
    unittest.main()
