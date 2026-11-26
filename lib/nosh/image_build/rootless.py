"""Per-build rootless BuildKit, with private sockets and bounded scratch storage.

The coordinator runs this adapter inside its verified systemd resource scope.
The host Docker daemon is never used. Only fixed, NOSH-owned builder arguments
cross this interface; all source files arrive via the coordinator's snapshot.
"""

from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from nosh import qemu_paths
from .contract import BuildError


BACKEND = "rootless-buildkit"
TOOLS = ("rootlesskit", "buildkitd", "buildctl", "bwrap", "runc", "mkfs.ext4", "fuse2fs",
         "newuidmap", "newgidmap")
SCRATCH_NAME = "rootless-scratch"
STATE_NAME = "rootless-state.json"
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MIN_SCRATCH_BYTES = 64 * 1024 * 1024


def native_platform():
    architecture = {"x86_64": "amd64", "aarch64": "arm64", "armv7l": "arm/v7"}.get(
        platform.machine(), platform.machine())
    return "linux/" + architecture


def _read(path):
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError:
        return ""


def _subids(source, uid, username):
    for line in source.splitlines():
        fields = line.split(":")
        if len(fields) != 3 or fields[0] not in (str(uid), username):
            continue
        try:
            if int(fields[1]) > 0 and int(fields[2]) >= 65536:
                return True
        except ValueError:
            pass
    return False


def _runtime_root():
    # Never trust agent-controlled XDG_RUNTIME_DIR or a caller-selected socket.
    return Path("/run/user") / str(os.getuid())


def _private_directory(path):
    info = path.lstat()
    if (path.resolve() != path.absolute() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError(f"rootless build directory must be private and caller-owned: {path}")


def doctor(policy, *, probe=True):
    """Report prerequisites without installing tools or weakening host settings."""
    reasons = []
    tools = {name: shutil.which(name, path=SAFE_PATH) for name in TOOLS}
    tools["fusermount"] = (shutil.which("fusermount3", path=SAFE_PATH)
                           or shutil.which("fusermount", path=SAFE_PATH))
    tools["slirp4netns"] = shutil.which("slirp4netns", path=SAFE_PATH)
    missing_tools = [name for name, binary in tools.items()
                     if binary is None and name != "slirp4netns"]
    tool_reasons = [f"install {name} for rootless BuildKit" for name in missing_tools]
    if platform.system() != "Linux":
        reasons.append("rootless BuildKit requires Linux")
    uid = os.getuid()
    if uid == 0:
        reasons.append("run rootless BuildKit as an unprivileged host user, without sudo")
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        username = str(uid)
    for filename in ("subuid", "subgid"):
        if not _subids(_read("/etc/" + filename), uid, username):
            reasons.append(f"configure at least 65536 subordinate IDs for this user in /etc/{filename}")
    if _read("/proc/sys/kernel/unprivileged_userns_clone").strip() == "0":
        reasons.append("unprivileged user namespaces are disabled by host policy")
    if _read("/proc/sys/user/max_user_namespaces").strip() in ("", "0"):
        reasons.append("the host must provide a nonzero user.max_user_namespaces")
    controllers = set(_read("/sys/fs/cgroup/cgroup.controllers").split())
    if not {"cpu", "memory", "pids"}.issubset(controllers):
        reasons.append("cgroup v2 with cpu, memory and pids controllers is required")
    if not os.access("/dev/fuse", os.R_OK | os.W_OK):
        reasons.append("/dev/fuse must be readable and writable for bounded scratch storage")
    if not any(line.split("#", 1)[0].strip() == "user_allow_other"
               for line in _read("/etc/fuse.conf").splitlines()):
        reasons.append("/etc/fuse.conf must enable user_allow_other for mapped build users")
    try:
        _private_directory(_runtime_root())
    except (OSError, ValueError):
        reasons.append("a private /run/user/<uid> directory from an active host login is required")
    networks = ["none"] + (["unrestricted"] if tools["slirp4netns"] else [])
    if policy.get("network") == "unrestricted" and "unrestricted" not in networks:
        missing_tools.append("slirp4netns")
        tool_reasons.append("install slirp4netns for explicitly unrestricted build networking")
    if not reasons and not tool_reasons and probe:
        failure = _namespace_probe(tools)
        if failure:
            reasons.append(failure)
    return {"backend": BACKEND, "available": not reasons and not tool_reasons,
            "reasons": tool_reasons + reasons, "configuration": reasons,
            "missingTools": missing_tools,
            "networks": networks, "platforms": [native_platform()],
            "scratchDriver": "fuse2fs-ext4", "tools": tools}


def _request(request):
    if request.get("network") not in ("none", "unrestricted"):
        raise ValueError("rootless BuildKit supports only explicit none or unrestricted networking")
    if request.get("format") not in ("oci", "docker"):
        raise ValueError("unsupported rootless image export format")
    selected_platform = request.get("platform") or native_platform()
    if selected_platform != native_platform():
        raise ValueError("rootless BuildKit currently supports only the host's native platform")
    dockerfile = request.get("dockerfile", "Dockerfile")
    relative = PurePosixPath(dockerfile)
    if (not dockerfile or str(relative) == "." or relative.is_absolute() or ".." in relative.parts
            or any(character in dockerfile for character in "\0\n\r\\,")):
        raise ValueError("Dockerfile must be a safe path relative to the approved context")
    for name in ("target", "tag"):
        value = request.get(name) or ""
        pattern = r"[A-Za-z0-9_][A-Za-z0-9_.-]*" if name == "target" else r"[A-Za-z0-9_][A-Za-z0-9_.:/@-]*"
        if value and not re.fullmatch(pattern, value):
            raise ValueError(f"invalid build {name}")
    limits = request["limits"]
    for name in ("scratchBytes", "artifactBytes"):
        if type(limits.get(name)) is not int or limits[name] <= 0:
            raise ValueError(f"{name} must be a positive integer")
    if limits["scratchBytes"] < MIN_SCRATCH_BYTES:
        raise ValueError("rootless ext4 scratch must be at least 64 MiB")
    return selected_platform


def _environment(home, runtime):
    # Neither registry credentials nor proxy/SSH/BuildKit control variables are
    # inherited. Unrestricted networking is a separate operator policy choice.
    return {"PATH": SAFE_PATH, "HOME": str(home), "XDG_RUNTIME_DIR": str(runtime),
            "XDG_CONFIG_HOME": str(home / ".config"), "DOCKER_CONFIG": str(home / ".docker"),
            "TMPDIR": str(home / "tmp"), "LANG": "C.UTF-8"}


def _write_private(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def _prepare_config(config):
    _write_private(config / "buildkitd.toml", "insecure-entitlements = []\n"
                   "[worker.oci]\n  enabled = true\n  rootless = true\n"
                   "  snapshotter = 'native'\n  noProcessSandbox = false\n"
                   "[worker.containerd]\n  enabled = false\n")
    _write_private(config / "passwd", "root:x:0:0:root:/home/buildkit:/bin/sh\n")
    _write_private(config / "group", "root:x:0:\n")
    _write_private(config / "nsswitch.conf", "hosts: files dns\n")


def _sandbox_command(tools, mountpoint, runtime, config):
    # Bubblewrap runs *inside* RootlessKit's mapped user namespace. ALL below
    # retains namespace-local capabilities needed by runc, never host-root caps.
    argv = [tools["bwrap"], "--die-with-parent", "--new-session", "--unshare-pid",
            "--unshare-ipc", "--unshare-uts", "--cap-add", "ALL"]
    for directory in ("/usr", "/bin", "/sbin", "/lib", "/lib64"):
        if Path(directory).is_symlink():
            argv += ["--symlink", os.readlink(directory), directory]
        elif Path(directory).is_dir():
            argv += ["--ro-bind", directory, directory]
    argv += ["--proc", "/proc", "--dev", "/dev", "--dir", "/etc", "--dir", "/run",
             "--dir", "/var", "--dir", "/home", "--dir", "/sys",
             "--ro-bind", str(config / "buildkitd.toml"), "/etc/buildkitd.toml",
             "--ro-bind", str(config / "passwd"), "/etc/passwd",
             "--ro-bind", str(config / "group"), "/etc/group",
             "--ro-bind", str(config / "nsswitch.conf"), "/etc/nsswitch.conf"]
    for source in ("/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs", "/etc/pki/tls/certs"):
        if Path(source).exists():
            argv += ["--ro-bind", source, source]
    argv += ["--bind", str(mountpoint), "/scratch",
             "--bind", str(mountpoint / "tmp"), "/tmp",
             "--bind", str(mountpoint / "tmp"), "/var/tmp",
             "--bind", str(mountpoint / "home"), "/home/buildkit",
             "--bind", str(runtime / "socket"), "/run/nosh",
             "--setenv", "HOME", "/home/buildkit",
             "--setenv", "XDG_CONFIG_HOME", "/home/buildkit/.config",
             "--setenv", "DOCKER_CONFIG", "/home/buildkit/.docker",
             "--setenv", "XDG_RUNTIME_DIR", "/run/nosh", "--setenv", "TMPDIR", "/tmp",
             "--chdir", "/scratch", "--", tools["buildkitd"],
             "--config", "/etc/buildkitd.toml", "--root", "/scratch/buildkit",
             "--addr", "unix:///run/nosh/buildkitd.sock", "--oci-worker=true",
             "--containerd-worker=false", "--oci-worker-snapshotter=native",
             "--oci-worker-binary", tools["runc"]]
    return argv


def _daemon_command(request, tools, mountpoint, runtime, config):
    argv = [tools["rootlesskit"], "--state-dir", str(runtime / "rootlesskit"),
            "--pidns", "--reaper=true", "--ipcns", "--utsns", "--copy-up=/etc"]
    if request["network"] == "none":
        argv += ["--net=none"]
    else:
        argv += ["--net=slirp4netns", "--disable-host-loopback",
                 "--slirp4netns-binary", tools["slirp4netns"]]
    return argv + _sandbox_command(tools, mountpoint, runtime, config)


def _namespace_probe(tools):
    """Verify the real namespace boundary, including distro AppArmor restrictions."""
    try:
        with tempfile.TemporaryDirectory(prefix="nosh-image-probe-", dir=_runtime_root()) as temporary:
            runtime = Path(temporary)
            for name in ("socket", "home", "config", "mount", "mount/tmp", "mount/home"):
                (runtime / name).mkdir(mode=0o700)
            (runtime / "home/tmp").mkdir(mode=0o700)
            _prepare_config(runtime / "config")
            argv = _daemon_command({"network": "none"}, tools, runtime / "mount", runtime, runtime / "config")
            argv = argv[:argv.index("--") + 1] + [tools["buildkitd"], "--version"]
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE, env=_environment(runtime / "home", runtime),
                                       start_new_session=True)
            try:
                _, errors = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                return "rootless user/PID/mount namespace probe timed out; inspect host namespace policy"
            finally:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.communicate(timeout=3)
            if process.returncode:
                detail = " ".join(errors.decode("utf-8", errors="replace").split())[:400]
                return "rootless user/PID/mount namespaces are unavailable: " + (detail or "probe failed")
    except (OSError, subprocess.TimeoutExpired) as error:
        return "cannot verify rootless namespaces: " + str(error)
    return None


def _build_command(request, tools, context, runtime, artifact):
    argv = [tools["buildctl"], "--addr", f"unix://{runtime / 'socket/buildkitd.sock'}",
            "build", "--progress=plain", "--frontend=dockerfile.v0",
            "--local", f"context={context}", "--local", f"dockerfile={context}",
            "--opt", f"filename={request.get('dockerfile', 'Dockerfile')}",
            "--opt", f"platform={request.get('platform') or native_platform()}"]
    if request.get("target"):
        argv += ["--opt", "target=" + request["target"]]
    fields = [f"type={request['format']}", f"dest={artifact}"]
    if request['format'] == 'docker':
        # Docker diff_ids identify uncompressed layer tars. Produce that form
        # explicitly so validation never needs to inflate attacker data.
        fields += ["compression=uncompressed", "force-compression=true"]
    if request.get("tag"):
        fields.append("name=" + request["tag"])
    encoded = io.StringIO()
    csv.writer(encoded, lineterminator="").writerow(fields)
    output = encoded.getvalue()
    return argv + ["--output", output]


def _readiness_error(label, process, execution, maximum):
    reason = (f'Process exited with status {process.returncode}' if process.poll() is not None
              else f'Readiness was not observed within {maximum} seconds or the remaining build deadline')
    return BuildError(f'{label} did not become ready', found=[reason],
                      why='The private builder must become ready before it can execute the project build. Its output is needed to establish why readiness failed.',
                      next_steps=[shlex.join(['nosh', 'image', 'logs', execution.run_dir.name])],
                      expected='The retained build log shows the builder startup output; resolve that failure before retrying.',
                      stage='builder startup')


def _wait_until(predicate, process, execution, label, maximum=15):
    expires = time.monotonic() + min(maximum, execution.remaining())
    while not predicate():
        execution.check_cancelled()
        if process.poll() is not None:
            raise _readiness_error(label, process, execution, maximum)
        if time.monotonic() >= expires:
            raise _readiness_error(label, process, execution, maximum)
        time.sleep(0.05)


def _wait_for_workers(tools, socket_path, daemon, execution, env):
    expires = time.monotonic() + min(15, execution.remaining())
    while True:
        execution.check_cancelled()
        if daemon.poll() is not None:
            raise _readiness_error('Private BuildKit daemon', daemon, execution, 15)
        try:
            execution.run([tools["buildctl"], "--timeout", "1", "--addr",
                           "unix://" + str(socket_path), "debug", "workers"], env=env)
            return
        except ValueError as error:
            # Execution errors include cancellation/deadlines and log limits;
            # check those before retrying a transient connection failure.
            execution.check_cancelled()
            if time.monotonic() >= expires:
                raise _readiness_error('Private BuildKit workers', daemon, execution, 15) from error
            time.sleep(0.05)


def _copy_artifact(source, destination, maximum, execution):
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    created = False
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= maximum:
            raise ValueError("exported image is not a bounded regular artifact")
        target = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        created = True
        with os.fdopen(target, "wb") as output:
            remaining = before.st_size
            while remaining:
                execution.check_cancelled()
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError("exported image changed during artifact transfer")
                output.write(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise ValueError("exported image exceeded its declared artifact size")
            after = os.fstat(descriptor)
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("exported image changed during artifact transfer")
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        if created:
            destination.unlink(missing_ok=True)
        raise
    finally:
        os.close(descriptor)


def _unmount(mountpoint, binary):
    if not os.path.ismount(mountpoint):
        return
    for flags in (("-u",), ("-u", "-z")):
        try:
            result = subprocess.run([binary, *flags, str(mountpoint)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10, check=False)
        except subprocess.TimeoutExpired:
            continue
        if result.returncode == 0 and not os.path.ismount(mountpoint):
            return
    raise RuntimeError(f"cannot detach rootless scratch mount; retained for recovery: {mountpoint}")


def cleanup(run_dir):
    """Host supervisor recovery after a scope timeout, OOM or worker crash.

    Call only after stopping the worker's resource scope. Never descend into a
    live mount, or trust a state-file path outside our fixed runtime directory.
    """
    run_dir = Path(run_dir)
    external_bytes = 0
    _private_directory(run_dir)
    scratch = run_dir / SCRATCH_NAME
    if scratch.exists():
        _private_directory(scratch)
        mountpoint = scratch / "mount"
        if mountpoint.is_symlink():
            raise ValueError("rootless scratch mount path became a symlink")
        binary = shutil.which("fusermount3", path=SAFE_PATH) or shutil.which("fusermount", path=SAFE_PATH)
        if os.path.ismount(mountpoint):
            if not binary:
                raise RuntimeError("fusermount is required to detach rootless scratch")
            _unmount(mountpoint, binary)
        shutil.rmtree(scratch)
    state = run_dir / STATE_NAME
    if state.exists() or state.is_symlink():
        descriptor = os.open(state, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096 or info.st_nlink != 1:
                raise ValueError("unsafe rootless recovery state")
            document = json.load(stream)
        runtime = Path(document["runtime"])
        if (runtime.parent != _runtime_root() or not re.fullmatch(r"nosh-image-[A-Za-z0-9_-]+", runtime.name)):
            raise ValueError("rootless recovery runtime path is outside the private runtime root")
        if runtime.exists():
            _private_directory(runtime)
            external_bytes = qemu_paths.allocated_bytes(runtime)
            shutil.rmtree(runtime)
        state.unlink()
    return external_bytes


def run(request, context, run_dir, execution):
    """Build one snapshot and return a retained image archive, always cleaning up."""
    _request(request)
    capabilities = doctor({"network": request["network"]})
    if not capabilities["available"]:
        raise RuntimeError("rootless BuildKit unavailable: " + "; ".join(capabilities["reasons"]))
    tools = capabilities["tools"]
    context, run_dir = Path(context).resolve(strict=True), Path(run_dir).absolute()
    _private_directory(run_dir)
    scratch = run_dir / SCRATCH_NAME
    scratch.mkdir(mode=0o700)
    runtime = None
    fuse = daemon = None
    try:
        runtime = Path(tempfile.mkdtemp(prefix="nosh-image-", dir=_runtime_root()))
        _write_private(run_dir / STATE_NAME, json.dumps({"runtime": str(runtime)}) + "\n")
        for name in ("socket", "home", "config"):
            (runtime / name).mkdir(mode=0o700)
        (runtime / "home/tmp").mkdir(mode=0o700)
        env = _environment(runtime / "home", runtime)
        mountpoint = scratch / "mount"
        mountpoint.mkdir(mode=0o700)
        disk = scratch / "scratch.ext4"
        descriptor = os.open(disk, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.truncate(request["limits"]["scratchBytes"])
        execution.run([tools["mkfs.ext4"], "-q", "-F", "-m", "0", "-O", "^has_journal",
                       "-E", f"root_owner={os.getuid()}:{os.getgid()},lazy_itable_init=0", str(disk)], env=env)
        fuse = execution.start([tools["fuse2fs"], str(disk), str(mountpoint), "-f", "-o",
                                "fakeroot,allow_other,default_permissions,nodev,nosuid"], env=env)
        _wait_until(lambda: os.path.ismount(mountpoint), fuse, execution, "bounded scratch filesystem")
        capacity = os.statvfs(mountpoint)
        if capacity.f_blocks * capacity.f_frsize > request["limits"]["scratchBytes"]:
            raise RuntimeError("scratch filesystem exceeds the approved disk ceiling")
        for name in ("tmp", "home", "buildkit", "output"):
            (mountpoint / name).mkdir(mode=0o700)
        config = runtime / "config"
        _prepare_config(config)
        daemon = execution.start(_daemon_command(request, tools, mountpoint, runtime, config), env=env)
        socket = runtime / "socket/buildkitd.sock"
        _wait_until(lambda: socket.exists() and stat.S_ISSOCK(socket.lstat().st_mode),
                    daemon, execution, "private BuildKit daemon")
        _wait_for_workers(tools, socket, daemon, execution, env)
        artifact = mountpoint / "output" / f"image.{request['format']}.tar"
        execution.run(_build_command(request, tools, context, runtime, artifact), env=env)
        destination = run_dir / f"backend-image.{request['format']}.tar"
        _copy_artifact(artifact, destination, request["limits"]["artifactBytes"], execution)
        return destination
    finally:
        # Cleanup ignores cancellation/deadline: the expensive work has already
        # stopped, and abandoning a mounted FUSE filesystem is not acceptable.
        errors = []
        if daemon is not None:
            try:
                execution.stop(daemon)
            except Exception as error:
                errors.append(error)
        try:
            if (scratch / "mount").exists():
                _unmount(scratch / "mount", tools["fusermount"])
        except Exception as error:
            errors.append(error)
        if fuse is not None:
            try:
                execution.stop(fuse)
            except Exception as error:
                errors.append(error)
        try:
            cleanup(run_dir)
        except Exception as error:
            errors.append(error)
        if errors:
            raise RuntimeError("rootless builder cleanup failed: " + "; ".join(map(str, errors)))
