#!/usr/bin/env python3
"""Local setup source bindings; never stored in portable project configuration."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import stat


class SourceBindingError(ValueError):
    """An unsafe or changed local binding requires explicit user adoption."""


class SourceBindingMismatch(SourceBindingError):
    """A valid binding differs from the selected source or workspace."""

    def __init__(self, status):
        self.status = status
        super().__init__(
            "Setup source or workspace identity changed; review the source and run "
            "nosh setup adopt-source --workdir " + shlex.quote(status["workspace"]["path"])
        )


def _identity(path):
    try:
        canonical = Path(path).resolve(strict=True)
        info = canonical.stat()
        if not stat.S_ISDIR(info.st_mode):
            raise SourceBindingError(f"Not a directory: {canonical}")
        return {"path": str(canonical), "device": info.st_dev, "inode": info.st_ino}
    except (OSError, RuntimeError) as error:
        raise SourceBindingError(f"Cannot identify directory: {path}") from error


def _requested(workspace, repo):
    source = _identity(repo)
    source["kind"] = os.environ.get("NOSH_SOURCE_KIND") or (
        "installed" if source["path"] == "/usr/lib/notty/nosh" else "development"
    )
    if source["kind"] not in ("installed", "development"):
        raise SourceBindingError("NOSH_SOURCE_KIND must be installed or development")
    return {"workspace": _identity(workspace), "source": source}


def _store(requested):
    root = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    if not root.is_absolute():
        raise SourceBindingError("XDG_STATE_HOME must be an absolute path")
    key = hashlib.sha256(requested["workspace"]["path"].encode()).hexdigest()
    return root, key + ".json"


@contextmanager
def _directory(root, *, create):
    descriptor = None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        if create:
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            descriptor = os.open(root, flags)
            location = root
            for part in ("nosh", "setup", "source-bindings"):
                location = location / part
                if create:
                    try:
                        os.mkdir(part, 0o700, dir_fd=descriptor)
                    except FileExistsError:
                        pass
                child = os.open(part, flags, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
                info = os.fstat(descriptor)
                if info.st_uid != os.getuid():
                    raise SourceBindingError(
                        f"Setup state directory is owned by uid {info.st_uid}, not your uid {os.getuid()}: "
                        f"{location}. Ask its owner to restore your ownership, then run nosh setup again. "
                        "No source binding was written."
                    )
                if info.st_mode & 0o022:
                    # Repair only the verified, caller-owned directory we opened;
                    # never follow a replacement path or change another owner's data.
                    os.fchmod(descriptor, stat.S_IMODE(info.st_mode) & ~0o022)
                    if os.fstat(descriptor).st_mode & 0o022:
                        raise SourceBindingError(f"Cannot remove shared write permissions from setup state: {location}")
        except FileNotFoundError:
            if create:
                raise
            if descriptor is not None:
                os.close(descriptor)
                descriptor = None
        yield descriptor
    except OSError as error:
        raise SourceBindingError(f"Cannot safely access setup state: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _read(directory, name):
    if directory is None:
        return None
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.getuid() or info.st_mode & 0o022):
                raise SourceBindingError("Unsafe setup source binding file")
            contents = stream.read(65537)
    except UnicodeError as error:
        raise SourceBindingError("Invalid setup source binding encoding") from error
    if len(contents) > 65536:
        raise SourceBindingError("Setup source binding is too large")
    try:
        record = json.loads(contents)
    except (ValueError, UnicodeError) as error:
        raise SourceBindingError("Invalid setup source binding") from error
    if not isinstance(record, dict) or record.get("schemaVersion") != 1:
        raise SourceBindingError("Unsupported setup source binding")
    if not isinstance(record.get("workspace"), dict) or not isinstance(record.get("source"), dict):
        raise SourceBindingError("Invalid setup source binding identities")
    return record


def _status(requested, record, root, name):
    matches = record is not None and all(record.get(key) == requested[key] for key in requested)
    return {
        "status": "unbound" if record is None else "bound" if matches else "mismatch",
        "bindingPath": str(root / "nosh/setup/source-bindings" / name),
        "workspace": requested["workspace"],
        "source": requested["source"],
        "bound": record,
    }


def source_binding_status(workspace, repo):
    """Read bindings without creating files; secure caller-owned state directories."""
    requested = _requested(workspace, repo)
    root, name = _store(requested)
    with _directory(root, create=False) as directory:
        return _status(requested, _read(directory, name), root, name)


def check_source_binding(workspace, repo, adopt=False, *, expected=None):
    """Bind first use, refuse changes, or explicitly adopt the current source."""
    requested = _requested(workspace, repo)
    root, name = _store(requested)
    with _directory(root, create=True) as directory:
        lock = os.open(name + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=directory)
        try:
            info = os.fstat(lock)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.getuid() or info.st_mode & 0o022):
                raise SourceBindingError("Unsafe setup source binding lock")
            fcntl.flock(lock, fcntl.LOCK_EX)
            record = _read(directory, name)
            status = _status(requested, record, root, name)
            if expected is not None and status != expected:
                raise SourceBindingError("Setup source binding changed during confirmation; run this command again")
            if status["status"] == "mismatch" and not adopt:
                raise SourceBindingMismatch(status)
            if status["status"] == "bound":
                return status
            record = {"schemaVersion": 1, **requested}
            temporary = "." + name + "." + secrets.token_hex(8) + ".tmp"
            try:
                descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     0o600, dir_fd=directory)
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    json.dump(record, stream, indent=2)
                    stream.write("\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
                os.fsync(directory)
            finally:
                try:
                    os.unlink(temporary, dir_fd=directory)
                except FileNotFoundError:
                    pass
            return _status(requested, record, root, name)
        finally:
            os.close(lock)
