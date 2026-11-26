"""Immutable, portable NET review inputs. No record conveys Guard authority.

``root`` is the complete library directory, not an XDG prefix. The default is
``$XDG_DATA_HOME/nosh/policy-library``. Files are private, immutable revisions;
all path components are opened without following symlinks.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat


class PolicyLibraryError(ValueError):
    """An input is invalid, missing, inconsistent, or unsafe to read."""


MAX_BYTES = 16 * 1024 * 1024
MAX_INPUTS = 1024
MAX_DEPTH = 128
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_KINDS = frozenset(("image-build", "agent-runtime", "mcp-runtime", "dev-runtime",
                    "build-runtime", "run-runtime", "manual"))


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _hash(value):
    return "sha256:" + hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def _object(value, allowed, required, label):
    if not isinstance(value, dict):
        raise PolicyLibraryError(f"{label} must be an object")
    unknown = set(value) - set(allowed)
    missing = set(required) - set(value)
    if unknown or missing:
        raise PolicyLibraryError(f"{label} has unsupported or missing fields: "
                                 f"{sorted(unknown | missing)}")


def _text(value, label, maximum=256):
    if (not isinstance(value, str) or not value.strip() or len(value) > maximum
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise PolicyLibraryError(f"{label} must be nonempty printable text")
    return value


def _digest(value, label):
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise PolicyLibraryError(f"{label} must be an exact sha256 digest")
    return value


def validate_reference(reference):
    """Return a detached, strictly validated portable reference."""
    _object(reference, ("type", "name", "revision", "digest"),
            ("type", "name", "revision", "digest"), "reference")
    if reference["type"] != "net":
        raise PolicyLibraryError("only NET library inputs are supported")
    return {"type": "net", "name": _text(reference["name"], "name"),
            "revision": _text(reference["revision"], "revision"),
            "digest": _digest(reference["digest"], "digest")}


def _unique(values):
    return [item for _, item in sorted({_json(v): v for v in values}.items())]


def normalize_rule(value):
    """Normalize Guard-compatible match fields plus explicit review metadata."""
    _object(value, ("destination", "protocol", "ports", "icmpType", "icmpCode",
                    "action", "direction", "topology"),
            ("destination", "protocol"), "rule")
    action = value.get("action", "allow")
    direction = value.get("direction", "egress")
    topology = value.get("topology", "external")
    if action not in ("allow", "deny") or direction not in ("egress", "ingress"):
        raise PolicyLibraryError("rule action or direction is unsupported")
    if topology not in ("external", "same-container", "container", "host"):
        raise PolicyLibraryError("rule topology is unsupported")
    destination = _text(value["destination"], "destination", 253).strip().lower()
    try:
        destination = str(ipaddress.ip_network(destination, strict=False))
    except ValueError:
        domain = destination[2:] if destination.startswith("*.") else destination
        if ("/" in domain or not all(_LABEL.fullmatch(s) for s in domain.split("."))
                or (topology == "external" and "." not in domain)):
            raise PolicyLibraryError(f"invalid network destination: {destination}") from None
    protocol = _text(value["protocol"], "protocol").lower()
    if protocol not in ("tcp", "udp", "icmp", "icmpv6"):
        raise PolicyLibraryError("unsupported network protocol")
    result = {"destination": destination, "protocol": protocol,
              "action": action, "direction": direction, "topology": topology}
    if protocol in ("tcp", "udp"):
        ports = value.get("ports")
        if (not isinstance(ports, list) or not ports
                or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)):
            raise PolicyLibraryError("TCP/UDP rules require integer ports from 1 to 65535")
        result["ports"] = sorted(set(ports))
        if "icmpType" in value or "icmpCode" in value:
            raise PolicyLibraryError("ICMP fields require an ICMP protocol")
    else:
        if value.get("ports", []) != []:
            raise PolicyLibraryError("ICMP rules must not contain ports")
        for field in ("icmpType", "icmpCode"):
            if field in value:
                number = value[field]
                if type(number) is not int or not 0 <= number <= 255:
                    raise PolicyLibraryError(f"{field} must be an integer from 0 to 255")
                result[field] = number
    return result


def _provenance(value):
    _object(value, ("kind", "imageDigest", "sourceRevision", "evidenceDigest", "agentVersions"),
            ("kind",), "provenance")
    if not isinstance(value["kind"], str) or value["kind"] not in _KINDS:
        raise PolicyLibraryError("unsupported provenance kind")
    result = {"kind": value["kind"]}
    for key in ("imageDigest", "evidenceDigest"):
        if key in value:
            result[key] = _digest(value[key], key)
    if "sourceRevision" in value:
        result["sourceRevision"] = _text(value["sourceRevision"], "sourceRevision")
    if "agentVersions" in value:
        versions = value["agentVersions"]
        if not isinstance(versions, dict):
            raise PolicyLibraryError("agentVersions must be a version mapping")
        result["agentVersions"] = {_text(k, "agent name", 64): _text(v, "agent version")
                                    for k, v in versions.items()}
    return result


def normalize_record(record):
    """Canonicalize an input and verify its digest when supplied."""
    _object(record, ("kind", "schemaVersion", "type", "name", "revision", "digest",
                     "rules", "includes", "provenance"),
            ("type", "name", "revision", "rules", "includes", "provenance"), "input")
    if record.get("kind", "NoshPolicyInput") != "NoshPolicyInput":
        raise PolicyLibraryError("invalid input kind")
    if type(record.get("schemaVersion", 1)) is not int or record.get("schemaVersion", 1) != 1:
        raise PolicyLibraryError("unsupported input schema version")
    if record["type"] != "net":
        raise PolicyLibraryError("only NET library inputs are supported")
    for field in ("rules", "includes", "provenance"):
        if not isinstance(record[field], list):
            raise PolicyLibraryError(f"{field} must be a list")
    result = {"kind": "NoshPolicyInput", "schemaVersion": 1, "type": "net",
              "name": _text(record["name"], "name"),
              "revision": _text(record["revision"], "revision"),
              "rules": _unique([normalize_rule(r) for r in record["rules"]]),
              "includes": _unique([validate_reference(r) for r in record["includes"]]),
              "provenance": _unique([_provenance(p) for p in record["provenance"]])}
    result["digest"] = _hash(result)
    if "digest" in record and _digest(record["digest"], "digest") != result["digest"]:
        raise PolicyLibraryError("input content does not match its digest")
    if len(_json(result).encode("utf-8")) > MAX_BYTES:
        raise PolicyLibraryError("input exceeds library size limit")
    return result


def reference_for(record):
    return {key: record[key] for key in ("type", "name", "revision", "digest")}


def _root_path(root):
    if root is None:
        root = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "nosh/policy-library"
    path = Path(os.path.abspath(os.fspath(root)))
    return path


def _open_root(root, create=False):
    path = _root_path(root)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in path.parts[1:]:
            try:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise PolicyLibraryError("policy library must be private and owned by the current user")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _filename(reference):
    # One immutable slot per name and revision prevents conflicting revisions.
    identity = {k: reference[k] for k in ("type", "name", "revision")}
    return _hash(identity)[7:] + ".json"


def _read_at(fd, name):
    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(child, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise PolicyLibraryError("policy input must be a private regular file owned by the current user")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise PolicyLibraryError("input exceeds library size limit")
    try:
        record = json.loads(data)
    except (ValueError, UnicodeError) as error:
        raise PolicyLibraryError("invalid policy input JSON") from error
    if not isinstance(record, dict) or "digest" not in record:
        raise PolicyLibraryError("stored input must contain its digest")
    return normalize_record(record)


def get(reference, root=None):
    reference = validate_reference(reference)
    try:
        fd = _open_root(root)
        try:
            record = _read_at(fd, _filename(reference))
        finally:
            os.close(fd)
    except OSError as error:
        raise PolicyLibraryError(f"cannot read policy input {reference['name']}@{reference['revision']}: {error.strerror}") from error
    if reference_for(record) != reference:
        raise PolicyLibraryError("stored policy input does not match the pinned reference")
    return record


def _closure(references, root):
    if not isinstance(references, list):
        raise PolicyLibraryError("references must be a list")
    visiting, done, identities = set(), {}, {}

    def visit(reference, depth):
        reference = validate_reference(reference)
        key = _json(reference)
        identity = _filename(reference)
        if identity in identities and identities[identity] != reference["digest"]:
            raise PolicyLibraryError("conflicting digests for the same policy revision")
        identities[identity] = reference["digest"]
        if key in visiting:
            raise PolicyLibraryError("policy includes contain a cycle")
        if key in done:
            return
        if depth > MAX_DEPTH or len(identities) > MAX_INPUTS:
            raise PolicyLibraryError("policy include graph exceeds library limits")
        visiting.add(key)
        record = get(reference, root)
        for include in record["includes"]:
            visit(include, depth + 1)
        visiting.remove(key)
        done[key] = record

    for reference in references:
        visit(reference, 0)
    return [done[key] for key in sorted(done)]


def put(record, root=None):
    record = normalize_record(record)
    reference = reference_for(record)
    if any(_filename(include) == _filename(reference) for include in record["includes"]):
        raise PolicyLibraryError("policy includes contain a self-reference or cycle")
    for included in _closure(record["includes"], root):
        if _filename(included) == _filename(reference):
            raise PolicyLibraryError("policy includes contain a self-reference or cycle")
    try:
        fd = _open_root(root, create=True)
        temporary = ".new-" + secrets.token_hex(16)
        try:
            target = _filename(reference)
            child = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600, dir_fd=fd)
            with os.fdopen(child, "wb") as stream:
                stream.write((_json(record) + "\n").encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, target, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            except FileExistsError:
                if _read_at(fd, target) != record:
                    raise PolicyLibraryError("policy revision already exists with different content") from None
            os.fsync(fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass
            os.close(fd)
    except OSError as error:
        raise PolicyLibraryError(f"cannot write policy library: {error.strerror}") from error
    return reference


def list_inputs(root=None):
    try:
        fd = _open_root(root)
    except FileNotFoundError:
        return []
    except OSError as error:
        raise PolicyLibraryError(f"cannot read policy library: {error.strerror}") from error
    try:
        records = []
        for name in sorted(os.listdir(fd)):
            if not name.endswith(".json"):
                continue
            record = _read_at(fd, name)
            if _filename(record) != name:
                raise PolicyLibraryError("stored policy filename does not match its identity")
            records.append(reference_for(record))
        return _unique(records)
    except OSError as error:
        raise PolicyLibraryError(f"cannot read policy input: {error.strerror}") from error
    finally:
        os.close(fd)


def _destinations_overlap(left, right):
    try:
        a, b = ipaddress.ip_network(left), ipaddress.ip_network(right)
        return a.version == b.version and a.overlaps(b)
    except ValueError:
        if left == right:
            return True
        for wildcard, destination in ((left, right), (right, left)):
            if wildcard.startswith("*.") and destination.endswith(wildcard[1:]):
                return True
        return False


def _overlap(left, right):
    # Topology is review metadata, not a packet-match boundary. In particular,
    # labeling the same address as 'host' and 'external' cannot hide a conflict.
    if any(left[k] != right[k] for k in ("protocol", "direction")):
        return False
    if not _destinations_overlap(left["destination"], right["destination"]):
        return False
    if left["protocol"] in ("tcp", "udp"):
        return bool(set(left["ports"]) & set(right["ports"]))
    return all(k not in left or k not in right or left[k] == right[k]
               for k in ("icmpType", "icmpCode"))


def compose(references, root=None):
    records = _closure(references, root)
    rules = {}
    for record in records:
        source = reference_for(record)
        for rule in record["rules"]:
            key = _json(rule)
            entry = rules.setdefault(key, {**rule, "sources": []})
            entry["sources"] = _unique(entry["sources"] + [source])
    values = [rules[key] for key in sorted(rules)]
    conflicts = [{"allow": allow, "deny": deny}
                 for allow in values if allow["action"] == "allow"
                 for deny in values if deny["action"] == "deny" and _overlap(allow, deny)]
    return {"kind": "NoshPolicyComposition", "schemaVersion": 1,
            "authority": "review-only", "inputs": [reference_for(r) for r in records],
            "rules": values, "conflicts": conflicts,
            "provenance": [{"source": reference_for(record), "observations": record["provenance"]}
                           for record in records]}


def export_inputs(references, root=None):
    """Export only portable validated records, with no activation state or evidence bytes."""
    return {"kind": "NoshPolicyLibraryExport", "schemaVersion": 1,
            "authority": "review-only", "inputs": _closure(references, root)}


def validate_export(value, references=None):
    """Validate a self-contained library export and return dependencies first."""
    _object(value, ("kind", "schemaVersion", "authority", "inputs"),
            ("kind", "schemaVersion", "authority", "inputs"), "library export")
    if (value["kind"] != "NoshPolicyLibraryExport" or type(value["schemaVersion"]) is not int
            or value["schemaVersion"] != 1 or value["authority"] != "review-only"
            or not isinstance(value["inputs"], list) or len(value["inputs"]) > MAX_INPUTS):
        raise PolicyLibraryError("expected a review-only NET library export")
    records = {}
    for candidate in value["inputs"]:
        if not isinstance(candidate, dict) or "digest" not in candidate:
            raise PolicyLibraryError("exported inputs must contain exact digests")
        record = normalize_record(candidate)
        key = _filename(record)
        if key in records:
            raise PolicyLibraryError("duplicate policy identity in export")
        records[key] = record
    ordered, visiting, heights = [], set(), {}

    def visit(reference, depth=0):
        reference = validate_reference(reference)
        key = _filename(reference)
        record = records.get(key)
        if record is None or reference_for(record) != reference:
            raise PolicyLibraryError("export is missing an exact referenced NET input")
        if key in visiting:
            raise PolicyLibraryError("policy includes contain a cycle")
        if depth > MAX_DEPTH:
            raise PolicyLibraryError("policy include graph exceeds library limits")
        if key in heights:
            if depth + heights[key] > MAX_DEPTH:
                raise PolicyLibraryError("policy include graph exceeds library limits")
            return
        visiting.add(key)
        for include in record["includes"]:
            visit(include, depth + 1)
        visiting.remove(key)
        heights[key] = max((heights[_filename(include)] + 1 for include in record["includes"]), default=0)
        ordered.append(record)

    for record in records.values():
        visit(reference_for(record))
    if references is not None:
        if not isinstance(references, list):
            raise PolicyLibraryError("references must be a list")
        for reference in references:
            visit(reference)
    return ordered


def import_inputs(value, root=None, *, references=None):
    """Add validated immutable review inputs, without changing project selections."""
    records = validate_export(value, references)
    # Check every existing slot before publishing any new records. put() repeats
    # the check when publishing, so concurrent writers cannot replace revisions.
    try:
        fd = _open_root(root)
    except FileNotFoundError:
        fd = None
    if fd is not None:
        try:
            for record in records:
                try:
                    saved = _read_at(fd, _filename(record))
                except FileNotFoundError:
                    continue
                if saved != record:
                    raise PolicyLibraryError("policy revision already exists with different content")
        finally:
            os.close(fd)
    return [put(record, root) for record in records]


def snapshot(references, root=None):
    """Freeze review inputs for Guard; return ``absoluteFile@sha256:DIGEST``.

    The digest covers canonical UTF-8 snapshot bytes including the final newline.
    This snapshot conveys no review, approval, or activation authority.
    """
    references = _unique([validate_reference(reference) for reference in references])
    payload = {"kind": "NoshNetworkReviewInput", "schemaVersion": 1,
               "inputs": references, "library": export_inputs(references, root)}
    composed = compose(references, root)
    if composed["conflicts"]:
        raise PolicyLibraryError("policy inputs contain conflicting allow/deny rules")
    data = (_json(payload) + "\n").encode("utf-8")
    if len(data) > MAX_BYTES:
        raise PolicyLibraryError("policy snapshot exceeds library size limit")
    digest = hashlib.sha256(data).hexdigest()
    directory = _root_path(root) / "snapshots"
    temporary = ".new-" + secrets.token_hex(16)
    target = digest + ".json"
    try:
        fd = _open_root(directory, create=True)
        try:
            child = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600, dir_fd=fd)
            with os.fdopen(child, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, target, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            except FileExistsError:
                child = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                with os.fdopen(child, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) != 0o600
                            or stream.read(MAX_BYTES + 1) != data):
                        raise PolicyLibraryError("existing policy snapshot has changed")
            os.fsync(fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass
            os.close(fd)
    except OSError as error:
        raise PolicyLibraryError(f"cannot write policy snapshot: {error.strerror}") from error
    return f"{directory / target}@sha256:{digest}"
