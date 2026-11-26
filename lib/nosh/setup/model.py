#!/usr/bin/env python3
"""Validated, revisioned project configuration for the Nosh setup wizard."""

from __future__ import annotations

from contextlib import nullcontext
import copy
from dataclasses import dataclass
import errno
import fcntl
import json
import os
from pathlib import Path, PurePath, PurePosixPath
import re
import secrets
import stat
from typing import Any

from nosh.setup import mounts, image_metadata, image_graph
from nosh.diagnostics import LaunchDiagnostic
from nosh.schema_changes import mismatch as schema_mismatch


KIND = "NoshSetupProject"
SCHEMA_VERSION = 1
WORKLOAD_NAMES = ("dev", "build", "run")
RUNTIME_MODES = frozenset(("unmanaged", "observe", "audit", "enforce"))
BUILD_MODES = frozenset(("unmanaged", "observe"))
IMAGE_SOURCES = frozenset(("recipe", "existing", "dockerfile", "managed"))
POLICY_INPUT_TYPES = frozenset(("net", "agent-tools", "exec", "filesystem"))
MAX_DOCUMENT_BYTES = 1024 * 1024

_TOP_LEVEL_FIELDS = frozenset(("kind", "schemaVersion", "revision", "workloads"))
_WORKLOAD_FIELDS = frozenset(("mode", "image", "command", "policyInputs"))
_OPTIONAL_WORKLOAD_FIELDS = frozenset(("workingDirectory", "agentState", "hostMounts", "artifactPaths", "displayName", "networkReview", "x11", "hostIpc", "dri", "httpCapture", "runtimeHttpInspection"))
HTTP_CAPTURE_MODES = frozenset(("none", "mitmproxy", "burp"))
AGENT_STATE_NAMES = frozenset(("codex", "claude", "gemini", "antigravity"))
_IMAGE_FIELDS = frozenset(
    ("source", "reference", "dockerfile", "context", "target", "features")
)
_POLICY_INPUT_FIELDS = frozenset(("type", "name", "revision", "digest"))
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_FEATURE = re.compile(r"[a-z][a-z0-9-]*\Z")


class SetupError(ValueError):
    """Base class for setup document and storage errors."""


class DocumentValidationError(SetupError):
    """Raised when a setup document does not match the exact schema."""


class DocumentSchemaMismatch(LaunchDiagnostic, DocumentValidationError):
    """An unsupported saved version with an explicit recovery action."""


class UnsafeProjectPathError(SetupError):
    """Raised when the project store or one of its paths is unsafe."""


class RevisionConflictError(SetupError):
    """Raised when an optimistic save observes a different revision."""

    def __init__(self, expected_revision: int, actual_revision: int):
        super().__init__(
            f"setup revision changed: expected {expected_revision}, found {actual_revision}"
        )
        self.expected_revision = expected_revision
        self.actual_revision = actual_revision


@dataclass(frozen=True)
class PolicyInputRef:
    type: str
    name: str
    revision: str
    digest: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "name": self.name,
            "revision": self.revision,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class ImageRef:
    source: str
    reference: str
    dockerfile: str
    context: str
    target: str
    features: tuple[str, ...]
    baseImage: str = ""
    nodeId: str = ""

    def as_dict(self) -> dict[str, Any]:
        if self.source == 'managed':
            return {'source': 'managed', 'nodeId': self.nodeId}
        return {
            "source": self.source,
            "reference": self.reference,
            "dockerfile": self.dockerfile,
            "context": self.context,
            "target": self.target,
            "features": list(self.features),
            **({"baseImage": self.baseImage} if self.baseImage else {}),
        }


@dataclass(frozen=True)
class WorkloadRef:
    name: str
    mode: str
    image: ImageRef
    command: tuple[str, ...]
    policy_inputs: tuple[PolicyInputRef, ...]
    working_directory: str = ""
    agent_state: tuple[str, ...] = ()
    artifact_paths: tuple[str, ...] = ()
    display_name: str = ""
    network_review: tuple[str, str] | None = None
    container_image_json: str = ""
    x11: bool = False
    host_ipc: bool = False
    dri: bool = False
    http_capture: str = "none"
    runtime_inspection_json: str = ""
    host_mounts: tuple[str, ...] = ()

    @property
    def managed(self) -> bool:
        return self.mode != "unmanaged"

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "x11": self.x11,
            "hostIpc": self.host_ipc,
            "dri": self.dri,
            "httpCapture": self.http_capture,
            **({"runtimeHttpInspection": json.loads(self.runtime_inspection_json)} if self.runtime_inspection_json else {}),
            "image": self.image.as_dict(),
            "command": list(self.command),
            "policyInputs": [item.as_dict() for item in self.policy_inputs],
            "workingDirectory": self.working_directory,
            "agentState": list(self.agent_state),
            "hostMounts": list(self.host_mounts),
            "artifactPaths": list(self.artifact_paths),
            "displayName": self.display_name,
            "networkReview": (dict(zip(("revision", "deploymentDigest"), self.network_review))
                              if self.network_review else None),
            **({"containerImage": json.loads(self.container_image_json)}
               if self.container_image_json else {}),
        }


@dataclass(frozen=True)
class ProjectRef:
    revision: int
    workloads: tuple[WorkloadRef, ...]
    kind: str = KIND
    schema_version: int = SCHEMA_VERSION
    image_graph_json: str = ""

    def workload(self, name: str) -> WorkloadRef:
        for workload in self.workloads:
            if workload.name == name:
                return workload
        raise KeyError(name)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schemaVersion": self.schema_version,
            "revision": self.revision,
            "workloads": {
                workload.name: workload.as_dict() for workload in self.workloads
            },
            **({'imageGraph': json.loads(self.image_graph_json)} if self.image_graph_json else {}),
        }


def document_path(workspace: str | os.PathLike[str]) -> Path:
    """Return the conventional setup path without following its components."""
    return Path(workspace).absolute() / ".nosh" / "setup.json"


def _image(
    source: str,
    *,
    reference: str = "",
    dockerfile: str = "",
    context: str = ".",
    target: str = "local",
) -> dict[str, Any]:
    return {
        "source": source,
        "reference": reference,
        "dockerfile": dockerfile,
        "context": context,
        "target": target,
        "features": [],
    }


def default_document(workspace: str | os.PathLike[str]) -> dict[str, Any]:
    """Return a detached, valid configuration for a fresh workspace."""
    document = {
        "kind": KIND,
        "schemaVersion": SCHEMA_VERSION,
        "revision": 1,
        "workloads": {
            "dev": {
                "mode": "unmanaged",
                "image": _image("recipe", reference="nosh-dev", target="feature-base"),
                "command": [],
                "policyInputs": [],
            },
            "build": {
                "mode": "unmanaged",
                "image": _image("existing", target=""),
                "command": [],
                "policyInputs": [],
            },
            "run": {
                "mode": "unmanaged",
                "image": _image("existing", target=""),
                "command": [],
                "policyInputs": [],
            },
        },
    }
    return validate_document(document, workspace=workspace)


def _require_exact_fields(value: Any, fields: frozenset[str], location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DocumentValidationError(f"{location} must be an object")
    if any(not isinstance(key, str) for key in value):
        raise DocumentValidationError(f"{location} field names must be strings")
    actual = set(value)
    if actual != fields:
        missing = sorted(fields - actual)
        unknown = sorted(actual - fields)
        details = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if unknown:
            details.append("unknown " + ", ".join(unknown))
        raise DocumentValidationError(f"{location} has invalid fields ({'; '.join(details)})")
    return value


def _require_string(value: Any, location: str, *, empty: bool = True) -> str:
    if not isinstance(value, str) or (not empty and not value):
        qualifier = "a string" if empty else "a non-empty string"
        raise DocumentValidationError(f"{location} must be {qualifier}")
    if "\x00" in value:
        raise DocumentValidationError(f"{location} contains a null byte")
    return value


def _safe_relative_path(
    value: Any,
    location: str,
    *,
    allow_empty: bool,
    allow_dot: bool,
    workspace: Path | None,
) -> str:
    path_text = _require_string(value, location, empty=allow_empty)
    if not path_text:
        return path_text
    path = PurePath(path_text)
    if path.is_absolute() or ".." in path.parts:
        raise DocumentValidationError(f"{location} must be a safe relative path")
    if not allow_dot and path == PurePath("."):
        raise DocumentValidationError(f"{location} must name a file")
    if workspace is not None:
        try:
            root = workspace.resolve(strict=False)
            candidate = (root / path_text).resolve(strict=False)
        except (OSError, RuntimeError) as error:
            raise DocumentValidationError(f"{location} cannot be resolved safely") from error
        try:
            candidate.relative_to(root)
        except ValueError as error:
            raise DocumentValidationError(
                f"{location} resolves outside the workspace"
            ) from error
    return path_text


def _validate_image(
    value: Any, location: str, workspace: Path | None
) -> dict[str, Any]:
    if isinstance(value, dict) and value.get('source') == 'managed':
        image = _require_exact_fields(value, frozenset(('source', 'nodeId')), location)
        identifier = _require_string(image['nodeId'], f'{location}.nodeId', empty=False)
        if not image_graph.NODE_ID.fullmatch(identifier):
            raise DocumentValidationError(f'{location}.nodeId is invalid')
        return dict(image)
    fields = _IMAGE_FIELDS | ({"baseImage"} if isinstance(value, dict) and "baseImage" in value else set())
    image = _require_exact_fields(value, fields, location)
    base_image = _require_string(image.get("baseImage", ""), f"{location}.baseImage")
    if base_image and (image["source"] != "dockerfile" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]*", base_image)):
        raise DocumentValidationError(f"{location}.baseImage must be a Dockerfile base image reference")
    source = _require_string(image["source"], f"{location}.source", empty=False)
    if source not in IMAGE_SOURCES:
        raise DocumentValidationError(
            f"{location}.source must be recipe, existing, dockerfile, or managed"
        )
    reference = _require_string(image["reference"], f"{location}.reference")
    dockerfile = _safe_relative_path(
        image["dockerfile"], f"{location}.dockerfile",
        allow_empty=True, allow_dot=False, workspace=workspace,
    )
    context = _safe_relative_path(
        image["context"], f"{location}.context",
        allow_empty=False, allow_dot=True, workspace=workspace,
    )
    target = _require_string(image["target"], f"{location}.target")
    features = image["features"]
    if not isinstance(features, list):
        raise DocumentValidationError(f"{location}.features must be a list")
    if any(not isinstance(item, str) or not _FEATURE.fullmatch(item) for item in features):
        raise DocumentValidationError(
            f"{location}.features must contain lowercase feature names"
        )
    if len(features) != len(set(features)):
        raise DocumentValidationError(f"{location}.features must not contain duplicates")
    if source == "recipe" and not reference:
        raise DocumentValidationError(f"{location}.reference must name a recipe")
    if source == "dockerfile" and not reference:
        raise DocumentValidationError(f"{location}.reference must name the built image")
    if source == "recipe" and not target:
        raise DocumentValidationError(f"{location}.target is required for recipe source")
    if source == "dockerfile" and not dockerfile:
        raise DocumentValidationError(f"{location}.dockerfile is required for dockerfile source")
    return {
        "source": source,
        "reference": reference,
        "dockerfile": dockerfile,
        "context": context,
        "target": target,
        "features": list(features),
        **({"baseImage": base_image} if base_image else {}),
    }


def _validate_policy_input(value: Any, location: str, *, compatibility=True) -> dict[str, Any]:
    policy_input = _require_exact_fields(value, _POLICY_INPUT_FIELDS, location)
    input_type = _require_string(
        policy_input["type"], f"{location}.type", empty=False
    )
    if compatibility and input_type not in POLICY_INPUT_TYPES:
        raise DocumentValidationError(
            f"{location}.type must be net, agent-tools, exec, or filesystem"
        )
    name = _require_string(policy_input["name"], f"{location}.name", empty=False)
    revision = _require_string(
        policy_input["revision"], f"{location}.revision", empty=False
    )
    digest = _require_string(
        policy_input["digest"], f"{location}.digest", empty=False
    )
    if not _DIGEST.fullmatch(digest):
        raise DocumentValidationError(f"{location}.digest must be a sha256 digest")
    return {
        "type": input_type,
        "name": name,
        "revision": revision,
        "digest": digest,
    }


def _validate_workload(
    name: str, value: Any, workspace: Path | None, *, compatibility=True
) -> dict[str, Any]:
    location = f"workloads.{name}"
    if not isinstance(value, dict):
        raise DocumentValidationError(f"{location} must be an object")
    known_fields = _WORKLOAD_FIELDS | _OPTIONAL_WORKLOAD_FIELDS | frozenset(('containerImage',))
    preserved_fields = {key: copy.deepcopy(item) for key, item in value.items()
                        if isinstance(key, str) and key not in known_fields and not key.startswith('_')}
    workload = _require_exact_fields(
        {"workingDirectory": "", "agentState": [], "hostMounts": [], "artifactPaths": [],
         "displayName": "", "networkReview": None, "x11": False, "hostIpc": False, "dri": False,
         "httpCapture": "none", "runtimeHttpInspection": {}, **value},
        _WORKLOAD_FIELDS | _OPTIONAL_WORKLOAD_FIELDS
        | (frozenset(("containerImage",)) if "containerImage" in value else frozenset())
        | (frozenset(preserved_fields) if not compatibility else frozenset()), location,
    )
    mode = _require_string(workload["mode"], f"{location}.mode", empty=False)
    http_capture = _require_string(workload["httpCapture"], f"{location}.httpCapture", empty=False)
    from nosh.inspection import normalize
    try:
        inspection = normalize(workload["runtimeHttpInspection"])
    except ValueError as error:
        raise DocumentValidationError(f"{location}.runtimeHttpInspection: {error}") from error
    if name == 'build' and "runtimeHttpInspection" in value:
        raise DocumentValidationError("runtimeHttpInspection is available only for DEV and RUN")
    if compatibility and http_capture not in HTTP_CAPTURE_MODES:
        raise DocumentValidationError(f"{location}.httpCapture must be none, mitmproxy, or burp")
    dri = workload["dri"]
    if not isinstance(dri, bool):
        raise DocumentValidationError(f"{location}.dri must be a boolean")
    if compatibility and dri and (name == "build" or mode != "unmanaged"):
        raise DocumentValidationError("DRI requires unmanaged DEV or RUN")
    host_ipc = workload["hostIpc"]
    if not isinstance(host_ipc, bool):
        raise DocumentValidationError(f"{location}.hostIpc must be a boolean")
    if compatibility and host_ipc and (name == "build" or mode != "unmanaged"):
        raise DocumentValidationError("Host IPC requires unmanaged DEV or RUN")
    x11 = workload["x11"]
    if not isinstance(x11, bool):
        raise DocumentValidationError(f"{location}.x11 must be a boolean")
    if compatibility and x11 and (name == "build" or mode != "unmanaged"):
        raise DocumentValidationError("X11 passthrough requires unmanaged DEV or RUN")
    display_name = _require_string(workload["displayName"], f"{location}.displayName")
    if len(display_name) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in display_name):
        raise DocumentValidationError(f"{location}.displayName must be at most 128 printable characters")
    network_review = workload["networkReview"]
    if network_review is not None:
        if name == "build":
            raise DocumentValidationError("BUILD network activation is unavailable")
        network_review = _require_exact_fields(network_review,
            frozenset(("revision", "deploymentDigest")), f"{location}.networkReview")
        revision = network_review["revision"]
        digest = network_review["deploymentDigest"]
        if not isinstance(revision, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", revision):
            raise DocumentValidationError("networkReview.revision must be an exact learned revision")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise DocumentValidationError("networkReview.deploymentDigest must be an exact SHA-256 digest")
        network_review = dict(network_review)
    allowed_modes = BUILD_MODES if name == "build" else RUNTIME_MODES
    if compatibility and mode not in allowed_modes:
        allowed = ", ".join(sorted(allowed_modes))
        raise DocumentValidationError(f"{location}.mode must be one of {allowed}")
    command = workload["command"]
    if not isinstance(command, list) or any(
        not isinstance(argument, str) or "\x00" in argument for argument in command
    ):
        raise DocumentValidationError(f"{location}.command must be a string list")
    working_directory = _require_string(workload["workingDirectory"], f"{location}.workingDirectory")
    if working_directory and (
        not PurePosixPath(working_directory).is_absolute()
        or ".." in PurePosixPath(working_directory).parts
    ):
        raise DocumentValidationError(f"{location}.workingDirectory must be an absolute container path")
    agent_state = workload["agentState"]
    if not isinstance(agent_state, list) or any(
        not isinstance(item, str) or (compatibility and item not in AGENT_STATE_NAMES) for item in agent_state
    ):
        raise DocumentValidationError(f"{location}.agentState must list codex, claude, gemini, or antigravity")
    if len(agent_state) != len(set(agent_state)):
        raise DocumentValidationError(f"{location}.agentState must not contain duplicates")
    if "gemini" in agent_state and "antigravity" in agent_state:
        raise DocumentValidationError("Gemini and Antigravity state selections overlap; select one")
    if agent_state and name != "dev":
        raise DocumentValidationError(f"{location}.agentState is available only for DEV")
    host_mounts = workload["hostMounts"]
    if not isinstance(host_mounts, list) or any(not isinstance(item, str) for item in host_mounts):
        raise DocumentValidationError(f"{location}.hostMounts must be a list")
    try:
        if compatibility:
            mounts.selection(host_mounts, name, mode)
    except ValueError as error:
        raise DocumentValidationError(f"{location}.{error}") from error
    artifact_paths = workload["artifactPaths"]
    if not isinstance(artifact_paths, list):
        raise DocumentValidationError(f"{location}.artifactPaths must be a list")
    artifact_paths = [
        _safe_relative_path(item, f"{location}.artifactPaths[{index}]",
                            allow_empty=False, allow_dot=False, workspace=workspace)
        for index, item in enumerate(artifact_paths)
    ]
    if artifact_paths and name != "build":
        raise DocumentValidationError(f"{location}.artifactPaths is available only for BUILD")
    if len(artifact_paths) != len(set(artifact_paths)):
        raise DocumentValidationError(f"{location}.artifactPaths must not contain duplicates")
    policy_inputs = workload["policyInputs"]
    if not isinstance(policy_inputs, list):
        raise DocumentValidationError(f"{location}.policyInputs must be a list")
    validated_inputs = [
        _validate_policy_input(item, f"{location}.policyInputs[{index}]", compatibility=compatibility)
        for index, item in enumerate(policy_inputs)
    ]
    identities = [(item["type"], item["name"]) for item in validated_inputs]
    if len(identities) != len(set(identities)):
        raise DocumentValidationError(
            f"{location}.policyInputs must not repeat a type and name"
        )
    container_image = None
    if "containerImage" in workload:
        if name != "build":
            raise DocumentValidationError("containerImage is available only for BUILD")
        from nosh.image_build.contract import validate_config
        try:
            container_image = validate_config(workload["containerImage"])
        except ValueError as error:
            raise DocumentValidationError(f"{location}.containerImage: {error}") from error
    return {
        "mode": mode,
        "x11": x11,
        "hostIpc": host_ipc,
        "dri": dri,
        "httpCapture": http_capture,
        **({"runtimeHttpInspection": inspection} if name != "build" else {}),
        "image": _validate_image(workload["image"], f"{location}.image", workspace),
        "command": list(command),
        "policyInputs": validated_inputs,
        "workingDirectory": working_directory,
        "agentState": list(agent_state),
        "hostMounts": list(host_mounts),
        "artifactPaths": artifact_paths,
        "displayName": display_name,
        "networkReview": network_review,
        **({"containerImage": container_image} if container_image is not None else {}),
        **(preserved_fields if not compatibility else {}),
    }


def validate_document(
    document: Any, workspace: str | os.PathLike[str] | None = None, *, compatibility=True
) -> dict[str, Any]:
    """Validate and return a detached document in stable field order."""
    if isinstance(document, dict) and (
            type(document.get('schemaVersion')) is not int or document.get('schemaVersion') != SCHEMA_VERSION):
        diagnostic = schema_mismatch(KIND, document.get('schemaVersion'), SCHEMA_VERSION,
                                     workspace=workspace,
                                     path=Path(workspace) / '.nosh/setup.json' if workspace is not None else None)
        raise DocumentSchemaMismatch(**diagnostic.to_dict())
    fields = _TOP_LEVEL_FIELDS | ({'imageGraph'} if isinstance(document, dict) and 'imageGraph' in document else set())
    project = _require_exact_fields(document, fields, "document")
    if project["kind"] != KIND:
        raise DocumentValidationError(f"document.kind must be {KIND}")
    if type(project["revision"]) is not int or project["revision"] < 1:
        raise DocumentValidationError("document.revision must be an integer of at least 1")
    workloads = _require_exact_fields(project["workloads"], frozenset(WORKLOAD_NAMES), "workloads")
    workspace_path = Path(workspace) if workspace is not None else None
    try:
        graph = image_graph.validate(project.get('imageGraph', image_graph.empty()), workspace,
                                     compatibility=compatibility)
    except ValueError as error:
        raise DocumentValidationError(f'imageGraph: {error}') from error
    validated_workloads = {name: _validate_workload(name, workloads[name], workspace_path, compatibility=compatibility)
                          for name in WORKLOAD_NAMES}
    ids = {node['id'] for node in graph['nodes']}
    for name, workload in validated_workloads.items():
        if workload['image']['source'] == 'managed' and workload['image']['nodeId'] not in ids:
            raise DocumentValidationError(f'workloads.{name}.image.nodeId must select an existing graph node')
    return {
        "kind": KIND,
        "schemaVersion": SCHEMA_VERSION,
        "revision": project["revision"],
        "workloads": validated_workloads,
        **({'imageGraph': graph} if 'imageGraph' in project else {}),
    }


def validate_workload_for_execution(workspace, phase, workload, graph=None):
    """Check the selected workload's current capabilities without host mutation."""
    from nosh.configuration import compose
    value = {key: copy.deepcopy(item) for key, item in workload.items() if not key.startswith('_')}
    image = value['image']
    if image['source'] == 'managed':
        graph = graph or workload.get('_imageGraph') or image_graph.empty()
        image_graph.validate_selection(graph, image['nodeId'], workspace)
        value['image'] = {'source': 'managed', 'nodeId': image['nodeId']}
    validated = _validate_workload(phase, value, Path(workspace) if workspace else None)
    if image['source'] == 'managed':
        selected = image_graph.resolve_workload(validated, graph)
        derived = selected.get('_noshDerived', False)
        features = selected['image']['features']
    else:
        derived = image['source'] == 'recipe'
        features = (image_metadata.read(workspace, image['dockerfile']) if image['source'] == 'dockerfile'
                    else compose.normalize(image_graph.ROOT, image['features']))
        if derived:
            image_graph.analyze(image_graph.read_source(image_graph.ROOT / 'docker/Dockerfile.nosh'), image['target'])
    services = set(features) & {'collab', 'notty-mcp'}
    if services and not derived:
        raise DocumentValidationError(f'workloads.{phase}.image: companion services require a Nosh recipe or a graph rooted in one')
    if services and any(value.get(key) for key in ('x11', 'hostIpc', 'dri')):
        raise DocumentValidationError(f'workloads.{phase}: companion services cannot use X11, Host IPC, or DRI; disable host access or select an image without companion services')
    return validated


def compatibility_diagnostics(document, workspace):
    """Report unsupported selections while keeping structurally valid state editable."""
    graph = document.get('imageGraph', image_graph.empty())
    result = {'workloads': {phase: [] for phase in WORKLOAD_NAMES}, 'nodes': {}}
    for node in graph['nodes']:
        try:
            image_graph.validate_selection(graph, node['id'], workspace)
        except (OSError, ValueError) as error:
            result['nodes'][node['id']] = [{'field': 'imageGraph', 'message': str(error)}]
    for phase, workload in document['workloads'].items():
        try:
            validate_workload_for_execution(workspace, phase, workload, graph)
        except (OSError, ValueError) as error:
            result['workloads'][phase].append({'field': f'workloads.{phase}', 'message': str(error)})
    return result


def to_ref(
    document: Any, workspace: str | os.PathLike[str] | None = None
) -> ProjectRef:
    """Return a deeply immutable view suitable for status and UI rendering."""
    validated = validate_document(document, workspace=workspace)
    workloads = []
    for name in WORKLOAD_NAMES:
        workload = image_graph.resolve_workload(validated["workloads"][name], validated.get('imageGraph', image_graph.empty()))
        image = workload["image"]
        workloads.append(WorkloadRef(
            name=name,
            mode=workload["mode"],
            x11=workload["x11"],
            host_ipc=workload["hostIpc"],
            dri=workload["dri"],
            http_capture=workload["httpCapture"],
            runtime_inspection_json=json.dumps(workload["runtimeHttpInspection"]) if name != "build" else "",
            image=ImageRef(
                source=image["source"],
                reference=image["reference"],
                dockerfile=image["dockerfile"],
                context=image["context"],
                target=image["target"],
                features=tuple(image["features"]),
                baseImage=image.get("baseImage", ""),
                nodeId=image.get('nodeId', ''),
            ),
            command=tuple(workload["command"]),
            working_directory=workload["workingDirectory"],
            agent_state=tuple(workload["agentState"]),
            host_mounts=tuple(workload["hostMounts"]),
            artifact_paths=tuple(workload["artifactPaths"]),
            display_name=workload["displayName"],
            network_review=((workload["networkReview"]["revision"], workload["networkReview"]["deploymentDigest"])
                            if workload["networkReview"] else None),
            container_image_json=(json.dumps(workload["containerImage"], sort_keys=True)
                                  if workload.get("containerImage") is not None else ""),
            policy_inputs=tuple(
                PolicyInputRef(
                    type=item["type"],
                    name=item["name"],
                    revision=item["revision"],
                    digest=item["digest"],
                )
                for item in workload["policyInputs"]
            ),
        ))
    return ProjectRef(revision=validated["revision"], workloads=tuple(workloads),
                      image_graph_json=json.dumps(validated['imageGraph']) if 'imageGraph' in validated else '')


document_reference = to_ref


def _workspace_root(workspace: str | os.PathLike[str]) -> Path:
    try:
        root = Path(workspace).resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise UnsafeProjectPathError(f"unsafe workspace: {workspace}") from error
    if not root.is_dir():
        raise UnsafeProjectPathError(f"workspace is not a directory: {root}")
    return root


def _open_nosh_directory(root: Path, *, create: bool) -> int | None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(root / ".nosh", flags)
    except FileNotFoundError:
        if not create:
            return None
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeProjectPathError(
                f"unsafe Nosh project directory: {root / '.nosh'}"
            ) from error
        raise
    try:
        os.mkdir(root / ".nosh", mode=0o755)
    except FileExistsError:
        pass
    try:
        return os.open(root / ".nosh", flags)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeProjectPathError(
                f"unsafe Nosh project directory: {root / '.nosh'}"
            ) from error
        raise


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise DocumentValidationError(f"duplicate JSON field: {key}")
        value[key] = item
    return value


def _read_document(directory_fd: int, workspace: Path) -> dict[str, Any] | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open("setup.json", flags, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeProjectPathError(
                f"unsafe Nosh setup document: {workspace / '.nosh/setup.json'}"
            ) from error
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise UnsafeProjectPathError(
                f"unsafe Nosh setup document: {workspace / '.nosh/setup.json'}"
            )
        if info.st_size > MAX_DOCUMENT_BYTES:
            raise DocumentValidationError("setup document exceeds 1 MiB")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            content = stream.read(MAX_DOCUMENT_BYTES + 1)
        if len(content) > MAX_DOCUMENT_BYTES:
            raise DocumentValidationError("setup document exceeds 1 MiB")
    finally:
        os.close(descriptor)
    try:
        document = json.loads(content.decode("utf-8"), object_pairs_hook=_json_object)
    except DocumentValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise DocumentValidationError(f"invalid setup JSON: {error}") from error
    return validate_document(document, workspace=workspace, compatibility=False)


def load_document(
    workspace: str | os.PathLike[str], create: bool = False, *, feature_snapshots=None
) -> dict[str, Any] | None:
    """Load a validated document without following store or document symlinks."""
    if type(create) is not bool:
        raise TypeError("create must be a boolean")
    root = _workspace_root(workspace)
    directory_fd = _open_nosh_directory(root, create=False)
    if directory_fd is not None:
        try:
            document = _read_document(directory_fd, root)
        finally:
            os.close(directory_fd)
        if document is not None:
            return image_metadata.hydrate(root, document, feature_snapshots, strict=False)
    if not create:
        return None
    draft = default_document(root)
    try:
        return save_document(root, draft, expected_revision=0)
    except RevisionConflictError:
        # Another cooperating creator won the race. Return its validated result.
        document = load_document(root)
        if document is None:
            raise
        return document


def _open_lock(directory_fd: int, workspace: Path) -> int:
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open("setup.lock", flags, 0o600, dir_fd=directory_fd)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeProjectPathError(
                f"unsafe Nosh setup lock: {workspace / '.nosh/setup.lock'}"
            ) from error
        raise
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(descriptor)
        raise UnsafeProjectPathError(
            f"unsafe Nosh setup lock: {workspace / '.nosh/setup.lock'}"
        )
    return descriptor


def _encode_document(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _atomic_write(directory_fd: int, content: bytes) -> None:
    temporary = f".setup.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(temporary, flags, 0o644, dir_fd=directory_fd)
    published = False
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(content)
            stream.flush()
            os.fsync(descriptor)
        os.replace(
            temporary, "setup.json",
            src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
        )
        published = True
        os.fsync(directory_fd)
    finally:
        os.close(descriptor)
        if not published:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass


def save_document(
    workspace: str | os.PathLike[str],
    document: Any,
    expected_revision: int,
    *, feature_snapshots=None, compatibility=True,
) -> dict[str, Any]:
    """Compare-and-save a validated draft, assigning the next revision."""
    if type(expected_revision) is not int or expected_revision < 0:
        raise ValueError("expected_revision must be a non-negative integer")
    root = _workspace_root(workspace)
    draft = validate_document(document, workspace=root, compatibility=compatibility)
    directory_fd = _open_nosh_directory(root, create=True)
    if directory_fd is None:  # pragma: no cover - create=True guarantees a descriptor
        raise UnsafeProjectPathError(f"could not open Nosh project directory: {root}")
    lock_fd = -1
    try:
        lock_fd = _open_lock(directory_fd, root)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        current = _read_document(directory_fd, root)
        actual_revision = 0 if current is None else current["revision"]
        if actual_revision != expected_revision:
            raise RevisionConflictError(expected_revision, actual_revision)
        saved = dict(draft)
        saved["revision"] = expected_revision + 1
        saved = validate_document(saved, workspace=root, compatibility=compatibility)
        with (image_metadata.save(root, saved, feature_snapshots)
              if feature_snapshots is not None else nullcontext()):
            # Project selections belong only to the Dockerfile. Keep the common
            # image shape in setup.json, with no duplicate persisted selections.
            image_metadata.hydrate(root, saved, strict=compatibility)
            stored = copy.deepcopy(saved)
            for workload in stored['workloads'].values():
                if workload['image']['source'] == 'dockerfile':
                    workload['image']['features'] = []
            _atomic_write(directory_fd, _encode_document(stored))
        return saved
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)
        os.close(directory_fd)


__all__ = [
    "BUILD_MODES",
    "DocumentValidationError",
    "IMAGE_SOURCES",
    "ImageRef",
    "KIND",
    "POLICY_INPUT_TYPES",
    "PolicyInputRef",
    "ProjectRef",
    "RUNTIME_MODES",
    "RevisionConflictError",
    "SCHEMA_VERSION",
    "SetupError",
    "UnsafeProjectPathError",
    "WORKLOAD_NAMES",
    "WorkloadRef",
    "default_document",
    "document_path",
    "document_reference",
    "load_document",
    "save_document",
    "to_ref",
    "validate_document",
]
