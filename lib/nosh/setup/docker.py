#!/usr/bin/env python3
"""Docker discovery and command construction for the second Nosh setup UI.

This module deliberately has no UI and never executes an action it constructs.
Docker discovery accepts an injectable ``subprocess.run`` compatible callable so
the model and its tests do not require a Docker daemon.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

from nosh.setup import mounts
from nosh.image_home import image_home
from nosh import codex_profile


RUNNER_ABI_LABEL = "io.notty.guard.runner-abi"
RUNNER_ABI = "1"
DISCOVERY_TIMEOUT_SECONDS = 5
MAX_DISCOVERY_OUTPUT = 4 * 1024 * 1024
MAX_DISCOVERY_LINES = 65536
MAX_DOCKERFILE_SIZE = 2 * 1024 * 1024
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}\Z")
IMAGE_NAME = re.compile(
    r"(?:[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?/)*"
    r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?\Z"
)
FEATURE_NAME = re.compile(r"[a-z][a-z0-9-]*\Z")
DERIVED_FROM_NOSH = re.compile(
    r"(?im)^\s*FROM\s+\$\{NOSH_IMAGE\}(?:\s+(?:AS\s+)?[^\s#]+)?\s*(?:#.*)?$"
)


class DockerDiscoveryError(ValueError):
    """Docker could not provide a trustworthy, bounded local image listing."""


@dataclass(frozen=True)
class LocalImage:
    """One local image identity and every tagged reference that resolves to it."""

    reference: str
    image_id: str
    references: tuple[str, ...]
    labels: Mapping[str, str]
    status: str
    reason: str

    @property
    def compatible(self) -> bool:
        return self.status == "compatible"

    @property
    def id(self) -> str:
        """Compatibility alias used by the setup UI's generic row adapter."""
        return self.image_id

    @property
    def tags(self) -> tuple[str, ...]:
        return self.references


@dataclass(frozen=True)
class ProjectDockerfile:
    """A safe project Dockerfile visible to setup, derived or standalone."""

    reference: str
    dockerfile: Path
    context: Path
    derived: bool
    status: str
    reason: str

    @property
    def buildable(self) -> bool:
        return self.status in ("derived", "standalone")


Runner = Callable[..., Any]


def _result_text(result: Any, field: str) -> str:
    value = getattr(result, field, "")
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _bounded_run(run: Runner, argv: Sequence[str]) -> Any:
    """Invoke a subprocess-compatible runner with consistent finite bounds."""
    try:
        result = run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=DISCOVERY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise DockerDiscoveryError(f"Docker command failed: {error}") from error
    stdout = _result_text(result, "stdout")
    stderr = _result_text(result, "stderr")
    if len(stdout.encode("utf-8")) > MAX_DISCOVERY_OUTPUT:
        raise DockerDiscoveryError("Docker output exceeded the discovery limit")
    if len(stderr.encode("utf-8")) > MAX_DISCOVERY_OUTPUT:
        raise DockerDiscoveryError("Docker error output exceeded the discovery limit")
    return result


def _docker_error(result: Any) -> str:
    detail = _result_text(result, "stderr").strip().splitlines()
    return detail[0][:512] if detail else f"exit status {getattr(result, 'returncode', 'unknown')}"


def _tag_from_row(row: Mapping[str, Any]) -> str | None:
    repository = row.get("Repository")
    tag = row.get("Tag")
    if not isinstance(repository, str) or not isinstance(tag, str):
        return None
    if repository in ("", "<none>") or tag in ("", "<none>"):
        return None
    reference = f"{repository}:{tag}"
    return reference if "\x00" not in reference else None


def discover_local_images(run: Runner = subprocess.run) -> tuple[LocalImage, ...]:
    """Return every tagged local image, grouped by exact image ID.

    Enumeration never pulls or resolves a registry name. Each unique local ID is
    inspected once for labels. Images that disappear during discovery remain in
    the result with a ``missing`` status, while an absent or wrong runner ABI is
    retained as ``incompatible`` with a concrete reason.
    """
    result = _bounded_run(
        run,
        ("docker", "image", "ls", "--no-trunc", "--format", "{{json .}}"),
    )
    if getattr(result, "returncode", 1) != 0:
        raise DockerDiscoveryError(f"could not list local Docker images: {_docker_error(result)}")
    lines = _result_text(result, "stdout").splitlines()
    if len(lines) > MAX_DISCOVERY_LINES:
        raise DockerDiscoveryError("Docker returned too many image rows")

    references_by_id: dict[str, set[str]] = {}
    missing: list[LocalImage] = []
    seen_references: dict[str, str] = {}
    discarded_references: set[str] = set()
    for number, encoded in enumerate(lines, start=1):
        if not encoded.strip():
            continue
        if len(encoded.encode("utf-8")) > 65536:
            raise DockerDiscoveryError(f"Docker image row {number} exceeded the discovery limit")
        try:
            row = json.loads(encoded)
        except json.JSONDecodeError as error:
            raise DockerDiscoveryError(f"Docker returned invalid JSON on image row {number}") from error
        if not isinstance(row, dict):
            raise DockerDiscoveryError(f"Docker returned a non-object image row at {number}")
        reference = _tag_from_row(row)
        if reference is None:
            continue
        if reference in discarded_references:
            continue
        image_id = row.get("ID")
        if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
            missing.append(LocalImage(
                reference=reference,
                image_id="",
                references=(reference,),
                labels={},
                status="missing",
                reason="the local image listing did not include an exact sha256 image ID",
            ))
            discarded_references.add(reference)
            continue
        previous = seen_references.get(reference)
        if previous is not None:
            if previous == image_id:
                continue
            references_by_id[previous].discard(reference)
            if not references_by_id[previous]:
                del references_by_id[previous]
            missing.append(LocalImage(
                reference=reference,
                image_id="",
                references=(reference,),
                labels={},
                status="missing",
                reason="the local image reference changed identity during discovery",
            ))
            discarded_references.add(reference)
            continue
        seen_references[reference] = image_id
        references_by_id.setdefault(image_id, set()).add(reference)

    images: list[LocalImage] = []
    for image_id, reference_set in references_by_id.items():
        references = tuple(sorted(reference_set))
        try:
            inspected = _bounded_run(
                run,
                ("docker", "image", "inspect", "--format", "{{json .Config.Labels}}", "--", image_id),
            )
        except DockerDiscoveryError as error:
            images.append(LocalImage(
                reference=references[0],
                image_id=image_id,
                references=references,
                labels={},
                status="missing",
                reason=f"the image could not be inspected: {error}",
            ))
            continue
        if getattr(inspected, "returncode", 1) != 0:
            images.append(LocalImage(
                reference=references[0],
                image_id=image_id,
                references=references,
                labels={},
                status="missing",
                reason=f"the image disappeared or could not be inspected: {_docker_error(inspected)}",
            ))
            continue
        encoded_labels = _result_text(inspected, "stdout").strip()
        try:
            decoded = json.loads(encoded_labels or "null")
        except json.JSONDecodeError:
            decoded = None
        labels = ({str(key): str(value) for key, value in decoded.items()}
                  if isinstance(decoded, dict) else {})
        actual = labels.get(RUNNER_ABI_LABEL)
        if actual == RUNNER_ABI:
            status = "compatible"
            reason = f"{RUNNER_ABI_LABEL}={RUNNER_ABI}"
        elif actual is None:
            status = "incompatible"
            reason = f"missing required label {RUNNER_ABI_LABEL}={RUNNER_ABI}"
        else:
            status = "incompatible"
            reason = (f"incompatible {RUNNER_ABI_LABEL}: expected {RUNNER_ABI}, "
                      f"found {actual}")
        images.append(LocalImage(
            reference=references[0],
            image_id=image_id,
            references=references,
            labels=labels,
            status=status,
            reason=reason,
        ))
    return tuple(sorted((*images, *missing), key=lambda image: (image.reference, image.image_id)))


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _dockerfile_reference(name: str) -> str | None:
    if name == "Dockerfile.nosh":
        return "nosh"
    if not name.startswith("Dockerfile."):
        return None
    reference = name.removeprefix("Dockerfile.")
    return reference if IMAGE_NAME.fullmatch(reference) else None


def discover_project_dockerfiles(workspace: str | Path) -> tuple[ProjectDockerfile, ...]:
    """Discover safe ``Dockerfile.nosh*`` files in the root and docker/.

    Standalone Dockerfiles remain visible. Derivation from ``NOSH_IMAGE`` is
    metadata for the setup UI, not a filter that hides project-owned files.
    """
    root = Path(workspace).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"workspace is not a directory: {root}")
    discovered: list[ProjectDockerfile] = []
    candidates = list(root.glob("Dockerfile.nosh*"))
    directory = root / "docker"
    if directory.is_dir() and not directory.is_symlink():
        candidates.extend(directory.glob("Dockerfile.nosh*"))
    for candidate in sorted(candidates):
        try:
            info = candidate.lstat()
        except OSError:
            continue
        if candidate.is_symlink() or not candidate.is_file() or info.st_size > MAX_DOCKERFILE_SIZE:
            continue
        resolved = candidate.resolve()
        if not _inside(resolved, root):
            continue
        reference = _dockerfile_reference(candidate.name)
        if reference is None:
            continue
        try:
            source = candidate.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            discovered.append(ProjectDockerfile(
                reference=reference,
                dockerfile=resolved,
                context=root,
                derived=False,
                status="unreadable",
                reason="the Dockerfile could not be read as UTF-8",
            ))
            continue
        derived = bool(DERIVED_FROM_NOSH.search(source))
        discovered.append(ProjectDockerfile(
            reference=reference,
            dockerfile=resolved,
            context=root,
            derived=derived,
            status="derived" if derived else "standalone",
            reason=("derives from ${NOSH_IMAGE}" if derived else
                    "standalone project Dockerfile; it does not derive from ${NOSH_IMAGE}"),
        ))
    return tuple(discovered)


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def _phase(value: Any) -> str:
    normalized = str(value).lower()
    if normalized not in ("build", "dev", "run"):
        raise ValueError(f"unsupported phase: {value}")
    return normalized


def _image(workload: Any) -> Any:
    image = _field(workload, "image")
    if image is None:
        # Allow callers to pass an ImageRef directly; WorkloadRef remains the
        # canonical public shape.
        image = workload
    return image


def _reference(image: Any, *, tag: bool = False) -> str:
    reference = _field(image, "reference", "")
    valid = isinstance(reference, str) and bool(reference) and (
        (IMAGE_NAME.fullmatch(reference) and not IMAGE_ID.fullmatch(reference)) if tag else
        (IMAGE_NAME.fullmatch(reference) or IMAGE_ID.fullmatch(reference))
    )
    if not valid or reference.startswith("-") or not reference.isprintable():
        raise ValueError("the selected image has no usable reference")
    return reference


def _source(image: Any) -> str:
    source = str(_field(image, "source", "")).lower()
    if source == 'managed':
        return 'existing'  # Runtime paths use the graph's resolved local tag.
    # ``project`` was used by the first setup prototype. Continue accepting it
    # when reading transient state, while emitting and testing ``dockerfile``.
    if source == "project":
        source = "dockerfile"
    if source not in ("recipe", "dockerfile", "existing"):
        raise ValueError(f"unsupported image source: {source or 'missing'}")
    return source


def _project_path(workspace: Path, raw: Any, label: str, *, directory: bool) -> Path:
    if not isinstance(raw, (str, Path)) or not str(raw):
        raise ValueError(f"the selected project image has no {label}")
    path = Path(raw).expanduser()
    path = workspace / path if not path.is_absolute() else path
    if path.is_symlink():
        raise ValueError(f"project {label} is missing or unsafe: {path}")
    path = path.resolve()
    if not _inside(path, workspace):
        raise ValueError(f"project {label} must stay inside the workspace")
    if path.is_symlink() or (not path.is_dir() if directory else not path.is_file()):
        raise ValueError(f"project {label} is missing or unsafe: {path}")
    return path


def _features(image: Any) -> tuple[str, ...]:
    raw = _field(image, "features", ())
    if raw is None:
        return ()
    if isinstance(raw, str):
        raw = tuple(item for item in raw.split(",") if item)
    if not isinstance(raw, Sequence) or any(not isinstance(item, str) for item in raw):
        raise ValueError("image features must be a sequence of names")
    features = tuple(raw)
    if len(features) != len(set(features)) or any(not FEATURE_NAME.fullmatch(item) for item in features):
        raise ValueError("image features contain an invalid or duplicate name")
    return features


def _target(image: Any) -> str:
    value = _field(image, "target", "")
    if value is None:
        return ""
    if not isinstance(value, str) or "\x00" in value or value.startswith("-"):
        raise ValueError("the selected image has an invalid build target")
    return value


def base_image_help(workspace: Path, relative: str) -> str:
    """Explain a project Dockerfile's base without consulting Docker."""
    try:
        path = _project_path(Path(workspace).resolve(), relative, "Dockerfile", directory=False)
        with path.open("rb") as stream:
            data = stream.read(MAX_DOCKERFILE_SIZE + 1)
        if len(data) > MAX_DOCKERFILE_SIZE:
            raise ValueError("Dockerfile exceeded the discovery limit")
        source = data.decode("utf-8")
        declarations = [line.strip() for line in source.splitlines()
                        if re.match(r"(?i)^\s*(FROM\s|ARG\s+NOSH_IMAGE(?:=|\s|$))", line)]
        return f"{relative}: " + " · ".join(declarations) + (
            ". Override NOSH_IMAGE below; blank keeps the Dockerfile default.")
    except (OSError, ValueError) as error:
        return str(error)


def _derived_username_arguments(dockerfile: Path, base_override: str = "") -> tuple[str, ...]:
    """Resolve the existing Nosh base user without executing Dockerfile content."""
    with dockerfile.open('rb') as source:
        encoded = source.read(MAX_DOCKERFILE_SIZE + 1)
    if len(encoded) > MAX_DOCKERFILE_SIZE:
        raise ValueError("Dockerfile exceeded the discovery limit")
    source = encoded.decode('utf-8')
    if base_override and not IMAGE_NAME.fullmatch(base_override):
        raise ValueError("Invalid base image reference")
    base_default = None
    uses_nosh_argument = False
    before_from = True
    stages: set[str] = set()
    bases: set[str] = set()
    # Handle ordinary Dockerfile continuations, but never expand shell syntax.
    for line in re.sub(r'\\\r?\n', ' ', source).splitlines():
        argument = re.fullmatch(r'\s*ARG\s+NOSH_IMAGE(?:\s*=\s*(.*?))?\s*', line,
                                re.IGNORECASE)
        if before_from and argument:
            base_default = argument.group(1)
        stage = re.fullmatch(
            r'\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*',
            line, re.IGNORECASE)
        if not stage:
            continue
        before_from = False
        base, alias = stage.groups()
        if base not in stages:
            if base in ('${NOSH_IMAGE}', '$NOSH_IMAGE'):
                uses_nosh_argument = True
                base = base_override or base_default or ''
                if not IMAGE_NAME.fullmatch(base):
                    raise ValueError("Set a literal ARG NOSH_IMAGE=<local-image> before FROM "
                                     "so setup can resolve the Nosh base user")
                bases.add(base)
            elif re.fullmatch(r'nosh(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?', base):
                bases.add(base)
        if alias:
            stages.add(alias)
    if base_override and not uses_nosh_argument:
        raise ValueError("Base image override requires FROM ${NOSH_IMAGE} in the Dockerfile")
    usernames: set[str] = set()
    for base in sorted(bases):
        try:
            result = _bounded_run(subprocess.run, [
                'docker', 'image', 'inspect', '--format', '{{json .Config.User}}', '--', base,
            ])
        except DockerDiscoveryError as error:
            raise DockerDiscoveryError(f"Cannot resolve user for Nosh base {base}: {error}") from error
        if getattr(result, 'returncode', 1) != 0:
            raise DockerDiscoveryError(
                f"Cannot inspect local Nosh base {base}: {_docker_error(result)}. "
                "Provide the base image locally before building this derived image.")
        try:
            user = json.loads(_result_text(result, 'stdout'))
        except json.JSONDecodeError:
            user = None
        username = user.split(':', 1)[0] if isinstance(user, str) else ''
        if (not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*\$?', username)
                or username == 'root'):
            raise DockerDiscoveryError(
                f"Nosh base {base} must configure a named non-root user; "
                "provide a base image with USER set to that account.")
        usernames.add(username)
    if len(usernames) > 1:
        raise DockerDiscoveryError("Nosh base images use different usernames; "
                                   "provide bases configured with the same user")
    arguments = ('--build-arg', f'NOSH_IMAGE={base_override}') if base_override else ()
    return arguments + (('--build-arg', f'USERNAME={next(iter(usernames))}') if usernames else ())


def _http_capture_arguments(workload: Any) -> tuple[str, ...]:
    capture = _field(workload, "httpCapture", _field(workload, "http_capture", "none"))
    if capture not in ("none", "mitmproxy", "burp"):
        raise ValueError("httpCapture must be none, mitmproxy, or burp")
    return ("--http-capture", capture) if capture != "none" else ()


def _feature_build_argv(repo, workspace, phase, workload, *, observed=False):
    if observed:
        _http_capture_arguments(workload)
    image = _image(workload)
    from nosh.setup import image_metadata
    features = image_metadata.read(workspace, _field(image, 'dockerfile'))
    selected = {name: _field(image, name, default) for name, default in (
        ('source', 'dockerfile'), ('reference', ''), ('dockerfile', ''),
        ('context', '.'), ('target', ''), ('baseImage', ''))}
    selected['features'] = features
    _reference(image, tag=True)
    _target(image)
    _project_path(Path(workspace).resolve(), selected['dockerfile'], 'Dockerfile', directory=False)
    _project_path(Path(workspace).resolve(), selected['context'] or '.', 'build context', directory=True)
    return (sys.executable, '-I', '-S', str(Path(repo) / 'scripts/nosh-setup-feature-build.py'),
            '--repo', str(repo), '--workdir', str(workspace), '--phase', _phase(phase),
            '--workload-json', json.dumps({'image': selected, **(
                {'httpCapture': _field(workload, 'httpCapture', _field(workload, 'http_capture', 'none'))}
                if observed else {})}),
            *(('--observed',) if observed else ()))


def build_image_argv(repo: str | Path, workspace: str | Path, phase: Any,
                     workload: Any) -> tuple[str, ...]:
    """Construct the selected image's plain build command."""
    _phase(phase)
    repository = Path(repo).expanduser().resolve()
    project = Path(workspace).expanduser().resolve()
    image = _image(workload)
    if _field(image, 'source') == 'managed':
        from nosh.setup import image_graph, model
        graph = _field(workload, '_imageGraph')
        if graph is None:
            document = model.load_document(project, create=False) or {}
            graph = document.get('imageGraph', image_graph.empty())
        identifier = _field(image, 'nodeId')
        image_graph.validate_selection(graph, identifier, project, repository)
        return (sys.executable, '-I', '-S', str(repository / 'scripts/nosh-setup-image-graph.py'),
                '--workdir', str(project), '--node', identifier,
                '--graph-json', json.dumps(graph, separators=(',', ':')))
    source = _source(image)
    if source == "existing":
        raise ValueError("an existing image has no image build action; set a BUILD command "
                         "(for example, zig build) or select a Dockerfile/recipe")
    reference = _reference(image, tag=True)
    target = _target(image)
    if source == "recipe":
        builder = repository / "scripts/build-nosh.sh"
        if not builder.is_file():
            raise ValueError(f"Nosh recipe builder is missing: {builder}")
        argv = ["env", f"IMAGE_NAME={reference}", f"NOSH_HOME={repository}",
                "bash", str(builder)]
        features = _features(image)
        if features:
            argv.extend(("--capabilities", ",".join(features)))
        if target:
            argv.extend(("--target", target))
        return tuple(argv)

    from nosh.setup import image_metadata
    if image_metadata.read(project, _field(image, 'dockerfile')):
        return _feature_build_argv(repository, project, phase, workload)
    dockerfile = _project_path(project, _field(image, "dockerfile"), "Dockerfile",
                               directory=False)
    raw_context = _field(image, "context", ".")
    context = _project_path(project, raw_context or ".", "build context", directory=True)
    argv = ["docker", "buildx", "build", "--load", "--pull=false", "-f", str(dockerfile)]
    argv.extend(_derived_username_arguments(dockerfile, _field(image, "baseImage", "")))
    if target:
        argv.extend(("--target", target))
    argv.extend(("-t", reference, str(context)))
    return tuple(argv)


def build_argv(repo: str | Path, workspace: str | Path, phase: Any,
               workload: Any) -> tuple[str, ...]:
    """Build an image, or execute the BUILD workload in its selected image.

    Image acquisition is separate: callers preparing a new BUILD image should
    first execute ``build_image_argv``, then this command. Build artifacts are
    written into the bind-mounted workspace, never an agent home.
    """
    normalized_phase = _phase(phase)
    if normalized_phase != "build":
        return build_image_argv(repo, workspace, normalized_phase, workload)
    mode = str(_field(workload, "mode", "unmanaged")).lower()
    _agent_state(workload, normalized_phase)
    _host_mounts(workload, normalized_phase)
    command = _container_command(workload)
    if mode == "observe":
        if command:
            raise ValueError("BUILD command observation is unavailable; use unmanaged mode "
                             "explicitly or observe a Dockerfile image build")
        return _capture_build_argv(Path(repo).resolve(), Path(workspace).resolve(),
                                   normalized_phase, workload)
    if mode != "unmanaged":
        raise ValueError(f"Build mode {mode} is unavailable")
    if command:
        return _plain_run_argv(Path(workspace).expanduser().resolve(), normalized_phase,
                               workload)
    return build_image_argv(repo, workspace, normalized_phase, workload)


def _capture_build_argv(repo: Path, workspace: Path, phase: str,
                        workload: Any) -> tuple[str, ...]:
    if _field(_image(workload), 'source') == 'managed':
        raise ValueError('Image graph build profiling is not available; Compose the image, then profile a BUILD command')
    if _field(workload, "policyInputs", _field(workload, "policy_inputs", ())):
        raise ValueError("BUILD observation cannot honor an exact library input composition yet")
    _policy_arguments(workload, "learn")
    image = _image(workload)
    source = _source(image)
    if source == "existing":
        raise ValueError("an existing image reference has no observable build action")
    if source == "recipe":
        return (*build_image_argv(repo, workspace, phase, workload),
                "net", "learn", "--no-review", *_http_capture_arguments(workload))
    from nosh.setup import image_metadata
    if image_metadata.read(workspace, _field(image, 'dockerfile')):
        return _feature_build_argv(repo, workspace, phase, workload, observed=True)
    reference = _reference(image, tag=True)
    dockerfile = _project_path(workspace, _field(image, "dockerfile"), "Dockerfile",
                               directory=False)
    context = _project_path(workspace, _field(image, "context", ".") or ".",
                            "build context", directory=True)
    target = _target(image)
    argv = [str(repo / "scripts/nosh.sh"), "build", "net", "learn",
            "--file", str(dockerfile), "--tag", reference, *_http_capture_arguments(workload)]
    argv.extend(_derived_username_arguments(dockerfile, _field(image, "baseImage", "")))
    if target:
        argv.extend(("--target", target))
    argv.append(str(context))
    return tuple(argv)


def _policy_arguments(workload: Any, command: str) -> tuple[str, ...]:
    """Translate validated policy inputs that the current launcher supports."""
    review = _field(workload, "networkReview", _field(workload, "network_review", None))
    if isinstance(review, tuple) and len(review) == 2:
        review = dict(zip(("revision", "deploymentDigest"), review))
    enforced = ()
    if command == "enforce":
        if (not isinstance(review, Mapping)
                or set(review) != {"revision", "deploymentDigest"}
                or not isinstance(review.get("revision"), str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", review["revision"])
                or not isinstance(review.get("deploymentDigest"), str)
                or not IMAGE_ID.fullmatch(review["deploymentDigest"])):
            raise ValueError("enforcement requires networkReview with the reviewed launch "
                             "revision and signed deploymentDigest; library content digests "
                             "are not activation authority")
        # The installed Guard compares these expectations against root-owned
        # signed activation and the exact image/workspace again at admission.
        enforced = ("--revision", review["revision"], "--expected-deployment",
                    review["deploymentDigest"])
    inputs = _field(workload, "policy_inputs", None)
    if inputs is None:
        inputs = _field(workload, "policyInputs", ())
    if not inputs:
        return enforced
    if isinstance(inputs, Sequence) and not isinstance(inputs, (str, bytes)):
        policy_inputs: list[tuple[str, str, str, str]] = []
        for item in inputs:
            values = tuple(_field(item, name, None)
                           for name in ("type", "name", "revision", "digest"))
            if any(not isinstance(value, str) or not value or "\x00" in value
                   for value in values):
                raise ValueError(
                    "policy inputs must contain type, name, revision, and digest strings"
                )
            input_type, name, revision, digest = values
            if input_type not in ("net", "agent-tools", "exec", "filesystem"):
                raise ValueError(f"unsupported policy input type: {input_type}")
            if not IMAGE_ID.fullmatch(digest):
                raise ValueError(f"policy input {input_type}/{name} has an invalid digest")
            policy_inputs.append((input_type, name, revision, digest))
        unsupported = sorted({item[0] for item in policy_inputs if item[0] != "net"})
        if unsupported:
            raise ValueError(
                "the current Nosh network command cannot apply setup policy input types: "
                + ", ".join(unsupported)
            )
        network_inputs = [item for item in policy_inputs if item[0] == "net"]
        if network_inputs:
            digest = _field(workload, "_netInputDigest", "")
            if not isinstance(digest, str) or not IMAGE_ID.fullmatch(digest):
                raise ValueError(f"net {command} cannot honor an exact setup net policy revision "
                                 "without its verified library snapshot")
            if command == "learn":
                selection = _field(workload, "_netInput", "")
                if (not isinstance(selection, str) or "\x00" in selection
                        or not selection.endswith("@" + digest)
                        or not Path(selection.rsplit("@", 1)[0]).is_absolute()):
                    raise ValueError("network library snapshot must be an absolute pinned file")
                return ("--net-input", selection)
            return (*enforced, "--expected-net-input-digest", digest)
        return enforced
    raise ValueError("policy inputs must be a sequence of setup policy references")


def _container_command(workload: Any) -> tuple[str, ...]:
    command = _field(workload, "command", ())
    if command is None:
        return ()
    if (not isinstance(command, Sequence) or isinstance(command, (str, bytes))
            or any(not isinstance(item, str) or "\x00" in item for item in command)):
        raise ValueError("workload command must be an argv sequence")
    return tuple(command)


def _mount_spec(source: Path, target: str) -> str:
    # Docker parses --mount values as comma-separated key/value fields. Refuse
    # paths that cannot be represented as exactly one source field.
    encoded = str(source)
    if any(character in encoded + target for character in (",", "\n", "\r", "\x00")):
        raise ValueError("the path cannot be represented safely as a Docker bind mount")
    return f"type=bind,source={encoded},target={target}"


def _agent_state(workload: Any, phase: str) -> tuple[str, ...]:
    agents = _field(workload, "agentState", _field(workload, "agent_state", ()))
    if (not isinstance(agents, Sequence) or isinstance(agents, (str, bytes))
            or any(agent not in ("codex", "claude", "gemini", "antigravity") for agent in agents)
            or len(set(agents)) != len(agents)):
        raise ValueError("agentState must contain distinct codex, claude, gemini, or antigravity names")
    if "gemini" in agents and "antigravity" in agents:
        raise ValueError("Gemini and Antigravity state overlap; select only one state mount")
    if agents and phase != "dev":
        raise ValueError(f"{phase.upper()} cannot mount agent state")
    return tuple(agents)


def _working_directory(workload: Any) -> str:
    directory = _field(workload, "workingDirectory",
                       _field(workload, "working_directory", ""))
    if (not isinstance(directory, str) or "\x00" in directory
            or (directory and not directory.startswith("/"))):
        raise ValueError("workingDirectory must be an absolute container path or empty")
    return directory


class MissingAgentStateError(ValueError):
    """An explicitly selected login-state directory has not been created yet."""


def agent_state_paths(workload: Any, phase: str) -> tuple[tuple[str, Path], ...]:
    return tuple((agent, Path.home() / (".gemini/antigravity-cli" if agent == "antigravity" else f".{agent}"))
                 for agent in _agent_state(workload, phase))


def _host_mounts(workload: Any, phase: str, *, mode=None):
    return mounts.selection(_field(workload, "hostMounts", _field(workload, "host_mounts", ())),
                            phase, mode if mode is not None else _field(workload, "mode", "unmanaged"))


def _service_selection(workload, workspace):
    """Resolve declared services and verify managed ancestry before Docker starts."""
    from nosh.setup import image_graph, image_metadata, model
    from nosh.configuration import compose
    image = _image(workload)
    source = 'managed' if _field(image, 'source') == 'managed' else _source(image)
    derived = source == 'recipe'
    if source == 'managed':
        graph = _field(workload, '_imageGraph')
        if graph is None:
            graph = (model.load_document(workspace) or {}).get('imageGraph', image_graph.empty())
        graph = image_graph.validate_selection(graph, _field(image, 'nodeId'), workspace)
        resolved = image_graph.resolve_workload({'image': {'source': 'managed', 'nodeId': _field(image, 'nodeId')}}, graph)
        features = resolved['image']['features']
        derived = resolved['_noshDerived']
    elif source == 'dockerfile':
        features = image_metadata.read(workspace, _field(image, 'dockerfile'))
    else:
        features = compose.normalize(image_graph.ROOT, _features(image))
        if derived:
            image_graph.analyze(image_graph.read_source(image_graph.ROOT / 'docker/Dockerfile.nosh'), _target(image))
    services = tuple(name for name in features if name in ('collab', 'notty-mcp'))
    if services and not derived:
        raise ValueError('Service selections require a Nosh-derived image recipe or a managed graph rooted in one')
    if services and any(_field(workload, key, False) for key in ('x11', 'hostIpc', 'dri')):
        raise ValueError('Companion services cannot use X11, Host IPC, or DRI; disable host access or select an image without companion services')
    return services


def _service_command(command: tuple[str, ...], services: tuple[str, ...]) -> tuple[str, ...]:
    return (("node", "/app/scripts/nosh-services.mjs", "--services", ",".join(services), "--", *command)
            if services else command)


def _dri_group_ids() -> tuple[int, ...]:
    try:
        groups = set()
        for device in Path("/dev/dri").iterdir():
            metadata = device.stat()
            if stat.S_ISCHR(metadata.st_mode):
                groups.add(metadata.st_gid)
    except OSError as exc:
        raise ValueError(f"Cannot inspect host DRI devices: {exc}. Make /dev/dri accessible or disable DRI.") from exc
    if not groups:
        raise ValueError("No character devices found in host /dev/dri. Provide DRI devices or disable DRI.")
    return tuple(sorted(groups))


def _dri_arguments(workload: Any, phase: str) -> tuple[str, ...]:
    enabled = _field(workload, "dri", False)
    if not isinstance(enabled, bool):
        raise ValueError("DRI must be a boolean")
    if not enabled:
        return ()
    if phase not in ("dev", "run") or _field(workload, "mode", "unmanaged") != "unmanaged":
        raise ValueError("DRI requires unmanaged DEV or RUN")
    return ("--device=/dev/dri", *(f"--group-add={gid}" for gid in _dri_group_ids()))


def _host_ipc_arguments(workload: Any, phase: str) -> tuple[str, ...]:
    enabled = _field(workload, "hostIpc", _field(workload, "host_ipc", False))
    if not isinstance(enabled, bool):
        raise ValueError("Host IPC must be a boolean")
    if not enabled:
        return ()
    if phase not in ("dev", "run") or _field(workload, "mode", "unmanaged") != "unmanaged":
        raise ValueError("Host IPC requires unmanaged DEV or RUN")
    return ("--ipc=host",)


def _x11_arguments(workload: Any, phase: str) -> tuple[str, ...]:
    enabled = _field(workload, "x11", False)
    if not isinstance(enabled, bool):
        raise ValueError("X11 passthrough must be a boolean")
    if not enabled:
        return ()
    if phase not in ("dev", "run") or _field(workload, "mode", "unmanaged") != "unmanaged":
        raise ValueError("X11 passthrough requires unmanaged DEV or RUN")
    display = os.environ.get("DISPLAY", "")
    match = re.fullmatch(r"(?:unix)?:([0-9]+)(?:\.[0-9]+)?", display)
    if not match:
        raise ValueError("X11 passthrough requires a local DISPLAY such as :0")
    socket = Path("/tmp/.X11-unix") / ("X" + match[1])
    if not socket.is_socket():
        raise ValueError(f"X11 display socket is missing: {socket}")
    authority = Path(os.environ.get("XAUTHORITY") or str(Path.home() / ".Xauthority")).resolve()
    if not authority.is_file() or not os.access(authority, os.R_OK):
        raise ValueError("X11 passthrough requires a readable XAUTHORITY file; set XAUTHORITY to your desktop session's file")
    return ("--env", f"DISPLAY={display}",
            "--env", "GDK_BACKEND=x11",
            "--env", f"XAUTHLOCALHOSTNAME={os.environ.get('XAUTHLOCALHOSTNAME') or os.uname().nodename}",
            "--env", "XAUTHORITY=/tmp/nosh-Xauthority",
            "--mount", _mount_spec(socket.parent, str(socket.parent)) + ",readonly",
            "--mount", _mount_spec(authority, "/tmp/nosh-Xauthority") + ",readonly")


def _plain_run_argv(workspace: Path, phase: str, workload: Any) -> tuple[str, ...]:
    reference = _reference(_image(workload))
    agents = _agent_state(workload, phase)
    host_mounts = mounts.sources(_host_mounts(workload, phase))
    command = _container_command(workload)
    if phase == "dev" and not command and _source(_image(workload)) == "recipe":
        # Nosh recipes contain Bash, while their service CMD assumes /app.
        # Keep the checkout at its host path so agent resume sees the same repo.
        command = ("/bin/bash",)
    command = _service_command(command, _service_selection(workload, workspace))
    argv = ["docker", "run", "--rm"]
    if phase != "build":
        argv.append("-i")
        if sys.stdin.isatty() and sys.stdout.isatty():
            argv.append("-t")
    if phase != "build":
        name = re.sub(r"[^A-Za-z0-9_.-]", "-", workspace.name)
        name = re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", name) or "workspace"
        argv.extend(("--name", name, "--hostname", name))
        argv.extend(("--label", f"io.notty.setup.workspace={workspace}",
                     "--label", f"io.notty.setup.workload={phase}",
                     "--label", f"io.notty.setup.image={reference}",
                     "--label", "io.notty.setup.mode=unmanaged"))
    if os.environ.get("TERM"):
        argv.extend(("--env", f"TERM={os.environ['TERM']}"))
    if os.environ.get("OLLAMA_HOST"):
        argv.extend(("--env", f"OLLAMA_HOST={os.environ['OLLAMA_HOST']}"))
    if phase != "run":
        argv.extend(("--mount", _mount_spec(workspace, str(workspace))))
    directory = _working_directory(workload) or (str(workspace) if phase != "run" else "")
    if directory:
        argv.extend(("--workdir", directory))
    if agents or host_mounts:
        home = Path.home()
        target_home = Path(image_home(reference))
        # Never inherit CODEX_HOME or mount an entire home directory. The
        # selected conventional directories are the complete allowlist.
        argv.extend(("--env", f"HOME={target_home}"))
        for agent, source in agent_state_paths(workload, phase):
            if source.is_symlink() or source.resolve() != source:
                raise ValueError(f"selected {agent} home is a symlink or uses a symlinked parent: {source}")
            if not source.exists():
                raise MissingAgentStateError(
                    f"Selected {agent} login state does not exist: {source}\n"
                    "Create the empty directory for first login, or uncheck this agent under Mounts and host access. "
                    "Installing an agent feature does not create its login state.")
            if not source.is_dir():
                raise ValueError(f"selected {agent} home is not a directory: {source}")
            target = target_home / source.relative_to(home)
            if agent == "codex":
                manifest = codex_profile.policy(home, source, workspace, target_home=target_home)
                for resource in manifest['resources']:
                    argv.extend(('--mount', _mount_spec(Path(resource['source']), resource['target'])
                                 + (',readonly' if resource['mode'] == 'ro' else '')))
                for key, value in {'profile': str(source), 'host-home': str(home), 'target-home': str(target_home),
                                   'generation': manifest['generation'], 'version': '3',
                                   'resources': 'ro,rw,rw'}.items():
                    argv.extend(('--label', f'io.notty.codex.{key}={value}'))
                argv.extend(("--env", f"CODEX_HOME={target}"))
            else:
                argv.extend(("--mount", _mount_spec(source, str(target))))
            if agent == "claude":
                config = home / ".claude.json"
                if config.is_symlink():
                    raise ValueError(f"selected Claude configuration is a symlink: {config}")
                if config.is_file():
                    argv.extend(("--mount", _mount_spec(config, str(target_home / '.claude.json'))))
        for preset, source in host_mounts:
            argv.extend(("--mount", _mount_spec(source, str(target_home / preset.relative_path))
                         + (",readonly" if preset.mode == "ro" else "")))
        if 'codex' in agents:
            binds = []
            for index, value in enumerate(argv[:-1]):
                if value == '--mount':
                    fields = dict(part.partition('=')[::2] for part in argv[index + 1].split(','))
                    binds.append(f"{fields['source']}:{fields['target']}:"
                                 + ('ro' if 'readonly' in fields else 'rw'))
            codex_profile.validate_binds(manifest, binds)
    argv.extend(_dri_arguments(workload, phase))
    argv.extend(_host_ipc_arguments(workload, phase))
    x11_arguments = _x11_arguments(workload, phase)
    if x11_arguments:
        signature = hashlib.sha256(json.dumps(x11_arguments).encode()).hexdigest()
        argv.extend(("--label", f"io.notty.setup.x11={signature}"))
    argv.extend(x11_arguments)
    argv.extend((reference, *command))
    return tuple(argv)


def action_argv(repo: str | Path, workspace: str | Path, phase: Any,
                workload: Any, operation: Any) -> tuple[str, ...]:
    """Construct one supported Build, Dev, or Run action without executing it."""
    normalized_phase = _phase(phase)
    normalized_operation = str(operation).lower()
    if normalized_operation not in ("build", "start", "profile", "audit", "enforce"):
        raise ValueError(f"unsupported operation: {operation}")
    repository = Path(repo).expanduser().resolve()
    project = Path(workspace).expanduser().resolve()
    launcher = repository / "scripts/nosh.sh"

    if normalized_operation == "build":
        return build_argv(repository, project, normalized_phase, workload)

    mode = str(_field(workload, "mode", "unmanaged")).lower()
    if normalized_operation == "profile":
        mode = "observe"
    _host_mounts(workload, normalized_phase, mode=mode)

    if normalized_phase == "build":
        if normalized_operation in ("audit", "enforce") or mode in ("audit", "enforce"):
            raise ValueError(f"Build {normalized_operation} is unavailable")
        if normalized_operation != "start" and normalized_operation != "profile":
            raise ValueError(f"Build {normalized_operation} is unsupported")
        if mode in ("unmanaged", "observe"):
            if normalized_operation == "profile":
                if _container_command(workload):
                    raise ValueError("BUILD command observation is unavailable; use unmanaged "
                                     "mode explicitly or observe a Dockerfile image build")
                _agent_state(workload, normalized_phase)
                return _capture_build_argv(repository, project, normalized_phase, workload)
            return build_argv(repository, project, normalized_phase, workload)
        raise ValueError(f"unsupported Build mode: {mode or 'missing'}")

    if mode not in ("unmanaged", "observe", "audit", "enforce"):
        raise ValueError(f"unsupported {normalized_phase} mode: {mode or 'missing'}")
    image = _image(workload)
    reference = _reference(image)
    agents = _agent_state(workload, normalized_phase)
    command_argv = _container_command(workload)
    if mode == "unmanaged":
        if normalized_operation != "start":
            raise ValueError(f"{normalized_phase} {normalized_operation} is unavailable in unmanaged mode")
        return _plain_run_argv(project, normalized_phase, workload)

    services = _service_selection(workload, project)

    if _field(workload, "dri", False):
        raise ValueError("DRI requires unmanaged DEV or RUN")
    if _field(workload, "hostIpc", _field(workload, "host_ipc", False)):
        raise ValueError("Host IPC requires unmanaged DEV or RUN")
    if _field(workload, "x11", False):
        raise ValueError("X11 passthrough requires unmanaged DEV or RUN")
    command = "learn" if mode == "observe" else mode
    if normalized_operation not in ("start", "profile", "audit", "enforce"):
        raise ValueError(f"unsupported {normalized_phase} operation: {normalized_operation}")
    if normalized_operation in ("audit", "enforce") and normalized_operation != command:
        raise ValueError(
            f"{normalized_phase} mode {mode} cannot run {normalized_operation}"
        )
    argv = [str(launcher), "net", command, "--workdir", str(project),
            "--workload", normalized_phase, "--image", reference,
            "--agents", ",".join(agents) if agents else "none"]
    if command == "learn":
        argv.extend(_http_capture_arguments(workload))
    argv.extend(_policy_arguments(workload, command))
    if normalized_phase == "dev" and not command_argv and _source(image) == "recipe":
        command_argv = ("/bin/bash",)
    if services:
        argv.extend(("--services", ",".join(services), "--service-image",
                     os.environ.get("NOSH_SERVICE_IMAGE") or "nosh-service:latest"))
    launch = {"command": list(command_argv),
              "workingDirectory": _working_directory(workload)
              or (str(project) if normalized_phase == "dev" else "")}
    argv.extend(("--application-launch", json.dumps(launch, separators=(",", ":"))))
    duration = _field(workload, "_observationSeconds", None)
    if duration is not None:
        if command != "learn" or isinstance(duration, bool) or not isinstance(duration, int) or not 1 <= duration <= 86400:
            raise ValueError("observation duration requires learn mode and 1–86400 seconds")
        argv.extend(("--duration", str(duration)))
    return tuple(argv)


__all__ = [
    "DockerDiscoveryError",
    "LocalImage",
    "ProjectDockerfile",
    "RUNNER_ABI_LABEL",
    "action_argv",
    "build_argv",
    "build_image_argv",
    "discover_local_images",
    "discover_project_dockerfiles",
]
