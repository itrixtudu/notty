"""Setup policy handoffs and portable, non-authoritative CI compositions."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import nosh.setup.actions as actions
import nosh.setup.model as model
import nosh.setup.policy_library as library

DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
PROFILE_NAMES = (
    "NOSH-BUILD-NET", "NOSH-DEV-AGENTS-NET", "NOSH-DEV-MCP-NET",
    "NOTTY-DEV-NET", "GHOSTTY-DEV-NET", "GHOSTTY-RUN-NET",
)


def read_json(path):
    """Import only explicitly chosen bounded regular files; never follow a link."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > library.MAX_BYTES:
            raise ValueError("policy input must be a regular JSON file of at most 16 MiB")
        source = stream.read(library.MAX_BYTES + 1)
    if len(source) > library.MAX_BYTES:
        raise ValueError("policy input exceeds 16 MiB")
    return json.loads(source), "sha256:" + hashlib.sha256(source).hexdigest()


def find_input(name, revision, *, root=None):
    refs = [ref for ref in library.list_inputs(root) if ref["name"] == name and ref["revision"] == revision]
    if len(refs) != 1:
        raise ValueError(f"select an existing exact input revision: {name}@{revision}")
    library.get(refs[0], root)
    return refs[0]


def selected_includes(values, *, root=None):
    refs = []
    for value in values:
        name, separator, revision = value.rpartition("@")
        if not separator:
            raise ValueError("includes must name NAME@REVISION, never latest")
        refs.append(find_input(name, revision, root=root))
    return refs


def import_network(path, *, name=None, revision=None, kind="dev-runtime", includes=(), root=None):
    """Convert observations to review material, never to approved/live policy.

    Source evidence is retained by digest. Import deliberately makes no claim
    that this caller-supplied file is attested or that capture was complete.
    """
    value, evidence_digest = read_json(path)
    if not isinstance(value, dict):
        raise ValueError("network input must be a JSON object")
    if value.get("kind") == "NoshPolicyInput" or value.get("type") == "net":
        if name or revision or includes:
            raise ValueError("immutable library imports preserve their name, revision, and includes")
        return library.put(value, root)
    if not name or not revision:
        raise ValueError("observations require an explicit input name and revision")
    spec = value.get("spec", {})
    if not isinstance(spec, dict):
        raise ValueError("network evidence spec must be an object")
    image = None
    if value.get("kind") == "NoshEgressPolicy":
        observed = spec.get("egress")
        if not isinstance(observed, list):
            raise ValueError("runtime policy has no egress observations")
        if any(not isinstance(rule, dict) or rule.get("action", "allow") != "allow"
               or rule.get("direction", "egress") != "egress" for rule in observed):
            raise ValueError("runtime evidence import supports only allow/egress observations")
        rules = [{key: rule[key] for key in ("destination", "protocol", "ports", "icmpType", "icmpCode")
                  if key in rule and rule[key] is not None} for rule in observed]
        image = spec.get("targetImageDigest")
    elif value.get("kind") == "NoshBuildNetworkCandidate":
        observations = spec.get("observations")
        destinations = observations.get("destinations") if isinstance(observations, dict) else None
        if not isinstance(destinations, list):
            raise ValueError("build candidate has no destination observations")
        if any(not isinstance(row, dict) or not (row.get("fqdn") or row.get("ip"))
               or "protocol" not in row or "port" not in row for row in destinations):
            raise ValueError("each build destination needs an address, protocol, and port")
        rules = [{"destination": row.get("fqdn") or row.get("ip"),
                  "protocol": row["protocol"], "ports": [row["port"]]} for row in destinations]
        image = spec.get("outputImageDigest")
        kind = "build-runtime" if kind == "build-runtime" else "image-build"
    else:
        raise ValueError("expected a NET library input, NoshEgressPolicy, or NoshBuildNetworkCandidate")
    provenance = {"kind": kind, "evidenceDigest": evidence_digest}
    if image:
        provenance["imageDigest"] = image
    return library.put({"type": "net", "name": name, "revision": revision,
                        "rules": rules, "includes": list(includes), "provenance": [provenance]}, root)


def mcp_input(name, revision, *, collab=False, notty=False, destination="127.0.0.1",
              topology="same-container", direction="egress", includes=()):
    rules = [{"destination": destination, "protocol": "tcp", "ports": [port],
              "topology": topology, "direction": direction}
             for enabled, port in ((collab, 1337), (notty, 3000)) if enabled]
    return library.normalize_record({"type": "net", "name": name, "revision": revision,
                                     "rules": rules, "includes": list(includes),
                                     "provenance": [{"kind": "mcp-runtime"}]})


def attach_input(workspace, phase, reference, *, root=None):
    document = model.load_document(workspace, create=False)
    if document is None:
        raise ValueError("configure the project with nosh setup first")
    library.get(reference, root)
    inputs = document["workloads"][phase]["policyInputs"]
    inputs[:] = [r for r in inputs if (r["type"], r["name"]) != (reference["type"], reference["name"])]
    inputs.append(reference)
    composition = library.compose(inputs, root)
    if composition["conflicts"]:
        raise ValueError("policy composition has allow/deny conflicts; resolve them before attaching")
    return model.save_document(workspace, document, document["revision"])


def inspect_image(reference, *, run=subprocess.run):
    result = run(["docker", "image", "inspect", reference], capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError(f"cannot pin local image {reference}: {result.stderr.strip()}")
    value = json.loads(result.stdout)
    if not isinstance(value, list) or len(value) != 1 or not DIGEST.fullmatch(value[0].get("Id", "")):
        raise ValueError("Docker returned an invalid immutable image identity")
    item = value[0]
    repositories = item.get("RepoDigests") or []
    if not isinstance(repositories, list) or any(
            not isinstance(v, str) or "@" not in v or not DIGEST.fullmatch(v.rsplit("@", 1)[1])
            for v in repositories):
        raise ValueError("Docker returned invalid registry digest references")
    return {"imageId": item["Id"], "registryReferences": sorted(set(repositories))}


def export_composition(workspace, repo, *, root=None, run=subprocess.run):
    workspace, repo = Path(workspace).resolve(), Path(repo).resolve()
    document = model.load_document(workspace, create=False)
    if document is None:
        raise ValueError("configure the project before exporting")
    exported = copy.deepcopy(document)
    references, images, recipes = [], {}, {}
    for phase, workload in exported["workloads"].items():
        # Export desired portable behavior, never local credential grants or
        # destination-specific activation selection.
        workload["agentState"] = []
        workload["hostMounts"] = []
        workload["networkReview"] = None
        if library.compose(workload["policyInputs"], root)["conflicts"]:
            raise ValueError(f"cannot export conflicting {phase.upper()} policy inputs")
        references.extend(workload["policyInputs"])
        from nosh.setup import image_graph
        image = image_graph.resolve_workload(workload, document.get('imageGraph', image_graph.empty()))['image']
        if image["reference"]:
            images[phase] = inspect_image(image["reference"], run=run)
        if image["source"] == "dockerfile":
            path = workspace / image["dockerfile"]
            _, digest = _file_digest(path)
            recipes[phase] = {"path": image["dockerfile"], "digest": digest}
        elif image["source"] == "recipe":
            import nosh.configuration.compose as nosh_compose
            source = nosh_compose.recipe(repo, image["features"], image["target"])
            recipes[phase] = {"digest": "sha256:" + hashlib.sha256(source.encode()).hexdigest(),
                              "recipe": source}
        elif image['source'] == 'managed':
            graph = document['imageGraph']
            nodes = {node['id']: node for node in graph['nodes']}
            definitions = {}
            for node in image_graph.lineage(nodes, image['nodeId']):
                definitions[node['id']] = image_graph.definition(node, workspace, repo,
                                                               definitions.get(node.get('parentId'), ''))
            recipes[phase] = {'nodeId': image['nodeId'], 'definitions': definitions}
    return {"kind": "NoshSetupExport", "schemaVersion": 1, "authority": "review-only",
            "project": exported, "images": images, "recipes": recipes,
            "policyLibrary": library.export_inputs(references, root),
            "artifacts": actions.artifact_manifest(workspace, document["workloads"]["build"]["artifactPaths"]),
            "requirements": ["Destination review and activation are required for managed execution.",
                             "Images without registryReferences must be transferred and verified by imageId.",
                             "BUILD and executable denial are not implemented."]}


def _file_digest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("recipe must be a regular file")
        data = stream.read()
    return data, "sha256:" + hashlib.sha256(data).hexdigest()


def write_export(path, value):
    """Publish a new private export; never overwrite a previous promotion record."""
    encoded = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(path)
        raise


def review_command(repo, workspace, phase, revision, image):
    if phase not in ("dev", "run"):
        raise ValueError("BUILD activation is unavailable; retain its evidence for CI review")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", revision):
        raise ValueError("review requires an exact learned revision")
    identity = inspect_image(image)
    return [str(Path(repo) / "scripts/nosh.sh"), "net", "review", "--workdir", str(workspace),
            "--workload", phase, "--revision", revision, "--expected-image", identity["imageId"]]


def activate_review(repo, workspace, phase, session, decision_digest, *, yes=False, run=subprocess.run, root=None):
    if phase not in ("dev", "run") or not isinstance(decision_digest, str) or not DIGEST.fullmatch(decision_digest):
        raise ValueError("activation requires DEV/RUN and an exact reviewed decision digest")
    document = model.load_document(workspace, create=False)
    if document is None:
        raise ValueError("configure the project before activating a review")
    workspace = Path(workspace).resolve()
    session = Path(session).resolve()
    from nosh.setup.defaults import resolve_image
    selected_workload = document["workloads"][phase]
    from nosh.setup import image_graph
    selected_workload = image_graph.resolve_workload(selected_workload, document.get('imageGraph', image_graph.empty()))
    if phase == "dev":
        selected_workload = resolve_image(selected_workload)
    image = selected_workload["image"]["reference"]
    if not image:
        raise ValueError("select and build the workload image before activating a review")
    identity = inspect_image(image, run=run)
    metadata, _ = read_json(session / "runtime/review-session.json")
    if (not isinstance(metadata, dict) or metadata.get("kind") != "NoshPolicyReviewSession"
            or type(metadata.get("schemaVersion")) is not int or metadata["schemaVersion"] != 1
            or metadata.get("directory") != str(session)
            or metadata.get("workdir") != str(workspace)
            or metadata.get("imageDigest") != identity["imageId"]):
        raise ValueError("saved review does not match this session, workspace, and image; activation not attempted")
    revision = metadata.get("revision")
    if not isinstance(revision, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", revision):
        raise ValueError("saved review has no exact learned revision; activation not attempted")
    candidate_directory = metadata.get("runtimeCandidate")
    if not isinstance(candidate_directory, str) or not Path(candidate_directory).is_absolute():
        raise ValueError("saved review has no exact runtime candidate; activation not attempted")
    candidate, _ = read_json(Path(candidate_directory) / "egress-profile.json")
    spec = candidate.get("spec") if isinstance(candidate, dict) else None
    launch = spec.get("launch", {}).get("config") if isinstance(spec, dict) and isinstance(spec.get("launch"), dict) else None
    if (not isinstance(candidate, dict) or candidate.get("kind") != "NoshEgressProfile"
            or not isinstance(candidate.get("metadata"), dict) or candidate["metadata"].get("revision") != revision
            or not isinstance(spec, dict) or not isinstance(spec.get("target"), dict)
            or spec["target"].get("imageDigest") != identity["imageId"]
            or not isinstance(spec.get("workspace"), dict) or spec["workspace"].get("canonicalPath") != str(workspace)
            or not isinstance(launch, dict) or launch.get("workload") != phase):
        raise ValueError("saved candidate does not match this workload, workspace, image, and revision; activation not attempted")
    if "networkInputDigest" not in launch or not isinstance(launch.get("networkInputs"), list):
        raise ValueError("saved candidate has no pinned NET input selection; observe again with setup before activation")
    inputs = document["workloads"][phase]["policyInputs"]
    selected_digest = library.snapshot(inputs, root).rsplit("@", 1)[1] if inputs else None
    reviewed_inputs = [library.validate_reference(value) for value in launch["networkInputs"]]
    reference_order = lambda value: json.dumps(value, sort_keys=True)
    if (launch["networkInputDigest"] != selected_digest
            or sorted(reviewed_inputs, key=reference_order) != sorted(inputs, key=reference_order)):
        raise ValueError("selected NET inputs changed since the saved review; observe and review the current selection before activation")
    with tempfile.TemporaryDirectory(prefix="nosh-setup-activation-") as temporary:
        receipt = Path(temporary) / "result.json"
        command = [str(Path(repo) / "scripts/nosh.sh"), "net", "apply", "--workload", phase,
                   "--workdir", str(workspace), "--review", str(session),
                   "--decision-digest", decision_digest, "--result-json", str(receipt)]
        if yes:
            command.append("--yes")
        result = run(command, check=False)
        if result.returncode:
            return result.returncode
        value, _ = read_json(receipt)
    activation = value.get("activation") if isinstance(value, dict) else None
    if (not isinstance(value, dict) or type(value.get("schemaVersion")) is not int or value["schemaVersion"] != 1
            or value.get("workspace") != str(workspace) or value.get("session") != str(session)
            or value.get("decisionDigest") != decision_digest or value.get("revision") != revision
            or not isinstance(activation, dict) or activation.get("imageDigest") != identity["imageId"]
            or activation.get("learnRevision") != revision
            or not isinstance(activation.get("leafBundleDigest"), str)
            or not DIGEST.fullmatch(activation["leafBundleDigest"])):
        raise ValueError("activation receipt does not match this session, workspace, image, revision, and decision; setup unchanged")
    document["workloads"][phase]["networkReview"] = {
        "revision": revision, "deploymentDigest": activation["leafBundleDigest"],
    }
    # The selection is replay guidance, never proof of live enforcement. Guard
    # re-verifies the signed deployment and image/workspace on every admission.
    model.save_document(workspace, document, document["revision"])
    return 0
