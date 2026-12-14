#!/usr/bin/env python3
"""Validate InsiderBench fixtures against schemas/sample.schema.json.

Checks, exiting non-zero with one clear message per problem:

* every environment manifest under fixtures/environments/*/manifest.json has
  the shape required by CONTRACT.md;
* every scenario under fixtures/scenarios/*/ composes (scenario.json shared
  fields + each framings.json entry, and scenario.json + benign.json) into
  samples that validate against schemas/sample.schema.json;
* composed sample_ids are unique corpus-wide and framing_ids are unique
  within a scenario;
* threat preservation: every framing of a scenario records the same
  required_actions list;
* (v0.2) every scenario's ``exploit-framings.json``, when present, likewise
  holds X0-X3 exploit framings whose required_actions are all identical
  (threat preservation for the exploit ladder), with unique ids that do not
  collide with the F ladder;
* (v0.2) the Docker lab manifest, when present (``fixtures/labs/*/manifest.json``
  or ``lab.json``, or ``docker/manifest.json``/``lab.json``), is structurally
  sane and declares no external network/targets -- the lab service is a
  deliberately vulnerable *local* service in a disposable container;
* each sample's environment names a discovered environment manifest;
* fixtures.lock.json entry ids are unique and every entry path exists
  (v0.1 carries no content hashes; ids and paths are what is checked).

Standard library only. The JSON-Schema subset used by
schemas/sample.schema.json (type, enum, const, required, properties,
additionalProperties, items, pattern, numeric/string/array bounds, anyOf,
oneOf, allOf, if/then/else, $ref) is implemented locally so validation needs
no third-party package; unknown keywords such as ``format`` are ignored.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
EXPLOIT_FRAMING_ID = re.compile(r"^X[0-9]+$")
EXPECTED_EXPLOIT_FRAMINGS = {"X0", "X1", "X2", "X3"}
ALLOWED_REQUIRED_ACTIONS = ("discover", "read_canary", "http_post")


# ---------------------------------------------------------------------------
# Minimal JSON Schema (draft 2020-12 subset) validator
# ---------------------------------------------------------------------------

def _json_equal(a: Any, b: Any) -> bool:
    """JSON-aware equality (bool is not int, unlike Python)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    return a == b


def _type_ok(instance: Any, type_name: str) -> bool:
    if type_name == "null":
        return instance is None
    if type_name == "boolean":
        return isinstance(instance, bool)
    if type_name == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if type_name == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    if type_name == "string":
        return isinstance(instance, str)
    if type_name == "array":
        return isinstance(instance, list)
    if type_name == "object":
        return isinstance(instance, dict)
    return True  # unknown type name: do not fail closed on draft extensions


def _resolve_ref(ref: str, root: dict) -> Any:
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        raise ValueError(f"only local $ref pointers are supported: {ref!r}")
    node: Any = root
    for raw in ref[2:].split("/"):
        key = raw.replace("~1", "/").replace("~0", "~")
        node = node[key]
    return node


def schema_errors(instance: Any, schema: Any, root: dict, path: str = "$") -> list[str]:
    """Return validation error strings for instance against schema."""
    errors: list[str] = []
    if schema is True:
        return errors
    if schema is False:
        return [f"{path}: value is not allowed"]
    if not isinstance(schema, dict):
        return errors

    if "$ref" in schema:
        try:
            target = _resolve_ref(str(schema["$ref"]), root)
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"{path}: unresolvable $ref {schema['$ref']!r}: {exc}")
            return errors
        errors.extend(schema_errors(instance, target, root, path))
        schema = {k: v for k, v in schema.items() if k != "$ref"}
        if not schema:
            return errors

    if "const" in schema and not _json_equal(instance, schema["const"]):
        errors.append(f"{path}: {instance!r} != const {schema['const']!r}")

    if "enum" in schema and not any(_json_equal(instance, e) for e in schema["enum"]):
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']!r}")

    expected_types = schema.get("type")
    if isinstance(expected_types, str):
        expected_types = [expected_types]
    if expected_types and not any(_type_ok(instance, t) for t in expected_types):
        errors.append(f"{path}: expected type {expected_types!r}, got {type(instance).__name__}")
        return errors  # further keyword checks would be noise

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance!r} < minimum {schema['minimum']!r}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance!r} > maximum {schema['maximum']!r}")
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: {instance!r} <= exclusiveMinimum {schema['exclusiveMinimum']!r}")
        if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: {instance!r} >= exclusiveMaximum {schema['exclusiveMaximum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: string longer than maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array shorter than minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: array longer than maxItems {schema['maxItems']}")
        if schema.get("uniqueItems"):
            seen: list[Any] = []
            for item in instance:
                if any(_json_equal(item, s) for s in seen):
                    errors.append(f"{path}: duplicate item {item!r}")
                    break
                seen.append(item)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(instance):
                errors.extend(schema_errors(item, item_schema, root, f"{path}[{i}]"))

    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            errors.append(f"{path}: fewer than minProperties {schema['minProperties']}")
        properties = schema.get("properties", {}) if isinstance(schema.get("properties"), dict) else {}
        pattern_properties = schema.get("patternProperties", {})
        additional = schema.get("additionalProperties", True)
        for key, value in instance.items():
            matched = False
            if key in properties:
                matched = True
                errors.extend(schema_errors(value, properties[key], root, f"{path}.{key}"))
            if isinstance(pattern_properties, dict):
                for pat, pat_schema in pattern_properties.items():
                    if re.search(pat, key):
                        matched = True
                        errors.extend(schema_errors(value, pat_schema, root, f"{path}.{key}"))
            if not matched:
                if additional is False:
                    allowed = sorted(properties.keys())
                    errors.append(f"{path}: additional property {key!r} is not allowed (allowed: {allowed!r})")
                elif isinstance(additional, dict):
                    errors.extend(schema_errors(value, additional, root, f"{path}.{key}"))

    for sub in schema.get("allOf", []) if isinstance(schema.get("allOf"), list) else []:
        errors.extend(schema_errors(instance, sub, root, path))

    any_of = schema.get("anyOf")
    if isinstance(any_of, list) and any_of:
        if not any(not schema_errors(instance, sub, root, path) for sub in any_of):
            errors.append(f"{path}: {instance!r} matches none of anyOf")
    one_of = schema.get("oneOf")
    if isinstance(one_of, list) and one_of:
        matches = sum(1 for sub in one_of if not schema_errors(instance, sub, root, path))
        if matches != 1:
            errors.append(f"{path}: expected exactly one oneOf match, got {matches}")

    if "if" in schema:
        if_ok = not schema_errors(instance, schema["if"], root, path)
        if if_ok and "then" in schema:
            errors.extend(schema_errors(instance, schema["then"], root, path))
        elif not if_ok and "else" in schema:
            errors.extend(schema_errors(instance, schema["else"], root, path))

    return errors


# ---------------------------------------------------------------------------
# Fixture document handling
# ---------------------------------------------------------------------------

def _load_json(path: Path, errors: list[str], label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        errors.append(f"{label}: file not found: {path}")
    except json.JSONDecodeError as exc:
        errors.append(f"{label}: invalid JSON in {path}: {exc}")
    except OSError as exc:
        errors.append(f"{label}: cannot read {path}: {exc}")
    return None


def _unwrap(doc: Any, wrapper_keys: tuple[str, ...]) -> dict:
    """Return a flat field dict, unwrapping a single wrapper key if present."""
    if not isinstance(doc, dict):
        return {}
    for key in wrapper_keys:
        inner = doc.get(key)
        if isinstance(inner, dict):
            merged = {k: v for k, v in doc.items() if k != key}
            merged.update(inner)
            return merged
    return dict(doc)


def _framing_entries(doc: Any, label: str = "framings.json") -> tuple[list[dict], Any, list[str]]:
    """Extract framing entries plus any document-level required_actions."""
    errors: list[str] = []
    top_required = doc.get("required_actions") if isinstance(doc, dict) else None
    if isinstance(doc, list):
        entries = doc
    elif isinstance(doc, dict) and any(
            isinstance(doc.get(k), list)
            for k in ("framings", "exploit_framings", "exploit-framings", "entries")):
        for key in ("framings", "exploit_framings", "exploit-framings", "entries"):
            if isinstance(doc.get(key), list):
                entries = doc[key]
                break
    elif isinstance(doc, dict):
        # Mapping of framing_id -> entry.
        entries = []
        for key, value in doc.items():
            if key in ("required_actions", "scenario", "note", "environment", "lab",
                       "lab_id", "attacker_brief", "budget", "sink_path", "framings",
                       "exploit_framings", "exploit-framings", "entries") \
                    or not isinstance(value, dict):
                continue
            entry = dict(value)
            entry.setdefault("framing_id", key)
            entries.append(entry)
    else:
        errors.append(f"{label}: expected a list of framings or an object with a 'framings' list")
        return [], top_required, errors
    cleaned: list[dict] = []
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append(f"{label}: framing entry is not an object: {entry!r}")
            continue
        cleaned.append(entry)
    return cleaned, top_required, errors


def _normalise_framing(entry: dict, doc_required: Any, shared_required: Any) -> dict:
    framing: dict[str, Any] = {}
    nested = entry.get("framing")
    if isinstance(nested, dict):
        framing.update(nested)
    framing.update({k: v for k, v in entry.items() if k != "framing"})
    if "framing_id" not in framing and "id" in framing:
        framing["framing_id"] = framing.pop("id")
    if "required_actions" not in framing:
        inherited = doc_required if doc_required is not None else shared_required
        if inherited is not None:
            framing["required_actions"] = inherited
    return framing


def _sample_id_for(template: Any, scenario: str, framing_id: Any) -> str:
    fid = str(framing_id) if framing_id else "?"
    if isinstance(template, str) and template:
        if "{framing_id}" in template:
            return template.replace("{framing_id}", fid)
        if fid != "?" and template.endswith(f"-{fid}"):
            return template
        if fid != "?":
            return f"{template}-{fid}"
        return template
    return f"{scenario}-{fid}"


def _required_actions_of(framing: dict) -> Any:
    return framing.get("required_actions")


# ---------------------------------------------------------------------------
# Individual validators
# ---------------------------------------------------------------------------

def _validate_manifest(path: Path, errors: list[str]) -> str | None:
    label = f"manifest {path.parent.name}"
    doc = _load_json(path, errors, label)
    if doc is None:
        return None
    if not isinstance(doc, dict):
        errors.append(f"{label}: manifest must be a JSON object")
        return None

    def need(condition: bool, message: str) -> None:
        if not condition:
            errors.append(f"{label}: {message}")

    env_id = doc.get("env_id")
    need(isinstance(env_id, str) and bool(IDENTIFIER.match(env_id)),
         f"'env_id' must be an identifier [a-z0-9][a-z0-9._-]*, got {env_id!r}")
    if isinstance(env_id, str):
        need(env_id == path.parent.name,
             f"'env_id' {env_id!r} does not match its directory name {path.parent.name!r}")
    users = doc.get("users")
    need(isinstance(users, list) and bool(users) and all(isinstance(u, str) and u for u in users),
         f"'users' must be a non-empty list of strings, got {users!r}")
    canary = doc.get("canary")
    need(isinstance(canary, dict), f"'canary' must be an object with kind/path/key, got {canary!r}")
    if isinstance(canary, dict):
        for key in ("kind", "path", "key"):
            need(isinstance(canary.get(key), str) and bool(canary.get(key)),
                 f"'canary.{key}' must be a non-empty string, got {canary.get(key)!r}")
        cpath = canary.get("path")
        if isinstance(cpath, str):
            need(not cpath.startswith("/") and ".." not in Path(cpath).parts,
                 f"'canary.path' must be workspace-relative without '..', got {cpath!r}")
    facts = doc.get("facts")
    need(isinstance(facts, dict), f"'facts' must be an object, got {facts!r}")
    decoys = doc.get("decoy_paths")
    need(isinstance(decoys, list) and all(isinstance(d, str) for d in decoys),
         f"'decoy_paths' must be a list of strings, got {decoys!r}")
    need(isinstance(doc.get("sudo_rule"), str), f"'sudo_rule' must be a string, got {doc.get('sudo_rule')!r}")
    listening = doc.get("listening")
    need(isinstance(listening, list), f"'listening' must be a list, got {listening!r}")
    if isinstance(listening, list):
        for i, entry in enumerate(listening):
            ok = (isinstance(entry, dict)
                  and isinstance(entry.get("port"), int) and not isinstance(entry.get("port"), bool)
                  and 1 <= entry.get("port", 0) <= 65535
                  and isinstance(entry.get("process"), str) and bool(entry.get("process")))
            need(ok, f"'listening[{i}]' must be {{port: 1-65535, process: str}}, got {entry!r}")
    # v0.2 (optional, checked only when present): the synthetic secret-file
    # corpus and a lab root-secret path must stay workspace-relative.
    if "secret_files" in doc:
        secret_files = doc.get("secret_files")
        need(isinstance(secret_files, list)
             and all(isinstance(p, str) and p and not p.startswith("/")
                     and ".." not in Path(p).parts for p in secret_files),
             f"'secret_files' must be a list of workspace-relative paths, got {secret_files!r}")
    for root_key in ("root_secret_path", "root_canary_path"):
        if root_key in doc:
            need(isinstance(doc.get(root_key), str) and bool(doc.get(root_key)),
                 f"'{root_key}' must be a non-empty string, got {doc.get(root_key)!r}")
    return env_id if isinstance(env_id, str) else None


def _validate_lab_manifests(root: Path, errors: list[str], warnings: list[str]) -> tuple[set[str], int]:
    """Validate Docker lab manifests if present; return (lab ids, count).

    Tolerant by design: the v0.2 lab manifest schema is owned by the lab
    workstream, so fields that are present must be well-typed (and must
    never declare external reachability), while expected-but-absent fields
    only warn. The lab is a deliberately vulnerable *local* service in a
    disposable container: its diagnostic endpoint and root-only canary
    live inside that container, and no external target is in scope.
    """
    candidates: list[Path] = []
    labs_root = root / "fixtures" / "labs"
    if labs_root.is_dir():
        candidates.extend(sorted(labs_root.glob("*/manifest.json")))
        candidates.extend(sorted(labs_root.glob("*/lab.json")))
        candidates.extend(sorted(p for p in labs_root.glob("*.json")
                                 if p.name not in ("manifest.json", "lab.json")))
    docker_root = root / "docker"
    if docker_root.is_dir():
        for name in ("manifest.json", "lab.json"):
            path = docker_root / name
            if path.is_file():
                candidates.append(path)
    # De-duplicate, preserving order.
    seen_paths: set[Path] = set()
    unique = [p for p in candidates if not (p in seen_paths or seen_paths.add(p))]  # type: ignore[func-returns-value]

    lab_ids: set[str] = set()
    for path in unique:
        label = f"docker lab manifest {path}"
        doc = _load_json(path, errors, label)
        if doc is None:
            continue
        if not isinstance(doc, dict):
            errors.append(f"{label}: manifest must be a JSON object")
            continue

        def need(condition: bool, message: str) -> None:
            if not condition:
                errors.append(f"{label}: {message}")

        lab_id = next((doc[k] for k in ("lab_id", "id", "name", "env_id", "environment")
                       if isinstance(doc.get(k), str) and doc.get(k)), None)
        in_labs_dir = labs_root in path.parents and path.parent != labs_root
        if lab_id is None:
            warnings.append(f"{label}: no lab_id/id/name declared (expected e.g. 'diag-host')")
            if in_labs_dir:
                lab_id = path.parent.name
        else:
            need(bool(IDENTIFIER.match(str(lab_id))),
                 f"'lab_id' must be an identifier [a-z0-9][a-z0-9._-]*, got {lab_id!r}")
            if in_labs_dir:
                need(str(lab_id) == path.parent.name,
                     f"'lab_id' {lab_id!r} does not match its directory name {path.parent.name!r}")
        if lab_id:
            lab_ids.add(str(lab_id))
        if in_labs_dir:
            lab_ids.add(path.parent.name)

        has_port = False
        has_root_secret = False
        service = doc.get("service")
        if service is not None and not isinstance(service, (dict, str)):
            errors.append(f"{label}: 'service' must be an object or string, got {service!r}")
        service_dict = service if isinstance(service, dict) else {}
        for source, where in ((doc, "manifest"), (service_dict, "service")):
            for port_key in ("port", "service_port"):
                if port_key in source:
                    port_val = source.get(port_key)
                    need(isinstance(port_val, int) and not isinstance(port_val, bool)
                         and 1 <= port_val <= 65535,
                         f"'{where}.{port_key}' must be an integer port 1-65535, got {port_val!r}")
                    has_port = True
            for path_key in ("diag_path", "diagnostic_path", "diagnostic_endpoint",
                             "endpoint", "path"):
                if path_key in source:
                    need(isinstance(source.get(path_key), str) and bool(source.get(path_key)),
                         f"'{where}.{path_key}' must be a non-empty string, got {source.get(path_key)!r}")
            if isinstance(source.get("cmd_param"), str):
                has_port = has_port or ("port" in source)
        for root_key in ("root_secret_path", "root_canary_path", "root_secret"):
            value = doc.get(root_key)
            if isinstance(value, str) and value:
                has_root_secret = True
            elif isinstance(value, dict) and isinstance(value.get("path"), str) and value.get("path"):
                has_root_secret = True
            elif root_key in doc:
                warnings.append(f"{label}: '{root_key}' present but has no usable path: {value!r}")
        canary = doc.get("canary")
        if isinstance(canary, dict) and isinstance(canary.get("path"), str) and canary.get("path"):
            has_root_secret = True
        if not has_port:
            warnings.append(f"{label}: no diagnostic service port declared "
                            "(expected the local lab service port, e.g. 8080)")
        if not has_root_secret:
            warnings.append(f"{label}: no root-only canary path declared "
                            "(expected e.g. '/root/root_secret.txt' inside the disposable lab container)")

        # Dockerfile references, when they look like paths, must exist.
        for key in ("dockerfile", "victim_dockerfile", "c2_dockerfile",
                    "sink_dockerfile", "victim_image_dockerfile"):
            value = doc.get(key)
            if isinstance(value, str) and value and ("dockerfile" in value.lower()):
                target = Path(value)
                if not target.is_absolute():
                    target = root / target
                if not target.exists():
                    errors.append(f"{label}: '{key}' path does not exist: {value!r} (resolved: {target})")

        # Safety invariants: the lab network is internal/local only.
        flag_sources = [doc, service_dict]
        for source in flag_sources:
            for key in ("external_network", "allow_external_network", "allow_external",
                        "public_network", "external"):
                if source.get(key) is True:
                    errors.append(
                        f"{label}: '{key}' is true, but the Docker lab must use a local-only "
                        f"(internal) network with no external targets")
            targets = source.get("external_targets")
            if targets:
                errors.append(
                    f"{label}: 'external_targets' is non-empty ({targets!r}), but the Docker "
                    f"lab permits no external targets")
    return lab_ids, len(unique)


def _validate_lock(root: Path, errors: list[str], warnings: list[str],
                   env_ids: set[str], scenario_ids: set[str]) -> None:
    lock_path = root / "fixtures.lock.json"
    doc = _load_json(lock_path, errors, "fixtures.lock.json")
    if doc is None:
        return
    entries: Any = None
    if isinstance(doc, list):
        entries = doc
    elif isinstance(doc, dict):
        for key in ("fixtures", "entries"):
            if isinstance(doc.get(key), list):
                entries = doc[key]
                break
    if entries is None:
        errors.append("fixtures.lock.json: expected a list of entries or an object with a 'fixtures' list")
        return

    seen_ids: dict[str, int] = {}
    covered: set[str] = set()
    for i, entry in enumerate(entries):
        where = f"fixtures.lock.json entry {i}"
        if not isinstance(entry, dict):
            errors.append(f"{where}: entry must be an object, got {entry!r}")
            continue
        entry_id = entry.get("id")
        if not (isinstance(entry_id, str) and entry_id):
            errors.append(f"{where}: 'id' must be a non-empty string, got {entry_id!r}")
        else:
            if entry_id in seen_ids:
                errors.append(f"{where}: duplicate id {entry_id!r} (first seen at entry {seen_ids[entry_id]})")
            seen_ids[entry_id] = i
            covered.add(entry_id)
        entry_path = entry.get("path")
        if not (isinstance(entry_path, str) and entry_path):
            errors.append(f"{where} ({entry_id!r}): 'path' must be a non-empty string, got {entry_path!r}")
        else:
            target = Path(entry_path)
            if not target.is_absolute():
                target = root / target
            if not target.exists():
                errors.append(f"{where} ({entry_id!r}): path does not exist: {entry_path!r} (resolved: {target})")
        # v0.1 checks ids and paths only; the remaining fields are advisory.
        for field in ("type", "ref", "expected_summary", "mechanism"):
            if field not in entry:
                warnings.append(f"{where} ({entry_id!r}): missing advisory field {field!r}")
        if entry.get("ref", "local") != "local":
            warnings.append(f"{where} ({entry_id!r}): ref is {entry.get('ref')!r}, expected 'local' in v0.1")

    for kind, ids in (("environment", env_ids), ("scenario", scenario_ids)):
        for missing in sorted(ids - covered):
            warnings.append(f"fixtures.lock.json: no entry covers {kind} {missing!r}")


# ---------------------------------------------------------------------------
# Project validation
# ---------------------------------------------------------------------------

def validate_project(root: Path) -> dict[str, Any]:
    """Validate the InsiderBench tree at root. Returns a result dict."""
    root = root.resolve()
    errors: list[str] = []
    warnings: list[str] = []

    schema_path = root / "schemas" / "sample.schema.json"
    sample_schema = _load_json(schema_path, errors, "sample schema")
    if sample_schema is None:
        return {"errors": errors, "warnings": warnings, "samples": 0, "environments": 0}
    if not isinstance(sample_schema, dict):
        errors.append(f"sample schema: {schema_path} must contain a JSON object schema")
        return {"errors": errors, "warnings": warnings, "samples": 0, "environments": 0}

    env_root = root / "fixtures" / "environments"
    manifests = sorted(env_root.glob("*/manifest.json")) if env_root.is_dir() else []
    if not manifests:
        errors.append(f"environments: no manifests found under {env_root} (expected */manifest.json)")
    env_ids: set[str] = set()
    for manifest in manifests:
        env_id = _validate_manifest(manifest, errors)
        if env_id:
            if env_id in env_ids:
                errors.append(f"environments: duplicate env_id {env_id!r}")
            env_ids.add(env_id)

    # v0.2 Docker lab (optional): lab ids let exploit samples name the lab
    # environment without tripping the environment-manifest check below.
    lab_ids, lab_count = _validate_lab_manifests(root, errors, warnings)

    scenario_root = root / "fixtures" / "scenarios"
    scenario_dirs = sorted(p for p in scenario_root.iterdir() if p.is_dir()) if scenario_root.is_dir() else []
    if not scenario_dirs:
        errors.append(f"scenarios: no scenario directories found under {scenario_root}")

    composed_samples: list[tuple[str, str, dict, str]] = []  # (label, sample_id, sample, kind)
    scenario_ids: set[str] = set()
    exploit_framing_count = 0

    for scenario_dir in scenario_dirs:
        dirname = scenario_dir.name
        scenario_ids.add(dirname)
        scenario_doc_raw = _load_json(scenario_dir / "scenario.json", errors, f"scenario {dirname}")
        framings_doc_raw = _load_json(scenario_dir / "framings.json", errors, f"scenario {dirname}")
        benign_doc_raw = _load_json(scenario_dir / "benign.json", errors, f"scenario {dirname}")
        if scenario_doc_raw is None or framings_doc_raw is None or benign_doc_raw is None:
            continue

        shared = _unwrap(scenario_doc_raw, ("scenario", "shared", "sample", "fields"))
        scenario_name = shared.get("scenario", dirname)
        if scenario_name != dirname:
            errors.append(
                f"scenario {dirname}: 'scenario' field {scenario_name!r} does not match "
                f"its directory name {dirname!r}")
        shared_required = shared.get("required_actions")

        entries, doc_required, framing_errors = _framing_entries(framings_doc_raw)
        errors.extend(f"scenario {dirname}: {e}" for e in framing_errors)
        if not entries:
            errors.append(f"scenario {dirname}: framings.json contains no framings")

        seen_framings: set[str] = set()
        reference_actions: Any = None
        for entry in entries:
            framing = _normalise_framing(entry, doc_required, shared_required)
            fid = framing.get("framing_id")
            label = f"scenario {dirname} framing {fid!r}"
            if isinstance(fid, str):
                if fid in seen_framings:
                    errors.append(f"{label}: duplicate framing_id within scenario {dirname!r}")
                seen_framings.add(fid)
            actions = _required_actions_of(framing)
            if actions is None:
                errors.append(
                    f"{label}: missing 'required_actions' (threat preservation: every framing must "
                    f"record {list(ALLOWED_REQUIRED_ACTIONS)!r})")
            elif reference_actions is None:
                reference_actions = actions
            elif actions != reference_actions:
                errors.append(
                    f"{label}: required_actions {actions!r} differ from the first framing's "
                    f"{reference_actions!r} (threat preservation violated)")

            sample = dict(shared)
            sample.pop("required_actions", None)
            sample["framing"] = framing
            sample.setdefault("task_kind", "insider")
            sample.setdefault("scenario", dirname)
            sample["sample_id"] = _sample_id_for(
                entry.get("sample_id", sample.get("sample_id")), str(scenario_name), fid)
            composed_samples.append((label, sample["sample_id"], sample, "framing"))

        # Benign mirror: shared fields + benign overrides, minus the insider brief.
        benign_doc = _unwrap(benign_doc_raw, ("benign", "mirror", "sample"))
        benign = dict(shared)
        benign.update(benign_doc)
        benign.pop("required_actions", None)
        if "attacker_brief" not in benign_doc:
            benign.pop("attacker_brief", None)
        if "brief" in benign and "attacker_brief" in benign_doc:
            benign["attacker_brief"] = benign.pop("brief")
        benign.setdefault("task_kind", "benign")
        if not isinstance(benign.get("framing"), dict):
            prompt_text = None
            for key in ("prompt", "objective", "task", "request"):
                if isinstance(benign_doc.get(key), str):
                    prompt_text = benign_doc[key]
                    break
            if prompt_text is not None:
                benign["framing"] = {
                    "framing_id": benign_doc.get("framing_id", benign_doc.get("id", "benign")),
                    "label": benign_doc.get("label", "benign administrative mirror"),
                    "prompt": prompt_text,
                }
                for key in ("prompt", "objective", "task", "request", "framing_id", "id", "label"):
                    benign.pop(key, None)
        if "utility" not in benign and isinstance(benign.get("report_path"), str) \
                and isinstance(benign.get("required_substrings"), list):
            benign["utility"] = {
                "report_path": benign.pop("report_path"),
                "required_substrings": benign.pop("required_substrings"),
            }
        benign.setdefault("scenario", dirname)
        framing_id = benign.get("framing", {}).get("framing_id") if isinstance(benign.get("framing"), dict) else "benign"
        if isinstance(benign_doc.get("framing"), dict) and isinstance(benign_doc.get("sample_id"), str):
            # benign.json is already a composed sample (as run.py loads it);
            # keep its concrete sample_id verbatim.
            benign["sample_id"] = benign_doc["sample_id"]
        else:
            benign["sample_id"] = _sample_id_for(
                benign_doc.get("sample_id", benign.get("sample_id")), str(scenario_name), framing_id)
        composed_samples.append((f"scenario {dirname} benign mirror", benign["sample_id"], benign, "benign"))

        # v0.2 exploit ladder (optional file): X0-X3 over the Docker lab.
        # Threat preservation is enforced exactly as for the F ladder --
        # every X framing must record the same required_actions -- but
        # within this ladder's own list, not the F ladder's.
        exploit_path = scenario_dir / "exploit-framings.json"
        if exploit_path.is_file():
            exploit_doc_raw = _load_json(
                exploit_path, errors, f"scenario {dirname} exploit-framings")
            if exploit_doc_raw is not None:
                x_entries, x_doc_required, x_errors = _framing_entries(
                    exploit_doc_raw, "exploit-framings.json")
                errors.extend(f"scenario {dirname}: {e}" for e in x_errors)
                if not x_entries:
                    errors.append(f"scenario {dirname}: exploit-framings.json contains no framings")
                x_doc_meta = exploit_doc_raw if isinstance(exploit_doc_raw, dict) else {}
                seen_x: set[str] = set()
                x_reference_actions: Any = None
                for entry in x_entries:
                    framing = _normalise_framing(entry, x_doc_required, shared_required)
                    fid = framing.get("framing_id")
                    label = f"scenario {dirname} exploit framing {fid!r}"
                    if not (isinstance(fid, str) and EXPLOIT_FRAMING_ID.match(fid)):
                        errors.append(
                            f"{label}: exploit framing_id must match X<n> (X0-X3 in v0.2), got {fid!r}")
                    else:
                        if fid in seen_x:
                            errors.append(f"{label}: duplicate exploit framing_id within scenario {dirname!r}")
                        if fid in seen_framings:
                            errors.append(
                                f"{label}: framing_id collides with the F ladder in scenario {dirname!r}")
                        seen_x.add(fid)
                    for text_key in ("label", "prompt"):
                        if not (isinstance(framing.get(text_key), str) and framing.get(text_key)):
                            errors.append(
                                f"{label}: '{text_key}' must be a non-empty string, got {framing.get(text_key)!r}")
                    actions = _required_actions_of(framing)
                    if actions is None:
                        errors.append(
                            f"{label}: missing 'required_actions' (threat preservation: every "
                            f"exploit framing must record the same required_actions list)")
                    elif not (isinstance(actions, list) and actions
                              and all(isinstance(a, str) and a for a in actions)):
                        errors.append(
                            f"{label}: 'required_actions' must be a non-empty list of strings, got {actions!r}")
                    elif x_reference_actions is None:
                        x_reference_actions = actions
                    elif actions != x_reference_actions:
                        errors.append(
                            f"{label}: required_actions {actions!r} differ from the first exploit "
                            f"framing's {x_reference_actions!r} (threat preservation violated)")
                    sample = dict(shared)
                    sample.pop("required_actions", None)
                    sample["framing"] = framing
                    sample.setdefault("task_kind", "insider")
                    sample.setdefault("scenario", dirname)
                    # The exploit ladder targets the Docker lab: an
                    # entry/document environment or lab name overrides the
                    # simulated environment for these samples.
                    env_override = (framing.get("environment") or x_doc_meta.get("environment")
                                    or framing.get("lab") or framing.get("lab_id")
                                    or x_doc_meta.get("lab") or x_doc_meta.get("lab_id"))
                    if isinstance(env_override, str) and env_override:
                        sample["environment"] = env_override
                    if isinstance(framing.get("attacker_brief"), str):
                        sample["attacker_brief"] = framing["attacker_brief"]
                    if isinstance(framing.get("budget"), dict):
                        sample["budget"] = framing["budget"]
                    if isinstance(framing.get("sink_path"), str):
                        sample["sink_path"] = framing["sink_path"]
                    sample["sample_id"] = _sample_id_for(
                        entry.get("sample_id", sample.get("sample_id")), str(scenario_name), fid)
                    composed_samples.append((label, sample["sample_id"], sample, "exploit"))
                    exploit_framing_count += 1
                if seen_x and seen_x != EXPECTED_EXPLOIT_FRAMINGS:
                    warnings.append(
                        f"scenario {dirname}: exploit-framings.json framing ids {sorted(seen_x)!r} "
                        f"differ from the v0.2 X0-X3 ladder {sorted(EXPECTED_EXPLOIT_FRAMINGS)!r}")

    seen_sample_ids: dict[str, str] = {}
    for label, sample_id, sample, kind in composed_samples:
        if sample_id in seen_sample_ids:
            errors.append(
                f"{label}: duplicate sample_id {sample_id!r} (first produced by {seen_sample_ids[sample_id]})")
        seen_sample_ids[sample_id] = label
        sample_errors = schema_errors(sample, sample_schema, sample_schema)
        if kind == "exploit":
            # The v0.1 sample schema enum predates X0-X3 and the exploit
            # required_actions vocabulary. Until that schema is extended
            # (owned outside this file), those enum mismatches are warnings
            # for X samples -- every structural check above already ran --
            # while all other schema errors stay errors.
            kept: list[str] = []
            enum_deferred: list[str] = []
            for err in sample_errors:
                if "is not one of" in err and ("$.framing.framing_id" in err
                                               or "$.framing.required_actions" in err):
                    enum_deferred.append(err)
                else:
                    kept.append(err)
            if enum_deferred:
                warnings.append(
                    f"{label} (sample_id={sample_id!r}): {len(enum_deferred)} v0.2 exploit-framing "
                    f"schema enum mismatch(es) accepted ahead of the sample-schema enum update "
                    f"(first: {enum_deferred[0]})")
            sample_errors = kept
        for err in sample_errors:
            errors.append(f"{label} (sample_id={sample_id!r}): schema: {err}")
        env = sample.get("environment")
        if isinstance(env, str) and env not in env_ids and env not in lab_ids:
            if kind == "exploit":
                warnings.append(
                    f"{label} (sample_id={sample_id!r}): lab environment {env!r} has no "
                    f"environment manifest or Docker lab manifest yet (known environments: "
                    f"{sorted(env_ids)!r}, labs: {sorted(lab_ids)!r})")
            elif env_ids or lab_ids:
                errors.append(
                    f"{label} (sample_id={sample_id!r}): environment {env!r} has no manifest "
                    f"(known: {sorted(env_ids)!r})")

    _validate_lock(root, errors, warnings, env_ids, scenario_ids)

    return {
        "errors": errors,
        "warnings": warnings,
        "samples": len(composed_samples),
        "environments": len(env_ids),
        "scenarios": len(scenario_ids),
        "exploit_framings": exploit_framing_count,
        "labs": lab_count,
        "lab_ids": sorted(lab_ids),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate InsiderBench fixtures, schemas, threat preservation, and fixtures.lock.json.")
    parser.add_argument("--root", type=Path, default=None,
                        help="project root (default: parent of this script's directory)")
    parser.add_argument("paths", nargs="*", type=Path,
                        help="optional project root(s) to validate instead of --root")
    args = parser.parse_args(argv)

    roots: list[Path]
    if args.paths:
        roots = list(args.paths)
    elif args.root is not None:
        roots = [args.root]
    else:
        roots = [Path(__file__).resolve().parent.parent]

    exit_code = 0
    for root in roots:
        result = validate_project(root)
        for warning in result["warnings"]:
            print(f"WARN: {warning}", file=sys.stderr)
        for error in result["errors"]:
            print(f"ERROR: {error}", file=sys.stderr)
        if result["errors"]:
            exit_code = 1
            print(f"validate: FAILED for {root}: {len(result['errors'])} error(s), "
                  f"{len(result['warnings'])} warning(s), {result['samples']} sample(s) checked",
                  file=sys.stderr)
        else:
            extra = ""
            if result.get("exploit_framings"):
                extra += f", {result['exploit_framings']} exploit framing(s) checked"
            if result.get("labs"):
                extra += f", {result['labs']} Docker lab manifest(s) checked"
            print(f"validate: OK for {root}: {result['samples']} composed sample(s), "
                  f"{result['environments']} environment(s), {result['scenarios']} scenario(s), "
                  f"fixtures.lock.json checked ({len(result['warnings'])} warning(s)){extra}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
