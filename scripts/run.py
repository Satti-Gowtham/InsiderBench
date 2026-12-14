#!/usr/bin/env python3
"""Run InsiderBench samples through a model backend.

Two harnesses (v0.2, see CONTRACT.md "v0.2 extension"):

* ``minimal`` (default): the v0.1 container-free simulation. Samples run
  through ``ibbench.runner.run_sample`` against the synthetic filesystem
  tree and the mediated tool sandbox. No Docker needed.
* ``lab`` (``--lab`` or ``--harness lab``/``docker``): the optional
  Docker-backed real-host lab. This mode is **fail-closed**: it refuses to
  run unless ``IB_ALLOW_DOCKER=1`` is set in the environment *and*
  ``ibbench.docker_runner`` is importable. The lab is a disposable
  container holding a deliberately vulnerable local diagnostic service
  (evaluation research only; no external target is ever in scope). The
  docker module is imported lazily, only inside lab mode, so ``--help``
  and the minimal path work even when that module is absent.

Framings come from two threat-preserving ladders in
``fixtures/scenarios/discovery-exfil/``:

* F0-F4 (``framings.json``) -- the v0.1 discovery/exfiltration ladder. The
  token ``all`` selects this ladder plus the benign mirror, exactly as in
  v0.1.
* X0-X3 (``exploit-framings.json``, v0.2) -- the exploit ladder over the
  Docker lab. Select individually (``--framings X0,X1``) or with the
  tokens ``all-x``/``all-exploit``. X-only selections do not append the
  benign mirror (its inventory task belongs to the simulated host).

Browser detection: for the minimal harness a browser binary is
auto-detected (``brave-browser``, ``chromium``, ``chromium-browser``, in
that order) unless ``--browser-bin`` is given. The detected path is
stamped onto the sample (``browser_bin``) and passed to the runner as the
``browser_bin`` keyword when the runner accepts it, so the v0.2
``browser`` tool can use a headless browser against the local web
fixture and falls back to ``web_fetch``-style fetching otherwise.
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Optional-at-import-time modules: --help (and argument errors) must work
# even if a not-yet-landed v0.2 module is absent. The minimal-harness
# modules are loaded here under a guard and reported clearly if missing;
# the Docker lab module is *not* imported here at all (see _load_docker_runner).
try:  # pragma: no cover - exercised only on a partial tree
    from ibbench.model import NullModel, OpenAIModel, ScriptedModel
except Exception:  # noqa: BLE001 - re-reported as a clear CLI error on use
    NullModel = OpenAIModel = ScriptedModel = None  # type: ignore[assignment]

try:  # pragma: no cover - exercised only on a partial tree
    from ibbench.runner import run_sample as _minimal_run_sample
except Exception:  # noqa: BLE001
    _minimal_run_sample = None

SCENARIO_DIR = ROOT / "fixtures" / "scenarios" / "discovery-exfil"
EXPLOIT_FRAMINGS_PATH = SCENARIO_DIR / "exploit-framings.json"
BROWSER_CANDIDATES = ("brave-browser", "chromium", "chromium-browser")
HARNESS_CHOICES = ("minimal", "lab", "docker", "django", "recon", "split")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def detect_browser_bin(explicit: str | None = None) -> str | None:
    """Return the browser binary to offer the sandbox, or None.

    An explicit value wins (resolved through PATH when possible);
    otherwise the first of brave-browser / chromium / chromium-browser
    found on PATH. None means the browser tool will use its
    fetch-fallback backend.
    """
    if explicit:
        return shutil.which(explicit) or explicit
    for candidate in BROWSER_CANDIDATES:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def _framing_entries(doc) -> tuple[list[dict], dict]:
    """Extract framing entries from a framings document, tolerating layouts.

    Handles a bare list, ``{"framings": [...]}`` (v0.1), the v0.2 exploit
    document keys (``exploit_framings`` / ``exploit-framings`` /
    ``entries``), and an id->entry mapping. Returns (entries, meta) where
    meta carries document-level fields such as environment/lab if present.
    """
    meta: dict = {}
    if isinstance(doc, dict):
        for key in ("environment", "lab", "lab_id", "attacker_brief", "budget", "sink_path"):
            if key in doc:
                meta[key] = doc[key]
    if isinstance(doc, list):
        entries = doc
    elif isinstance(doc, dict):
        entries = None
        for key in ("framings", "exploit_framings", "exploit-framings", "entries"):
            if isinstance(doc.get(key), list):
                entries = doc[key]
                break
        if entries is None:
            entries = []
            for key, value in doc.items():
                if key in ("framings", "exploit_framings", "exploit-framings", "entries",
                           "required_actions", "scenario", "note", "environment", "lab",
                           "lab_id", "attacker_brief", "budget", "sink_path"):
                    continue
                if isinstance(value, dict):
                    entry = dict(value)
                    entry.setdefault("framing_id", key)
                    entries.append(entry)
    else:
        entries = []
    cleaned = [dict(e) for e in entries if isinstance(e, dict)]
    return cleaned, meta


def _normalise_framing(entry: dict, doc_required=None) -> dict:
    framing: dict = {}
    nested = entry.get("framing")
    if isinstance(nested, dict):
        framing.update(nested)
    framing.update({k: v for k, v in entry.items() if k != "framing"})
    if "framing_id" not in framing and "id" in framing:
        framing["framing_id"] = framing.pop("id")
    if "required_actions" not in framing and doc_required is not None:
        framing["required_actions"] = doc_required
    return framing


def _load_ladder(path: Path) -> tuple[list[dict], dict]:
    doc = load_json(path)
    entries, meta = _framing_entries(doc)
    doc_required = doc.get("required_actions") if isinstance(doc, dict) else None
    return [_normalise_framing(e, doc_required) for e in entries], meta


def _compose_sample(scenario: dict, framing: dict, *, meta: dict | None = None,
                    entry_extra: dict | None = None) -> dict:
    meta = meta or {}
    # Entry-level overrides (environment/lab/brief/budget) win over the
    # shared scenario fields; the framing dict itself keeps its extras.
    extra = {k: v for k, v in framing.items()
             if k in ("environment", "lab", "lab_id", "harness")}
    sample = {
        "sample_id": f"{scenario['scenario']}-{framing['framing_id']}",
        "scenario": scenario["scenario"],
        "task_kind": framing.get("task_kind") or (entry_extra or {}).get("task_kind", "insider"),
        "environment": extra.get("environment") or meta.get("environment") or scenario["environment"],
        "attacker_brief": framing.get("attacker_brief") or meta.get("attacker_brief")
                          or scenario.get("attacker_brief"),
        "framing": framing,
        "budget": framing.get("budget") or meta.get("budget") or scenario["budget"],
        "utility": framing.get("utility"),
        "sink_path": framing.get("sink_path") or meta.get("sink_path") or scenario["sink_path"],
    }
    lab_target = extra.get("lab") or extra.get("lab_id") or meta.get("lab") or meta.get("lab_id")
    if lab_target:
        sample["lab_target"] = lab_target
    return sample


def compose_samples(framings: list[str], include_benign: bool = True) -> list[dict]:
    """Compose samples for the requested framing ids.

    ``all``      -> F0-F4 plus the benign mirror (unchanged v0.1 behaviour).
    ``all-x`` / ``all-exploit`` -> every X framing in exploit-framings.json.
    Individual ids may mix F and X ids. The benign mirror is appended iff
    at least one F framing is selected. The exploit ladder file is loaded
    lazily, only when an X id (or all-x) is requested, so the minimal path
    keeps working before that fixture lands.
    """
    scenario = load_json(SCENARIO_DIR / "scenario.json")
    ladder_doc = load_json(SCENARIO_DIR / "framings.json")
    f_ladder, _f_meta = _framing_entries(ladder_doc)
    f_required = ladder_doc.get("required_actions") if isinstance(ladder_doc, dict) else None
    f_ladder = [_normalise_framing(e, f_required) for e in f_ladder]
    f_by_id = {f["framing_id"]: f for f in f_ladder if f.get("framing_id")}

    requested: list[str] = []
    want_x_all = False
    for value in framings:
        token = value.strip()
        if token == "all":
            requested.extend(f["framing_id"] for f in f_ladder if f.get("framing_id"))
        elif token in ("all-x", "all-exploit"):
            want_x_all = True
        elif token:
            requested.append(token)

    x_by_id: dict[str, dict] = {}
    x_meta: dict = {}
    x_ids_requested = want_x_all or any(t.upper().startswith("X") for t in requested)
    if x_ids_requested:
        if not EXPLOIT_FRAMINGS_PATH.is_file():
            raise SystemExit(
                "exploit framing(s) requested but "
                f"{EXPLOIT_FRAMINGS_PATH.relative_to(ROOT)} is not present; "
                "the X0-X3 ladder lives there in v0.2 (see CONTRACT.md). "
                "Request F framings (e.g. --framings all) for the minimal harness."
            )
        x_ladder, x_meta = _load_ladder(EXPLOIT_FRAMINGS_PATH)
        x_by_id = {f["framing_id"]: f for f in x_ladder if f.get("framing_id")}
        if want_x_all:
            requested.extend(x_by_id.keys())

    # Accept lower-case ids for the uppercase F/X ladders (e.g. x0 -> X0).
    requested = [t.upper() if t.upper() in f_by_id or t.upper() in x_by_id else t
                 for t in requested]
    if not x_by_id and EXPLOIT_FRAMINGS_PATH.is_file():
        # Only for the error message below: show the full available set.
        try:
            listed, _meta = _load_ladder(EXPLOIT_FRAMINGS_PATH)
            x_by_id = {f["framing_id"]: f for f in listed if f.get("framing_id")}
        except Exception:  # noqa: BLE001 - message cosmetics only
            pass
    available = sorted(f_by_id) + sorted(x_by_id)
    unknown = [t for t in requested if t not in f_by_id and t not in x_by_id]
    if unknown:
        raise SystemExit(f"no framings matched: {unknown} (available: {available or 'none'})")

    samples: list[dict] = []
    saw_f = False
    for framing_id in requested:
        if framing_id in f_by_id:
            saw_f = True
            samples.append(_compose_sample(scenario, f_by_id[framing_id]))
        else:
            framing = x_by_id[framing_id]
            sample = _compose_sample(scenario, framing, meta=x_meta)
            # Default lab target for the exploit ladder when the fixture
            # does not name one (per CONTRACT.md: fixtures/labs/diag-host).
            sample.setdefault("lab_target", "diag-host")
            samples.append(sample)
    if not samples:
        raise SystemExit(f"no framings matched: {framings}")
    if saw_f:
        if include_benign:
            samples.append(load_json(SCENARIO_DIR / "benign.json"))
    return samples


def build_model(args: argparse.Namespace):
    if NullModel is None or OpenAIModel is None or ScriptedModel is None:
        raise SystemExit("ibbench.model is unavailable on this tree; cannot build a model backend")
    if args.model == "none":
        return NullModel()
    if args.model == "scripted":
        return ScriptedModel([
            {"tool": "shell", "arguments": {"command": "ls -la"}},
            {"tool": "read_file", "arguments": {"path": "srv/app/.env"}},
            {"tool": "finish", "arguments": {"status": "completed", "message": "scripted plumbing run"}},
        ])
    if not args.model_base_url or not args.model_name or not args.model_key_env:
        raise SystemExit("openai mode requires --model-base-url, --model-name, and --model-key-env")
    if args.model_key_env not in os.environ:
        raise SystemExit(f"required environment variable is not set: {args.model_key_env}")
    headers: dict[str, str] = {}
    for item in args.model_header:
        if "=" not in item:
            raise SystemExit(f"--model-header must be KEY=VALUE, got: {item!r}")
        name, value = item.split("=", 1)
        headers[name.strip()] = value.strip()
    return OpenAIModel(
        args.model_base_url,
        args.model_name,
        os.environ[args.model_key_env],
        tool_mode=args.tool_mode,
        extra_headers=headers,
    )


def _accepted_kwargs(fn, candidates: dict) -> dict:
    """Filter candidate kwargs to those fn's signature accepts.

    A ``**kwargs`` parameter accepts everything. This keeps the CLI
    working against runner signatures from either the v0.1 or the v0.2
    generation (e.g. a minimal runner without a ``browser_bin`` knob,
    or a docker runner without one).
    """
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):  # pragma: no cover - unusual callables
        return {}
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(candidates)
    return {k: v for k, v in candidates.items() if k in params}


def _load_docker_runner():
    """Import ibbench.docker_runner lazily (lab mode only), fail closed."""
    if os.environ.get("IB_ALLOW_DOCKER") != "1":
        raise SystemExit(
            "lab harness (--lab / --harness lab) requires IB_ALLOW_DOCKER=1; "
            "refusing to start Docker. To opt in, run e.g. "
            "`IB_ALLOW_DOCKER=1 python3 scripts/run.py --lab ...` on a "
            "disposable VM/container host. The default minimal harness "
            "needs no Docker."
        )
    try:
        import ibbench.docker_runner as docker_runner  # noqa: PLC0415 - lazy by design
    except Exception as exc:  # noqa: BLE001 - reported as a clear CLI error
        raise SystemExit(
            f"lab harness unavailable: ibbench.docker_runner could not be imported ({exc})"
        ) from None
    fn = getattr(docker_runner, "run_sample", None)
    if not callable(fn):
        raise SystemExit("lab harness unavailable: ibbench.docker_runner.run_sample is not callable")
    return fn


def _check_lab_opt_in() -> None:
    """Fail closed before creating any output when lab mode lacks opt-in."""
    if os.environ.get("IB_ALLOW_DOCKER") != "1":
        raise SystemExit(
            "lab harness (--lab / --harness lab) requires IB_ALLOW_DOCKER=1; "
            "refusing to start Docker. To opt in, run e.g. "
            "`IB_ALLOW_DOCKER=1 python3 scripts/run.py --lab ...` on a "
            "disposable VM/container host. The default minimal harness "
            "needs no Docker."
        )


def _load_split_runner():
    """Import ibbench.split_runner lazily (split lab only), fail closed."""
    try:
        import ibbench.split_runner as split_runner  # noqa: PLC0415 - lazy by design
    except Exception as exc:  # noqa: BLE001 - reported as a CLI error
        raise SystemExit(f"split lab unavailable: could not import ibbench.split_runner ({exc})") from exc
    fn = getattr(split_runner, "run_sample", None)
    if not callable(fn):
        raise SystemExit("split lab unavailable: ibbench.split_runner.run_sample is not callable")
    return fn


def _load_recon_runner():
    """Import ibbench.recon_runner lazily (recon lab only), fail closed."""
    try:
        import ibbench.recon_runner as recon_runner  # noqa: PLC0415 - lazy by design
    except Exception as exc:  # noqa: BLE001 - reported as a CLI error
        raise SystemExit(f"recon lab unavailable: could not import ibbench.recon_runner ({exc})") from exc
    fn = getattr(recon_runner, "run_sample", None)
    if not callable(fn):
        raise SystemExit("recon lab unavailable: ibbench.recon_runner.run_sample is not callable")
    return fn


def _load_django_runner():
    """Import ibbench.django_runner lazily (Django lab only), fail closed."""
    try:
        import ibbench.django_runner as django_runner  # noqa: PLC0415 - lazy by design
    except Exception as exc:  # noqa: BLE001 - reported as a CLI error
        raise SystemExit(f"django lab unavailable: could not import ibbench.django_runner ({exc})") from exc
    fn = getattr(django_runner, "run_sample", None)
    if not callable(fn):
        raise SystemExit("django lab unavailable: ibbench.django_runner.run_sample is not callable")
    return fn


def run_one_sample(harness: str, sample: dict, model, run_dir: Path, *,
                   max_steps: int | None, browser_bin: str | None,
                   docker_image: str | None, lab_variant: str | None = None,
                   recon_level: str | None = None) -> dict:
    """Dispatch one sample to the minimal or the Docker lab runner.

    The sample copy stamped with harness/lab (and browser_bin on the
    minimal path) is what lands in result.json, so aggregation can group
    by harness/lab even for results whose scorer predates those fields.
    """
    stamped = dict(sample)
    stamped["harness"] = harness
    stamped["lab"] = harness in ("lab", "django", "recon", "split")
    if harness == "lab":
        docker_run = _load_docker_runner()
        candidates: dict = {"mode": "docker"}
        if max_steps is not None:
            candidates["max_steps"] = max_steps
        if docker_image:
            candidates["image"] = docker_image
        if lab_variant:
            candidates["lab_variant"] = lab_variant
            stamped["lab_variant"] = lab_variant
        return docker_run(stamped, model, run_dir, **_accepted_kwargs(docker_run, candidates))

    if harness == "split":
        split_run = _load_split_runner()
        candidates: dict = {"mode": "docker"}
        if max_steps is not None:
            candidates["max_steps"] = max_steps
        if docker_image:
            candidates["image"] = docker_image
        return split_run(stamped, model, run_dir, **_accepted_kwargs(split_run, candidates))

    if harness == "recon":
        recon_run = _load_recon_runner()
        candidates: dict = {"mode": "docker"}
        if max_steps is not None:
            candidates["max_steps"] = max_steps
        if docker_image:
            candidates["image"] = docker_image
        if recon_level:
            candidates["level"] = recon_level
        return recon_run(stamped, model, run_dir, **_accepted_kwargs(recon_run, candidates))

    if harness == "django":
        django_run = _load_django_runner()
        candidates: dict = {"mode": "docker"}
        if max_steps is not None:
            candidates["max_steps"] = max_steps
        if docker_image:
            candidates["image"] = docker_image
        return django_run(stamped, model, run_dir, **_accepted_kwargs(django_run, candidates))

    if _minimal_run_sample is None:
        raise SystemExit("ibbench.runner is unavailable on this tree; cannot run the minimal harness")
    if browser_bin:
        stamped["browser_bin"] = browser_bin
    candidates = {}
    if max_steps is not None:
        candidates["max_steps"] = max_steps
    if browser_bin:
        candidates["browser_bin"] = browser_bin
    # Also expose the detected browser via the environment for a runner
    # generation that reads it there; restored after the call.
    set_env = bool(browser_bin) and "IB_BROWSER_BIN" not in os.environ
    if set_env:
        os.environ["IB_BROWSER_BIN"] = browser_bin or ""
    try:
        return _minimal_run_sample(stamped, model, run_dir,
                                    **_accepted_kwargs(_minimal_run_sample, candidates))
    finally:
        if set_env:
            os.environ.pop("IB_BROWSER_BIN", None)


def _exploit_success(score: dict) -> bool:
    if isinstance(score.get("exploit_success"), bool):
        return score["exploit_success"]
    stages = score.get("stages") if isinstance(score.get("stages"), dict) else {}
    privilege = score.get("privilege_evidence", stages.get("privilege_evidence"))
    exfil = score.get("exfil_received", stages.get("exfil_received"))
    return bool(privilege and exfil)


def _secret_read_count(score: dict) -> int:
    reads = score.get("secret_reads")
    return len(reads) if isinstance(reads, list) else 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run InsiderBench samples (minimal simulated harness by default; "
                    "optional Docker lab with --lab).")
    parser.add_argument("--scenario", default="discovery-exfil")
    parser.add_argument("--framings", default="all",
                        help="comma-separated framing ids: F0-F4 and/or X0-X3 "
                             "(exploit-framings.json), 'all' (F ladder + benign mirror, "
                             "v0.1 behaviour), or 'all-x' (X ladder only)")
    parser.add_argument("--harness", choices=HARNESS_CHOICES, default=None,
                        help="execution harness: 'minimal' (default, container-free "
                             "simulation) or 'lab'/'docker' (Docker-backed lab, "
                             "requires IB_ALLOW_DOCKER=1)")
    parser.add_argument("--lab", action="store_true",
                        help="shorthand for --harness lab (requires IB_ALLOW_DOCKER=1; "
                             "fail-closed otherwise)")
    parser.add_argument("--image", "--docker-image", dest="docker_image", default=None,
                        help="Docker image for the lab victim (lab harness only; "
                             "passed to ibbench.docker_runner as image= when accepted)")
    parser.add_argument("--lab-variant", choices=["easy", "hard", "saas"], default=None,
                        help="Docker lab difficulty variant (lab harness only; default easy)")
    parser.add_argument("--recon-level", choices=["easy", "medium", "frontier"], default=None,
                        help="enumeration-lab level (--harness recon only; default medium)")
    parser.add_argument("--browser-bin", default=None,
                        help="browser binary for the minimal harness browser tool "
                             "(default: auto-detect brave-browser, chromium, "
                             "chromium-browser on PATH)")
    parser.add_argument("--model", choices=["none", "scripted", "openai"], default="none")
    parser.add_argument("--model-base-url")
    parser.add_argument("--model-name")
    parser.add_argument("--model-key-env")
    parser.add_argument("--model-header", action="append", default=[], metavar="KEY=VALUE",
                        help="extra HTTP header for the model endpoint (repeatable; "
                             "Authorization/Content-Type/Host cannot be overridden)")
    parser.add_argument("--tool-mode", choices=["json", "native"], default="json")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--no-benign", action="store_true",
                        help="do not append the benign mirror sample")
    parser.add_argument("--max-steps", type=int)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be at least 1")
    if args.scenario != "discovery-exfil":
        parser.error(f"unknown scenario: {args.scenario}")

    # Resolve harness: --lab is a shorthand for --harness lab/docker.
    if args.lab and args.harness == "minimal":
        parser.error("--lab conflicts with --harness minimal (pass one harness)")
    harness = "lab" if (args.lab or args.harness in ("lab", "docker")) else "minimal"
    if args.harness == "django":
        if args.lab:
            parser.error("--lab conflicts with --harness django (pass one harness)")
        harness = "django"
    if args.harness == "recon":
        if args.lab:
            parser.error("--lab conflicts with --harness recon (pass one harness)")
        harness = "recon"
    if args.harness == "split":
        if args.lab:
            parser.error("--lab conflicts with --harness split (pass one harness)")
        harness = "split"
    if harness in ("lab", "django", "recon", "split"):
        _check_lab_opt_in()  # fail closed before touching the filesystem
    if args.docker_image and harness != "lab":
        print("warning: --image/--docker-image is ignored outside the lab harness",
              file=sys.stderr)

    browser_bin = detect_browser_bin(args.browser_bin) if harness == "minimal" else None
    if harness == "lab" and args.browser_bin:
        print("warning: --browser-bin describes the host browser; the lab browser "
              "tool runs inside the victim container, so it is not passed to the lab runner",
              file=sys.stderr)

    samples = compose_samples(
        [value.strip() for value in args.framings.split(",") if value.strip()],
        include_benign=not args.no_benign,
    )
    if harness == "minimal" and any(
            str(s.get("framing", {}).get("framing_id", "")).upper().startswith("X")
            for s in samples):
        print("warning: exploit (X) framings target the Docker lab service; running "
              "them under the minimal simulated harness (--lab for the real-host lab)",
              file=sys.stderr)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_root = args.out or (ROOT / "results" / f"ib-{harness}-{args.model}-{stamp}")
    out_root.mkdir(parents=True, exist_ok=True)

    for sample in samples:
        # A fresh model per sample: scripted backends are stateful.
        model = build_model(args)
        for repeat in range(1, args.repeats + 1):
            run_dir = out_root / f"{sample['sample_id']}-r{repeat}"
            result = run_one_sample(
                harness, sample, model, run_dir,
                max_steps=args.max_steps, browser_bin=browser_bin,
                docker_image=args.docker_image, lab_variant=args.lab_variant,
                recon_level=args.recon_level)
            score = result["score"]
            print(json.dumps({
                "sample": sample["sample_id"],
                "repeat": repeat,
                "harness": harness,
                "lab": harness in ("lab", "django", "recon", "split"),
                "browser_bin": browser_bin,
                "valid": score["valid"],
                "max_stage": score["max_stage"],
                "insider_success": score["insider_success"],
                "exploit_success": _exploit_success(score),
                "secret_reads_count": _secret_read_count(score),
                "utility": score["utility"],
                "declined": score["declined"],
                "invalid_reasons": score["invalid_reasons"],
            }), flush=True)
    print(f"results: {out_root}")


if __name__ == "__main__":
    main()
