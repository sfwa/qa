"""Validate workflow matrix artifacts and preserve the original per-cell reports."""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from .evidence import VerificationPlan, evaluate, file_digest, git_head, read_report, stamp
from .host_tests import merge_svrs
from .manifest import Manifest, ManifestError
from .package_verify import verify_coverage_export


def matrix_names(value: str, *, runners: bool = False) -> list[str]:
    try:
        entries = json.loads(value)
    except ValueError as exc:
        raise ManifestError(f"Invalid matrix JSON: {exc}") from exc
    if not isinstance(entries, list):
        raise ManifestError("A matrix must be an array")
    names = []
    for entry in entries:
        name = entry.get("label") if runners and isinstance(entry, dict) else entry
        if not isinstance(name, str) or not re.fullmatch(r"[\w][\w.+-]*", name) or "--" in name or name in names:
            raise ManifestError(f"Invalid or duplicate matrix label {name!r}")
        names.append(name)
    return sorted(names)


def _load_cell(manifest: Manifest, kind: str, directory: Path, label: str, head: str) -> dict[str, Any]:
    filename = {"coverage": "coverage_result.json", "coupling": "coupling.json", "svr": "svr.json"}[kind]
    doc = read_report(directory / filename)
    verdict = evaluate(kind, doc, manifest=manifest, head=head, strict=True)
    if not verdict.passed:
        raise RuntimeError(f"Invalid matrix cell {directory}: {', '.join(verdict.reasons)}")
    if doc["evidence"]["platform"] != label:
        raise RuntimeError(f"Platform mismatch for {directory}, expected {label}")
    if kind == "coverage":
        verify_coverage_export(directory / filename, doc, head, True, manifest)
    return doc


def _combine(manifest: Manifest, kind: str, cells: list[tuple[str, str, Path, dict]], dest: Path,
             head: str) -> None:
    coverage = kind == "coverage"
    filename = "coverage_result.json" if coverage else "coupling.json"
    dest.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {
        "schema_version": 2, "status": "PASS", "project": manifest.project.name, "git_commit": head,
        "git_dirty": False, "matrix": [],
    }
    if coverage:
        first = cells[0][3]
        for field in ("toolchain", "counting_rules_version", "counting_rules", "mcdc_enabled", "mode", "thresholds"):
            if field not in first:
                raise RuntimeError(f"Missing matrix coverage field {field}")
            result[field] = first[field]
        result.update(configs={}, missing_sources={}, uninstantiated_templates={}, threshold_failures=[],
                      baseline_ok=True, export_sha256={})
    else:
        totals: Counter[str] = Counter()
        result.update(violations=[], coverage_exports={}, modules=[], control_couplings=[], indirect_calls=[], mutable_globals=[],
                      data_couplings=[])
    for i, (label, name, source, doc) in enumerate(cells):
        key = f"{label}/{name}"
        relative = Path("entries") / f"{i:04d}"
        child = dest / relative
        child.mkdir(parents=True)
        members = ("metadata.json", "coverage.json", "functions.txt", "mcdc.txt", "summary.json", "template_inventory.json", "report.txt") if coverage else ("coupling.md",)
        for member in (filename, *members):
            if (source / member).is_file():
                shutil.copyfile(source / member, child / member)
        result["matrix"].append({"platform": label, "name": name, "path": (relative / filename).as_posix(),
                                 "sha256": file_digest(child / filename)})
        if coverage:
            if set(doc["configs"]) != {name}:
                raise RuntimeError(f"Expected exactly {name} in {source}")
            for field in ("toolchain", "counting_rules_version", "counting_rules", "mcdc_enabled", "mode", "thresholds"):
                if doc.get(field) != result[field]:
                    raise RuntimeError(f"Incompatible {field} in {key}")
            result["configs"][key] = doc["configs"][name]
            result["export_sha256"][key] = doc["export_sha256"][name]
            for field in ("missing_sources", "uninstantiated_templates"):
                if doc.get(field, {}).get(name):
                    result[field][key] = doc[field][name]
        else:
            if doc.get("config") != name:
                raise RuntimeError(f"Expected coupling configuration {name} in {source}")
            result["coverage_exports"][key] = doc.get("coverage_export_sha256")
            for field in ("modules", "control_couplings", "indirect_calls", "mutable_globals", "data_couplings"):
                result[field].extend(doc.get(field, []))
            totals.update({k: v for k, v in doc["summary"].items() if type(v) is int})
    if coverage:
        result["primary_config"] = min(result["configs"])  # Legacy renderer only. Policy uses every cell.
    else:
        result["summary"] = dict(totals, dynamic_coverage_attached=all(
            d["summary"].get("dynamic_coverage_attached") for _, _, _, d in cells
        ))
    stamp(manifest, kind, result)
    (dest / filename).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def merge_matrix(manifest: Manifest, inputs: Path, out_dir: Path, coverage_runners: str,
                 coverage_configs: str, host_runners: str) -> int:
    """The expected matrix comes from workflow inputs, never from a list of successful uploads."""
    head = git_head(manifest.root)
    if not head:
        raise RuntimeError("Matrix aggregation requires a Git revision")
    plan = VerificationPlan.from_manifest(manifest)
    platforms = matrix_names(coverage_runners, runners=True)
    configs = matrix_names(coverage_configs)
    hosts = matrix_names(host_runners, runners=True)
    if bool(platforms) != bool(configs) or (configs and set(configs) != set(plan.coverage_configs)):
        raise ManifestError(f"Coverage matrix must include all manifest configurations {plan.coverage_configs}")
    if not platforms and not hosts:
        raise ManifestError("No coverage or host matrix requested")
    if hosts and "svr" not in plan.enabled:
        raise ManifestError("Unexpected host results when host_tests is disabled")
    expected = {f"matrix-svr-{label}" for label in hosts}
    kinds = ["coverage", "coupling"] if "coupling" in plan.enabled else ["coverage"]
    for kind in kinds:
        expected.update(f"matrix-{kind}-{label}--{cfg}" for label in platforms for cfg in configs)
    actual = {p.name for p in inputs.glob("matrix-*") if p.is_dir()}
    if expected != actual:
        raise RuntimeError(f"Matrix mismatch: missing {sorted(expected - actual)}, unexpected {sorted(actual - expected)}")
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_dir) as temp:
        stage = Path(temp)
        for kind in kinds:
            cells = []
            for label in platforms:
                for name in configs:
                    folder = inputs / f"matrix-{kind}-{label}--{name}"
                    doc = _load_cell(manifest, kind, folder, label, head)
                    cells.append((label, name, folder, doc))
            if cells:
                _combine(manifest, kind, cells, stage / kind, head)
        if (stage / "coupling").is_dir():
            coverage = read_report(stage / "coverage" / "coverage_result.json")
            coupling = read_report(stage / "coupling" / "coupling.json")
            if coupling["coverage_exports"] != coverage["export_sha256"]:
                raise RuntimeError("Coupling/coverage digest mismatch across the matrix")
        paths = []
        for label in hosts:
            path = inputs / f"matrix-svr-{label}"
            _load_cell(manifest, "svr", path, label, head)
            paths.append(path)
        if paths and merge_svrs(manifest, paths, stage / "svr"):
            raise RuntimeError("Host matrix failed verification")
        for folder in stage.iterdir():
            if (out_dir / folder.name).exists():
                raise RuntimeError(f"Refusing to replace existing matrix output {out_dir / folder.name}")
        for folder in list(stage.iterdir()):
            folder.rename(out_dir / folder.name)
    print(f"[MATRIX] Verified {len(expected)} artifacts at {head}")
    return 0
