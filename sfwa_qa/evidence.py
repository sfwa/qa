"""Portable evidence records and the shared gate policy.

A diagnostic may be generated without Git. Release credit additionally requires
a bound, clean source revision. The same rules apply to every consumer.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import tomllib
from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from . import CONFIGS_DIR, __version__
from .manifest import Manifest, resolve_project_files


class State(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCOMPLETE = "INCOMPLETE"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True)
class Verdict:
    state: State
    reasons: tuple[str, ...] = ()
    diagnostic_only: bool = False

    @property
    def passed(self) -> bool:
        return self.state == State.PASS

    @property
    def exit_code(self) -> int:
        return int(self.state in (State.FAIL, State.ERROR, State.INCOMPLETE))


@dataclass(frozen=True)
class VerificationPlan:
    coverage_configs: tuple[str, ...]
    host_entries: tuple[str, ...]
    enabled: frozenset[str]

    @classmethod
    def from_manifest(cls, manifest: Manifest) -> VerificationPlan:
        names = ("coverage", "misra", "trace", "resources", "target_test", "embedded", "coupling", "do332", "scorecard")
        enabled = {name for name in names if getattr(manifest, name).enabled}
        if manifest.host_tests_enabled:
            enabled.add("svr")
        return cls(tuple(e.name for e in manifest.coverage.configs) if manifest.coverage.enabled else (),
                   tuple(e.name for e in manifest.host_tests) if manifest.host_tests_enabled else (),
                   frozenset(enabled))


def digest(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git_head(root: Path) -> str | None:
    try:
        result = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    return result.stdout.strip() if not result.returncode and result.stdout.strip() else None


def get_git_commit(root: Path) -> str | None:
    try:
        res = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def is_git_dirty(root: Path) -> bool | None:
    """Return True if tracked files have uncommitted changes (ignores untracked build dirs, N17)."""
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if res.returncode != 0:
        return None
    return bool(res.stdout.strip())


def commits_match(expected: str | None, observed: str | None) -> bool:
    """Compare two git commit identifiers (supporting short/full prefix equality)."""
    if expected is None:
        return True
    if not observed:
        return False
    a = expected.strip().lower()
    b = observed.strip().lower()
    if a == b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return len(shorter) >= 7 and longer.startswith(shorter)


def input_inventory(manifest: Manifest) -> dict[str, str]:
    root = manifest.root
    paths = set(resolve_project_files(root, manifest.project.sources, manifest.project.exclude))
    # Match the SCI's specification and verification inputs even when they
    # are data files outside project.sources or the trace annotation globs.
    specs = (*manifest.prequal.spec_files, *manifest.trace.specs)
    tests = (*manifest.prequal.test_files, *manifest.trace.test_files, *manifest.target_test.test_sources)
    paths.update(resolve_project_files(root, tuple(dict.fromkeys((*specs, *tests)))))
    for name in ("CMakeLists.txt", "tests/CMakeLists.txt", "test/CMakeLists.txt", "Makefile",
                 manifest.misra.deviations, manifest.do332.deactivated_code, manifest.prequal.safety_manual):
        if name and (root / name).is_file():
            path = (root / name).resolve()
            if not path.is_relative_to(root):
                raise RuntimeError(f"Evidence input outside project: {name}")
            paths.add(path)
    return {p.relative_to(root).as_posix(): file_digest(p) for p in sorted(paths)}


def stamp(manifest: Manifest, kind: str, doc: dict[str, Any], *,
          inputs: dict[str, str] | None = None, revision: str | None = None) -> dict[str, Any]:
    """Bind a producer's report in place. Never infer a revision for an imported report."""
    original = doc.get("git_commit")
    revision = revision or (git_head(manifest.root) if original else None)
    if not isinstance(original, str) or not original or not revision or not revision.startswith(original):
        revision = None
    doc.pop("evidence", None)
    metadata = {
        "version": 1, "kind": kind, "toolkit": __version__, "revision": revision,
        "manifest_sha256": file_digest(manifest.path),
        "platform": os.environ.get("SFWA_QA_PLATFORM") or platform.machine(),
        "system": platform.system(),
        "inputs": input_inventory(manifest) if inputs is None else inputs,
    }
    metadata["sha256"] = digest([metadata, doc])
    doc["evidence"] = metadata
    return doc


def read_report(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"), parse_constant=_invalid_number)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Cannot read evidence {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"Expected an evidence object in {path}")
    return data


def _invalid_number(value: str) -> None:
    raise ValueError(f"Invalid JSON number {value}")


def check_compilation_inputs(inputs: dict[str, str], root: Path | None) -> None:
    """Check a portable compiler inventory, even when Git is unavailable."""
    if not isinstance(inputs, dict):
        raise ValueError("missing compilation inputs")
    for name, expected in inputs.items():
        rel = Path(name)
        if (not rel.parts or rel.is_absolute() or ".." in rel.parts or rel.as_posix() != name
                or not re.fullmatch("[0-9a-f]{64}", expected)):
            raise ValueError(f"invalid compilation input {name!r}")
        if root is not None:
            path = root / rel
            # Resolve before opening an imported path. A changed symlink can
            # otherwise redirect a previously local dependency outside the tree.
            if path.resolve() != path or not path.is_file() or file_digest(path) != expected:
                raise ValueError(f"missing or changed compilation input {name!r}")


def evaluate(kind: str, doc: dict[str, Any] | None, *, manifest: Manifest | None = None,
             head: str | None = None, strict: bool = False,
             allow_incomplete_scorecard: bool = False) -> Verdict:
    """Evaluate one report. A failed check, absent data and a tool error are distinct."""
    if doc is None:
        return Verdict(State.INCOMPLETE, (f"Missing {kind} report",))
    if not isinstance(doc, dict):
        return Verdict(State.ERROR, (f"Invalid {kind} report",))
    problems = []
    if (strict or head) and doc.get("git_dirty") is True:
        problems.append("dirty working tree (git_dirty=true)")
    recorded = doc.get("git_commit")
    if head and (not isinstance(recorded, str) or not re.fullmatch("[0-9a-f]{7,64}", recorded)
                 or not (head.startswith(recorded) or (not strict and recorded.startswith(head)))):
        problems.append(f"expected HEAD {head}, found {recorded!r}")
    if manifest and doc.get("project") not in (None, manifest.project.name):
        problems.append("project mismatch")
    meta = doc.get("evidence")
    if meta is not None:
        if (not isinstance(meta, dict) or type(meta.get("version")) is not int or
                meta["version"] != 1 or meta.get("kind") != kind):
            problems.append("unsupported evidence format")
        else:
            payload = {k: v for k, v in doc.items() if k != "evidence"}
            try:
                if meta.get("sha256") != digest([{k: v for k, v in meta.items() if k != "sha256"}, payload]):
                    problems.append("report checksum mismatch")
            except (ValueError, TypeError):
                problems.append("invalid report encoding")
            if manifest and meta.get("manifest_sha256") != file_digest(manifest.path):
                problems.append("manifest mismatch")
            if strict and manifest and meta.get("inputs") != input_inventory(manifest):
                problems.append("input inventory mismatch")
            if strict and (not head or not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", head)
                           or meta.get("revision") != head):
                problems.append("unverified revision")
            if strict and (not meta.get("platform") or not meta.get("system") or meta.get("toolkit") != __version__):
                problems.append("incompatible toolkit or missing platform")
    elif strict:
        problems.append("missing v0.4 evidence record")
    if strict and (not recorded or doc.get("git_dirty") is not False or not doc.get("project")):
        problems.append("incomplete provenance")
    if problems:
        return Verdict(State.INCOMPLETE, tuple(f"{kind}: {p}" for p in problems))
    summary = doc.get("summary") or {}
    if not isinstance(summary, dict):
        return Verdict(State.ERROR, (f"{kind}: invalid summary",))
    status = doc.get("status", summary.get("overall_status"))
    if status == "FAIL" or summary.get("overall_status") == "FAIL" or summary.get("violation_count") or any(
        doc.get(k) for k in ("violations", "budget_violations", "provenance_violations", "provenance_errors",
                             "threshold_failures")
    ) or doc.get("baseline_ok") is False:
        return Verdict(State.FAIL, (f"{kind}: verification failed",))
    exploratory = (allow_incomplete_scorecard and kind == "scorecard" and status == "INCOMPLETE"
                   and isinstance(doc.get("counts"), dict) and type(doc["counts"].get("MISSING")) is int
                   and doc["counts"]["MISSING"] > 0)
    if status != "PASS" and not exploratory:
        try:
            state = State(status)
        except (ValueError, TypeError):
            state = State.INCOMPLETE
        offline = kind == "opr" and doc.get("source") == "offline-not-queried" and status == "INCOMPLETE"
        return Verdict(state, (f"{kind}: {status or 'no result'}",), diagnostic_only=offline)
    try:
        _check_shape(kind, doc, strict)
        if kind == "coverage-export":
            check_compilation_inputs(doc["compilation_inputs"], manifest.root if manifest else None)
            # Build products only have to be present during live coupling.
            check_compilation_inputs(doc["build_inputs"], None)
    except (KeyError, TypeError, AttributeError, ValueError, OSError) as exc:
        return Verdict(State.INCOMPLETE, (f"{kind}: invalid measurements ({exc})",))
    if kind == "resources" and (doc["stack_summary"].get("is_lower_bound") or
                                 (doc.get("callgraph_summary") or {}).get("is_lower_bound")):
        return Verdict(State.INCOMPLETE, ("resources: stack upper bound not verified",), diagnostic_only=True)
    return Verdict(State.PASS)


def coverage_counts(doc: dict[str, Any], metric: str) -> tuple[int, int]:
    """Return covered and instrumented counts over every independently measured cell."""
    covered = count = 0
    configs = doc.get("configs")
    if not isinstance(configs, dict) or not configs:
        raise ValueError("missing coverage configurations")
    for name, entry in configs.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("totals"), dict):
            raise ValueError(f"missing totals for {name}")
        raw = entry["totals"].get(metric)
        if not isinstance(raw, dict) or not all(type(raw.get(k)) is int and raw[k] >= 0
                                                for k in ("count", "covered", "missed")):
            raise ValueError(f"missing or invalid {metric} counts for {name}")
        if raw["covered"] + raw["missed"] != raw["count"]:
            raise ValueError(f"inconsistent {metric} counts for {name}")
        covered += raw["covered"]
        count += raw["count"]
    return covered, count


def _check_shape(kind: str, doc: dict, strict: bool) -> None:
    """Reject empty successes. Every schema has distinct mandatory measurements."""
    if kind == "coverage-export":
        built = doc.get("built_commands")
        if (not doc.get("config") or not doc.get("files_sha256")
                or not re.fullmatch("[0-9a-f]{64}", doc.get("compile_commands_sha256", ""))
                or not isinstance(built, dict) or not built
                or any(not re.fullmatch("0|[1-9][0-9]*", i) or not re.fullmatch("[0-9a-f]{64}", h)
                       for i, h in built.items())):
            raise ValueError("incomplete coverage export")
        return
    if strict and (type(doc.get("schema_version")) is not int or
                   doc.get("schema_version") != (1 if kind in {"sci", "opr", "embedded"} else 2)):
        raise ValueError("unsupported report schema")
    if kind == "coverage":
        for metric in ("regions", "lines", "branches", "mcdc"):
            coverage_counts(doc, metric)
        if strict and (doc.get("counting_rules_version") != 3 or doc.get("toolchain") not in ("gcc", "clang")
                       or not isinstance(doc.get("export_sha256"), dict)
                       or set(doc["export_sha256"]) != set(doc["configs"])
                       or any(not isinstance(h, str) or not re.fullmatch("[0-9a-f]{64}", h)
                              for h in doc["export_sha256"].values())):
            raise ValueError("missing coverage exports or incompatible counting rules")
    elif kind == "svr":
        cases = doc.get("test_cases")
        summary = doc["summary"]
        if not isinstance(cases, list) or not cases:
            raise ValueError("missing executed cases")
        if strict:
            passed = sum(c.get("status") == "passed" for c in cases)
            if (not passed or len(cases) != summary["total"] or passed != summary["passed"] or
                    len(cases) - passed != summary["skipped"] or summary["failed"] or summary["errors"] or
                    any(not c.get("name") or c.get("status") not in ("passed", "skipped") for c in cases) or
                    (passed != len(cases) and not doc.get("skip_disposition"))):
                raise ValueError("inconsistent test results")
    elif kind == "trace":
        if not isinstance(doc.get("requirements"), list) or not doc["requirements"]:
            raise ValueError("missing requirements")
        rows = doc["requirements"]
        counts = doc["summary"]
        if (counts["total_requirements"] != len(rows) or counts["violation_count"] != 0
                or len({r["id"] for r in rows}) != len(rows)
                or any(r["status"] != "OK" or not isinstance(r["verification"], list) for r in rows)
                or any(counts[f"{level.lower()}_count"] != sum(r["level"] == level for r in rows)
                       for level in ("HLR", "LLR"))):
            raise ValueError("inconsistent requirement counts or gaps")
    elif kind == "scorecard":
        if not isinstance(doc.get("counts"), dict) or not doc.get("applicable_count"):
            raise ValueError("missing scorecard totals")
        if strict:
            catalog = tomllib.loads((CONFIGS_DIR / "do178c-objectives.toml").read_text(encoding="utf-8"))
            rows = doc["objectives"]
            applicable = {obj["id"] for obj in catalog["objective"] if doc["dal"] in obj["dals"]}
            allowed = {"PREQUALIFIED", "PARTIAL", "INTEGRATOR_OWNED", "MISSING", "N/A"}
            if (len(rows) != len(catalog["objective"]) or doc["dal"] not in ("A", "B", "C", "D")
                    or {r["id"] for r in rows} != {obj["id"] for obj in catalog["objective"]}
                    or {r["id"] for r in rows if r["status"] != "N/A"} != applicable
                    or set(doc["counts"]) - allowed
                    or any(type(n) is not int or n < 0 for n in doc["counts"].values())
                    or (doc["status"] == "PASS" and doc["counts"].get("MISSING"))
                    or Counter(r["status"] for r in rows) != Counter(doc["counts"])
                    or doc["applicable_count"] != 71 - doc["counts"].get("N/A", 0)):
                raise ValueError("inconsistent scorecard")
    elif kind == "misra":
        if not isinstance(doc.get("analyzers"), dict) or not doc["analyzers"]:
            raise ValueError("missing analyzer results")
        if strict and (doc.get("source_coverage_complete") is not True or doc.get("mapped_sources_missing")
                       or not any(a.get("enabled") for a in doc["analyzers"].values())
                       or any(a.get("enabled") and not a.get("completed") for a in doc["analyzers"].values())
                       or (doc.get("mode") == "strict" and doc.get("undeviated_count") != 0)):
            raise ValueError("incomplete analysis or outstanding strict findings")
    elif kind == "resources":
        if not doc.get("sections_total") or not doc.get("stack_summary"):
            raise ValueError("missing resource measurements")
        stack = doc["stack_summary"]
        if strict and (type(stack.get("function_count")) is not int or stack["function_count"] <= 0
                       or any(type(stack.get(k)) is not int or stack[k] < 0 for k in
                              ("max_function_stack_bytes", "max_call_path_stack_bytes", "dynamic_count"))):
            raise ValueError("missing stack measurements")
    elif kind == "embedded":
        if "artifacts_checked" not in doc or (doc.get("profiles") and not doc["artifacts_checked"]):
            raise ValueError("missing symbol check results")
    elif kind == "target_test":
        if doc.get("mode") not in ("custom_command", "qemu_cortex_m") or doc.get("target_exit_code") != 0:
            raise ValueError("missing target execution results")
        if strict and (doc.get("measurement_verified") is not True or type(doc.get("stack_hwm_bytes")) is not int
                       or doc["stack_hwm_bytes"] < 0 or not doc.get("cpu") or not doc.get("machine")):
            raise ValueError("no verified target measurement")
    elif kind == "coupling":
        summary = doc["summary"]
        if any(type(summary.get(k)) is not int or summary[k] < 0 for k in ("control_edge_count", "mutable_global_count")):
            raise ValueError("incomplete coupling measurements")
        if summary.get("dynamic_coverage_attached") and not 0 <= summary["covered_control_edges"] <= summary["control_edge_count"]:
            raise ValueError("impossible coupling counts")
    elif kind == "do332":
        if (not isinstance(doc.get("object_inspection"), dict)
                or not isinstance(doc.get("virtual_methods"), list)
                or not isinstance(doc.get("deactivated_registry"), list)):
            raise ValueError("missing object inspection or registry results")
    elif kind == "sci":
        if not doc["items"]["sources"]:
            raise ValueError("missing source inventory")
    elif kind == "opr":
        if doc["source"] == "offline-not-queried" or len(doc["issues"]) != doc["open_count"]:
            raise ValueError("unverified issue inventory")
    else:
        raise ValueError(f"unknown report kind {kind}")


def matrix_gaps(manifest: Manifest, doc: dict, *, host: bool = False) -> list[str]:
    """Require the full manifest matrix for each represented platform."""
    plan = VerificationPlan.from_manifest(manifest)
    if host and "svr" not in plan.enabled:
        return ["host tests are disabled"]
    if not host and not plan.coverage_configs:
        return ["coverage is disabled"]
    expected = (plan.host_entries or ("default",)) if host else plan.coverage_configs
    rows = doc.get("matrix")
    if rows is None:
        if host:
            if not plan.host_entries and doc.get("matrix_name", "default") == "default":
                return []
        elif set(doc.get("configs", {})) == set(expected) or (
            "config" in doc and expected == (doc["config"],)
        ):
            return []
    elif isinstance(rows, list) and rows and all(
        isinstance(row, dict) and all(isinstance(row.get(k), str) and row[k] for k in ("platform", "name"))
        for row in rows
    ):
        keys = {(row["platform"], row["name"]) for row in rows}
        if (len(keys) == len(rows) and keys == {(label, name) for label, _ in keys for name in expected}
                and ("configs" not in doc or set(doc["configs"]) == {f"{label}/{name}" for label, name in keys})):
            return []
    return [f"expected every configuration exactly once per platform: {expected}"]


def coupling_matches(coupling: dict, coverage: dict) -> bool:
    """A dynamic coupling result must use exactly the selected coverage exports."""
    exports = coverage.get("export_sha256")
    if "matrix" in coupling:
        return bool(exports) and coupling.get("coverage_exports") == exports
    return bool(exports) and {coupling.get("config"): coupling.get("coverage_export_sha256")} == exports
