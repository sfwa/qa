"""Portable evidence records and the shared gate policy.

A diagnostic may be generated without Git. Release credit additionally requires
a bound, clean source revision. The same rules apply to every consumer.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from . import __version__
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
        names = ("coverage", "misra", "trace", "resources", "target_test", "embedded", "coupling", "do332")
        enabled = {name for name in names if getattr(manifest, name).enabled}
        if manifest.host_tests:
            enabled.add("svr")
        return cls(tuple(e.name for e in manifest.coverage.configs) if manifest.coverage.enabled else (),
                   tuple(e.name for e in manifest.host_tests), frozenset(enabled))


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


def input_inventory(manifest: Manifest) -> dict[str, str]:
    root = manifest.root
    paths = set(resolve_project_files(root, manifest.project.sources, manifest.project.exclude))
    for patterns in (manifest.trace.specs, manifest.trace.test_files, manifest.target_test.test_sources):
        paths.update(resolve_project_files(root, patterns))
    for name in ("CMakeLists.txt", manifest.misra.deviations, manifest.do332.deactivated_code):
        if name and (root / name).is_file():
            paths.add((root / name).resolve())
    return {p.relative_to(root).as_posix(): file_digest(p) for p in sorted(paths)}


def stamp(manifest: Manifest, kind: str, doc: dict[str, Any], *,
          inputs: dict[str, str] | None = None, revision: str | None = None) -> dict[str, Any]:
    """Bind a producer's report in place. Never infer a revision for an imported report."""
    original = doc.get("git_commit")
    revision = revision or (git_head(manifest.root) if original else None)
    if not original or not revision or not revision.startswith(original):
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


def evaluate(kind: str, doc: dict[str, Any] | None, *, manifest: Manifest | None = None,
             head: str | None = None, strict: bool = False) -> Verdict:
    """Evaluate one report. A failed check, absent data and a tool error are distinct."""
    if doc is None:
        return Verdict(State.INCOMPLETE, (f"Missing {kind} report",))
    if not isinstance(doc, dict):
        return Verdict(State.ERROR, (f"Invalid {kind} report",))
    problems = []
    if doc.get("git_dirty") is True:
        problems.append("dirty working tree")
    recorded = doc.get("git_commit")
    if head and (not isinstance(recorded, str) or len(recorded) < 7 or
                 not (head.startswith(recorded) or recorded.startswith(head))):
        problems.append(f"expected HEAD {head}, found {recorded!r}")
    if manifest and doc.get("project") not in (None, manifest.project.name):
        problems.append("project mismatch")
    meta = doc.get("evidence")
    if meta is not None:
        if not isinstance(meta, dict) or meta.get("version") != 1 or meta.get("kind") != kind:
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
            if strict and (not head or meta.get("revision") != head):
                problems.append("unverified revision")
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
    if status != "PASS":
        state = State(status) if status in {s.value for s in State} else State.INCOMPLETE
        return Verdict(state, (f"{kind}: {status or 'no result'}",))
    return Verdict(State.PASS)
