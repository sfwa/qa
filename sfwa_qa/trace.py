"""Requirements-as-code & bidirectional traceability verifier (DO-178C Table A-3/A-4/A-5/A-7)."""

from __future__ import annotations

import fnmatch
import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .coverage import get_git_commit
from .manifest import Manifest, ManifestError, resolve_project_files

VALID_LEVELS = frozenset({"HLR", "LLR", "CON"})
VALID_VERIFICATION_METHODS = frozenset({"test", "analysis", "inspection", "demonstration"})
VALID_TEST_TYPES = frozenset({"normal", "robustness"})
COMPILED_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})

IMPLEMENTS_RE = re.compile(r"@implements\s+([A-Z][A-Z0-9_-]*(?:\s*,\s*[A-Z][A-Z0-9_-]*)*)")
VERIFIES_RE = re.compile(
    r"@verifies\s+([A-Z][A-Z0-9_-]*(?:\s*,\s*[A-Z][A-Z0-9_-]*)*)(?:\s*\[([^\]]+)\])?"
)
INLINE_LINK_RE = re.compile(r"^([^\[\]]+?)(?:\s*\[([^\]]+)\])?$")


@dataclass(frozen=True)
class Requirement:
    id: str
    level: str
    title: str
    text: str
    rationale: str
    verification: tuple[str, ...]
    test_types: tuple[str, ...]
    parent: str | None
    spec_ref: str | None
    source_spec_file: str
    explicit_implements: tuple[str, ...] = ()
    explicit_verifies: tuple[str, ...] = ()


@dataclass(frozen=True)
class TraceLink:
    file: str
    line: int
    req_id: str
    kind: str  # "implements" | "verifies"
    test_types: tuple[str, ...] = ()


def load_requirements(manifest: Manifest) -> tuple[Requirement, ...]:
    spec_paths = resolve_project_files(manifest.root, manifest.trace.specs)
    if not spec_paths:
        raise ManifestError(f"No requirement specification files matched trace.specs={list(manifest.trace.specs)}")

    reqs: list[Requirement] = []
    seen_ids: set[str] = set()
    root_res = manifest.root.resolve()

    for spath in spec_paths:
        rel_spec = spath.relative_to(root_res).as_posix()
        try:
            data = tomllib.loads(spath.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ManifestError(f"Failed to parse requirement spec {rel_spec}: {exc}") from exc

        if data.get("schema_version") != 1:
            raise ManifestError(f"{rel_spec}: expected schema_version = 1")

        raw_reqs = data.get("requirement", [])
        if not isinstance(raw_reqs, list) or not raw_reqs:
            raise ManifestError(f"{rel_spec}: expected non-empty [[requirement]] array")

        for idx, item in enumerate(raw_reqs):
            if not isinstance(item, dict):
                raise ManifestError(f"{rel_spec}: requirement[{idx}] must be a table")
            req_id = str(item.get("id", "")).strip()
            level = str(item.get("level", "")).strip().upper()
            title = str(item.get("title", "")).strip()
            text = str(item.get("text", "")).strip()
            rationale = str(item.get("rationale", "")).strip()
            if not req_id or not title or not text:
                raise ManifestError(f"{rel_spec}: requirement[{idx}] requires non-empty id, title, and text")
            if req_id in seen_ids:
                raise ManifestError(f"{rel_spec}: duplicate requirement id {req_id!r}")
            if level not in VALID_LEVELS:
                raise ManifestError(f"{rel_spec}: requirement {req_id} invalid level {level!r} (valid: {sorted(VALID_LEVELS)})")

            raw_ver = item.get("verification", ["test"])
            if not isinstance(raw_ver, list) or not raw_ver or not all(v in VALID_VERIFICATION_METHODS for v in raw_ver):
                raise ManifestError(
                    f"{rel_spec}: requirement {req_id} invalid verification={raw_ver!r} "
                    f"(valid: {sorted(VALID_VERIFICATION_METHODS)})"
                )
            raw_tt = item.get("test_types", ["normal"] if "test" in raw_ver else [])
            if not isinstance(raw_tt, list) or not all(t in VALID_TEST_TYPES for t in raw_tt):
                raise ManifestError(
                    f"{rel_spec}: requirement {req_id} invalid test_types={raw_tt!r} "
                    f"(valid: {sorted(VALID_TEST_TYPES)})"
                )

            parent_raw = item.get("parent")
            parent = str(parent_raw).strip() if isinstance(parent_raw, str) and parent_raw.strip() else None
            spec_ref_raw = item.get("spec_ref")
            spec_ref = str(spec_ref_raw).strip() if isinstance(spec_ref_raw, str) and spec_ref_raw.strip() else None

            exp_impl = tuple(str(x).strip() for x in item.get("implements", []) if str(x).strip())
            exp_ver = tuple(str(x).strip() for x in item.get("verifies", []) if str(x).strip())

            seen_ids.add(req_id)
            reqs.append(
                Requirement(
                    id=req_id,
                    level=level,
                    title=title,
                    text=text,
                    rationale=rationale,
                    verification=tuple(raw_ver),
                    test_types=tuple(raw_tt),
                    parent=parent,
                    spec_ref=spec_ref,
                    source_spec_file=rel_spec,
                    explicit_implements=exp_impl,
                    explicit_verifies=exp_ver,
                )
            )
    return tuple(reqs)


def _scan_file_anchors(path: Path, root_res: Path, *, scan_kind: str) -> list[TraceLink]:
    rel = path.relative_to(root_res).as_posix()
    links: list[TraceLink] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if scan_kind == "implements":
            for m in IMPLEMENTS_RE.finditer(raw_line):
                for rid in [x.strip() for x in m.group(1).split(",") if x.strip()]:
                    links.append(TraceLink(file=rel, line=lineno, req_id=rid, kind="implements"))
        else:
            for m in VERIFIES_RE.finditer(raw_line):
                raw_types = m.group(2)
                if raw_types:
                    ttypes = tuple(t.strip().lower() for t in raw_types.split(",") if t.strip())
                else:
                    ttypes = ("normal",)
                for rid in [x.strip() for x in m.group(1).split(",") if x.strip()]:
                    links.append(TraceLink(file=rel, line=lineno, req_id=rid, kind="verifies", test_types=ttypes))
    return links


def render_rtm_markdown(rtm: dict[str, Any]) -> str:
    s = rtm["summary"]
    lines: list[str] = [
        f"# {rtm['project']} — Requirements Traceability Matrix (RTM)",
        "",
        "## Summary",
        "",
        f"- **Git commit:** `{rtm.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{rtm['generated_utc']}`",
        f"- **Requirements:** {s['total_requirements']} total ({s['hlr_count']} HLR, {s['llr_count']} LLR, {s['con_count']} CON)",
        f"- **Implementation links:** {s['total_impl_links']} across {s['traced_source_files']}/{s['compiled_source_files']} compiled source file(s)",
        f"- **Verification links:** {s['total_test_links']} across {s['traced_test_files']}/{s['total_test_files']} test file(s)",
        f"- **Status:** **{'PASS' if not rtm['violations'] else 'FAIL'}** ({len(rtm['violations'])} violation(s))",
        "",
        "## Forward Traceability (Requirements → Implementation & Tests)",
        "",
        "| ID | Level | Parent | Title | Implementation | Tests (Types) | Status |",
        "| :--- | :---: | :--- | :--- | :--- | :--- | :---: |",
    ]
    for req in rtm["requirements"]:
        impls = ", ".join(f"`{x['file']}:{x['line']}`" if x["line"] else f"`{x['file']}`" for x in req["implements"]) or "—"
        tests = ", ".join(
            f"`{x['file']}:{x['line']}` [{','.join(x['test_types'])}]"
            if x["line"]
            else f"`{x['file']}` [{','.join(x['test_types'])}]"
            for x in req["verifies"]
        ) or "—"
        title = req["title"].replace("|", "\\|")
        lines.append(
            f"| `{req['id']}` | {req['level']} | `{req['parent'] or '-'}` | {title} | {impls} | {tests} | **{req['status']}** |"
        )

    lines.extend(
        [
            "",
            "## Backward Traceability (Sources → Requirements)",
            "",
            "| Source File | Implemented Requirements |",
            "| :--- | :--- |",
        ]
    )
    for src, rids in sorted(rtm["backward_sources"].items()):
        rstr = ", ".join(f"`{r}`" for r in rids) or "**UNTRACED**"
        lines.append(f"| `{src}` | {rstr} |")

    lines.extend(
        [
            "",
            "## Backward Traceability (Tests → Requirements)",
            "",
            "| Test File | Verified Requirements |",
            "| :--- | :--- |",
        ]
    )
    for tst, rids in sorted(rtm["backward_tests"].items()):
        rstr = ", ".join(f"`{r}`" for r in rids) or "**UNTRACED**"
        lines.append(f"| `{tst}` | {rstr} |")

    if rtm["violations"]:
        lines.extend(["", "## Traceability Violations", ""])
        for v in rtm["violations"]:
            lines.append(f"- {v}")
    lines.append("")
    return "\n".join(lines)


def run_trace_check(
    manifest: Manifest,
    *,
    out_dir: Path | None = None,
) -> int:
    tr = manifest.trace
    if not tr.enabled:
        print(f"[TRACE] Disabled in {manifest.path}; skipping.")
        return 0

    odir = (out_dir or (manifest.root / "build-trace")).resolve()
    odir.mkdir(parents=True, exist_ok=True)
    root_res = manifest.root.resolve()

    reqs = load_requirements(manifest)
    req_by_id = {r.id: r for r in reqs}
    violations: list[str] = []

    # Check parent references and cycles
    for r in reqs:
        if r.parent:
            if r.parent not in req_by_id:
                violations.append(f"Requirement {r.id} references unknown parent '{r.parent}'")
            else:
                seen_chain = {r.id}
                cur = r.parent
                while cur is not None:
                    if cur in seen_chain:
                        violations.append(f"Requirement hierarchy cycle detected involving '{r.id}'")
                        break
                    seen_chain.add(cur)
                    cur = req_by_id[cur].parent if cur in req_by_id else None

    source_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    test_files = resolve_project_files(manifest.root, tr.test_files, tr.test_exclude)

    impl_links: list[TraceLink] = []
    for sp in source_files:
        impl_links.extend(_scan_file_anchors(sp, root_res, scan_kind="implements"))

    test_links: list[TraceLink] = []
    for tp in test_files:
        test_links.extend(_scan_file_anchors(tp, root_res, scan_kind="verifies"))

    # Add explicit manifest/TOML links from [[requirement]] entries
    for r in reqs:
        for rel in r.explicit_implements:
            if not (manifest.root / rel).is_file():
                violations.append(f"Requirement {r.id} explicit implements path not found: '{rel}'")
            else:
                impl_links.append(TraceLink(file=rel, line=0, req_id=r.id, kind="implements"))
        for raw_v in r.explicit_verifies:
            m = INLINE_LINK_RE.match(raw_v)
            if not m:
                continue
            rel = m.group(1).strip()
            ttypes = tuple(t.strip().lower() for t in m.group(2).split(",") if t.strip()) if m.group(2) else ("normal",)
            if not (manifest.root / rel).is_file():
                violations.append(f"Requirement {r.id} explicit verifies path not found: '{rel}'")
            else:
                test_links.append(TraceLink(file=rel, line=0, req_id=r.id, kind="verifies", test_types=ttypes))

    # Validate zero dangling anchors & valid test types
    for lk in impl_links:
        if lk.req_id not in req_by_id:
            violations.append(f"Dangling @implements reference '{lk.req_id}' at {lk.file}:{lk.line}")
    for lk in test_links:
        if lk.req_id not in req_by_id:
            violations.append(f"Dangling @verifies reference '{lk.req_id}' at {lk.file}:{lk.line}")
        bad_tt = [t for t in lk.test_types if t not in VALID_TEST_TYPES]
        if bad_tt:
            violations.append(f"Invalid @verifies test type(s) {bad_tt} at {lk.file}:{lk.line}")

    impl_by_req: dict[str, list[TraceLink]] = {r.id: [] for r in reqs}
    test_by_req: dict[str, list[TraceLink]] = {r.id: [] for r in reqs}
    backward_sources: dict[str, set[str]] = {
        p.relative_to(root_res).as_posix(): set()
        for p in source_files
        if p.suffix.lower() in COMPILED_EXTS
    }
    backward_tests: dict[str, set[str]] = {p.relative_to(root_res).as_posix(): set() for p in test_files}

    for lk in impl_links:
        if lk.req_id in impl_by_req:
            impl_by_req[lk.req_id].append(lk)
        backward_sources.setdefault(lk.file, set()).add(lk.req_id)

    for lk in test_links:
        if lk.req_id in test_by_req:
            test_by_req[lk.req_id].append(lk)
        backward_tests.setdefault(lk.file, set()).add(lk.req_id)

    req_rows: list[dict[str, Any]] = []
    for r in reqs:
        r_impls = impl_by_req[r.id]
        r_tests = test_by_req[r.id]
        r_violations: list[str] = []

        if r.level in ("HLR", "LLR") and not r_impls:
            msg = f"Requirement {r.id} ({r.level}) has no @implements implementation link"
            violations.append(msg)
            r_violations.append(msg)

        if "test" in r.verification:
            if not r_tests:
                msg = f"Requirement {r.id} requires verification='test' but has no @verifies test link"
                violations.append(msg)
                r_violations.append(msg)
            else:
                covered_types = {t for lk in r_tests for t in lk.test_types}
                for req_tt in r.test_types:
                    if req_tt == "robustness" and not tr.require_robustness_tests:
                        continue
                    if req_tt not in covered_types:
                        msg = f"Requirement {r.id} missing '{req_tt}' test verification tag"
                        violations.append(msg)
                        r_violations.append(msg)

        req_rows.append(
            {
                "id": r.id,
                "level": r.level,
                "parent": r.parent,
                "title": r.title,
                "text": r.text,
                "rationale": r.rationale,
                "verification": list(r.verification),
                "expected_test_types": list(r.test_types),
                "spec_ref": r.spec_ref,
                "spec_file": r.source_spec_file,
                "implements": [{"file": lk.file, "line": lk.line} for lk in r_impls],
                "verifies": [
                    {"file": lk.file, "line": lk.line, "test_types": list(lk.test_types)} for lk in r_tests
                ],
                "status": "OK" if not r_violations else "GAP",
            }
        )

    compiled_src_rels = [
        p.relative_to(root_res).as_posix() for p in source_files if p.suffix.lower() in COMPILED_EXTS
    ]
    traced_compiled = [s for s in compiled_src_rels if backward_sources.get(s)]
    if tr.require_all_sources_traced:
        for s in compiled_src_rels:
            if not backward_sources.get(s):
                violations.append(f"Compiled source file '{s}' has no @implements requirement trace anchor")

    test_rels = [p.relative_to(root_res).as_posix() for p in test_files]
    traced_tests = [t for t in test_rels if backward_tests.get(t)]
    if tr.require_all_tests_traced:
        for t in test_rels:
            if not backward_tests.get(t):
                violations.append(f"Test file '{t}' has no @verifies requirement trace anchor")

    rtm: dict[str, Any] = {
        "schema_version": 1,
        "project": manifest.project.name,
        "git_commit": get_git_commit(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_requirements": len(reqs),
            "hlr_count": sum(1 for r in reqs if r.level == "HLR"),
            "llr_count": sum(1 for r in reqs if r.level == "LLR"),
            "con_count": sum(1 for r in reqs if r.level == "CON"),
            "total_impl_links": len(impl_links),
            "total_test_links": len(test_links),
            "compiled_source_files": len(compiled_src_rels),
            "traced_source_files": len(traced_compiled),
            "total_test_files": len(test_rels),
            "traced_test_files": len(traced_tests),
            "violation_count": len(violations),
        },
        "requirements": req_rows,
        "backward_sources": {k: sorted(v) for k, v in sorted(backward_sources.items())},
        "backward_tests": {k: sorted(v) for k, v in sorted(backward_tests.items())},
        "violations": violations,
    }

    (odir / "rtm.json").write_text(json.dumps(rtm, indent=2) + "\n", encoding="utf-8")
    (odir / "rtm.md").write_text(render_rtm_markdown(rtm), encoding="utf-8")

    print(
        f"[TRACE] {manifest.project.name}: {len(reqs)} reqs "
        f"(HLR={rtm['summary']['hlr_count']}, LLR={rtm['summary']['llr_count']}, CON={rtm['summary']['con_count']}) | "
        f"sources={len(traced_compiled)}/{len(compiled_src_rels)} | "
        f"tests={len(traced_tests)}/{len(test_rels)} | "
        f"violations={len(violations)}"
    )
    print(f"[TRACE] Wrote {odir / 'rtm.json'} and {odir / 'rtm.md'}")

    if violations:
        print("\nERROR: Requirements traceability check failed:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("[TRACE] PASS: Complete bidirectional requirements traceability verified.")
    return 0
