"""Requirements-as-code & bidirectional traceability verifier (DO-178C Table A-3/A-4/A-5/A-7)."""

from __future__ import annotations

import json
import re
import sys
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .coverage import (
    HEADER_SOURCE_EXTS,
    _header_has_executable_code,
    get_git_commit,
    is_git_dirty,
)
from .evidence import evaluate, file_digest, read_report, stamp
from .manifest import Manifest, ManifestError, resolve_project_files

VALID_LEVELS = frozenset({"HLR", "LLR", "CON"})
VALID_VERIFICATION_METHODS = frozenset({"test", "analysis", "inspection", "demonstration"})
VALID_TEST_TYPES = frozenset({"normal", "robustness"})
COMPILED_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})

IMPLEMENTS_RE = re.compile(r"@implements\s+([A-Z][A-Z0-9_-]*(?:\s*,\s*[A-Z][A-Z0-9_-]*)*)")
VERIFIES_RE = re.compile(
    r"@verifies\s+([A-Z][A-Z0-9_-]*(?:\s*,\s*[A-Z][A-Z0-9_-]*)*)"
    r"(?:\s*\[([^\]]+)\])?"
    r"(?:\s*\(([^)]+)\))?"
)
INLINE_LINK_RE = re.compile(r"^([^\[\]()]+?)(?:\s*\[([^\]]+)\])?(?:\s*\(([^)]+)\))?$")
GTEST_CASE_RE = re.compile(r"^\s*(?:TEST|TEST_F|TEST_P|TYPED_TEST|TYPED_TEST_P)\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)")
C_FUNC_DEF_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+|extern\s+)*(?:void|int|bool)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:noexcept\s*)?\{?"
)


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
    test_case: str | None = None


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
            if parent_raw is None:
                parent = None
            elif isinstance(parent_raw, str) and parent_raw.strip():
                parent = parent_raw.strip()
            else:
                raise ManifestError(
                    f"{rel_spec}: requirement {req_id} invalid parent={parent_raw!r} (expected a non-empty string requirement ID)"
                )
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


def _infer_enclosing_test_case(lines: list[str], anchor_idx: int, rel_file: str) -> str | None:
    """Associate a `@verifies` comment with its following TEST(...)/function or enclosing test function (T1)."""
    # Scan forward across adjacent comments / blank lines up to 8 lines to find TEST(...) or function def.
    for j in range(anchor_idx + 1, min(len(lines), anchor_idx + 9)):
        s = lines[j].strip()
        if not s or s.startswith(("//", "/*", "*", "*/")):
            continue
        gm = GTEST_CASE_RE.match(s)
        if gm:
            return f"{gm.group(1)}.{gm.group(2)}"
        fm = C_FUNC_DEF_RE.match(s)
        if fm:
            fname = fm.group(1)
            return Path(rel_file).stem if fname == "main" else fname
        break

    # Otherwise scan backward to see if the comment sits inside a TEST(...) or test function body.
    for j in range(anchor_idx - 1, max(-1, anchor_idx - 40), -1):
        s = lines[j].strip()
        gm = GTEST_CASE_RE.match(s)
        if gm:
            return f"{gm.group(1)}.{gm.group(2)}"
        fm = C_FUNC_DEF_RE.match(s)
        if fm and not s.endswith(";"):
            fname = fm.group(1)
            return Path(rel_file).stem if fname == "main" else fname
    return None


def _scan_file_anchors(path: Path, root_res: Path, *, scan_kind: str) -> list[TraceLink]:
    rel = path.relative_to(root_res).as_posix()
    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    links: list[TraceLink] = []
    for idx, raw_line in enumerate(raw_lines):
        lineno = idx + 1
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
                explicit_case = m.group(3).strip() if m.group(3) and m.group(3).strip() else None
                test_case = explicit_case or _infer_enclosing_test_case(raw_lines, idx, rel)
                for rid in [x.strip() for x in m.group(1).split(",") if x.strip()]:
                    links.append(
                        TraceLink(
                            file=rel,
                            line=lineno,
                            req_id=rid,
                            kind="verifies",
                            test_types=ttypes,
                            test_case=test_case,
                        )
                    )
    return links


@dataclass(frozen=True)
class SvrPassIndex:
    """Exact index of executed test results from svr.json (N8, N33).

    Never splits `Suite.Case` across suites, never credits a bare case name `X`
    from a different suite/binary (`B.X`), and never credits a binary stem unless
    cases belonging to that binary actually executed and passed with zero skips/failures.
    """

    exact_suite_case: frozenset[tuple[str, str]]
    exact_full_names: frozenset[str]
    standalone_passed_names: frozenset[str]
    passed_cases_by_binary: dict[str, frozenset[str]]
    non_passed_names: frozenset[str]
    passed_binary_stems: frozenset[str]


def _build_passed_svr_index(svr: dict[str, Any]) -> SvrPassIndex:
    """Build exact pass/non-pass indices by (suite, case), full name, and binary from svr.json (N8, N33)."""
    exact_suite_case: set[tuple[str, str]] = set()
    exact_full_names: set[str] = set()
    standalone_passed_names: set[str] = set()
    passed_cases_by_binary_mut: dict[str, set[str]] = {}
    non_passed_names: set[str] = set()

    # Track per-binary execution stats when test cases carry `binary` attribution.
    bin_passed: dict[str, int] = {}
    bin_non_passed: dict[str, int] = {}

    for tc in svr.get("test_cases") or []:
        if not isinstance(tc, dict):
            continue
        status = str(tc.get("status") or "").strip().lower()
        name = str(tc.get("name") or "").strip()
        cls = str(tc.get("classname") or "").strip()
        bin_stem = str(tc.get("binary") or "").strip()
        if bin_stem:
            bin_stem = Path(bin_stem).stem

        if status == "passed":
            if cls and name and cls != name:
                exact_suite_case.add((cls, name))
                exact_full_names.add(f"{cls}.{name}")
            elif name:
                exact_full_names.add(name)
                standalone_passed_names.add(name)
                if "." in name:
                    s_part, c_part = name.split(".", 1)
                    exact_suite_case.add((s_part, c_part))
            if bin_stem:
                bin_passed[bin_stem] = bin_passed.get(bin_stem, 0) + 1
                if name:
                    passed_cases_by_binary_mut.setdefault(bin_stem, set()).add(name)
        else:
            if cls and name and cls != name:
                non_passed_names.add(f"{cls}.{name}")
            if name:
                non_passed_names.add(name)
            if bin_stem:
                bin_non_passed[bin_stem] = bin_non_passed.get(bin_stem, 0) + 1

    # A binary stem is verified ONLY if cases attributed to THAT binary executed and passed
    # (with 0 failed/error/skipped cases for that binary) OR a CTest case with that exact stem passed.
    passed_binary_stems: set[str] = set()
    for stem, p_cnt in bin_passed.items():
        if p_cnt > 0 and bin_non_passed.get(stem, 0) == 0:
            passed_binary_stems.add(stem)

    return SvrPassIndex(
        exact_suite_case=frozenset(exact_suite_case),
        exact_full_names=frozenset(exact_full_names),
        standalone_passed_names=frozenset(standalone_passed_names),
        passed_cases_by_binary={k: frozenset(v) for k, v in passed_cases_by_binary_mut.items()},
        non_passed_names=frozenset(non_passed_names),
        passed_binary_stems=frozenset(passed_binary_stems),
    )


def _link_matches_passed_svr(lk: TraceLink, svr_index: SvrPassIndex) -> bool:
    """Check whether a `@verifies` TraceLink maps to an exact passing execution in svr.json (T1, N8, N33)."""
    stem = Path(lk.file).stem
    if lk.test_case:
        tc = lk.test_case.strip()
        if not tc or tc in svr_index.non_passed_names:
            return False
        if "." in tc:
            suite, case = tc.split(".", 1)
            return (suite, case) in svr_index.exact_suite_case or tc in svr_index.exact_full_names
        # Bare case name (no `Suite.`): only match standalone CTest cases, exact binary stem,
        # or a passing case belonging specifically to the binary built from `lk.file` (N33).
        if tc in svr_index.standalone_passed_names:
            return True
        if tc == stem and tc in svr_index.passed_binary_stems:
            return True
        if tc in svr_index.passed_cases_by_binary.get(stem, frozenset()):
            return True
        return False

    # File-level link without explicit test_case: require that binary/test itself to have executed and passed.
    if stem in svr_index.non_passed_names:
        return False
    return stem in svr_index.standalone_passed_names or stem in svr_index.passed_binary_stems


def _passing_test_types(req: dict[str, Any], svr_index: SvrPassIndex) -> set[str]:
    """Credit only the test types on links backed by a passing execution."""
    passed = set()
    for link in req.get("verifies") or []:
        if not isinstance(link, dict) or not link.get("file"):
            continue
        lk = TraceLink(
            file=link["file"], line=link.get("line", 0), req_id=req.get("id", ""),
            kind="verifies", test_types=tuple(link.get("test_types", ["normal"])),
            test_case=link.get("test_case"),
        )
        if _link_matches_passed_svr(lk, svr_index):
            passed.update(lk.test_types)
    return passed


def _covers_required_types(passed: set[str], required: list[str]) -> bool:
    return bool(passed) and passed.issuperset(required)


def requirement_svr_verified(req: dict[str, Any], svr_index: SvrPassIndex) -> bool:
    """Recheck an RTM row against the supplied SVR, ignoring cached verification."""
    required = req.get("required_test_types", req.get("expected_test_types", []))
    return _covers_required_types(_passing_test_types(req, svr_index), required)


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
        f"- **Implementation links:** {s['total_impl_links']} across {s['traced_source_files']}/{s['tracked_source_files']} source/header file(s) ({s['compiled_source_files']} compiled, {s['header_source_files']} header)",
        f"- **Verification links:** {s['total_test_links']} across {s['traced_test_files']}/{s['total_test_files']} test file(s)",
    ]
    if s.get("svr_attached"):
        lines.append(
            f"- **SVR test execution linkage (T1):** HLR {s['hlr_svr_verified']}/{s['hlr_test_required']} passed, "
            f"LLR {s['llr_svr_verified']}/{s['llr_test_required']} passed"
        )
    lines.extend(
        [
            f"- **Status:** **{'PASS' if not rtm['violations'] else 'FAIL'}** ({len(rtm['violations'])} violation(s))",
            "",
            "## Forward Traceability (Requirements → Implementation & Tests)",
            "",
            "| ID | Level | Parent | Title | Implementation | Tests (Types / Case) | Status |",
            "| :--- | :---: | :--- | :--- | :--- | :--- | :---: |",
        ]
    )
    for req in rtm["requirements"]:
        impls = ", ".join(f"`{x['file']}:{x['line']}`" if x["line"] else f"`{x['file']}`" for x in req["implements"]) or "—"
        tests = ", ".join(
            (
                f"`{x['file']}:{x['line']}` [{','.join(x['test_types'])}]"
                if x["line"]
                else f"`{x['file']}` [{','.join(x['test_types'])}]"
            )
            + (f" (`{x['test_case']}`)" if x.get("test_case") else "")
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
            "| Source / Header File | Implemented Requirements |",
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
    svr_dir: Path | None = None,
) -> int:
    tr = manifest.trace
    if not tr.enabled:
        print(f"[TRACE] Disabled in {manifest.path}; skipping.")
        return 0

    odir = (out_dir or (manifest.root / "build-trace")).resolve()
    odir.mkdir(parents=True, exist_ok=True)
    root_res = manifest.root.resolve()
    head_commit = get_git_commit(manifest.root)

    reqs = load_requirements(manifest)
    req_by_id = {r.id: r for r in reqs}
    violations: list[str] = []

    # Optional SVR linkage (T1, N8): verify requirement -> test case -> passing execution result.
    svr_sha256 = None
    svr_data: dict[str, Any] | None = None
    svr_index: SvrPassIndex | None = None
    if svr_dir is not None:
        svr_path = (svr_dir / "svr.json") if svr_dir.is_dir() else svr_dir
        if not svr_path.is_file():
            violations.append(f"SVR report not found at '{svr_path}' (required by --svr-dir)")
        else:
            svr_data = read_report(svr_path)
            svr_sha256 = file_digest(svr_path)
            reused = svr_data.get("provenance_mode") == "imported_reused_with_justification"
            if reused and not str(svr_data.get("reuse_justification") or "").strip():
                violations.append("SVR reuse requires a documented justification")
            verdict = evaluate("svr", svr_data, manifest=manifest, head=None if reused else head_commit)
            violations.extend(verdict.reasons)
            summary = svr_data.get("summary")
            cases = svr_data.get("test_cases")
            if not isinstance(summary, dict) or summary.get("overall_status") != "PASS":
                violations.append("SVR overall_status must be PASS")
            if not isinstance(cases, list) or not all(
                isinstance(tc, dict) and tc.get("status") in ("passed", "skipped") for tc in cases
            ):
                violations.append("Invalid or unsuccessful SVR test cases")
            # Invalid or failed evidence cannot give a row execution credit.
            svr_index = _build_passed_svr_index({} if violations else svr_data)

    # Check parent references, cycles, and DO-178C A-4.6 (every LLR must trace to an HLR).
    for r in reqs:
        has_cycle = False
        reaches_hlr = False
        if r.parent:
            if r.parent not in req_by_id:
                violations.append(f"Requirement {r.id} references unknown parent '{r.parent}'")
            else:
                seen_chain = {r.id}
                cur: str | None = r.parent
                while cur is not None:
                    if cur in seen_chain:
                        violations.append(f"Requirement hierarchy cycle detected involving '{r.id}'")
                        has_cycle = True
                        break
                    seen_chain.add(cur)
                    parent_req = req_by_id.get(cur)
                    if parent_req is None:
                        break
                    if parent_req.level == "HLR":
                        reaches_hlr = True
                    cur = parent_req.parent
        if r.level == "LLR":
            if not r.parent:
                violations.append(
                    f"LLR requirement {r.id} has no parent (DO-178C A-4.6 requires every LLR to trace to an HLR)"
                )
            elif r.parent in req_by_id and not has_cycle and not reaches_hlr:
                violations.append(
                    f"LLR requirement {r.id} parent chain does not trace to any HLR (DO-178C A-4.6)"
                )

    source_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    test_files = resolve_project_files(manifest.root, tr.test_files, tr.test_exclude)

    # R4: Include compiled sources AND executable headers (or all headers in header-only repos); reject 0/0.
    compiled_src_rels = [
        p.relative_to(root_res).as_posix() for p in source_files if p.suffix.lower() in COMPILED_EXTS
    ]
    header_src_rels = [
        p.relative_to(root_res).as_posix()
        for p in source_files
        if p.suffix.lower() in HEADER_SOURCE_EXTS
        and (not compiled_src_rels or _header_has_executable_code(p))
    ]
    tracked_src_rels = sorted(set(compiled_src_rels) | set(header_src_rels))
    if not tracked_src_rels:
        violations.append(
            f"No traceable source or header files matched project.sources={list(manifest.project.sources)}"
        )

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
            tcase = m.group(3).strip() if m.group(3) and m.group(3).strip() else None
            if not (manifest.root / rel).is_file():
                violations.append(f"Requirement {r.id} explicit verifies path not found: '{rel}'")
            else:
                test_links.append(
                    TraceLink(file=rel, line=0, req_id=r.id, kind="verifies", test_types=ttypes, test_case=tcase)
                )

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
    backward_sources: dict[str, set[str]] = {rel: set() for rel in tracked_src_rels}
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
    hlr_test_required = 0
    hlr_svr_verified = 0
    llr_test_required = 0
    llr_svr_verified = 0
    total_svr_verified = 0

    children_by_parent: dict[str, list[Requirement]] = {}
    for r in reqs:
        if r.parent:
            children_by_parent.setdefault(r.parent, []).append(r)

    for r in reqs:
        r_impls = impl_by_req[r.id]
        r_tests = test_by_req[r.id]
        r_violations: list[str] = []
        svr_passed: bool | None = None
        required_types = [t for t in r.test_types if t != "robustness" or tr.require_robustness_tests]
        verification_links = [
            {"file": lk.file, "line": lk.line, "test_types": list(lk.test_types), "test_case": lk.test_case}
            for lk in r_tests
        ]

        passed_types = _passing_test_types(
            {"id": r.id, "verifies": verification_links}, svr_index
        ) if svr_index is not None else set()
        has_impl_child_llr = (
            r.level == "HLR"
            and any(
                c.level == "LLR" and bool(impl_by_req.get(c.id))
                for c in children_by_parent.get(r.id, [])
            )
        )
        if r.level in ("HLR", "LLR") and not r_impls and not has_impl_child_llr:
            msg = f"Requirement {r.id} ({r.level}) has no @implements implementation link"
            violations.append(msg)
            r_violations.append(msg)

        if "test" in r.verification:
            if r.level == "HLR":
                hlr_test_required += 1
            elif r.level == "LLR":
                llr_test_required += 1
            if not r_tests:
                msg = f"Requirement {r.id} requires verification='test' but has no @verifies test link"
                violations.append(msg)
                r_violations.append(msg)
            else:
                covered_types = {t for lk in r_tests for t in lk.test_types}
                for req_tt in required_types:
                    if req_tt not in covered_types:
                        msg = f"Requirement {r.id} missing '{req_tt}' test verification tag"
                        violations.append(msg)
                        r_violations.append(msg)
                if svr_index is not None:
                    svr_passed = _covers_required_types(passed_types, required_types)
                    if svr_passed:
                        total_svr_verified += 1
                        if r.level == "HLR":
                            hlr_svr_verified += 1
                        elif r.level == "LLR":
                            llr_svr_verified += 1
                    else:
                        missing = sorted(set(required_types) - passed_types)
                        msg = (
                            f"Requirement {r.id} has no linked passing test case execution in SVR "
                            f"for {missing or 'any test type'} (linked cases: {[lk.test_case or lk.file for lk in r_tests]})"
                        )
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
                "verifies": verification_links,
                "required_test_types": required_types,
                "passed_test_types": sorted(passed_types),
                "svr_verified": svr_passed,
                "status": "OK" if not r_violations else "GAP",
            }
        )

    traced_sources = [s for s in tracked_src_rels if backward_sources.get(s)]
    if tr.require_all_sources_traced:
        for s in tracked_src_rels:
            if not backward_sources.get(s):
                violations.append(f"Source/header file '{s}' has no @implements requirement trace anchor")

    test_rels = [p.relative_to(root_res).as_posix() for p in test_files]
    traced_tests = [t for t in test_rels if backward_tests.get(t)]
    if tr.require_all_tests_traced:
        for t in test_rels:
            if not backward_tests.get(t):
                violations.append(f"Test file '{t}' has no @verifies requirement trace anchor")

    rtm: dict[str, Any] = {
        "schema_version": 2,
        "project": manifest.project.name,
        "status": "PASS" if not violations else "FAIL",
        "git_commit": head_commit,
        "svr_sha256": svr_sha256,
        "git_dirty": is_git_dirty(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_requirements": len(reqs),
            "hlr_count": sum(1 for r in reqs if r.level == "HLR"),
            "llr_count": sum(1 for r in reqs if r.level == "LLR"),
            "con_count": sum(1 for r in reqs if r.level == "CON"),
            "total_impl_links": len(impl_links),
            "total_test_links": len(test_links),
            "tracked_source_files": len(tracked_src_rels),
            "compiled_source_files": len(compiled_src_rels),
            "header_source_files": len(header_src_rels),
            "traced_source_files": len(traced_sources),
            "total_test_files": len(test_rels),
            "traced_test_files": len(traced_tests),
            "svr_attached": svr_data is not None,
            "svr_verified_requirements": total_svr_verified,
            "hlr_test_required": hlr_test_required,
            "hlr_svr_verified": hlr_svr_verified,
            "llr_test_required": llr_test_required,
            "llr_svr_verified": llr_svr_verified,
            "violation_count": len(violations),
        },
        "requirements": req_rows,
        "tracked_sources": tracked_src_rels,
        "backward_sources": {k: sorted(v) for k, v in sorted(backward_sources.items())},
        "backward_tests": {k: sorted(v) for k, v in sorted(backward_tests.items())},
        "violations": violations,
    }

    stamp(manifest, "trace", rtm)
    (odir / "rtm.json").write_text(json.dumps(rtm, indent=2) + "\n", encoding="utf-8")
    (odir / "rtm.md").write_text(render_rtm_markdown(rtm), encoding="utf-8")

    print(
        f"[TRACE] {manifest.project.name}: {len(reqs)} reqs "
        f"(HLR={rtm['summary']['hlr_count']}, LLR={rtm['summary']['llr_count']}, CON={rtm['summary']['con_count']}) | "
        f"sources={len(traced_sources)}/{len(tracked_src_rels)} | "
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
