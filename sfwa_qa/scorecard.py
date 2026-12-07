"""DO-178C Annex A Pre-Qualification Compliance Scorecard generator (RTEMS 6.1 §4 model)."""

from __future__ import annotations

import json
import sys
import tomllib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import CONFIGS_DIR
from .coverage import get_git_commit
from .manifest import Manifest, ManifestError


def _load_json_if_exists(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _evaluate_objective(
    obj: dict[str, Any],
    *,
    dal: str,
    manifest: Manifest,
    cov_base: dict[str, Any] | None,
    rtm: dict[str, Any] | None,
    svr: dict[str, Any] | None,
    target_svr: dict[str, Any] | None,
    resources: dict[str, Any] | None,
    coupling: dict[str, Any] | None,
    do332: dict[str, Any] | None,
    sci: dict[str, Any] | None,
) -> tuple[str, str]:
    """Return (status, evidence_detail)."""
    if dal not in obj["dals"]:
        return "N/A", f"Not required at DAL {dal}"

    key = obj["evidence_key"]
    ownership = obj["ownership"]

    if ownership == "integrator" or key == "integrator_only":
        if key == "safety_manual" and manifest.prequal.safety_manual and (manifest.root / manifest.prequal.safety_manual).is_file():
            return "INTEGRATOR_OWNED", f"Upstream input provided: `{manifest.prequal.safety_manual}`"
        return "INTEGRATOR_OWNED", "Must be completed by aircraft/system certification applicant"

    if key == "sci_and_toolchain":
        return (
            ("PARTIAL", "QDP `SCI.json` + pinned toolchain container; applicant completes DO-330 assessment")
            if sci is not None
            else ("PARTIAL", "Pinned `sfwa/qa` toolchain; run `sfwa-qa release-pack` for SCI")
        )

    if key == "coding_standards":
        if manifest.misra.enabled:
            return "PREQUALIFIED", f"MISRA {manifest.misra.c_standard}/{manifest.misra.cpp_standard} policy via `sfwa/qa`"
        return "MISSING", "Enable `[misra]` in `.sfwa-qa.toml`"

    if key == "source_baseline":
        return "PREQUALIFIED", "Git-controlled sources + SHA-256 SCI"

    if key == "embedded_build":
        if manifest.embedded.enabled:
            return "PARTIAL", f"Upstream `{manifest.embedded.name}` cross-compile verified; final flight link owned by integrator"
        return "MISSING", "Enable `[embedded]` in `.sfwa-qa.toml`"

    if key in ("requirements_hlr", "requirements_llr"):
        if rtm is not None and rtm["summary"]["violation_count"] == 0:
            s = rtm["summary"]
            cnt = s["hlr_count"] if key == "requirements_hlr" else s["llr_count"]
            if cnt > 0:
                return "PARTIAL", f"{cnt} component {key[-3:].upper()} items verified in `rtm.json`; system allocation owned by integrator"
        if manifest.trace.enabled:
            return "PARTIAL", "Enabled in `[trace]`; run `sfwa-qa trace` to attach `rtm.json`"
        return "MISSING", "Enable `[trace]` and add requirement specs under `spec/reqs/*.toml`"

    if key in ("traceability_forward", "traceability_bidirectional", "traceability_source"):
        if rtm is not None and rtm["summary"]["violation_count"] == 0:
            s = rtm["summary"]
            if key == "traceability_source":
                return "PREQUALIFIED", f"`rtm.json`: {s['traced_source_files']}/{s['compiled_source_files']} sources traced, 0 violations"
            return "PARTIAL", f"`rtm.json`: {s['total_requirements']} reqs traced ({s['total_impl_links']} impl, {s['total_test_links']} test); independent review by integrator"
        return "MISSING", "Run `sfwa-qa trace` and resolve traceability gaps"

    if key == "misra":
        if not manifest.misra.enabled:
            return "MISSING", "Enable `[misra]`"
        if manifest.misra.mode == "strict":
            return "PREQUALIFIED", "MISRA `strict` mode (0 undeviated findings + audited `misra_deviations.toml`)"
        return "PARTIAL", f"MISRA `ratchet` mode (`{manifest.misra.baseline}`); burn down to `strict` for full compliance"

    if key == "resources_and_do332":
        parts: list[str] = []
        if resources is not None and not resources.get("budget_violations"):
            parts.append(
                f"`resources.json` (max stack {resources['stack_summary']['max_function_stack_bytes']} B, "
                f"{resources['stack_summary']['dynamic_count']} dynamic)"
            )
        if do332 is not None and not do332.get("violations"):
            parts.append(
                f"`do332.json` ({len(do332['virtual_methods'])} virtuals, 0 RTTI/exc/init_array)"
            )
        if parts:
            return "PARTIAL", "; ".join(parts) + "; final WCET/numerical review by integrator"
        return "MISSING", "Run `sfwa-qa resources` and `sfwa-qa do332`"

    if key in ("svr_and_target_test", "target_test"):
        has_svr = svr is not None and svr.get("summary", {}).get("overall_status") == "PASS"
        has_tgt = target_svr is not None and target_svr.get("status") == "PASS"
        if has_tgt:
            hwm_part = (
                f", stack HWM={target_svr['stack_hwm_bytes']} B"
                if target_svr.get("stack_hwm_bytes") is not None
                else ""
            )
            return (
                "PARTIAL",
                f"Host SVR + QEMU `{target_svr['cpu']}` (`UNALIGN_TRP={target_svr['trap_unaligned']}`{hwm_part}); flight HW run by integrator",
            )
        if has_svr and key == "svr_and_target_test":
            return "PARTIAL", f"Host SVR PASS ({svr['summary']['passed']}/{svr['summary']['total']}); add `sfwa-qa target-test` + flight HW run"
        return "MISSING", "Run `sfwa-qa test-report` and `sfwa-qa target-test`"

    if key == "robustness_tests":
        if rtm is not None and rtm["summary"]["violation_count"] == 0:
            rob = sum(
                1
                for r in rtm["requirements"]
                if any("robustness" in v["test_types"] for v in r["verifies"])
            )
            if rob > 0:
                return "PARTIAL", f"{rob} reqs linked to `[robustness]` tests in `rtm.json`; target HW execution by integrator"
        return "MISSING", "Tag robustness tests with `@verifies REQ-... [robustness]` and run `sfwa-qa trace`"

    if key == "svr_and_trace":
        if rtm is not None and rtm["summary"]["violation_count"] == 0 and svr is not None and svr["summary"]["overall_status"] == "PASS":
            return "PARTIAL", "Host `svr.json` PASS + `rtm.json` 0 violations; independent review by integrator"
        return "MISSING", "Generate both `svr.json` (`test-report`) and `rtm.json` (`trace`)"

    if key in ("coverage_mcdc", "coverage_branch", "coverage_line"):
        metric = {"coverage_mcdc": "mcdc", "coverage_branch": "branches", "coverage_line": "lines"}[key]
        if cov_base is not None:
            pcfg = cov_base.get("configs", {}).get(cov_base.get("primary_config", "default"), {})
            m = pcfg.get("totals", {}).get(metric, {})
            pct = m.get("percent")
            if pct == 100.0:
                return (
                    "PARTIAL",
                    f"Host Clang {metric} = 100.00% ({m['covered']}/{m['count']}); target execution + DO-330 TQL-5 or manual review by integrator",
                )
            if pct is not None:
                return "MISSING", f"Host {metric} = {pct:.2f}% (< 100%)"
        return "MISSING", "Generate `docs/coverage_baseline.json` via `sfwa-qa coverage`"

    if key == "coupling":
        if coupling is not None and not coupling.get("violations"):
            s = coupling["summary"]
            if s["dynamic_coverage_attached"]:
                return (
                    "PARTIAL",
                    f"`coupling.json`: {s['covered_control_edges']}/{s['control_edge_count']} cross-module calls covered, "
                    f"{s['mutable_global_count']} mutable globals; system integration coupling by integrator",
                )
            return "PARTIAL", f"Static `coupling.json` ({s['control_edge_count']} edges); pass `--coverage-dir` for dynamic check"
        return "MISSING", "Run `sfwa-qa coupling --coverage-dir ...`"

    if key == "deactivated_code":
        if do332 is not None and not do332.get("violations"):
            return "PREQUALIFIED", f"`do332.json`: {len(do332['deactivated_registry'])} audited entries, 0 undocumented `#ifdef`s"
        return "MISSING", "Run `sfwa-qa do332` with `docs/deactivated_code.toml`"

    if key == "release_pack":
        if sci is not None:
            return "PREQUALIFIED", f"QDP `SCI.json` ({len(sci['items']['sources'])} sources hashed) + `VDD.md` + `SHA256SUMS.txt`"
        return "PARTIAL", "Supported via `sfwa-qa release-pack`; assemble per release tag"

    if key == "opr_snapshot":
        return "PARTIAL", "GitHub Issues OPR snapshot supported in `sfwa-qa release-pack`; formal CCB/airworthiness disposition by integrator"

    return "MISSING", "No evidence mapped"


def _render_scorecard_markdown(sc: dict[str, Any]) -> str:
    c = sc["counts"]
    lines: list[str] = [
        f"# {sc['project']} — DO-178C Pre-Qualification Scorecard (DAL {sc['dal']})",
        "",
        "> **Pre-Qualification Notice (RTEMS 6.1 §4 / DO-178C §12.1 / DO-330):**",
        "> This scorecard maps upstream repository evidence to DO-178C Annex A objectives.",
        "> `PARTIAL` on technical objectives reflects the inherent boundary of pre-qualification:",
        "> host/QEMU tooling (`clang`/`llvm-cov`, `cppcheck`, `clang-tidy`, `sfwa-qa`) is not",
        "> DO-330 qualified, and final verification credit requires target-hardware execution,",
        "> qualified tooling (or independent output review), and applicant-owned plans/SQA/SOI.",
        "",
        "## Summary",
        "",
        f"- **Target DAL:** `DAL {sc['dal']}`",
        f"- **Git commit:** `{sc.get('git_commit') or 'unknown'}`",
        f"- **Generated (UTC):** `{sc['generated_utc']}`",
        f"- **Applicable objectives:** {sc['applicable_count']} "
        f"(**PREQUALIFIED**: {c.get('PREQUALIFIED', 0)}, "
        f"**PARTIAL**: {c.get('PARTIAL', 0)}, "
        f"**INTEGRATOR_OWNED**: {c.get('INTEGRATOR_OWNED', 0)}, "
        f"**MISSING**: {c.get('MISSING', 0)}, "
        f"N/A: {c.get('N/A', 0)})",
        "",
        "## DO-178C Annex A Objective Matrix",
        "",
        "| ID | Area | Indep. | Status | Evidence / Remaining Action |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    for row in sc["objectives"]:
        indep = "Yes" if row["independence_required"] else "No"
        ev = row["evidence"].replace("|", "\\|")
        lines.append(f"| `{row['id']}` | {row['area']} | {indep} | **{row['status']}** | {ev} |")
    lines.append("")
    return "\n".join(lines)


def run_scorecard(
    manifest: Manifest,
    *,
    dal: str | None = None,
    out_dir: Path | None = None,
    trace_dir: Path | None = None,
    svr_dir: Path | None = None,
    target_svr_dir: Path | None = None,
    resources_dir: Path | None = None,
    coupling_dir: Path | None = None,
    do332_dir: Path | None = None,
    qdp_dir: Path | None = None,
    fail_on_missing: bool = False,
) -> int:
    eff_dal = (dal or manifest.scorecard.default_dal).upper()
    if eff_dal not in ("A", "B", "C", "D"):
        raise ManifestError(f"Invalid DAL {eff_dal!r} (expected A, B, C, or D)")

    catalog_path = CONFIGS_DIR / "do178c-objectives.toml"
    catalog = tomllib.loads(catalog_path.read_text(encoding="utf-8"))
    objectives = catalog.get("objective", [])

    cov_base = _load_json_if_exists(manifest.root / manifest.coverage.baseline if manifest.coverage.baseline else None)
    rtm = _load_json_if_exists((trace_dir / "rtm.json") if trace_dir else None)
    svr = _load_json_if_exists((svr_dir / "svr.json") if svr_dir else None)
    target_svr = _load_json_if_exists((target_svr_dir / "target_svr.json") if target_svr_dir else None)
    resources = _load_json_if_exists((resources_dir / "resources.json") if resources_dir else None)
    coupling = _load_json_if_exists((coupling_dir / "coupling.json") if coupling_dir else None)
    do332 = _load_json_if_exists((do332_dir / "do332.json") if do332_dir else None)
    sci = _load_json_if_exists((qdp_dir / "SCI.json") if qdp_dir else None)

    rows: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    for obj in objectives:
        status, detail = _evaluate_objective(
            obj,
            dal=eff_dal,
            manifest=manifest,
            cov_base=cov_base,
            rtm=rtm,
            svr=svr,
            target_svr=target_svr,
            resources=resources,
            coupling=coupling,
            do332=do332,
            sci=sci,
        )
        counts[status] += 1
        rows.append(
            {
                "id": obj["id"],
                "table": obj["table"],
                "area": obj["area"],
                "title": obj["title"],
                "independence_required": eff_dal in obj.get("independent_dals", []),
                "ownership": obj["ownership"],
                "status": status,
                "evidence": detail,
                "note": obj.get("note", ""),
            }
        )

    applicable = sum(v for k, v in counts.items() if k != "N/A")
    sc: dict[str, Any] = {
        "schema_version": 1,
        "project": manifest.project.name,
        "standard": "DO-178C",
        "dal": eff_dal,
        "git_commit": get_git_commit(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "applicable_count": applicable,
        "counts": dict(counts),
        "objectives": rows,
    }

    odir = (out_dir or (manifest.root / "build-scorecard")).resolve()
    odir.mkdir(parents=True, exist_ok=True)
    stem = f"scorecard_dal_{eff_dal}"
    (odir / f"{stem}.json").write_text(json.dumps(sc, indent=2) + "\n", encoding="utf-8")
    (odir / f"{stem}.md").write_text(_render_scorecard_markdown(sc), encoding="utf-8")

    print(
        f"[SCORECARD] {manifest.project.name} (DO-178C DAL {eff_dal}): "
        f"PREQUALIFIED={counts['PREQUALIFIED']}, PARTIAL={counts['PARTIAL']}, "
        f"INTEGRATOR_OWNED={counts['INTEGRATOR_OWNED']}, MISSING={counts['MISSING']}, N/A={counts['N/A']}"
    )
    print(f"[SCORECARD] Wrote {odir / (stem + '.json')} and {odir / (stem + '.md')}")

    if fail_on_missing and counts["MISSING"] > 0:
        print(f"ERROR: {counts['MISSING']} pre-qualifiable DO-178C DAL {eff_dal} objective(s) are MISSING.", file=sys.stderr)
        return 1
    return 0
