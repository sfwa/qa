"""Live status-badge summary assembly and GitHub Actions OIDC publishing."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .coverage import floor_percent
from .manifest import Manifest, ManifestError
from .evidence import State, VerificationPlan, evaluate, git_head, is_git_dirty, read_report

DEFAULT_BADGE_SERVICE_URL = "https://sfwa-qa.e76.ch"
QA_REPO_URL = "https://github.com/sfwa/qa"
CORE_BADGE_SLUGS = ("qa", "mcdc", "trace", "ram", "stack")
VALID_GATE_NAMES = (
    "coverage",
    "static_analysis",
    "embedded",
    "resources",
    "target_test",
    "trace",
    "coupling",
    "do332",
    "scorecard",
)
VALID_GATE_STATUSES = ("pass", "fail", "warn", "skip")

_CORTEX_M_RE = re.compile(r"^cortex-m(\d+)(plus|\+)?$", re.IGNORECASE)


def _format_target_name(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    m = _CORTEX_M_RE.match(trimmed)
    if m:
        num = m.group(1)
        plus = "+" if m.group(2) else ""
        return f"Cortex-M{num}{plus}"
    return trimmed[:48]


def _load_optional_evidence(
    directory: Path | None,
    filename: str,
    *,
    qdp_category: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    if directory is None:
        return None
    if directory.is_file():
        rc = directory.resolve()
        return f"{filename} ({rc})", read_report(rc)
    candidates = [directory / filename]
    if qdp_category:
        candidates.append(directory / "evidence" / qdp_category / filename)
    candidates.append(directory / "evidence" / filename)
    for cand in candidates:
        if cand.is_file():
            rc = cand.resolve()
            return f"{filename} ({rc})", read_report(rc)
    raise RuntimeError(f"Missing {filename} in {directory}")


def _discover_coverage_results(coverage_dirs: list[Path] | None) -> list[tuple[str, dict[str, Any]]]:
    if not coverage_dirs:
        return []
    found: list[tuple[str, dict[str, Any]]] = []
    seen_paths: set[Path] = set()
    for raw_path in coverage_dirs:
        p = raw_path.resolve()
        candidates: list[Path] = []
        if p.is_file():
            candidates.append(p)
        elif p.is_dir():
            for direct in (
                p / "coverage_result.json",
                p / "evidence" / "coverage" / "coverage_result.json",
                p / "evidence" / "coverage_result.json",
            ):
                if direct.is_file():
                    candidates.append(direct)
            for sub in sorted(p.glob("*/coverage_result.json")):
                if sub.is_file():
                    candidates.append(sub)
        if not candidates:
            raise RuntimeError(f"Missing coverage_result.json in {p}")
        for cand in candidates:
            rc = cand.resolve()
            if rc in seen_paths:
                continue
            seen_paths.add(rc)
            label = f"coverage_result.json ({rc})"
            found.append((label, read_report(rc)))
    return found


def _find_scorecard_result(
    scorecard_dir: Path | None,
    default_dal: str,
) -> tuple[str, dict[str, Any]] | None:
    if scorecard_dir is None:
        return None
    if scorecard_dir.is_file():
        rc = scorecard_dir.resolve()
        return f"{rc.name} ({rc})", read_report(rc)
    preferred_name = f"scorecard_dal_{default_dal.upper()}.json"
    for base in (scorecard_dir, scorecard_dir / "evidence" / "scorecard", scorecard_dir / "evidence"):
        preferred = base / preferred_name
        if preferred.is_file():
            rc = preferred.resolve()
            return f"{rc.name} ({rc})", read_report(rc)
        matches = sorted(base.glob("scorecard_dal_*.json"))
        if matches:
            rc = matches[0].resolve()
            return f"{rc.name} ({rc})", read_report(rc)
    raise RuntimeError(f"Missing scorecard in {scorecard_dir}")


def _extract_coverage_gate(cov_docs: list[tuple[str, dict[str, Any]]],
                           expected: tuple[str, ...] | None = None) -> dict[str, Any]:
    per_config: dict[str, dict[str, Any]] = {}
    any_doc_failed = False
    all_mcdc_enabled = True

    for _label, doc in cov_docs:
        doc_pass = doc.get("status") == "PASS" and doc.get("baseline_ok", True) is not False
        if not doc_pass:
            any_doc_failed = True
        if not doc.get("mcdc_enabled", False):
            all_mcdc_enabled = False

        configs = doc.get("configs")
        if not isinstance(configs, dict) or not configs:
            continue

        threshold_failures = doc.get("threshold_failures") or []
        missing_sources = doc.get("missing_sources") or {}
        uninstantiated = doc.get("uninstantiated_templates") or {}

        identified_failures: set[str] = set()
        if not doc_pass:
            for msg in threshold_failures:
                if isinstance(msg, str) and msg.startswith("[") and "]" in msg:
                    identified_failures.add(msg[1 : msg.index("]")])
            for cfg_name, items in missing_sources.items():
                if items:
                    identified_failures.add(str(cfg_name))
            for cfg_name, items in uninstantiated.items():
                if items:
                    identified_failures.add(str(cfg_name))

        for cfg_name, cfg_data in configs.items():
            if not isinstance(cfg_data, dict):
                continue
            totals = cfg_data.get("totals")
            if not isinstance(totals, dict):
                continue

            if doc_pass:
                cfg_pass = True
            elif len(configs) == 1:
                cfg_pass = False
            elif identified_failures:
                cfg_pass = cfg_name not in identified_failures
            else:
                # Multi-config doc failed without per-config attribution (e.g. baseline regression)
                cfg_pass = False

            platform = doc.get("evidence", {}).get("platform", "local")
            key = cfg_name if doc.get("matrix") else f"{platform}/{cfg_name}"
            existing = per_config.get(key)
            if existing is None:
                per_config[key] = {"passed": cfg_pass, "totals": totals}
            else:
                if existing["passed"] == cfg_pass and existing["totals"] != totals:
                    raise RuntimeError(f"Conflicting coverage measurements for {key}")
                if not cfg_pass:
                    existing["passed"] = False
                    existing["totals"] = totals

    def _sum_metric(metric: str) -> tuple[int, int]:
        covered = 0
        total = 0
        for entry in per_config.values():
            m = entry["totals"].get(metric)
            if isinstance(m, dict):
                c = int(m.get("count", 0))
                cov = int(m.get("covered", 0))
                if c > 0:
                    total += c
                    covered += min(cov, c)
        return covered, total

    configs_total = len(per_config)
    configs_passed = sum(1 for entry in per_config.values() if entry["passed"])
    gate_status = "fail" if (any_doc_failed or configs_passed < configs_total) else "pass"

    if expected is not None and gate_status == "pass":
        platforms = {key.partition("/")[0] for key in per_config}
        if not expected or set(per_config) != {f"{label}/{name}" for label in platforms for name in expected}:
            raise RuntimeError("Badge coverage must include every planned configuration on each platform")
    gate: dict[str, Any] = {"status": gate_status}
    if configs_total > 0:
        gate["configs_passed"] = configs_passed
        gate["configs_total"] = configs_total

    mcdc_cov, mcdc_tot = _sum_metric("mcdc")
    if all_mcdc_enabled and mcdc_tot > 0:
        gate["mcdc_covered"] = mcdc_cov
        gate["mcdc_total"] = mcdc_tot
        gate["mcdc_percent"] = floor_percent(mcdc_cov, mcdc_tot)

    br_cov, br_tot = _sum_metric("branches")
    if br_tot > 0:
        gate["branch_percent"] = floor_percent(br_cov, br_tot)

    ln_cov, ln_tot = _sum_metric("lines")
    if ln_tot > 0:
        gate["line_percent"] = floor_percent(ln_cov, ln_tot)

    reg_cov, reg_tot = _sum_metric("regions")
    if reg_tot > 0:
        gate["region_percent"] = floor_percent(reg_cov, reg_tot)

    return gate


def _extract_static_analysis_gate(misra_doc: dict[str, Any]) -> dict[str, Any]:
    status = "pass" if misra_doc.get("status") == "PASS" else "fail"
    gate: dict[str, Any] = {"status": status}

    mode = misra_doc.get("mode")
    if isinstance(mode, str) and mode.strip():
        gate["profile"] = mode.strip()[:32]

    undeviated = misra_doc.get("undeviated_count")
    if isinstance(undeviated, int) and undeviated >= 0:
        gate["undeviated_findings"] = undeviated

    devs_applied = misra_doc.get("deviations_applied")
    if isinstance(devs_applied, list):
        active_devs = sum(
            1 for d in devs_applied if isinstance(d, dict) and int(d.get("hits", 0)) > 0
        )
        gate["deviations"] = active_devs
    elif isinstance(misra_doc.get("deviated_count"), int) and misra_doc["deviated_count"] >= 0:
        gate["deviations"] = int(misra_doc["deviated_count"])

    gate["mandatory_deviations"] = 0

    stale = misra_doc.get("stale_deviations")
    if isinstance(stale, list):
        gate["stale_deviations"] = len(stale)

    return gate


def _extract_embedded_gate(
    emb_doc: dict[str, Any],
    do332_doc: dict[str, Any] | None,
    manifest: Manifest,
) -> dict[str, Any]:
    gate: dict[str, Any] = {
        "status": "pass" if emb_doc.get("status") == "PASS" else "fail",
    }
    target = _format_target_name(emb_doc.get("target"))
    if target:
        gate["target"] = target

    for key in ("zero_heap", "no_libm", "no_exceptions", "no_double_softfloat"):
        val = emb_doc.get(key)
        if isinstance(val, bool):
            gate[key] = val

    if isinstance(emb_doc.get("no_rtti"), bool):
        gate["no_rtti"] = emb_doc["no_rtti"]
    elif do332_doc is not None and manifest.do332.forbid_rtti:
        obj_info = do332_doc.get("object_inspection")
        if isinstance(obj_info, dict) and isinstance(obj_info.get("rtti_symbols"), list):
            gate["no_rtti"] = len(obj_info["rtti_symbols"]) == 0

    return gate


def _extract_resources_gate(res_doc: dict[str, Any], manifest: Manifest) -> dict[str, Any]:
    gate: dict[str, Any] = {
        "status": "pass" if res_doc.get("status") == "PASS" else "fail",
    }
    sections = res_doc.get("sections_total") or {}
    stack = res_doc.get("stack_summary") or {}
    callgraph = res_doc.get("callgraph_summary") or {}
    is_lower_bound = bool(stack.get("is_lower_bound") or callgraph.get("is_lower_bound"))

    if isinstance(sections.get("ram"), int) and sections["ram"] >= 0:
        gate["static_ram_bytes"] = sections["ram"]
    if isinstance(sections.get("flash"), int) and sections["flash"] >= 0:
        gate["flash_bytes"] = sections["flash"]

    # Never report an unbounded call-graph lower bound as a verified upper bound (<= N B).
    if (
        not is_lower_bound
        and isinstance(stack.get("max_call_path_stack_bytes"), int)
        and stack["max_call_path_stack_bytes"] >= 0
    ):
        gate["max_call_path_stack_bytes"] = stack["max_call_path_stack_bytes"]
    if manifest.resources.max_call_path_stack_bytes is not None:
        gate["stack_budget_bytes"] = int(manifest.resources.max_call_path_stack_bytes)

    rec_count = stack.get("recursion_count")
    if isinstance(rec_count, int):
        if rec_count > 0:
            gate["recursion_forbidden"] = False
        elif manifest.resources.forbid_recursion:
            gate["recursion_forbidden"] = True

    dyn_count = stack.get("dynamic_count")
    if isinstance(dyn_count, int):
        if dyn_count > 0:
            gate["dynamic_stack_forbidden"] = False
        elif manifest.resources.forbid_dynamic_stack:
            gate["dynamic_stack_forbidden"] = True

    return gate


def _extract_target_test_gate(tt_doc: dict[str, Any]) -> dict[str, Any]:
    gate: dict[str, Any] = {
        "status": "pass" if tt_doc.get("status") == "PASS" else "fail",
    }
    target = _format_target_name(tt_doc.get("cpu"))
    if target:
        gate["target"] = target

    mode = tt_doc.get("mode")
    if mode == "qemu_cortex_m":
        gate["runner"] = "qemu"
    elif isinstance(mode, str) and mode.strip():
        gate["runner"] = mode.strip()[:32]

    machine = tt_doc.get("machine")
    if isinstance(machine, str) and machine.strip():
        gate["machine"] = machine.strip()[:48]

    hwm = tt_doc.get("stack_hwm_bytes")
    if isinstance(hwm, int) and hwm >= 0:
        gate["stack_hwm_bytes"] = hwm

    if isinstance(tt_doc.get("trap_div_zero"), bool):
        gate["trap_div_zero"] = tt_doc["trap_div_zero"]
    if isinstance(tt_doc.get("trap_unaligned"), bool):
        gate["trap_unaligned"] = tt_doc["trap_unaligned"]

    return gate


def _extract_trace_gate(rtm_doc: dict[str, Any], manifest: Manifest) -> dict[str, Any]:
    status = "pass" if rtm_doc.get("status") == "PASS" else "fail"
    gate: dict[str, Any] = {"status": status}

    reqs = rtm_doc.get("requirements")
    summary = rtm_doc.get("summary") or {}
    if isinstance(reqs, list):
        total = len(reqs)
        covered = sum(1 for r in reqs if isinstance(r, dict) and r.get("status") == "OK")
    else:
        total = int(summary.get("total_requirements", 0))
        covered = total if status == "pass" else 0

    if total > 0:
        gate["requirements_covered"] = min(covered, total)
        gate["requirements_total"] = total
        gate["traced_percent"] = floor_percent(min(covered, total), total)

    if manifest.trace.require_robustness_tests:
        required = [r for r in reqs or [] if "test" in r.get("verification", [])]
        gate["robustness_tests"] = bool(
            status == "pass" and rtm_doc.get("svr_sha256") and required
            and all("robustness" in r.get("passed_test_types", []) for r in required)
        )

    return gate


def _extract_coupling_gate(cp_doc: dict[str, Any]) -> dict[str, Any]:
    gate: dict[str, Any] = {
        "status": "pass" if cp_doc.get("status") == "PASS" else "fail",
    }
    summary = cp_doc.get("summary") or {}
    edge_count = summary.get("control_edge_count")
    covered_edges = summary.get("covered_control_edges")
    if (
        summary.get("dynamic_coverage_attached") is True
        and isinstance(edge_count, int)
        and edge_count > 0
        and isinstance(covered_edges, int)
        and covered_edges >= 0
    ):
        gate["control_covered_percent"] = floor_percent(min(covered_edges, edge_count), edge_count)

    mut_globals = summary.get("mutable_global_count")
    if isinstance(mut_globals, int) and mut_globals >= 0:
        gate["mutable_globals"] = mut_globals

    return gate


def _extract_do332_gate(d3_doc: dict[str, Any]) -> dict[str, Any]:
    gate: dict[str, Any] = {
        "status": "pass" if d3_doc.get("status") == "PASS" else "fail",
    }
    violations = [v for v in (d3_doc.get("violations") or []) if isinstance(v, str)]
    gate["undocumented_ifdefs"] = sum(
        1 for v in violations if v.startswith("Undocumented conditional compilation")
    )
    gate["stale_deactivated"] = sum(
        1 for v in violations if v.startswith("Stale deactivated-code registry entry")
    )
    return gate


def _extract_scorecard_gate(sc_doc: dict[str, Any]) -> dict[str, Any]:
    counts = sc_doc.get("counts") or {}
    missing = int(counts.get("MISSING", 0))
    prequal = int(counts.get("PREQUALIFIED", 0))
    partial = int(counts.get("PARTIAL", 0))
    applicable = int(sc_doc.get("applicable_count", 0))
    prov_violations = sc_doc.get("provenance_violations") or []

    status = "fail" if (missing > 0 or prov_violations) else "pass"
    gate: dict[str, Any] = {"status": status}

    dal = sc_doc.get("dal")
    if isinstance(dal, str) and dal.strip():
        gate["dal"] = dal.strip().upper()[:8]

    if applicable > 0:
        gate["objectives_satisfied"] = min(prequal, applicable)
        gate["objectives_partial"] = partial
        gate["objectives_integrator_owned"] = int(counts.get("INTEGRATOR_OWNED", 0))
        gate["objectives_missing"] = missing
        gate["objectives_total"] = applicable

    return gate


def _detect_is_default_branch(explicit: bool | None = None) -> bool | None:
    if explicit is not None:
        return explicit
    ref = os.environ.get("GITHUB_REF", "").strip()
    if not ref:
        return None
    if ref.startswith("refs/tags/"):
        return False
    event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if event_path and Path(event_path).is_file():
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            default_branch = (event.get("repository") or {}).get("default_branch")
            if isinstance(default_branch, str) and default_branch.strip():
                return ref == f"refs/heads/{default_branch.strip()}"
        except (OSError, json.JSONDecodeError):
            pass
    if ref.startswith("refs/heads/"):
        return ref in ("refs/heads/main", "refs/heads/master")
    return None


def parse_gate_status_overrides(items: list[str] | None) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ManifestError(
                f"Invalid --gate-status {raw!r}: expected <gate>=<pass|fail|warn|skip>"
            )
        gate_name, status = raw.split("=", 1)
        gate_name = gate_name.strip()
        status = status.strip().lower()
        if gate_name == "misra":
            gate_name = "static_analysis"
        if gate_name not in VALID_GATE_NAMES:
            raise ManifestError(
                f"Unknown gate {gate_name!r} in --gate-status (valid: {', '.join(VALID_GATE_NAMES)})"
            )
        if status not in VALID_GATE_STATUSES:
            raise ManifestError(
                f"Invalid status {status!r} in --gate-status (valid: {', '.join(VALID_GATE_STATUSES)})"
            )
        overrides[gate_name] = status
    return overrides


def build_badge_payload(
    manifest: Manifest,
    *,
    coverage_dirs: list[Path] | None = None,
    misra_dir: Path | None = None,
    embedded_dir: Path | None = None,
    resources_dir: Path | None = None,
    target_svr_dir: Path | None = None,
    trace_dir: Path | None = None,
    coupling_dir: Path | None = None,
    do332_dir: Path | None = None,
    scorecard_dir: Path | None = None,
    gate_status_overrides: dict[str, str] | None = None,
    overall_status: str | None = None,
    repository: str | None = None,
    git_commit: str | None = None,
    is_default_branch: bool | None = None,
    require_git_commit: bool = False,
) -> dict[str, Any]:
    """Assemble and provenance-verify a schema v1 badge payload from live evidence."""
    head = git_head(manifest.root)
    if require_git_commit and (not head or (git_commit and git_commit != head) or is_git_dirty(manifest.root) is not False):
        raise RuntimeError("Strict badges require a clean checkout at the reported revision")
    head_commit = git_commit or head

    cov_docs = _discover_coverage_results(coverage_dirs)
    misra_pair = _load_optional_evidence(misra_dir, "misra.json", qdp_category="misra")
    emb_pair = _load_optional_evidence(embedded_dir, "embedded.json", qdp_category="embedded")
    res_pair = _load_optional_evidence(resources_dir, "resources.json", qdp_category="resources")
    tt_pair = _load_optional_evidence(target_svr_dir, "target_svr.json", qdp_category="target_svr")
    trace_pair = _load_optional_evidence(trace_dir, "rtm.json", qdp_category="trace")
    coupling_pair = _load_optional_evidence(coupling_dir, "coupling.json", qdp_category="coupling")
    do332_pair = _load_optional_evidence(do332_dir, "do332.json", qdp_category="do332")
    scorecard_pair = _find_scorecard_result(scorecard_dir, manifest.scorecard.default_dal)

    evidence = [("coverage", pair) for pair in cov_docs]
    evidence.extend((kind, pair) for kind, pair in (
        ("misra", misra_pair), ("embedded", emb_pair), ("resources", res_pair),
        ("target_test", tt_pair), ("trace", trace_pair), ("coupling", coupling_pair),
        ("do332", do332_pair), ("scorecard", scorecard_pair),
    ) if pair is not None)
    overrides: dict[str, str] = {}
    for kind, (label, doc) in evidence:
        verdict = evaluate(kind, doc, manifest=manifest, head=head_commit, strict=require_git_commit,
                           allow_incomplete_scorecard=True)
        if verdict.state == State.FAIL:
            overrides["static_analysis" if kind == "misra" else kind] = "fail"
        elif kind == "resources" and verdict.diagnostic_only:
            overrides["resources"] = "warn"
        elif not verdict.passed:
            detail = ", ".join(verdict.reasons)
            raise RuntimeError(f"Evidence provenance mismatch or incomplete report {label}: {detail}")

    gates: dict[str, dict[str, Any]] = {}
    if cov_docs:
        configs = VerificationPlan.from_manifest(manifest).coverage_configs if require_git_commit else None
        gates["coverage"] = _extract_coverage_gate(cov_docs, configs)
    if misra_pair is not None:
        gates["static_analysis"] = _extract_static_analysis_gate(misra_pair[1])
    if emb_pair is not None:
        gates["embedded"] = _extract_embedded_gate(
            emb_pair[1],
            do332_pair[1] if do332_pair is not None else None,
            manifest,
        )
    if res_pair is not None:
        gates["resources"] = _extract_resources_gate(res_pair[1], manifest)
    if tt_pair is not None:
        gates["target_test"] = _extract_target_test_gate(tt_pair[1])
    if trace_pair is not None:
        gates["trace"] = _extract_trace_gate(trace_pair[1], manifest)
    if coupling_pair is not None:
        gates["coupling"] = _extract_coupling_gate(coupling_pair[1])
    if do332_pair is not None:
        gates["do332"] = _extract_do332_gate(do332_pair[1])
    if scorecard_pair is not None:
        gates["scorecard"] = _extract_scorecard_gate(scorecard_pair[1])

    for name, status in overrides.items():
        gates[name]["status"] = status

    # Apply explicit gate status overrides (fail always wins; never upgrade a failed artifact to pass).
    for gname, gstatus in (gate_status_overrides or {}).items():
        if gname in gates:
            if gstatus == "fail" or (gstatus == "warn" and gates[gname]["status"] == "pass"):
                gates[gname]["status"] = gstatus
        elif gstatus == "pass":
            raise ManifestError(f"Cannot mark {gname} as passing without evidence")
        else:
            gates[gname] = {"status": gstatus}

    if not gates:
        raise RuntimeError(
            "No live QA evidence artifacts found to publish. Provide at least one evidence "
            "directory (e.g. --coverage-dir, --trace-dir, --resources-dir, --embedded-dir, "
            "--target-svr-dir, --misra-dir) or --gate-status."
        )

    statuses = [g["status"] for g in gates.values()]
    if overall_status is not None and overall_status not in ("pass", "fail", "partial"):
        raise ManifestError(
            f"Invalid --overall-status {overall_status!r} (expected: pass, fail, partial)"
        )

    if any(s == "fail" for s in statuses) or overall_status == "fail":
        effective_overall = "fail"
    elif "pass" not in statuses or "warn" in statuses or overall_status == "partial":
        effective_overall = "partial"
    else:
        effective_overall = "pass"

    eff_repo = (repository or os.environ.get("GITHUB_REPOSITORY", "")).strip() or None
    eff_default = _detect_is_default_branch(is_default_branch)

    payload: dict[str, Any] = {
        "schema_version": 1,
        "qa_version": __version__,
        "overall_status": effective_overall,
        "gates": gates,
    }
    if eff_repo:
        payload["repository"] = eff_repo
    if head_commit:
        payload["git_commit"] = head_commit
    if eff_default is not None:
        payload["is_default_branch"] = eff_default

    return payload


def _validate_service_url(service_url: str) -> str:
    cleaned = service_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return cleaned
    raise ManifestError(
        f"Invalid --service-url {service_url!r}: must be an https:// URL "
        "(http:// is only permitted for localhost testing)"
    )


def fetch_github_oidc_token(audience: str, *, timeout: float = 20.0) -> str:
    """Exchange GitHub Actions ambient OIDC credentials for a signed JWT."""
    req_url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "").strip()
    req_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "").strip()
    if not req_url or not req_token:
        raise RuntimeError(
            "GitHub Actions OIDC environment variables "
            "(ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN) are not set. "
            "Grant 'permissions: { id-token: write }' on the publishing job, or pass --dry-run locally."
        )

    parsed = urllib.parse.urlsplit(req_url)
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query_pairs = [(k, v) for k, v in query_pairs if k != "audience"]
    query_pairs.append(("audience", audience))
    final_url = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query_pairs), parsed.fragment)
    )

    req = urllib.request.Request(
        final_url,
        headers={
            "Authorization": f"Bearer {req_token}",
            "Accept": "application/json; api-version=2.0",
            "User-Agent": f"sfwa-qa/{__version__}",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"GitHub Actions OIDC token request failed (HTTP {exc.code}): {err_body}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"GitHub Actions OIDC token request failed: {exc}") from exc

    token = body.get("value") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise RuntimeError("GitHub Actions OIDC response did not include a 'value' JWT token")
    return token.strip()


def publish_badge_payload(
    payload: dict[str, Any],
    *,
    service_url: str = DEFAULT_BADGE_SERVICE_URL,
    oidc_token: str | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """POST a verified badge payload to the hosted sfwa-qa badge service."""
    base_url = _validate_service_url(service_url)
    token = oidc_token or fetch_github_oidc_token(base_url, timeout=timeout)
    endpoint = f"{base_url}/api/v1/reports"

    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=encoded,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"sfwa-qa/{__version__}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw.strip() else {"ok": True}
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace").strip()
        detail = err_text
        try:
            err_json = json.loads(err_text)
            if isinstance(err_json, dict) and isinstance(err_json.get("error"), str):
                detail = err_json["error"]
        except json.JSONDecodeError:
            pass
        raise RuntimeError(
            f"Badge service rejected report ({endpoint}, HTTP {exc.code}): {detail}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Failed to publish badges to {endpoint}: {exc}") from exc


def render_badge_markdown(
    repository: str,
    *,
    service_url: str = DEFAULT_BADGE_SERVICE_URL,
) -> str:
    """Render ready-to-paste Markdown for the core 5 SFWA status badges."""
    base = service_url.rstrip("/")
    report_url = f"{base}/{repository}"
    lines = [
        f"[![sfwa/qa]({base}/v1/{repository}/qa.svg)]({QA_REPO_URL})",
        f"[![MC/DC]({base}/v1/{repository}/mcdc.svg)]({report_url})",
        f"[![Traceability]({base}/v1/{repository}/trace.svg)]({report_url})",
        f"[![RAM]({base}/v1/{repository}/ram.svg)]({report_url})",
        f"[![Stack]({base}/v1/{repository}/stack.svg)]({report_url})",
    ]
    return "\n".join(lines)


def run_publish_badges(
    manifest: Manifest,
    *,
    service_url: str = DEFAULT_BADGE_SERVICE_URL,
    out_path: Path | None = None,
    dry_run: bool = False,
    coverage_dirs: list[Path] | None = None,
    misra_dir: Path | None = None,
    embedded_dir: Path | None = None,
    resources_dir: Path | None = None,
    target_svr_dir: Path | None = None,
    trace_dir: Path | None = None,
    coupling_dir: Path | None = None,
    do332_dir: Path | None = None,
    scorecard_dir: Path | None = None,
    gate_status: list[str] | None = None,
    overall_status: str | None = None,
    repository: str | None = None,
    is_default_branch: bool | None = None,
    require_git_commit: bool = False,
    skip_unsupported_ref: bool = False,
) -> int:
    """Build, optionally save, and OIDC-publish live QA status badges."""
    base_url = _validate_service_url(service_url)

    if skip_unsupported_ref and not dry_run:
        gh_ref = os.environ.get("GITHUB_REF", "").strip()
        if gh_ref and not (gh_ref.startswith("refs/heads/") or gh_ref.startswith("refs/tags/")):
            print(
                f"[BADGES] Skipping publish for ref {gh_ref!r} "
                "(only branch and tag pushes are published)."
            )
            return 0

    overrides = parse_gate_status_overrides(gate_status)
    payload = build_badge_payload(
        manifest,
        coverage_dirs=coverage_dirs,
        misra_dir=misra_dir,
        embedded_dir=embedded_dir,
        resources_dir=resources_dir,
        target_svr_dir=target_svr_dir,
        trace_dir=trace_dir,
        coupling_dir=coupling_dir,
        do332_dir=do332_dir,
        scorecard_dir=scorecard_dir,
        gate_status_overrides=overrides,
        overall_status=overall_status,
        repository=repository,
        is_default_branch=is_default_branch,
        require_git_commit=require_git_commit or not dry_run,
    )

    if out_path is not None:
        resolved_out = out_path.resolve()
        resolved_out.parent.mkdir(parents=True, exist_ok=True)
        resolved_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[BADGES] Wrote payload to {resolved_out}")

    gate_summary = ", ".join(f"{k}={v['status']}" for k, v in payload["gates"].items())
    print(
        f"[BADGES] Summary: overall={payload['overall_status']} "
        f"(gates: {gate_summary})"
    )

    if dry_run:
        print("[BADGES] Dry run — skipping OIDC token exchange and HTTP upload.")
        if out_path is None:
            print(json.dumps(payload, indent=2))
        return 0

    result = publish_badge_payload(payload, service_url=base_url)
    report_url = result.get("report_url")
    tier = result.get("verification_tier", "unknown")
    print(f"[BADGES] Published report ({tier}): {report_url or base_url}")

    repo_slug = payload.get("repository")
    if isinstance(repo_slug, str) and "/" in repo_slug:
        print("[BADGES] Core README badges:")
        for line in render_badge_markdown(repo_slug, service_url=base_url).splitlines():
            print(f"  {line}")

    return 0
