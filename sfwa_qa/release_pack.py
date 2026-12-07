"""Pre-Qualification Data Package (QDP) generator: SCI, VDD, OPR snapshot, and SHA-256 bundle."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import QA_ROOT, __version__
from .coverage import commits_match, get_git_commit, is_git_dirty, probe_tool_version
from .manifest import Manifest, ManifestError, resolve_project_files
from .test_report import sha256_file

_QDP_MARKER = ".sfwa-qdp-manifest"


def _is_recognized_qdp_dir(path: Path) -> bool:
    """Return True if `path` is empty or clearly a prior sfwa-qa QDP directory safe to replace."""
    if not path.is_dir():
        return False
    entries = list(path.iterdir())
    if not entries:
        return True
    if (path / _QDP_MARKER).is_file():
        return True
    return (
        (path / "SCI.json").is_file()
        and (path / "VDD.md").is_file()
        and (path / "SHA256SUMS.txt").is_file()
    )


def _validate_bundled_evidence(
    evidence_dir: Path,
    *,
    expected_commit: str | None,
    require_git_commit: bool = False,
) -> list[str]:
    """Validate revision provenance, cleanliness, and pass status of every bundled JSON evidence file (N17, N18)."""
    errors: list[str] = []
    observed_commits: dict[str, str] = {}
    missing_commits: list[str] = []

    if require_git_commit and expected_commit is None:
        errors.append("SCI git_commit is unknown (--require-git-commit requires a valid git HEAD revision)")

    for jf in sorted(evidence_dir.rglob("*.json")):
        rel = jf.relative_to(evidence_dir).as_posix()
        # Skip checked-in baseline files at root of evidence/ (only validate live subdirectory evidence).
        if "/" not in rel:
            continue
        try:
            doc = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict):
            continue

        # Check revision provenance and cleanliness (N17)
        is_reused_svr = rel == "svr/svr.json" and doc.get("provenance_mode") == "imported_reused_with_justification"
        if not is_reused_svr and doc.get("git_dirty") is True:
            errors.append(f"Bundled evidence '{rel}' was generated from a dirty working tree (git_dirty=true)")
        if "git_commit" in doc and not is_reused_svr:
            ev_commit = doc.get("git_commit")
            if expected_commit is not None and not commits_match(expected_commit, ev_commit):
                errors.append(
                    f"Bundled evidence '{rel}' has git_commit={ev_commit!r}, which does not match SCI git_commit={expected_commit!r}"
                )
            elif require_git_commit and not (isinstance(ev_commit, str) and ev_commit.strip()):
                errors.append(f"Bundled evidence '{rel}' has no git_commit (required by --require-git-commit)")
            if isinstance(ev_commit, str) and ev_commit.strip():
                observed_commits[rel] = ev_commit.strip()
            else:
                missing_commits.append(rel)

        # Reject failed live verification evidence across all report schemas (N18)
        if doc.get("status") == "FAIL":
            errors.append(f"Bundled evidence '{rel}' recorded status=FAIL")
        summary_obj = doc.get("summary")
        if isinstance(summary_obj, dict):
            if summary_obj.get("overall_status") == "FAIL":
                errors.append(f"Bundled evidence '{rel}' recorded overall_status=FAIL")
            if int(summary_obj.get("violation_count") or 0) > 0:
                errors.append(
                    f"Bundled evidence '{rel}' recorded summary.violation_count={summary_obj['violation_count']}"
                )
        if isinstance(doc.get("violations"), list) and doc["violations"]:
            errors.append(f"Bundled evidence '{rel}' recorded {len(doc['violations'])} violation(s)")
        if isinstance(doc.get("budget_violations"), list) and doc["budget_violations"]:
            errors.append(f"Bundled evidence '{rel}' recorded {len(doc['budget_violations'])} budget violation(s)")
        if doc.get("provenance_violations"):
            errors.append(f"Bundled evidence '{rel}' recorded provenance_violations={doc['provenance_violations']}")
        if doc.get("provenance_errors"):
            errors.append(f"Bundled evidence '{rel}' recorded provenance_errors={doc['provenance_errors']}")

    if expected_commit is None and observed_commits:
        if missing_commits:
            errors.append(
                f"Cross-artifact provenance gap: {missing_commits} lacked git_commit while {sorted(observed_commits)} recorded revisions"
            )
        if len(observed_commits) >= 2:
            items = list(observed_commits.items())
            ref_rel, ref_c = items[0]
            for other_rel, other_c in items[1:]:
                if not commits_match(ref_c, other_c):
                    errors.append(f"Cross-artifact commit mismatch: '{ref_rel}' ({ref_c}) vs '{other_rel}' ({other_c})")

    return errors


def _is_dockerignored(rel_posix: str, patterns: list[str]) -> bool:
    """Evaluate .dockerignore patterns (supporting directory prefixes, globs, and ! negations)."""
    parts = rel_posix.split("/")
    ignored = False
    for raw in patterns:
        neg = raw.startswith("!")
        pat = raw[1:].strip() if neg else raw
        pat = pat.removeprefix("./").rstrip("/")
        if not pat:
            continue
        matched = False
        if pat.startswith("**/"):
            sub = pat[3:]
            matched = any(
                fnmatch.fnmatchcase("/".join(parts[i : j + 1]), sub)
                for i in range(len(parts))
                for j in range(i, len(parts))
            )
        else:
            prefixes = ["/".join(parts[: i + 1]) for i in range(len(parts))]
            matched = any(fnmatch.fnmatchcase(pref, pat) for pref in prefixes)
        if matched:
            ignored = not neg
    return ignored


def compute_docker_context_sha256(root: Path) -> str:
    """Compute a deterministic SHA-256 over all tracked Docker build inputs not excluded by .dockerignore."""
    root_res = root.resolve()
    ignore_file = root_res / ".dockerignore"
    patterns: list[str] = []
    if ignore_file.is_file():
        for line in ignore_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                patterns.append(s)

    git_res = subprocess.run(
        ["git", "-C", str(root_res), "ls-files", "-z"],
        capture_output=True,
    )
    if git_res.returncode == 0 and git_res.stdout:
        rel_files = sorted(p.decode("utf-8") for p in git_res.stdout.split(b"\0") if p)
    else:
        rel_files = sorted(
            p.relative_to(root_res).as_posix()
            for p in root_res.rglob("*")
            if p.is_file() and ".git" not in p.parts
        )

    h = hashlib.sha256()
    for rel in rel_files:
        if rel != ".dockerignore" and _is_dockerignored(rel, patterns):
            continue
        fpath = root_res / rel
        if not fpath.is_file():
            continue
        is_exec = "1" if os.access(fpath, os.X_OK) else "0"
        h.update(f"{rel}\0{is_exec}\0{sha256_file(fpath)}\n".encode("utf-8"))
    return h.hexdigest()


def _git_output(root: Path, *args: str) -> str | None:
    try:
        res = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    except OSError:
        return None
    return res.stdout.strip() if res.returncode == 0 else None


def _resolve_version(root: Path, override: str | None) -> str:
    if override:
        return override
    desc = _git_output(root, "describe", "--tags", "--always", "--dirty")
    return desc or "0.0.0-unknown"


def _collect_category_files(root: Path, patterns: tuple[str, ...], exclude: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    files = resolve_project_files(root, patterns, exclude)
    root_res = root.resolve()
    out: list[dict[str, Any]] = []
    for p in files:
        rel = p.relative_to(root_res).as_posix()
        out.append({"path": rel, "size_bytes": p.stat().st_size, "sha256": sha256_file(p)})
    return out


def _collect_build_qa_files(manifest: Manifest) -> list[dict[str, Any]]:
    candidates: list[str] = [
        "CMakeLists.txt",
        "tests/CMakeLists.txt",
        "test/CMakeLists.txt",
        "Makefile",
        "LICENSE",
        manifest.path.relative_to(manifest.root.resolve()).as_posix(),
    ]
    for opt in (
        manifest.coverage.baseline,
        manifest.coverage.baseline_md,
        manifest.misra.deviations,
        manifest.misra.baseline,
        manifest.misra.sync_clang_tidy,
        manifest.prequal.safety_manual,
        manifest.do332.deactivated_code,
    ):
        if opt:
            candidates.append(opt)

    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for rel in sorted(candidates):
        if rel in seen:
            continue
        p = (manifest.root / rel).resolve()
        if p.is_file():
            seen.add(rel)
            out.append({"path": rel, "size_bytes": p.stat().st_size, "sha256": sha256_file(p)})
    return out


def _build_opr_snapshot(
    manifest: Manifest,
    *,
    opr_file: Path | None,
    fetch_gh_issues: bool,
) -> dict[str, Any]:
    safety_labels = set(manifest.prequal.opr_safety_labels)
    if opr_file is not None:
        raw = json.loads(opr_file.read_text(encoding="utf-8"))
        issues = raw if isinstance(raw, list) else raw.get("issues", [])
        source = f"file:{opr_file.name}"
    elif fetch_gh_issues:
        gh_bin = shutil.which("gh")
        if gh_bin is None:
            raise RuntimeError("--fetch-gh-issues requested but `gh` CLI is not on PATH")
        res = subprocess.run(
            [
                gh_bin,
                "issue",
                "list",
                "-R",
                manifest.project.name,
                "--state",
                "open",
                "--limit",
                "200",
                "--json",
                "number,title,labels,state,createdAt,updatedAt,url",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to query GitHub issues for {manifest.project.name}:\n{res.stderr.strip()}")
        issues = json.loads(res.stdout)
        source = "github-issues"
    else:
        issues = []
        source = "offline-not-queried"

    normalized: list[dict[str, Any]] = []
    safety_count = 0
    for item in issues:
        raw_labels = item.get("labels", [])
        labels = [
            lbl["name"] if isinstance(lbl, dict) else str(lbl)
            for lbl in raw_labels
        ]
        is_safety = bool(safety_labels.intersection(labels))
        if is_safety:
            safety_count += 1
        normalized.append(
            {
                "id": item.get("number", item.get("id")),
                "title": item.get("title", ""),
                "state": item.get("state", "OPEN"),
                "labels": sorted(labels),
                "safety_relevant": is_safety,
                "created_at": item.get("createdAt", item.get("created_at", "")),
                "updated_at": item.get("updatedAt", item.get("updated_at", "")),
                "url": item.get("url", ""),
            }
        )

    return {
        "schema_version": 1,
        "project": manifest.project.name,
        "source": source,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "open_count": len(normalized),
        "safety_relevant_count": safety_count,
        "safety_labels": sorted(safety_labels),
        "issues": normalized,
    }


def _render_sci_markdown(sci: dict[str, Any]) -> str:
    lines: list[str] = [
        f"# {sci['project']} — Software Configuration Index (SCI)",
        "",
        "## Release Identification",
        "",
        f"- **Version:** `{sci['version']}`",
        f"- **Git commit:** `{sci['git_commit'] or 'unknown'}` (branch: `{sci['git_branch'] or 'unknown'}`, dirty: `{sci['git_dirty']}`)",
        f"- **License (SPDX):** `{sci['spdx_license'] or 'unspecified'}` (LICENSE file present: `{sci['license_file_present']}`)",
        f"- **Generated (UTC):** `{sci['generated_utc']}`",
        f"- **QA Toolkit:** `sfwa-qa {sci['qa_toolkit']['version']}` (commit `{sci['qa_toolkit']['commit'] or 'unknown'}`)",
    ]
    if sci["qa_toolkit"].get("container_image_digest"):
        lines.append(f"- **Toolchain Container Digest:** `{sci['qa_toolkit']['container_image_digest']}`")
    lines.extend(["", "## Toolchain Versions", ""])
    for tool, ver in sorted(sci["toolchains"].items()):
        if ver:
            lines.append(f"- **{tool}:** `{ver}`")

    for cat_key, cat_title in (
        ("sources", "Source & Header Configuration Items"),
        ("specifications", "Specification Configuration Items"),
        ("tests", "Verification Test Configuration Items"),
        ("build_and_qa", "Build, Policy & Baseline Configuration Items"),
    ):
        items = sci["items"][cat_key]
        lines.extend(["", f"## {cat_title} ({len(items)})", ""])
        if not items:
            lines.append("*(none)*")
            continue
        lines.append("| Path | Bytes | SHA-256 |")
        lines.append("| :--- | ---: | :--- |")
        for it in items:
            lines.append(f"| `{it['path']}` | {it['size_bytes']} | `{it['sha256']}` |")
    lines.append("")
    return "\n".join(lines)


def _render_vdd_markdown(
    manifest: Manifest,
    *,
    version: str,
    prev_tag: str | None,
    commits: list[str],
    opr: dict[str, Any],
) -> str:
    lines: list[str] = [
        f"# {manifest.project.name} — Version Description Document (VDD)",
        "",
        "## Release Summary",
        "",
        f"- **Project:** `{manifest.project.name}`",
        f"- **Release / Baseline:** `{version}`",
        f"- **Languages:** `{', '.join(manifest.project.languages)}`",
        f"- **SPDX License:** `{manifest.prequal.spdx_license or 'unspecified'}`",
        f"- **Previous Baseline:** `{prev_tag or '(initial baseline)'}`",
        f"- **Open Problem Reports (OPRs):** {opr['open_count']} open ({opr['safety_relevant_count']} safety-relevant; source: `{opr['source']}`)",
        "",
        "## Included Pre-Qualification Artifacts",
        "",
        "- `SCI.json` / `SCI.md` — Software Configuration Index & SHA-256 inventory",
        "- `VDD.md` — Version Description Document & change history",
        "- `OPR.json` / `OPR.md` — Open Problem Reports snapshot",
        "- `evidence/` — Coverage baselines, MISRA deviations/baseline, Safety Manual, deactivated-code registry, SVR, target SVR, RTM, resource bounds, data/control coupling, DO-332 audit, and DO-178C scorecard",
        "- `SHA256SUMS.txt` — Cryptographic integrity manifest of the entire package",
        "",
        "## Change History",
        "",
    ]
    if commits:
        for line in commits:
            lines.append(f"- {line}")
    else:
        lines.append("*(no git history available)*")
    lines.append("")
    return "\n".join(lines)


def _render_opr_markdown(opr: dict[str, Any]) -> str:
    lines: list[str] = [
        f"# {opr['project']} — Open Problem Reports (OPR) Snapshot",
        "",
        f"- **Source:** `{opr['source']}`",
        f"- **Generated (UTC):** `{opr['generated_utc']}`",
        f"- **Open issues:** {opr['open_count']} ({opr['safety_relevant_count']} safety-relevant)",
        "",
    ]
    if opr["source"] == "offline-not-queried":
        lines.append(
            "> **Note:** Generated offline without querying GitHub Issues. Re-run with "
            "`--fetch-gh-issues` or `--opr-file <export.json>` before formal release delivery."
        )
        lines.append("")
    elif not opr["issues"]:
        lines.append("No open problem reports at time of snapshot.")
        lines.append("")
    else:
        lines.append("| ID | Safety-Relevant | Labels | Title |")
        lines.append("| ---: | :---: | :--- | :--- |")
        for iss in opr["issues"]:
            lbls = ", ".join(f"`{l}`" for l in iss["labels"]) or "—"
            title = str(iss["title"]).replace("|", "\\|")
            lines.append(f"| #{iss['id']} | {'YES' if iss['safety_relevant'] else 'no'} | {lbls} | {title} |")
        lines.append("")
    return "\n".join(lines)


def run_release_pack(
    manifest: Manifest,
    *,
    out_dir: Path | None = None,
    version: str | None = None,
    prev_tag: str | None = None,
    tarball: Path | None = None,
    opr_file: Path | None = None,
    fetch_gh_issues: bool = False,
    svr_dir: Path | None = None,
    resources_dir: Path | None = None,
    coverage_dir: Path | None = None,
    misra_dir: Path | None = None,
    trace_dir: Path | None = None,
    target_svr_dir: Path | None = None,
    coupling_dir: Path | None = None,
    do332_dir: Path | None = None,
    scorecard_dir: Path | None = None,
    require_clean_git: bool = False,
    require_git_commit: bool = False,
) -> int:
    import tempfile
    from .manifest import validate_safety_manual

    if manifest.prequal.safety_manual:
        sm_path = manifest.root / manifest.prequal.safety_manual
        validate_safety_manual(sm_path)

    dirty = is_git_dirty(manifest.root)
    if require_clean_git and dirty:
        raise RuntimeError("Working tree is dirty and --require-clean-git was specified.")

    ver = _resolve_version(manifest.root, version)
    safe_ver = ver.replace("/", "_")
    pack_dir = (out_dir or (manifest.root / f"build-qdp-{safe_ver}")).resolve()

    # Data-loss guard: never delete an existing non-empty directory unless it is a recognized prior QDP.
    if pack_dir.exists():
        if not _is_recognized_qdp_dir(pack_dir):
            raise RuntimeError(
                f"Refusing to overwrite non-empty directory '{pack_dir}': it is not a recognized sfwa-qa QDP "
                f"(missing {_QDP_MARKER!r} or SCI.json/VDD.md/SHA256SUMS.txt). Choose a dedicated --out-dir."
            )

    pack_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(tempfile.mkdtemp(prefix=f".{pack_dir.name}.staging-", dir=str(pack_dir.parent)))
    try:
        evidence_dir = staging_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)

        # Previous tag discovery for VDD changelog
        eff_prev = prev_tag
        if eff_prev is None:
            eff_prev = _git_output(manifest.root, "describe", "--tags", "--abbrev=0", "HEAD~1")
        log_range = f"{eff_prev}..HEAD" if eff_prev else "-n 30"
        raw_log = _git_output(manifest.root, "log", *log_range.split(), "--pretty=format:`%h` %ad %s", "--date=short")
        commits = [ln for ln in (raw_log or "").splitlines() if ln.strip()]

        toolchains = {
            "clang": probe_tool_version("clang-20") or probe_tool_version("clang"),
            "gcc": probe_tool_version("gcc-14") or probe_tool_version("gcc"),
            "arm_none_eabi_gcc": probe_tool_version(manifest.embedded.c_compiler) if manifest.embedded.enabled else None,
            "qemu_system_arm": probe_tool_version(manifest.target_test.qemu_bin) if manifest.target_test.enabled else None,
            "llvm_cov": probe_tool_version("llvm-cov-20") or probe_tool_version("llvm-cov"),
            "clang_tidy": probe_tool_version("clang-tidy-20") or probe_tool_version("clang-tidy"),
            "cppcheck": probe_tool_version("cppcheck"),
            "cmake": probe_tool_version("cmake"),
            "python": probe_tool_version(sys.executable),
        }

        spec_patterns = tuple(dict.fromkeys((*manifest.prequal.spec_files, *manifest.trace.specs)))

        sci: dict[str, Any] = {
            "schema_version": 1,
            "project": manifest.project.name,
            "version": ver,
            "git_commit": get_git_commit(manifest.root),
            "git_branch": _git_output(manifest.root, "rev-parse", "--abbrev-ref", "HEAD"),
            "git_dirty": dirty,
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "spdx_license": manifest.prequal.spdx_license,
            "license_file_present": (manifest.root / "LICENSE").is_file(),
            "qa_toolkit": {
                "version": __version__,
                "commit": get_git_commit(QA_ROOT),
                "container_image_digest": os.environ.get("SFWA_QA_IMAGE_DIGEST") or None,
            },
            "toolchains": toolchains,
            "items": {
                "sources": _collect_category_files(manifest.root, manifest.project.sources, manifest.project.exclude),
                "specifications": _collect_category_files(manifest.root, spec_patterns),
                "tests": _collect_category_files(manifest.root, manifest.prequal.test_files),
                "build_and_qa": _collect_build_qa_files(manifest),
            },
        }

        opr = _build_opr_snapshot(manifest, opr_file=opr_file, fetch_gh_issues=fetch_gh_issues)

        # Copy checked-in and generated verification evidence into evidence/
        checked_in_evidence = [
            manifest.coverage.baseline,
            manifest.coverage.baseline_md,
            manifest.misra.deviations,
            manifest.misra.baseline,
            manifest.prequal.safety_manual,
            manifest.do332.deactivated_code,
        ]
        for rel in checked_in_evidence:
            if not rel:
                continue
            src = (manifest.root / rel).resolve()
            if src.is_file():
                dst = evidence_dir / Path(rel).name
                shutil.copy2(src, dst)

        for cat_name, opt_dir, names in (
            ("svr", svr_dir, ("svr.json", "svr.md", "junit.xml", "junit.provenance.json")),
            ("target_svr", target_svr_dir, ("target_svr.json", "target_svr.md")),
            ("resources", resources_dir, ("resources.json", "resources.md")),
            ("coverage", coverage_dir, ("coverage_result.json", "report.txt", "summary.json", "metadata.json", "template_inventory.json")),
            ("misra", misra_dir, ("misra.json", "misra.md")),
            ("trace", trace_dir, ("rtm.json", "rtm.md")),
            ("coupling", coupling_dir, ("coupling.json", "coupling.md")),
            ("do332", do332_dir, ("do332.json", "do332.md")),
        ):
            if opt_dir is None:
                continue
            for fname in names:
                src = (opt_dir / fname).resolve()
                if src.is_file():
                    dst_sub = evidence_dir / cat_name
                    dst_sub.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst_sub / fname)

        if scorecard_dir is not None and scorecard_dir.is_dir():
            for src in sorted(scorecard_dir.glob("scorecard_dal_*.*")):
                if src.is_file() and src.suffix in (".json", ".md"):
                    dst_sub = evidence_dir / "scorecard"
                    dst_sub.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst_sub / src.name)

        # Verify revision provenance & pass status of all bundled evidence before publishing QDP.
        ev_errors = _validate_bundled_evidence(
            evidence_dir,
            expected_commit=sci["git_commit"],
            require_git_commit=require_git_commit,
        )
        if ev_errors:
            raise RuntimeError(
                "QDP evidence validation failed (refusing to package inconsistent or failed evidence):\n  - "
                + "\n  - ".join(ev_errors)
            )

        (staging_dir / _QDP_MARKER).write_text(
            json.dumps({"generator": "sfwa-qa", "version": __version__, "project": manifest.project.name}, indent=2) + "\n",
            encoding="utf-8",
        )
        (staging_dir / "SCI.json").write_text(json.dumps(sci, indent=2) + "\n", encoding="utf-8")
        (staging_dir / "SCI.md").write_text(_render_sci_markdown(sci), encoding="utf-8")
        (staging_dir / "VDD.md").write_text(
            _render_vdd_markdown(manifest, version=ver, prev_tag=eff_prev, commits=commits, opr=opr),
            encoding="utf-8",
        )
        (staging_dir / "OPR.json").write_text(json.dumps(opr, indent=2) + "\n", encoding="utf-8")
        (staging_dir / "OPR.md").write_text(_render_opr_markdown(opr), encoding="utf-8")

        # Compute deterministic SHA256SUMS.txt over all files in the QDP
        sum_lines: list[str] = []
        all_pack_files = sorted(p for p in staging_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt")
        for p in all_pack_files:
            rel = p.relative_to(staging_dir).as_posix()
            sum_lines.append(f"{sha256_file(p)}  {rel}")
        (staging_dir / "SHA256SUMS.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

        # Replace existing recognized QDP directory only after full assembly & validation succeeded.
        if pack_dir.exists():
            shutil.rmtree(pack_dir)
        staging_dir.rename(pack_dir)
    except BaseException:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    if tarball is not None:
        tb_path = tarball.resolve()
        tb_path.parent.mkdir(parents=True, exist_ok=True)
        archive_root = f"{manifest.project.name.replace('/', '-')}-qdp-{safe_ver}"
        with tarfile.open(tb_path, "w:gz") as tf:
            for p in sorted(p for p in pack_dir.rglob("*") if p.is_file()):
                rel = p.relative_to(pack_dir).as_posix()
                info = tf.gettarinfo(str(p), arcname=f"{archive_root}/{rel}")
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                info.mtime = 0
                with p.open("rb") as fh:
                    tf.addfile(info, fh)
        print(f"[QDP] Wrote archive   : {tb_path} (sha256={sha256_file(tb_path)})")

    print(
        f"[QDP] Built Pre-Qualification Data Package at {pack_dir} "
        f"({len(sum_lines)} hashed files, sources={len(sci['items']['sources'])}, OPRs={opr['open_count']})"
    )
    return 0
