"""Pre-Qualification Data Package (QDP) generator: SCI, VDD, OPR snapshot, and SHA-256 bundle."""

from __future__ import annotations

import fnmatch
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import QA_ROOT, __version__
from .coverage import probe_tool_version
from .evidence import file_digest as sha256_file, git_head, is_git_dirty, read_report, stamp
from .manifest import Manifest, resolve_project_files
from .package_verify import CHECKSUMS, MARKER, PRIMARY, check_tracked, checksums, verify_directory, verify_package


def _check_destination(path: Path, project: str) -> None:
    """Allow replacement only of intact packages for this project or empty directories."""
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise RuntimeError(f"Refusing to replace {path}: expected a dedicated QDP directory")
    if path.exists() and any(path.iterdir()):
        marker = path / MARKER
        if (not marker.is_file() or marker.is_symlink()
                or read_report(marker).get("project") != project):
            raise RuntimeError(f"Refusing to overwrite unrelated directory: {path}")
        verify_directory(path)


def _copy_evidence(evidence: Path, category: str, source: Path) -> None:
    """Copy each report and its recognized sidecars, retaining the matrix layout."""
    primary = PRIMARY[category]
    if not source.is_dir() or source.is_symlink():
        raise RuntimeError(f"Invalid {category} evidence directory: {source}")
    reports = sorted(source.rglob(primary))
    if not reports or not any(report.parent == source for report in reports):
        raise RuntimeError(f"Missing {primary} in supplied {category} directory: {source}")
    sidecars = {
        "svr": ("junit.xml", "junit.provenance.json"),
        "coverage": ("report.txt", "summary.json", "metadata.json", "template_inventory.json",
                     "coverage.json", "mcdc.txt", "functions.txt"),
    }
    for report in reports:
        parent = report.parent
        destination = evidence / category / parent.relative_to(source)
        destination.mkdir(parents=True, exist_ok=True)
        names = [report.name, report.with_suffix(".md").name, *sidecars.get(category, ())]
        for name in names:
            src = parent / name
            if src.is_symlink() or (src.exists() and not src.is_file()):
                raise RuntimeError(f"Invalid evidence file: {src}")
            if src.is_file():
                shutil.copyfile(src, destination / name)


def _generation_time(root: Path) -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH") or _git_output(root, "log", "-1", "--format=%ct")
    try:
        generated = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch else datetime.now(timezone.utc)
    except (ValueError, OSError, OverflowError) as exc:
        raise RuntimeError("Invalid SOURCE_DATE_EPOCH") from exc
    return generated.strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_archive(root: Path, output: Path, prefix: str) -> None:
    # Suppress gzip's filename and clock, and normalize filesystem-dependent tar metadata.
    with output.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|") as archive:
            for path in sorted(p for p in root.rglob("*") if p.is_file()):
                info = tarfile.TarInfo(f"{prefix}/{path.relative_to(root).as_posix()}")
                info.size = path.stat().st_size
                with path.open("rb") as data:
                    archive.addfile(info, data)


def _publish(staged: Path, destination: Path, tarball: Path | None, prefix: str) -> None:
    """Prepare both outputs before replacing either. Roll back if a rename fails."""
    pending = None
    if tarball:
        if tarball.is_symlink() or tarball.resolve().is_relative_to(destination):
            raise RuntimeError("Choose a separate regular file outside the QDP directory for --tarball")
        if tarball.exists():
            if not tarball.is_file():
                raise RuntimeError(f"Invalid archive destination: {tarball}")
            verify_package(tarball)
        tarball.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=tarball.parent, delete=False) as stream:
            pending = Path(stream.name)
    backup = staged.parent / (staged.name + ".previous")
    try:
        if pending:
            _write_archive(staged, pending, prefix)
            verify_package(pending)
        if destination.exists():
            destination.rename(backup)
        try:
            staged.rename(destination)
            if pending:
                pending.replace(tarball)
        except BaseException:
            if not staged.exists():
                destination.rename(staged)
            if backup.exists():
                backup.rename(destination)
            raise
        if backup.exists():
            shutil.rmtree(backup)
    finally:
        if pending:
            pending.unlink(missing_ok=True)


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
    # A trailing ** only matches directories on Python 3.11/3.12.
    patterns = tuple(p + "/*" if p.endswith("/**") else p for p in patterns)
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
            if not p.is_relative_to(manifest.root):
                raise RuntimeError(f"QA input outside project: {rel}")
            seen.add(rel)
            out.append({"path": p.relative_to(manifest.root).as_posix(), "size_bytes": p.stat().st_size, "sha256": sha256_file(p)})
    return out


def _build_opr_snapshot(
    manifest: Manifest,
    *,
    opr_file: Path | None,
    fetch_gh_issues: bool,
    generated_utc: str,
) -> dict[str, Any]:
    safety_labels = set(manifest.prequal.opr_safety_labels)
    if opr_file is not None and fetch_gh_issues:
        raise RuntimeError("Choose only one of --opr-file and --fetch-gh-issues")
    if opr_file is not None:
        try:
            raw = json.loads(opr_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"Could not load OPR export {opr_file}: {exc}") from exc
        issues = raw.get("issues") if isinstance(raw, dict) else raw
        if isinstance(raw, dict) and (raw.get("source") == "offline-not-queried" or
                                     raw.get("project", manifest.project.name) != manifest.project.name):
            raise RuntimeError("OPR export is unqueried or belongs to another project")
        source = f"file:{opr_file.name}"
    elif fetch_gh_issues:
        gh_bin = shutil.which("gh")
        if gh_bin is None:
            raise RuntimeError("--fetch-gh-issues requested but `gh` CLI is not on PATH")
        res = subprocess.run(
            [gh_bin, "api", "--paginate", "--slurp",
             f"repos/{manifest.project.name}/issues?state=open&per_page=100"],
            capture_output=True, text=True,
        )
        if res.returncode:
            raise RuntimeError(f"Failed to query GitHub issues for {manifest.project.name}: {res.stderr.strip()}")
        try:
            pages = json.loads(res.stdout)
        except ValueError as exc:
            raise RuntimeError("Invalid response from GitHub issues API") from exc
        if not isinstance(pages, list) or not pages or not all(isinstance(page, list) for page in pages):
            raise RuntimeError("Invalid response from GitHub issues API")
        issues = [item for page in pages for item in page]
        source = "github-issues"
    else:
        issues = []
        source = "offline-not-queried"
    if not isinstance(issues, list) or not all(isinstance(i, dict) for i in issues):
        raise RuntimeError("Expected an array of issues in OPR export")

    normalized: list[dict[str, Any]] = []
    safety_count = 0
    for item in issues:
        if "pull_request" in item or str(item.get("state", "OPEN")).upper() == "CLOSED":
            continue
        if str(item.get("state", "OPEN")).upper() != "OPEN" or item.get("number", item.get("id")) is None:
            raise RuntimeError("Invalid issue state or missing ID in OPR export")
        raw_labels = item.get("labels", [])
        if not isinstance(raw_labels, list) or not all(
            isinstance(label, str) or (isinstance(label, dict) and isinstance(label.get("name"), str))
            for label in raw_labels
        ):
            raise RuntimeError("Invalid issue labels in OPR export")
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
                "url": item.get("html_url", item.get("url", "")),
            }
        )

    return {
        "schema_version": 1,
        "project": manifest.project.name,
        "source": source,
        "generated_utc": generated_utc,
        "status": "INCOMPLETE" if source == "offline-not-queried" else "PASS",
        "open_count": None if source == "offline-not-queried" else len(normalized),
        "safety_relevant_count": None if source == "offline-not-queried" else safety_count,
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
    reports: list[str],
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
        "- **Open Problem Reports (OPRs):** Unknown (not queried)" if opr["open_count"] is None else
        f"- **Open Problem Reports (OPRs):** {opr['open_count']} open ({opr['safety_relevant_count']} safety-relevant; source: `{opr['source']}`)",
        "",
        "## Included Pre-Qualification Artifacts",
        "",
        "- `SCI.json` / `SCI.md` — Software Configuration Index & SHA-256 inventory",
        "- `VDD.md` — Version Description Document & change history",
        "- `OPR.json` / `OPR.md` — Open Problem Reports snapshot",
        "- Live evidence in `evidence/` — " + (", ".join(reports) if reports else "none supplied"),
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
        "- **Open issues:** Unknown (not queried)" if opr["open_count"] is None else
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
    embedded_dir: Path | None = None,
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
    from .manifest import validate_safety_manual

    if manifest.prequal.safety_manual:
        sm_path = manifest.root / manifest.prequal.safety_manual
        validate_safety_manual(sm_path)

    head = git_head(manifest.root)
    if (require_clean_git or require_git_commit) and not head:
        raise RuntimeError("Release packaging requires a valid git HEAD revision")
    dirty = is_git_dirty(manifest.root)
    if (require_clean_git or require_git_commit) and dirty is not False:
        raise RuntimeError("Working tree is dirty and clean evidence is required.")

    ver = _resolve_version(manifest.root, version)
    safe_ver = ver.replace("/", "_")
    destination = out_dir or manifest.root / f"build-qdp-{safe_ver}"
    _check_destination(destination, manifest.project.name)
    pack_dir = destination.resolve()
    generated_utc = _generation_time(manifest.root)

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

        test_patterns = (*manifest.prequal.test_files, *manifest.trace.test_files, *manifest.target_test.test_sources)
        sci: dict[str, Any] = {
            "schema_version": 1,
            "project": manifest.project.name,
            "version": ver,
            "git_commit": head,
            "git_branch": _git_output(manifest.root, "rev-parse", "--abbrev-ref", "HEAD"),
            "git_dirty": dirty,
            "generated_utc": generated_utc,
            "spdx_license": manifest.prequal.spdx_license,
            "license_file_present": (manifest.root / "LICENSE").is_file(),
            "qa_toolkit": {
                "version": __version__,
                "commit": git_head(QA_ROOT),
                "container_image_digest": os.environ.get("SFWA_QA_IMAGE_DIGEST") or None,
            },
            "toolchains": toolchains,
            "items": {
                "sources": _collect_category_files(manifest.root, manifest.project.sources, manifest.project.exclude),
                "specifications": _collect_category_files(manifest.root, spec_patterns),
                "tests": _collect_category_files(manifest.root, test_patterns),
                "build_and_qa": _collect_build_qa_files(manifest),
            },
        }

        if require_clean_git and not require_git_commit:
            check_tracked(manifest.root, sci["items"], head)
        sci["status"] = "PASS" if sci["items"]["sources"] else "INCOMPLETE"
        stamp(manifest, "sci", sci, revision=head)
        opr = _build_opr_snapshot(manifest, opr_file=opr_file, fetch_gh_issues=fetch_gh_issues,
                                  generated_utc=generated_utc)
        opr.update(git_commit=head, git_dirty=dirty)
        stamp(manifest, "opr", opr, revision=head)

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
                if dst.exists() and sha256_file(src) != sha256_file(dst):
                    raise RuntimeError(f"Conflicting evidence filenames: {src.name}")
                shutil.copyfile(src, dst)

        directories = {
            "svr": svr_dir, "target_svr": target_svr_dir, "resources": resources_dir,
            "embedded": embedded_dir, "coverage": coverage_dir, "misra": misra_dir,
            "trace": trace_dir, "coupling": coupling_dir, "do332": do332_dir, "scorecard": scorecard_dir,
        }
        for category, source in directories.items():
            if source is not None:
                _copy_evidence(evidence_dir, category, source)

        marker = {"generator": "sfwa-qa", "version": __version__, "project": manifest.project.name,
                  "require_git_commit": require_git_commit}
        (staging_dir / MARKER).write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
        (staging_dir / "SCI.json").write_text(json.dumps(sci, indent=2) + "\n", encoding="utf-8")
        (staging_dir / "SCI.md").write_text(_render_sci_markdown(sci), encoding="utf-8")
        (staging_dir / "VDD.md").write_text(
            _render_vdd_markdown(manifest, version=ver, prev_tag=eff_prev, commits=commits, opr=opr,
                                 reports=[k for k, v in directories.items() if v is not None]),
            encoding="utf-8",
        )
        (staging_dir / "OPR.json").write_text(json.dumps(opr, indent=2) + "\n", encoding="utf-8")
        (staging_dir / "OPR.md").write_text(_render_opr_markdown(opr), encoding="utf-8")

        contents = checksums(staging_dir)
        (staging_dir / CHECKSUMS).write_text(
            "".join(f"{value}  {name}\n" for name, value in contents.items()), encoding="utf-8"
        )
        verify_directory(staging_dir, manifest)
        prefix = f"{manifest.project.name.replace('/', '-')}-qdp-{safe_ver}"
        _publish(staging_dir, pack_dir, tarball, prefix)
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    if tarball:
        print(f"[QDP] Wrote archive   : {tarball} (sha256={sha256_file(tarball)})")
    count = opr["open_count"] if opr["open_count"] is not None else "unknown"

    print(
        f"[QDP] Built Pre-Qualification Data Package at {pack_dir} "
        f"({len(contents)} hashed files, sources={len(sci['items']['sources'])}, OPRs={count})"
    )
    return 0
