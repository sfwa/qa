"""Run the host matrix and combine its actual CTest results across platforms."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .evidence import evaluate, file_digest, git_head, input_inventory, read_report
from .manifest import Manifest
from .test_report import invalidate_svr, run_test_report, write_svr


def _entry_path(index: int) -> Path:
    return Path("entries") / f"{index:04d}"


def _write_matrix(manifest: Manifest, out_dir: Path, leaves: list[Path]) -> int:
    """Combine leaf reports without losing their original platform, settings or raw evidence."""
    rows = []
    cases = []
    binaries = []
    errors = []
    reports = []
    for index, path in enumerate(leaves):
        report = read_report(path / "svr.json")
        reports.append(report)
        platform = report["evidence"]["platform"]
        name = report["matrix_name"]
        summary = report["summary"]
        if summary["overall_status"] != "PASS" or summary["passed"] == 0 or summary["skipped"]:
            errors.append(f"{platform}/{name}: host verification failed or skipped tests")
        rel = _entry_path(index)
        dest = out_dir / rel
        if dest != path:
            dest.mkdir(parents=True, exist_ok=True)
            for filename in ("svr.json", "svr.md", "junit.xml", "junit.provenance.json"):
                shutil.copyfile(path / filename, dest / filename)
        rows.append({
            "name": name, "platform": platform, "summary": summary,
            "compiler": report["compiler"], "build_type": report["build_type"],
            "path": (rel / "svr.json").as_posix(), "sha256": file_digest(dest / "svr.json"),
        })
        cases.extend(dict(c, matrix_name=name, platform=platform) for c in report["test_cases"])
        binaries.extend(dict(b, matrix_name=name, platform=platform) for b in report["test_binaries"])

    first = reports[0]
    for report in reports[1:]:
        if any(report["evidence"][k] != first["evidence"][k] for k in ("revision", "inputs", "manifest_sha256")):
            errors.append("Host entries were executed against different inputs")
            break
    totals = {key: sum(r["summary"][key] for r in reports)
              for key in ("total", "passed", "skipped", "failed", "errors")}
    combined = {
        "schema_version": 2,
        "project": manifest.project.name,
        "provenance_mode": "executed",
        "git_commit": first["git_commit"],
        "git_dirty": any(r["git_dirty"] for r in reports) if first["git_commit"] else None,
        "provenance_errors": errors,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host_platform": ", ".join(sorted({r["host_platform"] for r in reports})),
        "compiler": ", ".join(sorted({r["compiler"] for r in reports})),
        "build_type": ", ".join(sorted({r["build_type"] for r in reports})),
        "cmake_args": [],
        "test_binaries": binaries,
        "test_cases": cases,
        "summary": {**totals, "overall_status": "FAIL" if errors else "PASS"},
        "matrix": rows,
    }
    write_svr(manifest, out_dir, combined, inputs=first["evidence"]["inputs"], revision=first["evidence"]["revision"])
    print(f"[HOST-TESTS] {combined['summary']['overall_status']}: {len(rows)} configuration(s), "
          f"{totals['passed']}/{totals['total']} tests passed. Wrote {out_dir / 'svr.json'}")
    return int(bool(errors))


def merge_svrs(manifest: Manifest, paths: list[Path], out_dir: Path) -> int:
    """Verify each runner's report and its members, then assemble a portable matrix."""
    if not paths:
        raise RuntimeError("No host results supplied")
    out_dir = out_dir.resolve()
    expected = {entry.name for entry in manifest.host_tests} or {"default"}
    head = git_head(manifest.root)
    inputs = input_inventory(manifest)
    by_platform: dict[str, set[str]] = {}
    leaves: list[Path] = []

    def load_checked(path: Path) -> dict[str, Any]:
        doc = read_report(path)
        verdict = evaluate("svr", doc, manifest=manifest, head=head, strict=head is not None)
        if not verdict.passed:
            raise RuntimeError(f"Invalid host evidence at {path}: {', '.join(verdict.reasons)}")
        if (doc.get("evidence", {}).get("inputs") != inputs
                or doc["evidence"].get("revision") != head or doc.get("project") != manifest.project.name
                or doc.get("provenance_mode") != "executed"):
            raise RuntimeError(f"Unverified host evidence at {path}")
        return doc

    for directory in paths:
        directory = directory.resolve()
        if directory == out_dir or out_dir in directory.parents or directory in out_dir.parents:
            raise RuntimeError("Use separate input and output directories for host merging")
        parent = load_checked(directory / "svr.json")
        rows = parent.get("matrix", [None])
        if not isinstance(rows, list) or not rows:
            raise RuntimeError(f"Invalid host matrix at {directory}")
        for index, row in enumerate(rows):
            leaf = directory
            report = parent
            if "matrix" in parent:
                rel = _entry_path(index) / "svr.json"
                if (not isinstance(row, dict) or row.get("path") != rel.as_posix()
                        or not (directory / rel).is_file() or file_digest(directory / rel) != row.get("sha256")):
                    raise RuntimeError(f"Missing or changed matrix entry {index} at {directory}")
                leaf = directory / rel.parent
                report = load_checked(leaf / "svr.json")
                if (row.get("platform") != parent["evidence"].get("platform")
                        or row.get("name") != report.get("matrix_name")
                        or row.get("platform") != report["evidence"].get("platform")
                        or row.get("summary") != report.get("summary")):
                    raise RuntimeError(f"Inconsistent matrix entry at {leaf}")
            name = report.get("matrix_name")
            platform = report["evidence"].get("platform")
            if not isinstance(platform, str) or not platform or not isinstance(name, str) or name not in expected:
                raise RuntimeError(f"Unexpected host configuration at {leaf}")
            if name in by_platform.setdefault(platform, set()):
                raise RuntimeError(f"Duplicate host result for {platform}/{name}")
            by_platform[platform].add(name)
            for filename in ("svr.md", "junit.xml", "junit.provenance.json"):
                if not (leaf / filename).is_file():
                    raise RuntimeError(f"Missing {filename} at {leaf}")
            sidecar = read_report(leaf / "junit.provenance.json")
            if (file_digest(leaf / "junit.xml") != report.get("junit_sha256")
                    or file_digest(leaf / "junit.provenance.json") != report.get("provenance_sha256")
                    or sidecar.get("junit_sha256") != report.get("junit_sha256")):
                raise RuntimeError(f"JUnit checksum mismatch at {leaf}")
            leaves.append(leaf)
    for platform, observed in by_platform.items():
        if observed != expected:
            raise RuntimeError(f"Missing host entries for {platform}: {sorted(expected - observed)}")
    return _write_matrix(manifest, out_dir, leaves)


def run_host_tests(
    manifest: Manifest,
    *,
    only_names: list[str] | None = None,
    build_root: Path | None = None,
    out_dir: Path | None = None,
    cmake: str = "cmake",
    ctest: str = "ctest",
    gcc_cc: str = "gcc",
    gcc_cxx: str = "g++",
    clang_cc: str = "clang-20",
    clang_cxx: str = "clang++-20",
) -> int:
    if not manifest.host_tests_enabled:
        print("[HOST-TESTS] SKIPPED (disabled by manifest)")
        return 0
    entries = manifest.host_tests
    if only_names:
        unknown = set(only_names) - {e.name for e in entries}
        if unknown:
            raise RuntimeError(f"Unknown host_tests.matrix entries: {sorted(unknown)}")
        entries = tuple(e for e in entries if e.name in only_names)

    broot = (build_root or manifest.root).resolve()
    if not entries:
        if out_dir is not None:
            return run_test_report(manifest, build_dir=broot / "build-svr", out_dir=out_dir,
                                   cmake=cmake, ctest=ctest, cc=clang_cc, cxx=clang_cxx)
        print(f"[HOST-TESTS] No [[host_tests.matrix]] entries in {manifest.path}; skipping.")
        return 0

    if clang_cc == "clang-20" and not shutil.which(clang_cc):
        clang_cc = "clang"
    if clang_cxx == "clang++-20" and not shutil.which(clang_cxx):
        clang_cxx = "clang++"
    compilers = {"gcc": (gcc_cc, gcc_cxx), "clang": (clang_cc, clang_cxx)}
    dest = (out_dir or broot / "build-host" / "svr").resolve()
    # A failed first configuration must not leave the previous matrix or
    # any of its later entries available as passing results.
    invalidate_svr(dest, keep_junit=True)
    for index in range(len(entries)):
        invalidate_svr(dest / _entry_path(index))
    leaves = []
    for index, entry in enumerate(entries):
        cc, cxx = compilers[entry.compiler]
        print(f"\n[HOST-TESTS] === {entry.name} ({cc}/{cxx}, {entry.build_type}) ===")
        leaf = dest / _entry_path(index)
        run_test_report(
            manifest, build_dir=broot / f"build-host-{entry.name}", out_dir=leaf,
            matrix_name=entry.name, cmake=cmake, ctest=ctest, cc=cc, cxx=cxx,
            build_type=entry.build_type, build_targets=entry.build_targets,
            extra_cmake_args=list(entry.cmake_args), ctest_regex=entry.ctest_regex,
        )
        leaves.append(leaf)
    return _write_matrix(manifest, dest, leaves)
