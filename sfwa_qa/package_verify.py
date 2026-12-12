"""Shared integrity checks for staged, downloaded and archived QA packages."""

from __future__ import annotations

import gzip
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from .evidence import (coupling_matches, digest, evaluate, file_digest, git_head, input_inventory,
                       matrix_gaps, read_report)
from .manifest import Manifest


MARKER = ".sfwa-qdp-manifest"
CHECKSUMS = "SHA256SUMS.txt"
PRIMARY = {
    "svr": "svr.json",
    "target_svr": "target_svr.json",
    "resources": "resources.json",
    "embedded": "embedded.json",
    "coverage": "coverage_result.json",
    "misra": "misra.json",
    "trace": "rtm.json",
    "coupling": "coupling.json",
    "do332": "do332.json",
    "scorecard": "scorecard_dal_*.json",
}
KINDS = {"target_svr": "target_test"}
ROOT_FILES = {MARKER, "SCI.json", "SCI.md", "OPR.json", "OPR.md", "VDD.md"}


def _relative_name(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if (not path.parts or path.is_absolute() or ".." in path.parts or str(path) != name
            or "\\" in name or "\n" in name or "\r" in name or "\0" in name):
        raise RuntimeError(f"Invalid package path {name!r}")
    return path


def checksums(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        _relative_name(rel)
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise RuntimeError(f"Unexpected non-regular package entry: {rel}")
        if path.is_file() and rel != CHECKSUMS:
            result[rel] = file_digest(path)
    return result


def _verify_checksums(root: Path) -> None:
    actual = checksums(root)
    expected = {}
    for line in (root / CHECKSUMS).read_text(encoding="utf-8").splitlines():
        h, sep, name = line.partition("  ")
        if not sep or not re.fullmatch("[0-9a-f]{64}", h) or name in expected:
            raise RuntimeError(f"Invalid or duplicate {CHECKSUMS} entry: {line!r}")
        _relative_name(name)
        expected[name] = h
    missing = (ROOT_FILES | set(expected)) - set(actual)
    extra = set(actual) - set(expected)
    mismatched = {p for p in actual.keys() & expected.keys() if actual[p] != expected[p]}
    if missing or extra or mismatched:
        raise RuntimeError(f"Package checksum verification failed: missing={sorted(missing)}, "
                           f"unexpected={sorted(extra)}, changed={sorted(mismatched)}")


def _verify_matrix(path: Path, doc: dict[str, Any]) -> None:
    matrix = doc.get("matrix")
    if not isinstance(matrix, list) or not matrix:
        raise RuntimeError(f"Missing matrix members in {path}")
    refs: set[Path] = set()
    for item in matrix:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise RuntimeError(f"Invalid matrix entry in {path}")
        rel = _relative_name(item["path"])
        child = path.parent / rel
        if (rel.parts[0] != "entries" or child.name != path.name or child in refs
                or not child.is_file() or item.get("sha256") != file_digest(child)):
            raise RuntimeError(f"Missing, duplicate or mismatched matrix member {rel} in {path}")
        leaf = read_report(child)
        if item.get("platform") != leaf["evidence"]["platform"]:
            raise RuntimeError(f"Matrix platform mismatch in {child}")
        name = item["name"]
        if path.name == "coverage_result.json":
            key = f"{item['platform']}/{name}"
            if (leaf["configs"][name] != doc["configs"][key]
                    or leaf["export_sha256"][name] != doc["export_sha256"][key]):
                raise RuntimeError(f"Inconsistent matrix coverage in {path}")
        elif path.name == "coupling.json" and name != leaf["config"]:
            raise RuntimeError(f"Matrix configuration mismatch in {child}")
        elif path.name == "svr.json" and (name != leaf["matrix_name"] or item["summary"] != leaf["summary"]):
            raise RuntimeError(f"Inconsistent matrix test results in {path}")
        refs.add(child)
    if refs != set((path.parent / "entries").rglob(path.name)):
        raise RuntimeError(f"Unreferenced matrix members in {path.parent}")


def _verify_junit(path: Path, doc: dict[str, Any], strict: bool) -> None:
    xml = path.with_name("junit.xml")
    sidecar = path.with_name("junit.provenance.json")
    if xml.is_file():
        actual = file_digest(xml)
        if actual != doc.get("junit_sha256"):
            raise RuntimeError(f"JUnit digest mismatch in {path}")
        if sidecar.is_file() and read_report(sidecar).get("junit_sha256") != actual:
            raise RuntimeError(f"JUnit digest mismatch in {sidecar}")
        if doc.get("provenance_sha256") and (
            not sidecar.is_file() or file_digest(sidecar) != doc["provenance_sha256"]
        ):
            raise RuntimeError(f"JUnit provenance digest mismatch in {path}")
    elif sidecar.is_file() or (strict and "matrix" not in doc and doc.get("junit_sha256")):
        raise RuntimeError(f"Missing JUnit result for {path}")


def verify_coverage_export(path: Path, doc: dict[str, Any], head: str | None, strict: bool,
                           manifest: Manifest | None) -> None:
    """Validate any attached raw export before merging or packaging its summary."""
    meta = path.with_name("metadata.json")
    raw_files = ("coverage.json", "mcdc.txt", "functions.txt", "template_inventory.json")
    if not meta.is_file():
        if any(path.with_name(name).is_file() for name in raw_files):
            raise RuntimeError(f"Missing metadata for raw coverage export in {path.parent}")
        return  # A matrix may include only the sealed summary.
    export = read_report(meta)
    verdict = evaluate("coverage-export", export, manifest=manifest, head=head, strict=strict)
    if not verdict.passed:
        raise RuntimeError(f"Invalid coverage export {meta}: {', '.join(verdict.reasons)}")
    config = export["config"]
    if doc.get("export_sha256", {}).get(config) != export["evidence"]["sha256"]:
        raise RuntimeError(f"Coverage export digest mismatch in {path}")
    hashes = export["files_sha256"]
    for filename in raw_files:
        source = path.with_name(filename)
        actual = file_digest(source) if source.is_file() else None
        if actual != hashes.get(filename):
            raise RuntimeError(f"Coverage file digest mismatch in {source}")


def _verify_scorecard(path: Path, doc: dict[str, Any], reports: Path) -> None:
    files = {KINDS.get(category, category): reports / category / name
             for category, name in PRIMARY.items() if category != "scorecard"}
    files.update(sci=reports.parent / "SCI.json", opr=reports.parent / "OPR.json")
    for kind, expected in doc["report_sha256"].items():
        source = files.get(kind)
        if source is None or not source.is_file() or file_digest(source) != expected:
            raise RuntimeError(f"Missing or changed {kind} report referenced by {path}")


def _verify_evidence(root: Path, sci: dict[str, Any], strict: bool, manifest: Manifest | None) -> None:
    head = sci.get("git_commit")
    reports = root / "evidence"
    seen_revisions = set()
    coverage = reports / "coverage" / "coverage_result.json"
    coverage_doc = read_report(coverage) if coverage.is_file() else {}
    exports = coverage_doc.get("export_sha256")
    for category, filename in PRIMARY.items():
        folder = reports / category
        if not folder.exists():
            continue
        primaries = sorted(folder.rglob(filename), key=lambda p: (len(p.parts), p))
        if not primaries:
            raise RuntimeError(f"Missing {filename} in {folder}")
        for path in primaries:
            doc = read_report(path)
            kind = KINDS.get(category, category)
            verdict = evaluate(kind, doc, manifest=manifest, head=head, strict=strict,
                               allow_incomplete_scorecard=True)
            if not verdict.passed:
                raise RuntimeError(f"Invalid evidence {path.relative_to(root)}: {', '.join(verdict.reasons)}")
            if doc.get("git_dirty") is True:
                raise RuntimeError(f"Dirty working-tree evidence in {path}")
            if doc.get("project") not in (sci["project"], None):
                raise RuntimeError(f"Evidence project mismatch in {path}")
            if strict:
                if manifest and kind in ("coverage", "coupling", "svr") and path.parent == folder:
                    gaps = matrix_gaps(manifest, doc, host=kind == "svr")
                    if gaps:
                        raise RuntimeError(f"{path}: {', '.join(gaps)}")
                for key in ("inputs", "manifest_sha256"):
                    if doc["evidence"].get(key) != sci["evidence"].get(key):
                        raise RuntimeError(f"Evidence {key} mismatch in {path}")
            seen_revisions.add(doc.get("git_commit"))
            if "matrix" in doc or (path.parent / "entries").exists():
                _verify_matrix(path, doc)
            if kind == "scorecard":
                _verify_scorecard(path, doc, reports)
            if kind == "coverage":
                verify_coverage_export(path, doc, head, strict, manifest)
            if kind == "do332" and coverage_doc and doc.get("coverage_result_sha256") != file_digest(coverage):
                raise RuntimeError(f"DO-332/coverage digest mismatch in {path}")
            if kind == "coupling" and exports and path.parent == folder and not coupling_matches(doc, coverage_doc):
                raise RuntimeError(f"Coupling/coverage digest mismatch in {path}")
            if kind == "coupling" and exports and "matrix" not in doc:
                key = doc["config"]
                if path.parent != folder:
                    key = f"{doc['evidence']['platform']}/{key}"
                if key not in exports or doc.get("coverage_export_sha256") != exports[key]:
                    raise RuntimeError(f"Coupling/coverage digest mismatch for {key}")
            if kind == "svr":
                _verify_junit(path, doc, strict)
            if kind == "trace" and (reports / "svr").is_dir():
                svr = reports / "svr" / "svr.json"
                if not svr.is_file() or doc.get("svr_sha256") != file_digest(svr):
                    raise RuntimeError(f"RTM/SVR digest mismatch in {path}")
        for sidecar in folder.rglob("*.json"):
            if sidecar in primaries or sidecar.name in ("metadata.json", "coverage.json"):
                continue
            doc = read_report(sidecar)
            if doc.get("git_dirty") is True or doc.get("status", "PASS") != "PASS":
                raise RuntimeError(f"Failed or dirty evidence in {sidecar}")
            if "git_commit" in doc and head and not head.startswith(doc.get("git_commit") or "invalid"):
                raise RuntimeError(f"Stale evidence in {sidecar}")
    if not head and len(seen_revisions) > 1:
        longest = max((s for s in seen_revisions if s), key=len, default="")
        if any(not s or len(s) < 7 or not longest.startswith(s) for s in seen_revisions):
            raise RuntimeError("Inconsistent evidence revisions")


def check_tracked(root: Path, items: dict[str, list[dict[str, Any]]], head: str) -> None:
    # Only controlled inputs must be tracked. Unrelated build products can remain untracked.
    listing = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z", "--name-only", head, "."],
                             capture_output=True)
    if listing.returncode:
        raise RuntimeError("Could not verify the source inventory against Git")
    tracked = {os.fsdecode(p) for p in listing.stdout.split(b"\0")}
    missing = {item["path"] for files in items.values() for item in files} - tracked
    if missing:
        raise RuntimeError(f"Untracked QA inputs: {sorted(missing)}")


def _verify_inputs(manifest: Manifest, sci: dict[str, Any]) -> None:
    """A caller selecting strict verification may receive an exploratory package."""
    head = git_head(manifest.root)
    if not head or sci.get("git_commit") != head or sci["project"] != manifest.project.name:
        raise RuntimeError("SCI does not describe the current project revision")
    if (sci["evidence"]["manifest_sha256"] != file_digest(manifest.path)
            or sci["evidence"]["inputs"] != input_inventory(manifest)):
        raise RuntimeError("SCI does not match the current manifest and controlled inputs")
    check_tracked(manifest.root, sci["items"], head)
    for items in sci["items"].values():
        for item in items:
            path = manifest.root / _relative_name(item["path"])
            if not path.is_file() or file_digest(path) != item["sha256"]:
                raise RuntimeError(f"Changed SCI input: {path}")


def verify_directory(root: Path, manifest: Manifest | None = None, *, strict: bool = False) -> None:
    """Check integrity without requiring a Git checkout for downloaded packages."""
    try:
        _verify_checksums(root)
        marker = read_report(root / MARKER)
        sci = read_report(root / "SCI.json")
        opr = read_report(root / "OPR.json")
        if (marker.get("generator") != "sfwa-qa" or not marker.get("project")
                or sci["project"] != marker["project"] or opr["project"] != marker["project"]
                or sci["git_commit"] != opr["git_commit"]):
            raise RuntimeError("Package identity mismatch")
        strict = strict or marker.get("require_git_commit", False)
        if strict and manifest:
            _verify_inputs(manifest, sci)
        for kind, doc in (("sci", sci), ("opr", opr)):
            meta = doc["evidence"]
            body = {k: v for k, v in doc.items() if k != "evidence"}
            expected = digest([{k: v for k, v in meta.items() if k != "sha256"}, body])
            if meta["kind"] != kind or meta["sha256"] != expected:
                raise RuntimeError(f"Invalid {kind} evidence checksum")
            if strict and (not sci["git_commit"] or meta["revision"] != sci["git_commit"] or doc["git_dirty"]):
                raise RuntimeError(f"Incomplete {kind} provenance")
        _verify_evidence(root, sci, strict, manifest)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError(f"Invalid QA package {root}: {exc}") from exc


def _verify_archive(path: Path) -> None:
    # Read regular files into a private staging tree; never follow archive links.
    with (tempfile.TemporaryDirectory() as tmp, gzip.open(path, "rb") as gz,
          tarfile.open(fileobj=gz, mode="r|") as archive):
        top = None
        for member in archive:
            rel = _relative_name(member.name)
            if not member.isfile() or len(rel.parts) < 2 or (top is not None and rel.parts[0] != top):
                raise RuntimeError(f"Unexpected archive entry: {member.name}")
            top = rel.parts[0]
            dest = Path(tmp).joinpath(*rel.parts[1:])
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as stream, dest.open("xb") as out:
                shutil.copyfileobj(stream, out)
        # Read the gzip trailer too, so truncated archives fail the CRC check.
        while gz.read(65536):
            pass
        verify_directory(Path(tmp))


def verify_package(path: Path) -> int:
    """Verify an extracted package directory or a gzip-compressed QDP tarball."""
    try:
        if path.is_dir():
            verify_directory(path)
        else:
            _verify_archive(path)
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise RuntimeError(f"Cannot verify package {path}: {exc}") from exc
    print(f"[QDP] Verified package integrity: {path}")
    return 0
