"""Universal Clang & GCC 14 source/condition coverage (including MC/DC) engine for SFWA repos.

Supports:
  - Clang (`-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc`) + `llvm-cov`
  - GCC 14+ (`--coverage -fcondition-coverage`) + `gcov-14 --json-format --conditions`
  - `ctest` mode (GoogleTest suites & CTest-registered custom runners with zero CMake changes)
  - `executable_target` mode (e.g. unified whole-archive test binary)
  - `cmake_target` mode (repo-provided CMake `coverage` target)
  - `--from-dir` offline analysis without a compiler toolchain on PATH
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

from .clang_ast import collect_templates_from_ccdb
from .compile_commands import compiler_dependencies, dependency_paths, response_files
from .evidence import (commits_match, digest, evaluate, file_digest, get_git_commit, git_head,
                       input_inventory, is_git_dirty, stamp)
from .manifest import CoverageMatrixEntry, Manifest, resolve_project_files

COMPILED_SOURCE_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})
HEADER_SOURCE_EXTS = frozenset({".h", ".hpp", ".hh", ".hxx"})

# Monotonic version for structural coverage counting semantics recorded in baselines (N45).
# v1 (unversioned): pre-N38/N40 file-level Clang statements / unmerged static-inline copies.
# v2: per-instantiation statements (LLVM 20 exact line rules, N41), branches, and MC/DC with
#     canonical function identity merging C/C++ static-inline copies and dropping placeholders (N40).
# v3: retain unused GCC functions and distinguish incompatible decision shapes.
COVERAGE_COUNTING_RULES_VERSION = 3
COVERAGE_COUNTING_RULES_ID = "per-instantiation-v3"


def _run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=capture,
        text=True,
    )
    if res.returncode != 0:
        detail = ""
        if capture:
            if res.stdout:
                detail += f"\n--- stdout ---\n{res.stdout.strip()}"
            if res.stderr:
                detail += f"\n--- stderr ---\n{res.stderr.strip()}"
        raise RuntimeError(f"Command failed (exit {res.returncode}): {' '.join(cmd)}{detail}")
    return res


def probe_tool_version(binary: str | None) -> str | None:
    if not binary:
        return None
    resolved = shutil.which(binary) or (binary if Path(binary).is_file() else None)
    if resolved is None:
        return None
    try:
        res = subprocess.run([resolved, "--version"], capture_output=True, text=True)
    except OSError:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return res.stdout.splitlines()[0].strip()


def resolve_llvm_tool(tool_name: str, compiler_bin: str | None = None) -> str | None:
    """Find llvm-cov / llvm-profdata / llvm-cxxfilt matching the selected Clang major version."""
    hints: list[Path] = []
    major: str | None = None
    if compiler_bin:
        resolved_cc = shutil.which(compiler_bin) or (compiler_bin if Path(compiler_bin).is_file() else None)
        if resolved_cc:
            try:
                ver_res = subprocess.run([resolved_cc, "--version"], capture_output=True, text=True)
                if ver_res.returncode == 0:
                    m_dir = re.search(r"InstalledDir:\s*([^\r\n]+)", ver_res.stdout)
                    if m_dir:
                        d = Path(m_dir.group(1).strip())
                        if d.is_dir():
                            hints.append(d)
                    m_maj = re.search(r"clang version\s+(\d+)", ver_res.stdout)
                    if m_maj:
                        major = m_maj.group(1)
            except OSError:
                pass
            cc_dir = Path(resolved_cc).parent
            if not (sys.platform == "darwin" and str(cc_dir) == "/usr/bin"):
                hints.append(cc_dir)

    names = [f"{tool_name}-{major}", tool_name] if major else [tool_name]
    for hint in hints:
        for name in names:
            cand = hint / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    if sys.platform == "darwin":
        try:
            r = subprocess.run(["xcrun", "--find", tool_name], capture_output=True, text=True)
            if r.returncode == 0 and Path(r.stdout.strip()).is_file():
                return r.stdout.strip()
        except OSError:
            pass
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _check_mcdc_support(compiler: str, lang_flag: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="sfwa-mcdc-probe-") as tmp:
        src = Path(tmp) / ("probe.c" if lang_flag == "c" else "probe.cpp")
        out = Path(tmp) / "probe"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        res = subprocess.run(
            [
                compiler,
                "-fprofile-instr-generate",
                "-fcoverage-mapping",
                "-fcoverage-mcdc",
                str(src),
                "-o",
                str(out),
            ],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0


def _check_gcc_mcdc_support(compiler: str, lang_flag: str) -> bool:
    """Verify GCC >= 14 supports `-fcondition-coverage` MC/DC instrumentation (N22)."""
    with tempfile.TemporaryDirectory(prefix="sfwa-gcc-mcdc-probe-") as tmp:
        src = Path(tmp) / ("probe.c" if lang_flag == "c" else "probe.cpp")
        out = Path(tmp) / "probe"
        src.write_text("int main(void) { int a = 1, b = 0; return (a && b) ? 1 : 0; }\n", encoding="utf-8")
        res = subprocess.run(
            [compiler, "-O0", "--coverage", "-fcondition-coverage", str(src), "-o", str(out)],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0


def resolve_gcov_tool(compiler_bin: str | None = None) -> str | None:
    """Find `gcov-14` (or version-matched `gcov`) corresponding to the selected GCC compiler."""
    major: str | None = None
    hints: list[Path] = []
    if compiler_bin:
        resolved = shutil.which(compiler_bin) or (compiler_bin if Path(compiler_bin).is_file() else None)
        if resolved:
            hints.append(Path(resolved).parent)
            m = re.search(r"-(\d+)$", Path(resolved).name)
            if m:
                major = m.group(1)
            else:
                try:
                    dv = subprocess.run([resolved, "-dumpversion"], capture_output=True, text=True)
                    if dv.returncode == 0 and dv.stdout.strip():
                        major = dv.stdout.strip().split(".")[0]
                except OSError:
                    pass
    names = [f"gcov-{major}", "gcov-14", "gcov"] if major else ["gcov-14", "gcov"]
    for hint in hints:
        for name in names:
            cand = hint / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _demangle_names(names: list[str], cxxfilt: str | None = None) -> dict[str, str]:
    """Batch-demangle C++ symbol names using llvm-cxxfilt or c++filt."""
    unique = [n for n in dict.fromkeys(names) if n]
    if not unique:
        return {}
    tool = cxxfilt or shutil.which("llvm-cxxfilt-20") or shutil.which("llvm-cxxfilt") or shutil.which("c++filt")
    if not tool:
        return {n: n for n in unique}
    try:
        res = subprocess.run([tool], input="\n".join(unique) + "\n", capture_output=True, text=True)
        if res.returncode == 0:
            lines = res.stdout.splitlines()
            if len(lines) == len(unique):
                return dict(zip(unique, lines))
    except OSError:
        pass
    return {n: n for n in unique}


def load_coverage_metadata(cov_dir: Path) -> dict[str, Any]:
    meta_path = cov_dir / "metadata.json"
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def parse_cmake_cache(cache_path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    if not cache_path.is_file():
        return vals
    for raw in cache_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(("//", "#")):
            continue
        m = re.match(r"^([^:=]+):[^=]+=(.*)$", line)
        if m:
            vals[m.group(1)] = m.group(2)
    return vals


def normalize_rel_path(path_str: str, root: Path, source_roots: tuple[Path, ...] = ()) -> str:
    raw = Path(path_str)
    for base in (root, *source_roots):
        try:
            return raw.relative_to(base).as_posix()
        except ValueError:
            pass
    p = raw.resolve()
    try:
        return p.relative_to(root.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def extract_source_snippet(
    root: Path, rel_path: str, ls: int, cs: int, le: int, ce: int, cache: dict[str, list[str]]
) -> str:
    lines = cache.get(rel_path)
    if lines is None:
        full = root / rel_path
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines() if full.is_file() else []
        cache[rel_path] = lines
    if ls < 1 or le < ls or le > len(lines):
        return ""
    if ls == le:
        seg = lines[ls - 1][max(0, cs - 1) : max(0, ce - 1)] if ce > cs else lines[ls - 1].strip()
    else:
        parts = [lines[ls - 1][max(0, cs - 1) :]]
        for ln in range(ls + 1, le):
            parts.append(lines[ln - 1].strip())
        parts.append(lines[le - 1][: max(0, ce - 1)].strip())
        seg = " ".join(p.strip() for p in parts if p.strip())
    return re.sub(r"\s+", " ", seg).strip()


def floor_percent(covered: int, count: int) -> float | None:
    """Compute coverage percentage rounded down so `missed > 0` NEVER displays as 100.00% (N23)."""
    if count <= 0:
        return None
    if covered >= count:
        return 100.0
    if covered <= 0:
        return 0.0
    floored = math.floor((10000.0 * covered) / count) / 100.0
    return min(99.99, floored)


def clean_metric(m: dict[str, Any] | None) -> dict[str, Any]:
    if not m:
        return {"count": 0, "covered": 0, "missed": 0, "percent": None}
    count = int(m.get("count", 0))
    covered = int(m.get("covered", 0))
    missed = max(0, count - covered)
    pct = floor_percent(covered, count)
    return {"count": count, "covered": covered, "missed": missed, "percent": pct}


def _metric_meets_threshold(m: dict[str, Any], threshold: float) -> bool:
    """Compare raw coverage counts against threshold without rounding loss (R6, R10)."""
    count = int(m.get("count", 0))
    if count == 0:
        return True
    missed = int(m.get("missed", max(0, count - int(m.get("covered", 0)))))
    if threshold >= 100.0:
        return missed == 0
    covered = int(m.get("covered", 0))
    return (100.0 * covered / count) + 1e-12 >= threshold


def _metric_regressed(bm: dict[str, Any], cm: dict[str, Any]) -> bool:
    """Return True if current metric `cm` regressed relative to baseline `bm` using exact ratios (R10)."""
    b_cnt = int(bm.get("count", 0))
    c_cnt = int(cm.get("count", 0))
    if b_cnt == 0:
        return False
    if c_cnt == 0:
        return True
    b_cov = int(bm.get("covered", 0))
    c_cov = int(cm.get("covered", 0))
    b_miss = int(bm.get("missed", max(0, b_cnt - b_cov)))
    c_miss = int(cm.get("missed", max(0, c_cnt - c_cov)))
    if b_miss == 0 and c_miss > 0:
        return True
    return c_cov * b_cnt < b_cov * c_cnt


def parse_functions_report(
    text: str, root: Path, source_roots: tuple[Path, ...] = ()
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    cur_file: str | None = None
    row_re = re.compile(
        r"^(.+?)\s+"
        r"(\d+)\s+(\d+)\s+([0-9.]+%|-)\s+"
        r"(\d+)\s+(\d+)\s+([0-9.]+%|-)\s+"
        r"(\d+)\s+(\d+)\s+([0-9.]+%|-)"
        r"(?:\s+(\d+)\s+(\d+)\s+([0-9.]+%|-))?\s*$"
    )
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("File '") and line.endswith("':"):
            cur_file = normalize_rel_path(line[6:-2], root, source_roots)
            out.setdefault(cur_file, [])
            continue
        if cur_file is None or not line or line.startswith(("Name ", "---", "TOTAL")):
            continue
        m = row_re.match(line)
        if not m:
            continue
        reg_tot, reg_miss = int(m.group(2)), int(m.group(3))
        lin_tot, lin_miss = int(m.group(5)), int(m.group(6))
        br_tot, br_miss = int(m.group(8)), int(m.group(9))
        mcdc_tot = int(m.group(11)) if m.group(11) is not None else 0
        mcdc_miss = int(m.group(12)) if m.group(12) is not None else 0
        out[cur_file].append(
            {
                "name": m.group(1).strip(),
                "regions": clean_metric({"count": reg_tot, "covered": reg_tot - reg_miss}),
                "lines": clean_metric({"count": lin_tot, "covered": lin_tot - lin_miss}),
                "branches": clean_metric({"count": br_tot, "covered": br_tot - br_miss}),
                "mcdc": clean_metric({"count": mcdc_tot, "covered": mcdc_tot - mcdc_miss}),
            }
        )
    return out


def summarize_mcdc_decisions(decisions: list[dict[str, Any]]) -> dict[str, int]:
    total = len(decisions)
    fully_covered = sum(1 for d in decisions if d["missed"] == 0)
    uncovered = sum(1 for d in decisions if d["covered"] == 0)
    partially_covered = total - fully_covered - uncovered
    return {
        "total": total,
        "fully_covered": fully_covered,
        "partially_covered": partially_covered,
        "uncovered": uncovered,
    }


_NATIVE_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)


def _is_native_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            hdr = fh.read(4)
        return any(hdr.startswith(m) for m in _NATIVE_MAGICS)
    except OSError:
        return False


def _has_llvm_cov_section(path: Path) -> bool:
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return b"__llvm_covmap" in data or b"__llvm_prf_" in data


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _resolve_ctest_executable(command: list[str], work_dir: Path, build_dir: Path) -> Path | None:
    """Unwrap common CTest wrappers (`cmake -E env`, `env`, `timeout`, shell scripts) to find the test binary."""
    if not command:
        return None

    idx = 0
    while idx < len(command):
        base = Path(command[idx]).name
        if base == "cmake" and idx + 2 < len(command) and command[idx + 1] == "-E" and command[idx + 2] == "env":
            idx += 3
            while idx < len(command):
                tok = command[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok.startswith("--unset="):
                    idx += 1
                    continue
                if tok == "-u" and idx + 1 < len(command):
                    idx += 2
                    continue
                if "=" in tok and not tok.startswith(("/", "./", "../")):
                    idx += 1
                    continue
                break
            continue
        if base == "env":
            idx += 1
            while idx < len(command):
                tok = command[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-i", "--ignore-environment") or tok.startswith("--unset="):
                    idx += 1
                    continue
                if tok in ("-u", "-C") and idx + 1 < len(command):
                    idx += 2
                    continue
                if "=" in tok and not tok.startswith(("/", "./", "../")):
                    idx += 1
                    continue
                break
            continue
        if base == "timeout":
            idx += 1
            while idx < len(command) and command[idx].startswith("-"):
                if command[idx] in ("-s", "--signal", "-k", "--kill-after") and idx + 1 < len(command):
                    idx += 2
                else:
                    idx += 1
            if idx < len(command):
                idx += 1  # duration argument
            continue
        break

    tokens = list(command[idx:]) if idx < len(command) else list(command)
    # Also expand shell `-c "<cmd>"` payloads for wrapped invocations.
    expanded: list[str] = []
    for t_i, tok in enumerate(tokens):
        expanded.append(tok)
        if t_i > 0 and tokens[t_i - 1] == "-c" and (" " in tok or "/" in tok):
            try:
                expanded.extend(shlex.split(tok))
            except ValueError:
                pass

    ranked: list[tuple[int, int, Path]] = []
    seen_cands: set[Path] = set()
    for pos, tok in enumerate(expanded):
        if not tok or tok.startswith("-"):
            continue
        if "=" in tok and not tok.startswith(("/", "./", "../")):
            continue
        raw = Path(tok)
        cand: Path | None = None
        if raw.is_absolute():
            if raw.is_file() and os.access(raw, os.X_OK):
                cand = raw.resolve()
        else:
            for base_dir in (work_dir, build_dir):
                c = (base_dir / raw).resolve()
                if c.is_file() and os.access(c, os.X_OK):
                    cand = c
                    break
            if cand is None and "/" not in tok:
                found = shutil.which(tok)
                if found:
                    cand = Path(found).resolve()
        if cand is None or cand in seen_cands:
            continue
        seen_cands.add(cand)
        native = _is_native_binary(cand)
        in_build = _is_relative_to(cand, build_dir)
        has_cov = native and _has_llvm_cov_section(cand)
        if has_cov and in_build:
            tier = 0
        elif has_cov:
            tier = 1
        elif native and in_build:
            tier = 2
        elif native:
            tier = 3
        elif in_build:
            tier = 4
        else:
            tier = 5
        ranked.append((tier, pos, cand))

    if not ranked:
        return None
    ranked.sort(key=lambda x: (x[0], x[1]))
    return ranked[0][2]


def _discover_ctest_binaries(ctest_bin: str, build_dir: Path, ctest_regex: str | None) -> list[Path]:
    cmd = [ctest_bin, "--test-dir", str(build_dir), "--show-only=json-v1"]
    if ctest_regex:
        cmd.extend(["-R", ctest_regex])
    res = _run(cmd, capture=True)
    data = json.loads(res.stdout)
    bins: list[Path] = []
    seen: set[Path] = set()
    for test in data.get("tests", []):
        command = test.get("command") or []
        if not command:
            continue
        work_dir = build_dir
        for prop in test.get("properties") or []:
            if prop.get("name") == "WORKING_DIRECTORY" and isinstance(prop.get("value"), str):
                work_dir = Path(prop["value"])
                break
        cand = _resolve_ctest_executable(command, work_dir, build_dir)
        if cand is not None and cand not in seen:
            seen.add(cand)
            bins.append(cand)
    return bins


def _find_built_executable(build_dir: Path, target_name: str) -> Path:
    exact = build_dir / target_name
    if exact.is_file() and os.access(exact, os.X_OK):
        return exact.resolve()
    for cand in sorted(build_dir.rglob(target_name)):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    exe_cand = target_name + ".exe"
    for cand in sorted(build_dir.rglob(exe_cand)):
        if cand.is_file():
            return cand.resolve()
    raise RuntimeError(f"Could not find built executable target {target_name!r} under {build_dir}")


_CMAKE_TARGET_DIR_RE = re.compile(r"CMakeFiles/([^/]+)\.dir/")


def _executed_targets(build_dir: Path, binaries: list[Path] | tuple[Path, ...]) -> set[str]:
    """Resolve renamed executables and their linked libraries via the CMake File API."""
    reply = build_dir / ".cmake/api/v1/reply"
    remaining = {b.resolve() for b in binaries}
    names: set[str] = set()
    try:
        models = sorted(reply.glob("codemodel-v2-*.json"), key=lambda p: p.stat().st_mtime)
        if models and remaining:
            model = json.loads(models[-1].read_text(encoding="utf-8"))
            for config in model["configurations"]:
                targets = {
                    entry["id"]: json.loads((reply / entry["jsonFile"]).read_text(encoding="utf-8"))
                    for entry in config["targets"]
                }
                pending = []
                for tid, target in targets.items():
                    for artifact in target.get("artifacts", []):
                        binary = (build_dir / artifact["path"]).resolve()
                        if binary in remaining:
                            pending.append(tid)
                            remaining.remove(binary)
                visited = set()
                while pending:
                    tid = pending.pop()
                    if tid in visited or tid not in targets:
                        continue
                    visited.add(tid)
                    names.add(targets[tid]["name"])
                    pending.extend(dep["id"] for dep in targets[tid].get("dependencies", []))
    except (OSError, ValueError, KeyError, TypeError):
        # Older generators may only expose compile_commands.json.
        remaining = set(binaries)
        names.clear()
    return names | {s for b in remaining for s in (b.name, b.stem)}


class _Compilation(NamedTuple):
    """One configuration's compiled variants and their resolved input files."""

    commands: list[dict[str, Any]]
    commands_sha256: str
    built_commands: dict[int, str]
    project_inputs: dict[str, str]
    build_inputs: dict[str, str]
    included_c: dict[int, set[Path]]


def _included_c_files(directory: Path, output: str, source: Path, args: list[str]) -> set[Path]:
    """Detect C files compiled by inclusion, using the compiler's depfile when available."""
    depfile = directory / (output + ".d")
    included = set()
    try:
        if output and depfile.is_file():
            text = depfile.read_text(encoding="utf-8", errors="replace").replace("\\\n", " ")
            for token in shlex.split(text.partition(":")[2]):
                if token.endswith(".c"):
                    included.add((directory / token).resolve())
        elif source.is_file():
            # Ninja normally consumes the depfile. Resolve direct includes
            # against the source and include search paths in that case.
            dirs = [source.parent, *(directory / arg[2:] for arg in args if arg.startswith("-I") and len(arg) > 2)]
            text = source.read_text(encoding="utf-8", errors="replace")
            for name in re.findall(r'(?m)^\s*#\s*include\s*["<]([^">]+\.c)[">]', text):
                for base in dirs:
                    if (base / name).is_file():
                        included.add((base / name).resolve())
                        break
    except (OSError, ValueError):
        pass
    included.discard(source.resolve())
    return included


def _extract_c_tu_gnu_mode(
    compile_commands_path: Path,
    *,
    root: Path,
    source_roots: tuple[Path, ...] = (),
    binaries: list[Path] | tuple[Path, ...] = (),
    compilation: _Compilation | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Classify each C translation unit in `compile_commands.json` as `'gnu'`, `'iso'`, or `'mixed'` (N55).

    Clang's default C standard is `gnu17` (`__GNUC__` without `__STRICT_ANSI__`), where glibc's
    `assert(expr)` expands a never-executed `sizeof ((expr) ? 1 : 0)` copy before `if (expr)`.
    Strict ISO C (`-std=c89`..`-std=c23`, `-std=iso9899:...`, `-ansi`, `-D__STRICT_ANSI__`) and
    `-DNDEBUG` do not expand the duplicate copy and are recorded as `'iso'`.
    """
    if compilation is not None:
        entries = compilation.commands
        indices = compilation.built_commands
    else:
        try:
            entries = json.loads(compile_commands_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}, {}
        if not isinstance(entries, list):
            return {}, {}
        indices = range(len(entries))

    bin_targets = _executed_targets(compile_commands_path.parent, binaries)

    per_file: dict[str, list[tuple[bool, str | None]]] = {}
    for index in indices:
        entry = entries[index]
        if not isinstance(entry, dict):
            continue
        raw_file = str(entry.get("file") or "")
        if not raw_file:
            continue
        raw_dir = str(entry.get("directory") or "")
        file_p = Path(raw_file)
        if not file_p.is_absolute() and raw_dir:
            file_p = Path(raw_dir) / file_p

        args_raw = entry.get("arguments")
        if isinstance(args_raw, list) and args_raw:
            argv = [str(a) for a in args_raw]
        else:
            cmd_str = str(entry.get("command") or "")
            if not cmd_str:
                continue
            try:
                argv = shlex.split(cmd_str)
            except ValueError:
                argv = cmd_str.split()
        if not argv:
            continue

        # Determine language (C vs C++): last `-x <lang>` wins, otherwise compiler/extension.
        explicit_lang: str | None = None
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "-x" and i + 1 < n:
                explicit_lang = argv[i + 1].lower()
                i += 2
                continue
            if tok.startswith("-x") and len(tok) > 2:
                explicit_lang = tok[2:].lower()
            i += 1
        if explicit_lang is not None:
            if explicit_lang not in ("c", "c-header", "cpp-output"):
                continue
        else:
            compiler_base = Path(argv[0]).name.lower()
            if "++" in compiler_base:
                continue
            if file_p.suffix != ".c":
                continue

        # Parse C standard & NDEBUG flags left-to-right (last flag wins, matching Clang).
        gnu_mode = True  # Clang's C default is gnu17.
        ndebug = False
        out_path = str(entry.get("output") or "")
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "-ansi":
                gnu_mode = False
            elif tok.startswith("-std=") or tok.startswith("--std="):
                val = tok.split("=", 1)[1].strip().lower()
                if val.startswith("gnu"):
                    gnu_mode = True
                elif val.startswith("c") or val.startswith("iso"):
                    gnu_mode = False
            elif tok in ("-std", "--std") and i + 1 < n:
                val = argv[i + 1].strip().lower()
                if val.startswith("gnu"):
                    gnu_mode = True
                elif val.startswith("c") or val.startswith("iso"):
                    gnu_mode = False
                i += 2
                continue
            elif tok == "-D" and i + 1 < n:
                defn = argv[i + 1]
                if defn == "NDEBUG" or defn.startswith("NDEBUG="):
                    ndebug = True
                elif defn == "__STRICT_ANSI__" or defn.startswith("__STRICT_ANSI__="):
                    gnu_mode = False
                i += 2
                continue
            elif tok.startswith("-D"):
                defn = tok[2:]
                if defn == "NDEBUG" or defn.startswith("NDEBUG="):
                    ndebug = True
                elif defn == "__STRICT_ANSI__" or defn.startswith("__STRICT_ANSI__="):
                    gnu_mode = False
            elif tok == "-U" and i + 1 < n:
                if argv[i + 1] == "NDEBUG":
                    ndebug = False
                i += 2
                continue
            elif tok == "-UNDEBUG":
                ndebug = False
            elif tok == "-o" and i + 1 < n:
                if not out_path:
                    out_path = argv[i + 1]
                i += 2
                continue
            i += 1

        target_name: str | None = None
        if out_path:
            m_t = _CMAKE_TARGET_DIR_RE.search(out_path.replace("\\", "/"))
            if m_t:
                target_name = m_t.group(1)

        rel = normalize_rel_path(str(file_p), root, source_roots)
        per_file.setdefault(rel, []).append((gnu_mode and not ndebug, target_name))
        included_files = (compilation.included_c[index] if compilation is not None
                          else _included_c_files(Path(raw_dir), out_path, file_p, argv))
        for included in included_files:
            included_rel = normalize_rel_path(str(included), root, source_roots)
            per_file.setdefault(included_rel, []).append((gnu_mode and not ndebug, target_name))

    c_tu_mode: dict[str, str] = {}
    by_base_vals: dict[str, set[str]] = {}
    for rel, recs in sorted(per_file.items()):
        vals = {g for g, _t in recs}
        if vals == {True}:
            mode = "gnu"
        elif vals == {False}:
            mode = "iso"
        else:
            # Same .c compiled under multiple targets (e.g. library -std=c99 vs unittest gnu17):
            # prefer entries whose CMake target matches an executed coverage binary.
            bin_vals = {g for g, t in recs if t and t in bin_targets}
            if bin_vals == {True}:
                mode = "gnu"
            elif bin_vals == {False}:
                mode = "iso"
            else:
                mode = "mixed"
        c_tu_mode[rel] = mode
        by_base_vals.setdefault(Path(rel).name, set()).add(mode)

    c_tu_mode_by_basename = {
        base: (next(iter(modes)) if len(modes) == 1 else "mixed")
        for base, modes in sorted(by_base_vals.items())
    }
    return c_tu_mode, c_tu_mode_by_basename


def _export_llvm_cov_dir(
    *,
    manifest: Manifest,
    cov_dir: Path,
    profraw_files: list[Path],
    binaries: list[Path],
    cov_files: list[Path],
    llvm_profdata: str,
    llvm_cov: str,
    cxxfilt: str | None,
    compiler_ver: str,
    mcdc: bool,
    no_html: bool,
    build_dir: Path | None = None,
    compilation: _Compilation | None = None,
) -> None:
    if not profraw_files:
        raise RuntimeError(f"No raw .profraw files created under {cov_dir / 'profraw'}")
    if not binaries:
        raise RuntimeError("No instrumented test binaries found for llvm-cov analysis")
    if not cov_files:
        raise RuntimeError(f"No source files matched {list(manifest.project.sources)}")

    profdata = cov_dir / "coverage.profdata"
    _run([llvm_profdata, "merge", "-sparse", *[str(p) for p in sorted(profraw_files)], "-o", str(profdata)])

    primary_bin = str(binaries[0])
    extra_objs: list[str] = []
    for extra in binaries[1:]:
        extra_objs.extend(["-object", str(extra)])

    report_flags = ["--show-branch-summary"]
    show_flags = ["--show-line-counts-or-regions", "--show-branches=count", "--show-branch-summary"]
    if mcdc:
        report_flags.append("--show-mcdc-summary")
        show_flags.extend(["--show-mcdc", "--show-mcdc-summary"])
    demangle_flags = [f"-Xdemangler={cxxfilt}"] if cxxfilt and Path(cxxfilt).is_file() else []
    src_args = [str(p) for p in cov_files]

    def _run_llvm_cov(args: list[str], *, output_file: Path | None = None) -> str:
        res = subprocess.run([llvm_cov, *args], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"llvm-cov {' '.join(args[:2])} failed (exit {res.returncode}):\n{res.stderr}")
        if res.stderr.strip():
            raise RuntimeError(f"llvm-cov {' '.join(args[:2])} emitted warnings:\n{res.stderr.strip()}")
        if output_file is not None:
            output_file.write_text(res.stdout, encoding="utf-8")
        return res.stdout

    report_out = _run_llvm_cov(
        ["report", f"-instr-profile={profdata}", *report_flags, primary_bin, *extra_objs, "--", *src_args],
        output_file=cov_dir / "report.txt",
    )
    print(report_out, end="" if report_out.endswith("\n") else "\n")

    _run_llvm_cov(
        [
            "report",
            f"-instr-profile={profdata}",
            "--show-functions",
            *report_flags,
            *demangle_flags,
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "functions.txt",
    )
    _run_llvm_cov(
        [
            "export",
            "-format=text",
            "--summary-only",
            f"-instr-profile={profdata}",
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "summary.json",
    )
    _run_llvm_cov(
        [
            "export",
            "-format=text",
            f"-instr-profile={profdata}",
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "coverage.json",
    )
    _run_llvm_cov(
        [
            "show",
            "-format=text",
            "--use-color=false",
            f"-instr-profile={profdata}",
            *show_flags,
            *demangle_flags,
            primary_bin,
            *extra_objs,
            "--",
            *src_args,
        ],
        output_file=cov_dir / "mcdc.txt",
    )
    if not no_html:
        html_dir = cov_dir / "html"
        if html_dir.exists():
            shutil.rmtree(html_dir)
        html_dir.mkdir(parents=True, exist_ok=True)
        _run_llvm_cov(
            [
                "show",
                "-format=html",
                f"-output-dir={html_dir}",
                f"-project-title={manifest.project.name}",
                f"-instr-profile={profdata}",
                *show_flags,
                *demangle_flags,
                primary_bin,
                *extra_objs,
                "--",
                *src_args,
            ]
        )

    llvm_cov_ver = probe_tool_version(llvm_cov) or "unknown"
    ccdb_path = (build_dir / "compile_commands.json") if build_dir is not None else (cov_dir.parent / "compile_commands.json")
    c_tu_mode, c_tu_mode_by_basename = _extract_c_tu_gnu_mode(
        ccdb_path,
        root=manifest.root,
        source_roots=(manifest.root.resolve(),),
        binaries=binaries,
        compilation=compilation,
    )
    (cov_dir / "metadata.json").write_text(
        json.dumps(
            {
                "compiler": compiler_ver,
                "llvm_cov": llvm_cov_ver,
                "mcdc_enabled": mcdc,
                "source_dir": str(manifest.root.resolve()),
                "git_commit": get_git_commit(manifest.root),
                "git_dirty": is_git_dirty(manifest.root),
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "c_tu_mode": c_tu_mode,
                "c_tu_mode_by_basename": c_tu_mode_by_basename,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _template_span_matches(tmpl: dict[str, Any], span: tuple[int, int, int, int]) -> bool:
    """Match an instantiated coverage function region `(r_ls, r_cs, r_le, r_ce)` to a template inventory entry (N14, N27)."""
    r_ls, r_cs, r_le, r_ce = span
    dline = int(tmpl.get("decl_line", 0))
    dcol = int(tmpl.get("decl_col", 0))
    b1 = int(tmpl.get("body_start", dline))
    b1_col = int(tmpl.get("body_start_col", 0))
    b2 = int(tmpl.get("body_end", b1))
    b2_col = int(tmpl.get("body_end_col", 0))
    if b1_col > 0 and b2_col > 0 and r_cs > 0 and r_ce > 0:
        body_start = (b1, b1_col)
        body_end = (b2, b2_col + 2)
        r_start = (r_ls, r_cs)
        r_end = (r_le, r_ce)
        if r_end < body_start or r_start > body_end:
            return False
        # Out-of-line GCC spans start at the class qualifier before the method name (N27)
        # while still containing the body start `{` and ending at/before body_end; same-line
        # sibling methods (N14) remain disjoint because their body ranges do not overlap.
        if r_start <= body_start <= r_end and r_end <= body_end:
            return True
        decl_pos = (dline, dcol if dcol > 0 else 1)
        return decl_pos <= r_start <= body_end and body_start <= r_end <= body_end
    return dline <= r_ls <= b2 and b1 <= r_le <= b2


_LLVM_CODE, _LLVM_EXPANSION, _LLVM_SKIPPED, _LLVM_GAP = 0, 1, 2, 3


class _LlvmRegion:
    """Port of LLVM 20 CountedRegion (llvm/lib/ProfileData/Coverage/CoverageMapping.cpp, Apache-2.0 WITH LLVM-exception)."""

    __slots__ = ("ls", "cs", "le", "ce", "count", "kind")

    def __init__(self, r: list[Any]) -> None:
        self.ls, self.cs, self.le, self.ce = int(r[0]), int(r[1]), int(r[2]), int(r[3])
        self.count, self.kind = int(r[4]), int(r[7])

    def start(self) -> tuple[int, int]:
        return (self.ls, self.cs)

    def end(self) -> tuple[int, int]:
        return (self.le, self.ce)


class _LlvmSegment:
    """Port of LLVM 20 CoverageSegment (Apache-2.0 WITH LLVM-exception)."""

    __slots__ = ("line", "col", "count", "has_count", "entry", "gap")

    def __init__(self, line: int, col: int, count: int, has_count: bool, entry: bool, gap: bool) -> None:
        self.line, self.col, self.count = line, col, count
        self.has_count, self.entry, self.gap = has_count, entry, gap


def _build_llvm_segments(regions: list[_LlvmRegion]) -> list[_LlvmSegment]:
    """Exact port of LLVM 20 SegmentBuilder (combineRegions + buildSegments, N41)."""
    # sortNestedRegions: start ascending, enclosing region first, then by kind (Code < Expansion < Skipped).
    regs = sorted(regions, key=lambda r: (r.start(), (-r.le, -r.ce), r.kind))
    # combineRegions: one region per span; counts of same-kind duplicates are summed (pack expansions).
    comb: list[_LlvmRegion] = []
    for r in regs:
        if comb and comb[-1].start() == r.start() and comb[-1].end() == r.end():
            if r.kind == comb[-1].kind:
                comb[-1].count += r.count
            continue
        comb.append(r)

    segs: list[_LlvmSegment] = []
    active: list[_LlvmRegion] = []

    def start_segment(reg: _LlvmRegion, loc: tuple[int, int], entry: bool, emit_skipped: bool = False) -> None:
        has_count = (not emit_skipped) and reg.kind != _LLVM_SKIPPED
        if segs and not entry and not emit_skipped:
            last = segs[-1]
            if last.has_count == has_count and last.count == reg.count and not last.entry:
                return  # would not change rendering
        if has_count:
            segs.append(_LlvmSegment(loc[0], loc[1], reg.count, True, entry, reg.kind == _LLVM_GAP))
        else:
            segs.append(_LlvmSegment(loc[0], loc[1], 0, False, entry, False))

    def complete_until(loc: tuple[int, int] | None, first: int) -> None:
        active[first:] = sorted(active[first:], key=lambda r: r.end())  # stable, by end location
        n = len(active)
        for i in range(first + 1, n):
            done = active[i]
            seg_loc = active[i - 1].end()
            if loc is not None and seg_loc == loc:
                break
            if seg_loc == done.end():
                continue
            for j in range(i + 1, n):
                if done.end() == active[j].end():
                    done = active[j]
            start_segment(done, seg_loc, False)
        last = active[-1]
        if first and last.end() != loc:
            start_segment(active[first - 1], last.end(), False)
        elif not first and (loc is None or loc != last.end()):
            start_segment(last, last.end(), False, True)
        del active[first:]

    for idx, cr in enumerate(comb):
        cur = cr.start()
        still = [r for r in active if not (r.end() <= cur)]
        ended = [r for r in active if r.end() <= cur]
        if ended:
            active[:] = still + ended  # std::stable_partition
            complete_until(cur, len(still))
        is_gap = cr.kind == _LLVM_GAP
        if cur == cr.end():  # zero-length region
            skipped = (idx + 1) == len(comb) or cr.kind == _LLVM_SKIPPED
            start_segment(active[-1] if active else cr, cur, not is_gap, skipped)
            if skipped and active:
                start_segment(active[-1], cur, False)
            continue
        if idx + 1 == len(comb) or cur != comb[idx + 1].start():
            start_segment(cr, cur, not is_gap)
        active.append(cr)
    if active:
        complete_until(None, 0)
    return segs


def _count_fn_lines_from_regions(regions: list[Any], target_fid: int) -> dict[int, int]:
    """Compute `{line: execution_count}` matching LLVM 20 `llvm-cov` LineCoverageIterator/LineCoverageStats (N41)."""
    regs = [
        _LlvmRegion(r)
        for r in regions
        if isinstance(r, list)
        and len(r) >= 8
        and int(r[5]) == target_fid
        and int(r[7]) in (_LLVM_CODE, _LLVM_EXPANSION, _LLVM_SKIPPED, _LLVM_GAP)
    ]
    if not regs:
        return {}
    segs = _build_llvm_segments(regs)
    if not segs:
        return {}
    out: dict[int, int] = {}
    i, line = 0, segs[0].line
    on_line: list[_LlvmSegment] = []
    wrapped: _LlvmSegment | None = None
    while i < len(segs):
        if on_line:
            wrapped = on_line[-1]
        on_line = []
        while i < len(segs) and segs[i].line == line:
            on_line.append(segs[i])
            i += 1
        starts = [s for s in on_line if (not s.gap) and s.has_count and s.entry]
        skipped_start = bool(on_line) and (not on_line[0].has_count) and on_line[0].entry
        mapped = (not skipped_start) and ((wrapped is not None and wrapped.has_count) or bool(starts))
        mapped = mapped or any(s.entry and s.has_count for s in on_line)
        if mapped:
            count = wrapped.count if wrapped is not None else 0
            for s in starts:
                count = max(count, s.count)
            out[line] = count
        line += 1
    return out


_TU_PREFIX_RE = re.compile(r"^([^:]+):(?!:)(.+)$")
_OP_ANGLE_RE = re.compile(r"\boperator\s*(?:<<=?|>>=?|<=>|<=|>=|->\*?|[<>])")
_OP_CALL_RE = re.compile(r"^(.*?\boperator\s*\(\s*\))\s*\(")
_TRAILING_QUALS_RE = re.compile(r"(?:\s+(?:const|volatile|&|&&|noexcept(?:\([^)]*\))?))+$")
_MCDC_REGION_RE = re.compile(r"MC/DC Decision Region \((\d+):(\d+)\) to \((\d+):(\d+)\)")
_MCDC_NCONDS_RE = re.compile(r"Number of Conditions:\s*(\d+)")
_MCDC_PAIR_RE = re.compile(r"C(\d+)-Pair:\s*(.+)$")
_MCDC_VECTOR_RE = re.compile(r"^\s*\|(?:\s*\|)*\s+\d+\s+\{\s*([TFC,\-\s]+?)\s*=\s*([TF])\s*\}\s*$")
_BRANCH_SHOW_RE = re.compile(
    r"^\s*\|(?:\s*\|)*\s+Branch \((\d+):(\d+)\):\s*"
    r"\[(Folded|True:\s*[^,\]]+),\s*(Folded|False:\s*[^\]]+)\]\s*$"
)
_SUBVIEW_SOURCE_LINE_RE = re.compile(r"^  \|\s*\d+\|")
_ITANIUM_STATIC_RE = re.compile(r"^_ZL(\d+)(.+)$")


def _itanium_static_nontpl_name(sym: str) -> str | None:
    """Extract base name from un-demangled Itanium `_ZL<len><name><params>` when no demangler is available."""
    m = _ITANIUM_STATIC_RE.match(sym)
    if not m:
        return None
    name_len = int(m.group(1))
    rest = m.group(2)
    if name_len <= 0 or len(rest) < name_len:
        return None
    after = rest[name_len:]
    if after.startswith("I"):  # Itanium template argument list `I...E`
        return None
    return rest[:name_len]


def _is_itanium_static_linkage(sym: str) -> bool:
    """Return True if Itanium C++ mangled `sym` declares a `static` function (`_ZL` or `_ZN...L<len>`, N49)."""
    if sym.startswith("_ZL"):
        return True
    if not sym.startswith("_ZN"):
        return False
    i = 3
    n = len(sym)
    while i < n and sym[i] in "rVKRO":
        i += 1
    while i < n:
        ch = sym[i]
        if ch == "L" and i + 1 < n and sym[i + 1].isdigit():
            return True
        if ch.isdigit():
            j = i
            while j < n and sym[j].isdigit():
                j += 1
            seg_len = int(sym[i:j])
            i = j + seg_len
            if i > n:
                return False
            continue
        if ch == "S":
            if i + 1 < n and sym[i + 1] in "tabisod":
                i += 2
                continue
            end = sym.find("_", i + 1)
            if end == -1:
                return False
            i = end + 1
            continue
        if ch == "I":
            depth = 1
            i += 1
            while i < n and depth > 0:
                if sym[i] == "I":
                    depth += 1
                elif sym[i] == "E":
                    depth -= 1
                i += 1
            continue
        break
    return False


def _strip_demangled_params(demangled: str) -> str:
    """Return the demangled function name with its trailing parameter list and cv/ref qualifiers removed (N49)."""
    s = _TRAILING_QUALS_RE.sub("", demangled.strip()).rstrip()
    if not s.endswith(")"):
        return s
    depth = 0
    for idx in range(len(s) - 1, -1, -1):
        ch = s[idx]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                return s[:idx].strip()
    return s


def _split_clang_tu_prefix(raw_name: str) -> tuple[str, str]:
    """Split Clang's `<tu_file>:<symbol>` prefix on internal-linkage records without breaking C++ `::`."""
    m = _TU_PREFIX_RE.match(raw_name)
    if not m:
        return "", raw_name
    return m.group(1), m.group(2)


def _is_template_demangled(demangled: str, sym: str = "") -> bool:
    """Return True if a function's own name (excluding parameter types) is a template instantiation (N49)."""
    if sym and sym == demangled and sym.startswith("_Z"):
        # Offline fallback when no C++ demangler is on PATH.
        return _itanium_static_nontpl_name(sym) is None
    fn_head = _strip_demangled_params(demangled)
    cleaned = _OP_ANGLE_RE.sub("operator_op", fn_head)
    return "<" in cleaned


def _extract_nontpl_base_name(sym: str, demangled: str) -> str:
    """Extract unqualified/qualified function name without parameters for C/C++ header matching (N40, N48)."""
    if sym == demangled and sym.startswith("_Z"):
        static_base = _itanium_static_nontpl_name(sym)
        if static_base:
            return static_base
    if sym == demangled and "(" not in demangled:
        return sym
    fn_head = _strip_demangled_params(demangled)
    if fn_head:
        return fn_head
    m_call = _OP_CALL_RE.match(demangled)
    if m_call:
        return m_call.group(1).strip()
    return demangled.split("(", 1)[0].strip() or sym


def _is_tu_local_clang(tu_prefix: str, sym: str, demangled: str) -> bool:
    """Return True when a TU-prefixed Clang symbol has genuinely TU-local identity (N40, N49)."""
    if not tu_prefix:
        return False
    if not sym.startswith("_Z"):
        return False  # C `static inline` function merges across TUs.
    if "$_" in sym or "_GLOBAL__N_1" in sym:
        return True
    if "(anonymous namespace)" in demangled or "'lambda" in demangled or "::$_" in demangled:
        return True
    # Non-`static` C++ symbols only get a TU prefix because a template argument or enclosing scope
    # has internal linkage (e.g. function-local class or TU-local lambda); namespaced `static`
    # functions (`_ZN...L<len>`) and global `static` functions (`_ZL...`) merge across TUs.
    if not _is_itanium_static_linkage(sym):
        return True
    return False


def _clang_fn_main_fid(fn_entry: dict[str, Any]) -> int | None:
    """Return the primary (non-expanded) file ID index into `fn_entry['filenames']`."""
    fnames = fn_entry.get("filenames") or []
    regions = fn_entry.get("regions") or []
    if not fnames or not regions:
        return None
    expanded_fids = {
        int(r[6]) for r in regions if isinstance(r, list) and len(r) >= 8 and int(r[7]) == _LLVM_EXPANSION
    }
    return next((k for k in range(len(fnames)) if k not in expanded_fids), 0)


def _clang_fn_main_loc(
    fn_entry: dict[str, Any],
    root: Path,
    source_roots: tuple[Path, ...],
) -> tuple[str, int, int] | None:
    """Return `(def_file, def_start_line, def_start_col)` in the function's primary (non-expanded) file."""
    fnames = fn_entry.get("filenames") or []
    regions = fn_entry.get("regions") or []
    main_fid = _clang_fn_main_fid(fn_entry)
    if main_fid is None:
        return None
    best: tuple[str, int, int] | None = None
    for r in regions:
        if not isinstance(r, list) or len(r) < 8:
            continue
        fid = int(r[5])
        if fid != main_fid or not (0 <= fid < len(fnames)):
            continue
        cand = (normalize_rel_path(fnames[fid], root, source_roots), int(r[0]), int(r[1]))
        if best is None or (cand[1], cand[2]) < (best[1], best[2]):
            best = cand
    if best is not None:
        return best
    r0 = regions[0]
    if isinstance(r0, list) and len(r0) >= 6:
        fid0 = int(r0[5])
        if 0 <= fid0 < len(fnames):
            return (normalize_rel_path(fnames[fid0], root, source_roots), int(r0[0]), int(r0[1]))
    return None


def _is_clang_placeholder(fn_entry: dict[str, Any]) -> bool:
    """Return True if a Clang function record is an uncalled TU placeholder (count 0, 1 region, no branches, N40)."""
    if int(fn_entry.get("count", 0)) != 0:
        return False
    regions = fn_entry.get("regions") or []
    if len(regions) != 1:
        return False
    if fn_entry.get("branches") or fn_entry.get("mcdc_records"):
        return False
    return True


def _parse_mcdc_show_details(
    mcdc_txt_path: Path,
    *,
    root: Path,
    source_roots: tuple[Path, ...],
    included_files: set[str],
    fallback_single_file: str | None = None,
) -> tuple[
    dict[tuple[str, str, int, int], list[tuple[bool, bool, bool, bool]]],
    dict[tuple[str, int, int], list[tuple[bool, bool, bool, bool]]],
    dict[tuple[str, str, int, int, int, int], list[dict[str, Any]]],
    dict[tuple[str, int, int, int, int], list[dict[str, Any]]],
]:
    """Parse `llvm-cov show` (`mcdc.txt`) for folded branch sides, folded MC/DC conditions, and executed vectors (N40, N47).

    Returns `(subview_branches, top_branches, subview_mcdc, top_mcdc)`:
      - `subview_branches[(file, subview, line, col)]` -> list of `(t_folded, f_folded, t_zero, f_zero)`
      - `top_branches[(file, line, col)]` -> list of `(t_folded, f_folded, t_zero, f_zero)`
      - `subview_mcdc[(file, subview, ls, cs, le, ce)]` -> list of `{n_conds, folded, covered, vectors}`
      - `top_mcdc[(file, ls, cs, le, ce)]` -> list of `{n_conds, folded, covered, vectors}`
    """
    subview_branches: dict[tuple[str, str, int, int], list[tuple[bool, bool, bool, bool]]] = {}
    top_branches: dict[tuple[str, int, int], list[tuple[bool, bool, bool, bool]]] = {}
    subview_mcdc: dict[tuple[str, str, int, int, int, int], list[dict[str, Any]]] = {}
    top_mcdc: dict[tuple[str, int, int, int, int], list[dict[str, Any]]] = {}

    if not mcdc_txt_path.is_file():
        return subview_branches, top_branches, subview_mcdc, top_mcdc
    try:
        text = mcdc_txt_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return subview_branches, top_branches, subview_mcdc, top_mcdc

    cur_file: str | None = next(iter(included_files)) if len(included_files) == 1 else fallback_single_file
    cur_subview: str | None = None
    cur_mcdc_entry: dict[str, Any] | None = None
    expect_subview_name = False

    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":") and "|" not in line:
            cand = normalize_rel_path(line[:-1], root, source_roots)
            cur_file = cand if cand in included_files else None
            cur_subview = None
            cur_mcdc_entry = None
            expect_subview_name = False
            continue

        if line == "  ------------------":
            cur_subview = None
            cur_mcdc_entry = None
            expect_subview_name = True
            continue

        if expect_subview_name:
            expect_subview_name = False
            if (
                line.startswith("  | ")
                and not line.startswith("  |  ")
                and line.endswith(":")
                and not _SUBVIEW_SOURCE_LINE_RE.match(line)
            ):
                cur_subview = line[4:-1]
                cur_mcdc_entry = None
                continue
            # Fall through: a top-level `  |  Branch (...)` or `  |---> MC/DC ...` follows immediately.

        if cur_subview is not None and not line.startswith("  |") and not line.startswith("  --"):
            cur_subview = None
            cur_mcdc_entry = None

        if cur_file is None:
            continue

        if cur_mcdc_entry is not None and line.rstrip().endswith("------------------"):
            cur_mcdc_entry = None
            continue

        m_br = _BRANCH_SHOW_RE.match(line)
        if m_br:
            cur_mcdc_entry = None
            bln, bcol = int(m_br.group(1)), int(m_br.group(2))
            t_raw = m_br.group(3).strip()
            f_raw = m_br.group(4).strip()
            t_folded = t_raw == "Folded"
            f_folded = f_raw == "Folded"
            t_zero = (not t_folded) and (t_raw == "True: 0")
            f_zero = (not f_folded) and (f_raw == "False: 0")
            rec_b = (t_folded, f_folded, t_zero, f_zero)
            if cur_subview is not None:
                subview_branches.setdefault((cur_file, cur_subview, bln, bcol), []).append(rec_b)
            else:
                top_branches.setdefault((cur_file, bln, bcol), []).append(rec_b)
            continue

        m_reg = _MCDC_REGION_RE.search(line)
        if m_reg:
            span = (int(m_reg.group(1)), int(m_reg.group(2)), int(m_reg.group(3)), int(m_reg.group(4)))
            cur_mcdc_entry = {"n_conds": 0, "folded": set(), "covered": set(), "vectors": set()}
            if cur_subview is not None:
                subview_mcdc.setdefault((cur_file, cur_subview, *span), []).append(cur_mcdc_entry)
            else:
                top_mcdc.setdefault((cur_file, *span), []).append(cur_mcdc_entry)
            continue

        if cur_mcdc_entry is not None:
            if not line.startswith("  |"):
                cur_mcdc_entry = None
                continue
            m_nc = _MCDC_NCONDS_RE.search(line)
            if m_nc:
                cur_mcdc_entry["n_conds"] = int(m_nc.group(1))
                continue
            m_pair = _MCDC_PAIR_RE.search(line)
            if m_pair:
                c_idx = int(m_pair.group(1)) - 1
                status = m_pair.group(2).strip().lower()
                if "constant folded" in status:
                    cur_mcdc_entry["folded"].add(c_idx)
                elif status.startswith("covered"):
                    cur_mcdc_entry["covered"].add(c_idx)
                continue
            m_vec = _MCDC_VECTOR_RE.match(line)
            if m_vec:
                cond_vals = tuple(tok.strip() for tok in m_vec.group(1).split(",") if tok.strip())
                res_val = m_vec.group(2)
                cur_mcdc_entry["vectors"].add((cond_vals, res_val))
                continue

    return subview_branches, top_branches, subview_mcdc, top_mcdc


def _resolve_mcdc_record_fid(
    rec: list[Any],
    *,
    mcdc_branches: list[tuple[int, int, int, int, int]],
    used_branch_indices: set[int],
    fallback_fid: int,
) -> int:
    """Resolve an LLVM 20 MC/DC decision's true FileID from its `kind == 6` condition branches (N50).

    In LLVM 20 `llvm-cov export`, `mcdc_records[i][4]` holds `ExpandedFileID` (0 for non-expansion
    records) rather than `FileID`, causing decisions inside macros to point at the wrong file.
    Each decision's `MCDCBranchRegion` entries (`kind == 6`) carry the real `FileID` (`br[6]`).
    """
    ls, cs, le, ce = int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3])
    n_conds = len(rec[-1]) if isinstance(rec[-1], list) else 0
    if not mcdc_branches:
        return fallback_fid

    by_fid: dict[int, list[tuple[int, tuple[int, int], tuple[int, int]]]] = {}
    for b_idx, (bls, bcs, ble, bce, bfid) in enumerate(mcdc_branches):
        if (ls, cs) <= (bls, bcs) and (ble, bce) <= (le, ce):
            by_fid.setdefault(bfid, []).append((b_idx, (bls, bcs), (ble, bce)))

    if not by_fid:
        return fallback_fid

    best_fid = fallback_fid
    best_score: tuple[int, int, int, int] = (-1, -1, -1, -1)
    best_indices: list[int] = []
    for bfid, items in by_fid.items():
        unused = [it for it in items if it[0] not in used_branch_indices]
        pool = unused if unused else items
        min_start = min(it[1] for it in pool)
        max_end = max(it[2] for it in pool)
        exact_bounds = 1 if (min_start == (ls, cs) and max_end == (le, ce)) else 0
        exact_count = 1 if (n_conds > 0 and len(pool) == n_conds) else 0
        has_unused = 1 if unused else 0
        score = (has_unused, exact_bounds, exact_count, len(pool))
        if score > best_score:
            best_score = score
            best_fid = bfid
            best_indices = [it[0] for it in pool]

    used_branch_indices.update(best_indices)
    return best_fid


def _eval_mcdc_independence_pairs(
    n_conds: int,
    vectors: set[tuple[tuple[str, ...], str]],
) -> list[bool]:
    """Compute per-condition MC/DC independence coverage from merged executed test vectors (N40, N47).

    Implements LLVM CoverageMapping's `MCDCRecord::findIndependencePairs` rule: two executed vectors
    `(c1, r1)` and `(c2, r2)` prove independence of condition `i` iff `r1 != r2`, condition `i`
    evaluated to opposite outcomes (`T`/`F`), and every other condition `j != i` either matches or is
    short-circuited (`-`) or constant-folded (`C`) in either vector.
    """
    covered = [False] * n_conds
    valid = [(c, r) for c, r in vectors if len(c) == n_conds]
    if len(valid) < 2:
        return covered
    t_vecs = [c for c, r in valid if r == "T"]
    f_vecs = [c for c, r in valid if r == "F"]
    if not t_vecs or not f_vecs:
        return covered
    for i in range(n_conds):
        found = False
        for ct in t_vecs:
            vi = ct[i]
            if vi in ("-", "C"):
                continue
            for cf in f_vecs:
                wi = cf[i]
                if wi in ("-", "C") or wi == vi:
                    continue
                ok = True
                for j in range(n_conds):
                    if j == i:
                        continue
                    cj, wj = ct[j], cf[j]
                    if cj not in ("-", "C") and wj not in ("-", "C") and cj != wj:
                        ok = False
                        break
                if ok:
                    found = True
                    break
            if found:
                break
        covered[i] = found
    return covered


_ASSERT_CALL_RE = re.compile(r"^assert\s*\(")
_IDENT_CALL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_IDENT_LEAD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\b")
_DEFINE_ASSERT_MACRO_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_ASSERT_TOKEN_RE = re.compile(r"\bassert\s*\(")


def _load_source_lines(root: Path, frel: str, src_cache: dict[str, list[str]]) -> list[str]:
    """Load and cache 0-indexed source lines for `frel` relative to `root`."""
    if frel not in src_cache:
        full = root / frel
        try:
            src_cache[frel] = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            src_cache[frel] = []
    return src_cache[frel]


def _extract_balanced_call_arg(lines: list[str], ls: int, open_paren_col0: int) -> str | None:
    """Extract the balanced `(...)` argument text starting at 1-based line `ls` and 0-based `open_paren_col0`."""
    depth = 0
    in_str: str | None = None
    escaped = False
    in_block_comment = False
    out: list[str] = []
    max_line = min(len(lines), ls + 32)
    for lno in range(ls, max_line + 1):
        text = lines[lno - 1]
        j = open_paren_col0 if lno == ls else 0
        n = len(text)
        while j < n:
            ch = text[j]
            nxt = text[j + 1] if j + 1 < n else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    j += 2
                    continue
                j += 1
                continue
            if in_str is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_str:
                    in_str = None
                j += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                j += 2
                continue
            if ch in ('"', "'"):
                in_str = ch
                j += 1
                continue
            if ch == "(":
                depth += 1
                if depth > 1:
                    out.append(ch)
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return "".join(out)
                out.append(ch)
            elif depth >= 1:
                out.append(ch)
            j += 1
        if depth >= 1:
            out.append(" ")
    return None


def _collect_assert_wrapper_macros(
    root: Path,
    included_files: set[str],
    src_cache: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Map `#define` wrapper macro names across owned files to their ordered `assert(...)` argument strings (N53, N56)."""
    raw_defs: dict[str, str] = {}
    assert_macros: dict[str, list[str]] = {}
    for frel in sorted(included_files):
        lines = _load_source_lines(root, frel, src_cache)
        i = 0
        n = len(lines)
        while i < n:
            line = lines[i]
            m = _DEFINE_ASSERT_MACRO_RE.match(line)
            if not m:
                i += 1
                continue
            macro_name = m.group(1)
            combined = line
            while combined.rstrip().endswith("\\") and i + 1 < n:
                i += 1
                combined = combined.rstrip()[:-1] + " " + lines[i]
            body = combined[m.end() :]
            raw_defs[macro_name] = body
            args_list: list[str] = []
            for m_tok in _ASSERT_TOKEN_RE.finditer(body):
                arg = _extract_balanced_call_arg([body], 1, m_tok.end() - 1)
                args_list.append(arg if arg is not None else "")
            if args_list:
                assert_macros[macro_name] = args_list
            i += 1

    # Resolve transitive wrappers (e.g. `#define OUTER(a, b) INNER((a) > 0 || (b) > 0)`).
    for _hop in range(4):
        if not assert_macros:
            break
        known_pat = re.compile(
            r"\b(" + "|".join(re.escape(k) for k in sorted(assert_macros)) + r")\s*\("
        )
        added = False
        for name, body in raw_defs.items():
            if name in assert_macros:
                continue
            expanded: list[str] = []
            for m_wrap in known_pat.finditer(body):
                inner_name = m_wrap.group(1)
                inner_call_arg = _extract_balanced_call_arg([body], 1, m_wrap.end() - 1) or ""
                for inner_arg in assert_macros[inner_name]:
                    parts = [p for p in (inner_arg, inner_call_arg) if p.strip()]
                    expanded.append(" ".join(parts))
            if expanded:
                assert_macros[name] = expanded
                added = True
        if not added:
            break

    return assert_macros


def _inspect_assert_site(
    manifest: Manifest,
    frel: str,
    ls: int,
    cs: int,
    src_cache: dict[str, list[str]],
    assert_macros_box: list[dict[str, list[str]] | None],
    included_files: set[str],
    source_roots: tuple[Path, ...],
) -> tuple[bool, bool, list[str]]:
    """Inspect source at `(frel, ls, cs)` returning `(is_known_assert, is_ident_site, assert_args_hint)` (N53, N56)."""
    lines = _load_source_lines(manifest.root, frel, src_cache)
    if not (1 <= ls <= len(lines)):
        return False, False, []
    line_text = lines[ls - 1]
    col0 = cs - 1
    if not (0 <= col0 < len(line_text)):
        return False, False, []
    tail = line_text[col0:]
    m_assert = _ASSERT_CALL_RE.match(tail)
    if m_assert:
        arg = _extract_balanced_call_arg(lines, ls, col0 + m_assert.end() - 1)
        return True, True, [arg if arg is not None else ""]
    m_ident = _IDENT_CALL_RE.match(tail)
    if m_ident:
        if assert_macros_box[0] is None:
            scan_files = set(included_files)
            try:
                for proj_p in resolve_project_files(
                    manifest.root, manifest.project.sources, manifest.project.exclude
                ):
                    scan_files.add(normalize_rel_path(str(proj_p), manifest.root, source_roots))
            except OSError:
                pass
            assert_macros_box[0] = _collect_assert_wrapper_macros(manifest.root, scan_files, src_cache)
        macro_name = m_ident.group(1)
        if macro_name in assert_macros_box[0]:
            call_arg = _extract_balanced_call_arg(lines, ls, col0 + m_ident.end() - 1) or ""
            body_args = assert_macros_box[0][macro_name]
            if len(body_args) == 1:
                parts = [p for p in (body_args[0], call_arg) if p.strip()]
                return True, True, [" ".join(parts)]
            return True, True, list(body_args)
        return False, True, []
    if _IDENT_LEAD_RE.match(tail):
        return False, True, []
    return False, False, []


def _count_logical_branch_ops(cleaned_expr: str) -> int:
    """Count logical branch operators (`&&`, `||`, `?`) in a string/comment-stripped C expression."""
    return cleaned_expr.count("&&") + cleaned_expr.count("||") + cleaned_expr.count("?")


def _resolve_clang_fn_c_tu_mode(
    *,
    tu_prefix: str,
    sym: str,
    main_loc: tuple[str, int, int] | None,
    c_tu_mode: dict[str, str],
    c_tu_mode_by_basename: dict[str, str],
    root: Path,
    source_roots: tuple[Path, ...],
) -> str:
    """Resolve a Clang function record's compilation mode: `'gnu'`, `'iso'`, `'mixed'`, `'cpp'`, or `'unknown'` (N55)."""
    if sym.startswith("_Z"):
        return "cpp"
    if tu_prefix:
        tu_low = tu_prefix.lower()
        if tu_low.endswith((".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")) or tu_prefix.endswith(".C"):
            return "cpp"
    # A TU-local symbol carries the instantiating TU, even when another
    # executable compiles the included .c definition in a different dialect.
    if tu_prefix:
        tu_rel = normalize_rel_path(tu_prefix, root, source_roots)
        if tu_rel in c_tu_mode:
            return c_tu_mode[tu_rel]
        norm_suffix = "/" + tu_rel.lstrip("./")
        matched = {m for rel, m in c_tu_mode.items() if ("/" + rel).endswith(norm_suffix)}
        if len(matched) == 1:
            return next(iter(matched))
        if matched:
            return "mixed"
        base = Path(tu_prefix).name
        if base in c_tu_mode_by_basename:
            return c_tu_mode_by_basename[base]
    if main_loc is not None:
        def_file = main_loc[0]
        if def_file in c_tu_mode:
            return c_tu_mode[def_file]
        if def_file.lower().endswith((".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")) or def_file.endswith(".C"):
            return "cpp"
    if main_loc is not None and main_loc[0].lower().endswith(".h") and c_tu_mode:
        all_modes = set(c_tu_mode.values())
        if len(all_modes) == 1:
            return next(iter(all_modes))
        return "mixed"
    return "unknown"


def _check_gnu_kind4_block(
    brs: list[tuple[int, int, int, int, bool, bool]],
    b_start: int,
    k: int,
    t: int,
) -> bool:
    """Validate that `brs[b_start : b_start + 2*k]` matches glibc GNU-C `sizeof` + real `if` branches."""
    first = brs[b_start : b_start + k]
    if k == 1:
        return first[0][2] == 0
    if t > 0:
        return all(b[2] == 0 for b in first)
    return all(b[2] == 0 and b[3] == 0 for b in first[1:]) and (first[0][2] == 0 or first[0][3] == 0)


def _score_zreg_block_order(
    zregs: list[tuple[int, int]],
    specs: list[tuple[int, int]],
) -> tuple[bool, int]:
    """Validate and score a sequence of `(k, t)` glibc GNU-C assert region blocks against `zregs` (N53, N56).

    Each GNU C assert block has length `7 + 4*k + 2*t`; index 1 within every block is the unevaluated
    `sizeof` true arm (`count == 0`), and every executed block ends with `[0, 0, 0, 0, 0, N]` (`N > 0`).
    """
    ri = 0
    score = 0
    total = len(zregs)
    for k, t in specs:
        blen = 7 + 4 * k + 2 * t
        if ri + blen > total:
            return False, -1
        if zregs[ri + 1][1] != 0:
            return False, -1
        entry_cnt = zregs[ri][1]
        if entry_cnt > 0:
            tail = [c for _idx, c in zregs[ri + blen - 6 : ri + blen]]
            if tail[:5] == [0, 0, 0, 0, 0] and tail[5] > 0:
                score += 2
            elif tail[5] > 0:
                score += 1
        ri += blen
    return (ri == total), score


def _find_best_zreg_order(
    zregs: list[tuple[int, int]],
    specs: list[tuple[int, int]],
) -> list[tuple[int, int]] | None:
    """Find the AST ordering of `specs` (each `(k, t)`) that matches `zregs` block boundaries."""
    if not specs:
        return []
    if len(specs) == 1:
        ok, _sc = _score_zreg_block_order(zregs, specs)
        return specs if ok else None
    if len(set(specs)) == 1:
        ok, _sc = _score_zreg_block_order(zregs, specs)
        return specs if ok else None
    # Small bounded permutation search (wrappers contain 2..4 asserts).
    if len(specs) > 6:
        ok, _sc = _score_zreg_block_order(zregs, specs)
        return specs if ok else None

    best_order: list[tuple[int, int]] | None = None
    best_score = -1

    def _bt(rem: list[tuple[int, int]], cur: list[tuple[int, int]], ri: int, sc: int) -> None:
        nonlocal best_order, best_score
        if not rem:
            if ri == len(zregs) and sc > best_score:
                best_score = sc
                best_order = list(cur)
            return
        seen: set[tuple[int, int]] = set()
        for idx, sp in enumerate(rem):
            if sp in seen:
                continue
            seen.add(sp)
            k, t = sp
            blen = 7 + 4 * k + 2 * t
            if ri + blen > len(zregs) or zregs[ri + 1][1] != 0:
                continue
            add_sc = 0
            if zregs[ri][1] > 0:
                tail = [c for _i, c in zregs[ri + blen - 6 : ri + blen]]
                if tail[:5] == [0, 0, 0, 0, 0] and tail[5] > 0:
                    add_sc = 2
                elif tail[5] > 0:
                    add_sc = 1
            cur.append(sp)
            _bt(rem[:idx] + rem[idx + 1 :], cur, ri + blen, sc + add_sc)
            cur.pop()

    _bt(specs, [], 0, 0)
    return best_order


def _pair_gnu_c_assert_site(
    site_brs: list[tuple[int, int, int, int, bool, bool]],
    site_recs: list[tuple[int, list[bool], dict[str, Any] | None]],
    site_zregs: list[tuple[int, int]],
    hint_args: list[str],
    *,
    allow_mixed_only_unambiguous: bool = False,
) -> tuple[set[int], set[int], set[int]] | None:
    """Structurally pair glibc GNU-C `sizeof` assert copies at a zero-width site (N53, N55, N56).

    Returns `(skip_regions, skip_branches, skip_mcdc)` on an exact structural cover of the site,
    or `None` if the site does not cleanly pair.
    """
    b_total = len(site_brs)
    r_total = len(site_zregs)
    if b_total < 2 or b_total % 2 != 0 or r_total < 11:
        return None
    if allow_mixed_only_unambiguous and len(site_recs) < 2:
        return None

    brs_4 = [b for b in site_brs if b[1] == 4]
    brs_6 = [b for b in site_brs if b[1] == 6]
    if len(brs_4) % 2 != 0 or len(brs_6) % 2 != 0:
        return None

    skip_reg: set[int] = set()
    skip_br: set[int] = set()
    skip_mc: set[int] = set()

    # 1. Pair all MC/DC (`kind == 6`) asserts from consecutive `site_recs` pairs.
    mcdc_specs: list[tuple[int, int]] = []
    if site_recs:
        if len(site_recs) % 2 != 0:
            return None
        b6_off = 0
        for mi in range(0, len(site_recs), 2):
            r0_idx, r0_conds, r0_show = site_recs[mi]
            _r1_idx, r1_conds, _r1_show = site_recs[mi + 1]
            k = len(r0_conds)
            if (
                k < 2
                or len(r1_conds) != k
                or b6_off + 2 * k > len(brs_6)
                or any(r0_conds)
                or (r0_show is not None and bool(r0_show["vectors"]))
                or not all(b[2] == 0 and b[3] == 0 for b in brs_6[b6_off + 1 : b6_off + k])
            ):
                return None
            skip_mc.add(r0_idx)
            for b in brs_6[b6_off : b6_off + k]:
                skip_br.add(b[0])
            mcdc_specs.append((k, 0))
            b6_off += 2 * k
        if b6_off != len(brs_6):
            return None
    elif brs_6:
        return None

    # Special case: ternary inside a single MC/DC assert (e.g. `assert((p ? a : b) && c)`):
    # `brs_4` holds the ternary's `2 * k4` branches and `brs_6` holds the MC/DC's `2 * k6` branches,
    # sharing ONE assert region block of size `7 + 4*(k4 + k6) + 2*k4`.
    if len(mcdc_specs) == 1 and brs_4:
        k6 = mcdc_specs[0][0]
        k4 = len(brs_4) // 2
        if r_total == 7 + 4 * (k4 + k6) + 2 * k4 and _check_gnu_kind4_block(brs_4, 0, k4, k4):
            ok, _sc = _score_zreg_block_order(site_zregs, [(k4 + k6, k4)])
            if ok:
                for b in brs_4[:k4]:
                    skip_br.add(b[0])
                n_drop = 2 * (k4 + k6) + k4
                for reg_idx, _cnt in site_zregs[1 : 1 + n_drop]:
                    skip_reg.add(reg_idx)
                return skip_reg, skip_br, skip_mc

    # 2. Pair all `kind == 4` asserts (single-condition asserts under MC/DC, ternary asserts,
    #    or all asserts under `--no-mcdc`) using the remaining region budget `r_rem_4`.
    r_mcdc = sum(7 + 4 * k for k, _t in mcdc_specs)
    r_rem_4 = r_total - r_mcdc
    if not brs_4:
        if r_rem_4 != 0:
            return None
        ordered = _find_best_zreg_order(site_zregs, mcdc_specs)
        if ordered is None:
            return None
        ri = 0
        for k, t in ordered:
            for reg_idx, _cnt in site_zregs[ri + 1 : ri + 1 + 2 * k + t]:
                skip_reg.add(reg_idx)
            ri += 7 + 4 * k + 2 * t
        return skip_reg, skip_br, skip_mc

    b4_total = len(brs_4)
    k4_total = b4_total // 2
    delta_4 = r_rem_4 - 2 * b4_total
    if delta_4 < 7:
        return None

    kind4_specs: list[tuple[int, int]] | None = None
    if delta_4 == 7:
        # Exactly one non-ternary assert of size `k4_total`.
        if _check_gnu_kind4_block(brs_4, 0, k4_total, 0):
            kind4_specs = [(k4_total, 0)]
    elif delta_4 % 7 == 0:
        m4 = delta_4 // 7
        if m4 <= k4_total:
            if m4 == k4_total:
                cand_part = [1] * m4
                if all(_check_gnu_kind4_block(brs_4, 2 * idx, 1, 0) for idx in range(m4)):
                    kind4_specs = [(1, 0)] * m4
            elif m4 <= 6 and k4_total <= 16:
                hint_ks: list[int] | None = None
                if len(hint_args) == m4:
                    hk = [1 + _count_logical_branch_ops(a) for a in hint_args]
                    if sum(hk) == k4_total:
                        hint_ks = hk

                best_part: list[int] | None = None
                best_part_score: tuple[int, int] = (-1, -1)

                def _search_parts(rem_m: int, rem_k: int, b_off: int, acc: list[int]) -> None:
                    nonlocal best_part, best_part_score
                    if rem_m == 1:
                        k_last = rem_k
                        if k_last >= 1 and _check_gnu_kind4_block(brs_4, b_off, k_last, 0):
                            cand = [*acc, k_last]
                            specs_cand = [(k, 0) for k in cand]
                            if not mcdc_specs:
                                ok, zsc = _score_zreg_block_order(site_zregs, specs_cand)
                                if not ok:
                                    return
                            else:
                                zsc = 0
                            hint_match = 1 if (hint_ks is not None and cand == hint_ks) else 0
                            sc_pair = (hint_match, zsc)
                            if sc_pair > best_part_score:
                                best_part_score = sc_pair
                                best_part = cand
                        return
                    max_k = rem_k - (rem_m - 1)
                    for k_try in range(1, max_k + 1):
                        if _check_gnu_kind4_block(brs_4, b_off, k_try, 0):
                            acc.append(k_try)
                            _search_parts(rem_m - 1, rem_k - k_try, b_off + 2 * k_try, acc)
                            acc.pop()

                _search_parts(m4, k4_total, 0, [])
                if best_part is not None:
                    kind4_specs = [(k, 0) for k in best_part]
    if kind4_specs is None and (delta_4 - 7) % 2 == 0:
        # Single assert containing `t` ternary operator(s): `R - 2*B = 7 + 2*t`.
        t_est = (delta_4 - 7) // 2
        if 1 <= t_est < k4_total and _check_gnu_kind4_block(brs_4, 0, k4_total, t_est):
            kind4_specs = [(k4_total, t_est)]

    if kind4_specs is None:
        return None

    all_specs = [*kind4_specs, *mcdc_specs]
    ordered_specs = _find_best_zreg_order(site_zregs, all_specs)
    if ordered_specs is None:
        return None

    b4_off = 0
    for k, _t in kind4_specs:
        for b in brs_4[b4_off : b4_off + k]:
            skip_br.add(b[0])
        b4_off += 2 * k
    ri = 0
    for k, t in ordered_specs:
        for reg_idx, _cnt in site_zregs[ri + 1 : ri + 1 + 2 * k + t]:
            skip_reg.add(reg_idx)
        ri += 7 + 4 * k + 2 * t
    return skip_reg, skip_br, skip_mc


def _find_glibc_c_assert_sizeof_skips(
    *,
    manifest: Manifest,
    sym: str,
    tu_mode: str,
    mcdc_enabled: bool,
    fn_idx: int,
    fn_entry: dict[str, Any],
    fnames: list[str],
    included_files: set[str],
    source_roots: tuple[Path, ...],
    branch_show_flags: dict[tuple[int, int], tuple[bool, bool]],
    mcdc_resolved_fid: dict[tuple[int, int], int],
    mcdc_show_entries: dict[tuple[int, int], dict[str, Any] | None],
    src_cache: dict[str, list[str]],
    assert_macros_box: list[dict[str, list[str]] | None],
    warned_assert_sites: set[tuple[str, int, int]],
    warnings: list[str],
) -> tuple[set[int], set[int], set[int]]:
    """Identify glibc GNU-C unevaluated `sizeof ((expr) ? 1 : 0)` duplicate regions, branches, and MC/DC decisions (N53, N55, N56).

    Runs ONLY on functions compiled as GNU C (`tu_mode == 'gnu'`, or conservatively on `'mixed'`
    for unambiguous paired MC/DC sites). ISO C (`-std=c99`..`-std=c23`, `CMAKE_C_EXTENSIONS OFF`),
    C++, and `-DNDEBUG` translation units are never filtered.
    """
    root = manifest.root
    skip_regions: set[int] = set()
    skip_branches: set[int] = set()
    skip_mcdc: set[int] = set()
    if sym.startswith("_Z") or tu_mode not in ("gnu", "mixed"):
        return skip_regions, skip_branches, skip_mcdc

    fn_branches = fn_entry.get("branches")
    if not isinstance(fn_branches, list) or not fn_branches:
        return skip_regions, skip_branches, skip_mcdc

    # Group zero-width branches by `(frel, ls, cs)` in exact export order.
    zw_branches: dict[tuple[str, int, int], list[tuple[int, int, int, int, bool, bool]]] = {}
    for br_idx, br in enumerate(fn_branches):
        if not isinstance(br, list) or len(br) < 9:
            continue
        kind = int(br[8])
        if kind not in (4, 6):
            continue
        bls, bcs, ble, bce = int(br[0]), int(br[1]), int(br[2]), int(br[3])
        if bls != ble or bcs != bce:
            continue
        fid = int(br[6])
        if not (0 <= fid < len(fnames)):
            continue
        frel = normalize_rel_path(fnames[fid], root, source_roots)
        if frel not in included_files:
            continue
        tc, fc = int(br[4]), int(br[5])
        tf, ff = branch_show_flags.get((fn_idx, br_idx), (False, False))
        zw_branches.setdefault((frel, bls, bcs), []).append((br_idx, kind, tc, fc, tf, ff))

    if not zw_branches:
        return skip_regions, skip_branches, skip_mcdc

    zw_regions: dict[tuple[str, int, int], list[tuple[int, int]]] = {}
    fn_regions = fn_entry.get("regions")
    if isinstance(fn_regions, list) and fn_regions:
        for reg_idx, reg in enumerate(fn_regions):
            if not isinstance(reg, list) or len(reg) < 8:
                continue
            if int(reg[7]) != _LLVM_CODE:
                continue
            rls, rcs, rle, rce = int(reg[0]), int(reg[1]), int(reg[2]), int(reg[3])
            if rls != rle or rcs != rce:
                continue
            fid = int(reg[5])
            if not (0 <= fid < len(fnames)):
                continue
            frel = normalize_rel_path(fnames[fid], root, source_roots)
            site = (frel, rls, rcs)
            if site in zw_branches:
                zw_regions.setdefault(site, []).append((reg_idx, int(reg[4])))

    zw_mcdc: dict[tuple[str, int, int], list[tuple[int, list[bool], dict[str, Any] | None]]] = {}
    if mcdc_enabled:
        fn_recs = fn_entry.get("mcdc_records")
        if isinstance(fn_recs, list) and fn_recs:
            for rec_idx, rec in enumerate(fn_recs):
                if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                    continue
                ls, cs, le, ce = int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3])
                if ls != le or cs != ce:
                    continue
                fid = mcdc_resolved_fid.get((fn_idx, rec_idx))
                if fid is None or not (0 <= fid < len(fnames)):
                    continue
                frel = normalize_rel_path(fnames[fid], root, source_roots)
                if frel not in included_files:
                    continue
                conds = [bool(c) for c in rec[-1]]
                show_entry = mcdc_show_entries.get((fn_idx, rec_idx))
                zw_mcdc.setdefault((frel, ls, cs), []).append((rec_idx, conds, show_entry))

    for site, site_brs in zw_branches.items():
        frel, ls, cs = site
        site_recs = zw_mcdc.get(site, [])
        site_zregs = zw_regions.get(site, [])
        is_known_assert, is_ident_site, hint_args = _inspect_assert_site(
            manifest, frel, ls, cs, src_cache, assert_macros_box, included_files, source_roots
        )
        if not is_known_assert and not is_ident_site:
            continue
        if is_known_assert and tu_mode == "mixed" and site not in warned_assert_sites:
            warned_assert_sites.add(site)
            warnings.append(f"{frel}:{ls}:{cs} has mixed C dialects. Only unambiguous GNU assert pairs are excluded.")
        if len(site_brs) < 2:
            continue

        paired = _pair_gnu_c_assert_site(
            site_brs,
            site_recs,
            site_zregs,
            hint_args,
            allow_mixed_only_unambiguous=(tu_mode == "mixed"),
        )
        if paired is not None:
            s_reg, s_br, s_mc = paired
            skip_regions.update(s_reg)
            skip_branches.update(s_br)
            skip_mcdc.update(s_mc)
        elif is_known_assert and tu_mode == "gnu" and site not in warned_assert_sites:
            warned_assert_sites.add(site)
            warnings.append(f"Could not structurally pair GNU C glibc assert copy at {frel}:{ls}:{cs}. "
                            "Use -std=c99 (CMAKE_C_EXTENSIONS OFF) or -DNDEBUG.")

    return skip_regions, skip_branches, skip_mcdc


def _pop_matching_top_branch(
    pool: list[tuple[bool, bool, bool, bool]],
    tc: int,
    fc: int,
    *,
    prefer_folded: tuple[bool, bool] | None = None,
) -> tuple[bool, bool] | None:
    """Consume the first compatible entry from `top_branches_pool` in export order (N47, N52)."""
    if not pool:
        return None
    if prefer_folded is not None:
        want_t, want_f = prefer_folded
        for p_i, (pf_t, pf_f, pz_t, pz_f) in enumerate(pool):
            if pf_t == want_t and pf_f == want_f and (pf_t or pz_t == (tc == 0)) and (pf_f or pz_f == (fc == 0)):
                pool.pop(p_i)
                return pf_t, pf_f
    for p_i, (pf_t, pf_f, pz_t, pz_f) in enumerate(pool):
        if (pf_t and tc > 0) or (pf_f and fc > 0):
            continue
        if (pf_t or pz_t == (tc == 0)) and (pf_f or pz_f == (fc == 0)):
            pool.pop(p_i)
            return pf_t, pf_f
    for p_i, (pf_t, pf_f, _pz_t, _pz_f) in enumerate(pool):
        if not (pf_t and tc > 0) and not (pf_f and fc > 0):
            pool.pop(p_i)
            return pf_t, pf_f
    return None


def _pop_matching_top_mcdc(
    m_pool: list[dict[str, Any]],
    n_conds: int,
    cov_set: set[int],
    *,
    prefer_folded: set[int] | None = None,
) -> dict[str, Any] | None:
    """Consume the first compatible entry from `top_mcdc_pool` in export order (N47, N52)."""
    if not m_pool:
        return None
    if prefer_folded is not None:
        for m_i, cand_m in enumerate(m_pool):
            if cand_m["n_conds"] and cand_m["n_conds"] != n_conds:
                continue
            if cand_m["folded"] == prefer_folded and cand_m["covered"] == cov_set:
                return m_pool.pop(m_i)
    for m_i, cand_m in enumerate(m_pool):
        if cand_m["n_conds"] and cand_m["n_conds"] != n_conds:
            continue
        if any(i in cand_m["folded"] for i in cov_set):
            continue
        if cand_m["covered"] == cov_set:
            return m_pool.pop(m_i)
    for m_i, cand_m in enumerate(m_pool):
        if cand_m["n_conds"] and cand_m["n_conds"] != n_conds:
            continue
        if not any(i in cand_m["folded"] for i in cov_set):
            return m_pool.pop(m_i)
    return None


def load_coverage_dir(
    cov_dir: Path,
    *,
    manifest: Manifest,
    config_name: str,
    config_description: str,
    compiler_ver: str,
    llvm_cov_ver: str,
    mcdc_enabled: bool,
    source_roots: tuple[Path, ...] = (),
) -> dict[str, Any]:
    cov_json_path = cov_dir / "coverage.json"
    if not cov_json_path.is_file():
        raise RuntimeError(f"Expected full coverage JSON not found: {cov_json_path}")

    exported = json.loads(cov_json_path.read_text(encoding="utf-8"))
    is_gcov_export = str(exported.get("type") or "") == "sfwa.gcov.export"
    d0 = exported["data"][0]

    src_cache: dict[str, list[str]] = {}
    assert_macros_box: list[dict[str, list[str]] | None] = [None]
    warned_assert_sites: set[tuple[str, int, int]] = set()
    warnings: list[str] = []
    files_summary: list[dict[str, Any]] = []
    mcdc_decisions: list[dict[str, Any]] = []

    included_files = {
        normalize_rel_path(fentry["filename"], manifest.root, source_roots)
        for fentry in d0["files"]
    }

    # Canonical function-identity keys (`fn_id`):
    #   - Unmangled C functions (and their single matching C++ copy of a shared C header):
    #     `("c", def_file, def_ls, def_cs, base_name)` so TU copies merge and placeholders drop (N40).
    #   - C++ functions & templates without TU-local identity (including float vs double builds and
    #     namespaced `static` functions taking templated parameters):
    #     `("cpp", def_file, def_ls, def_cs, sym)` preserving full parameter signature & template args (N48, N49).
    #   - TU-local C++ symbols (lambdas, anonymous namespaces, non-static templates on local types):
    #     `("local", def_file, def_ls, def_cs, f"{tu_prefix}:{sym}")` staying distinct per TU (N40).
    #   - GCC gcov export records: `("gcov", "", 0, 0, name)` (already canonicalized by `_export_gcc_gcov_dir`).
    FnId = tuple[str, str, int, int, str]

    Decision = tuple[str, FnId, int, int, int, int, int, int]
    per_inst_raw: dict[Decision, list[bool]] = {}
    per_inst_mcdc_folded: dict[Decision, set[int]] = {}
    per_inst_mcdc_vecs: dict[Decision, set[tuple[tuple[str, ...], str]]] = {}
    has_func_mcdc = False

    # Per-instantiation branch entry keyed by (file, fn_id, ls, cs, le, ce, kind, occ): [tc, fc, t_folded, f_folded] (N30, N47, N57).
    per_inst_branches: dict[tuple[str, FnId, int, int, int, int, int, int], list[Any]] = {}
    has_func_branches = False

    per_inst_regions: dict[tuple[str, FnId, int, int, int, int, int], int] = {}
    per_inst_lines: dict[tuple[str, FnId, int], int] = {}
    has_func_regions = False
    has_func_lines = False

    per_inst_fn_counts: dict[tuple[str, FnId], int] = {}
    per_def_fn_counts: dict[tuple[str, int, int], int] = {}
    has_func_insts = False

    fn_display_names: dict[FnId, str] = {}
    fn_canonical_syms: dict[FnId, str] = {}

    raw_fn_entries = d0.get("functions") or []
    branch_show_flags: dict[tuple[int, int], tuple[bool, bool]] = {}
    mcdc_resolved_fid: dict[tuple[int, int], int] = {}
    mcdc_show_entries: dict[tuple[int, int], dict[str, Any] | None] = {}

    c_tu_mode: dict[str, str] = {}
    c_tu_mode_by_basename: dict[str, str] = {}
    if not is_gcov_export:
        meta = load_coverage_metadata(cov_dir)
        raw_modes = meta.get("c_tu_mode")
        raw_base_modes = meta.get("c_tu_mode_by_basename")
        if isinstance(raw_modes, dict):
            c_tu_mode = {str(k): str(v) for k, v in raw_modes.items()}
            if isinstance(raw_base_modes, dict):
                c_tu_mode_by_basename = {str(k): str(v) for k, v in raw_base_modes.items()}
            else:
                by_b: dict[str, set[str]] = {}
                for rel_k, mode_v in c_tu_mode.items():
                    by_b.setdefault(Path(rel_k).name, set()).add(mode_v)
                c_tu_mode_by_basename = {
                    b: (next(iter(ms)) if len(ms) == 1 else "mixed") for b, ms in by_b.items()
                }
        else:
            ccdb_fallback = cov_dir.parent / "compile_commands.json"
            if ccdb_fallback.is_file():
                c_tu_mode, c_tu_mode_by_basename = _extract_c_tu_gnu_mode(
                    ccdb_fallback, root=manifest.root, source_roots=source_roots
                )

        active_files = [
            normalize_rel_path(fentry["filename"], manifest.root, source_roots)
            for fentry in d0["files"]
            if any(
                int((fentry.get("summary") or {}).get(m, {}).get("count", 0)) > 0
                for m in ("regions", "lines", "functions", "branches", "mcdc")
            )
        ]
        sv_branches, top_branches_raw, sv_mcdc, top_mcdc_raw = _parse_mcdc_show_details(
            cov_dir / "mcdc.txt",
            root=manifest.root,
            source_roots=source_roots,
            included_files=included_files,
            fallback_single_file=active_files[0] if len(active_files) == 1 else None,
        )
        # Mutable pools for matching top-level (non-subview) branch and MC/DC lines in exact export order (N47, N52).
        top_branches_pool: dict[tuple[str, int, int], list[tuple[bool, bool, bool, bool]]] = {
            k: list(v) for k, v in top_branches_raw.items()
        }
        top_mcdc_pool: dict[tuple[str, int, int, int, int], list[dict[str, Any]]] = {
            k: list(v) for k, v in top_mcdc_raw.items()
        }
    else:
        sv_branches = {}
        top_branches_pool = {}
        sv_mcdc = {}
        top_mcdc_pool = {}

    if is_gcov_export:
        gcov_to_demangle = [
            str(fe.get("name") or "")
            for fe in raw_fn_entries
            if not fe.get("display_name") and fe.get("name")
        ]
        gcov_demangled = _demangle_names(gcov_to_demangle) if gcov_to_demangle else {}
        canonical_groups: list[
            tuple[FnId, list[tuple[int, dict[str, Any], str, str, str, tuple[str, int, int] | None]]]
        ] = []
        gcov_by_id: dict[
            FnId, list[tuple[int, dict[str, Any], str, str, str, tuple[str, int, int] | None]]
        ] = {}
        for fn_idx, fn_entry in enumerate(raw_fn_entries):
            mangled = str(fn_entry.get("name") or "<unknown>")
            fn_id: FnId = ("gcov", "", 0, 0, mangled)
            disp = str(fn_entry.get("display_name") or gcov_demangled.get(mangled, mangled))
            gcov_by_id.setdefault(fn_id, []).append((fn_idx, fn_entry, "", mangled, disp, None))
            fn_display_names.setdefault(fn_id, disp)
            fn_canonical_syms.setdefault(fn_id, mangled)
        canonical_groups = list(gcov_by_id.items())
    else:
        split_entries: list[tuple[int, dict[str, Any], str, str, str, tuple[str, int, int] | None]] = []
        syms_to_demangle: list[str] = []
        for fn_idx, fn_entry in enumerate(raw_fn_entries):
            raw_name = str(fn_entry.get("name") or "<unknown>")
            tu_prefix, sym = _split_clang_tu_prefix(raw_name)
            main_loc = _clang_fn_main_loc(fn_entry, manifest.root, source_roots)
            split_entries.append((fn_idx, fn_entry, raw_name, tu_prefix, sym, main_loc))
            syms_to_demangle.append(sym)
        demangled_syms = _demangle_names(syms_to_demangle) if syms_to_demangle else {}

        # Pass 1 (N52): Hand out `mcdc.txt` folded branch flags and MC/DC show entries in exact
        # `d0["functions"]` export order across ALL records (owned and non-owned, before grouping
        # or placeholder suppression), because `llvm-cov show` emits merged top-level entries in
        # export order across every function that references an included file.
        for fn_idx, fn_entry, raw_name, tu_prefix, sym, _main_loc in split_entries:
            fnames = fn_entry.get("filenames") or []
            dem = demangled_syms.get(sym, sym)
            subview_candidates = [raw_name]
            if tu_prefix:
                prefixed_dem = dem if dem.startswith(f"{tu_prefix}:") else f"{tu_prefix}:{dem}"
                subview_candidates.insert(0, prefixed_dem)
                if dem != sym:
                    subview_candidates.append(f"{tu_prefix}:{sym}")
            elif dem != raw_name:
                subview_candidates.insert(0, dem)

            main_fid = _clang_fn_main_fid(fn_entry)
            fn_branches = fn_entry.get("branches")
            mcdc_cond_branches: list[tuple[int, int, int, int, int]] = []
            if isinstance(fn_branches, list) and fn_branches:
                loc_occ_map: dict[tuple[str, int, int], int] = {}
                for br_idx, br in enumerate(fn_branches):
                    if not isinstance(br, list) or len(br) < 9:
                        continue
                    kind = int(br[8])
                    if kind not in (4, 6):
                        continue
                    fid = int(br[6])
                    if not (0 <= fid < len(fnames)):
                        continue
                    bls, bcs, ble, bce = int(br[0]), int(br[1]), int(br[2]), int(br[3])
                    if kind == 6:
                        mcdc_cond_branches.append((bls, bcs, ble, bce, fid))
                    frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
                    if frel not in included_files:
                        continue
                    loc_k = (frel, bls, bcs)
                    loc_occ = loc_occ_map.get(loc_k, 0)
                    loc_occ_map[loc_k] = loc_occ + 1
                    tc, fc = int(br[4]), int(br[5])

                    t_folded = False
                    f_folded = False
                    matched_sv = False
                    for sv_name in subview_candidates:
                        sv_list = sv_branches.get((frel, sv_name, bls, bcs))
                        if sv_list and loc_occ < len(sv_list):
                            t_folded, f_folded = sv_list[loc_occ][0], sv_list[loc_occ][1]
                            matched_sv = True
                            break
                    pool = top_branches_pool.get((frel, bls, bcs))
                    if matched_sv:
                        # Keep top-level pool synchronized when executed instantiations also appear in top view.
                        if pool:
                            _pop_matching_top_branch(pool, tc, fc, prefer_folded=(t_folded, f_folded))
                    elif pool:
                        popped = _pop_matching_top_branch(pool, tc, fc)
                        if popped is not None:
                            t_folded, f_folded = popped
                    if tc > 0:
                        t_folded = False
                    if fc > 0:
                        f_folded = False
                    branch_show_flags[(fn_idx, br_idx)] = (t_folded, f_folded)

            if mcdc_enabled:
                fn_recs = fn_entry.get("mcdc_records")
                if isinstance(fn_recs, list) and fn_recs:
                    used_mcdc_br_indices: set[int] = set()
                    mcdc_span_occ: dict[tuple[str, int, int, int, int], int] = {}
                    for rec_idx, rec in enumerate(fn_recs):
                        if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                            continue
                        fallback_fid = int(rec[4]) if isinstance(rec[4], int) else 0
                        if main_fid is not None and fallback_fid == 0:
                            fallback_fid = main_fid
                        fid = _resolve_mcdc_record_fid(
                            rec,
                            mcdc_branches=mcdc_cond_branches,
                            used_branch_indices=used_mcdc_br_indices,
                            fallback_fid=fallback_fid,
                        )
                        mcdc_resolved_fid[(fn_idx, rec_idx)] = fid
                        if not (0 <= fid < len(fnames)):
                            continue
                        frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
                        if frel not in included_files:
                            continue
                        ls, cs, le, ce = int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3])
                        mspan = (frel, ls, cs, le, ce)
                        m_occ = mcdc_span_occ.get(mspan, 0)
                        mcdc_span_occ[mspan] = m_occ + 1
                        conds = [bool(c) for c in rec[-1]]
                        cov_set = {i for i, b in enumerate(conds) if b}

                        show_entry: dict[str, Any] | None = None
                        for sv_name in subview_candidates:
                            sv_list = sv_mcdc.get((frel, sv_name, ls, cs, le, ce))
                            if sv_list and m_occ < len(sv_list):
                                show_entry = sv_list[m_occ]
                                break
                        m_pool = top_mcdc_pool.get((frel, ls, cs, le, ce))
                        if show_entry is not None:
                            if m_pool:
                                _pop_matching_top_mcdc(
                                    m_pool, len(conds), cov_set, prefer_folded=show_entry["folded"]
                                )
                        elif m_pool:
                            show_entry = _pop_matching_top_mcdc(m_pool, len(conds), cov_set)
                        mcdc_show_entries[(fn_idx, rec_idx)] = show_entry

        # N51: Only functions whose own primary definition file is a project source contribute
        # regions, lines, branches, and MC/DC (matching llvm-cov and GCC; test code expanding
        # project macros does not count against project headers).
        def _is_owned_clang_fn(fe: dict[str, Any], ml: tuple[str, int, int] | None) -> bool:
            if ml is not None:
                return ml[0] in included_files
            fns = fe.get("filenames") or []
            if not fns:
                return False
            return normalize_rel_path(fns[0], manifest.root, source_roots) in included_files

        owned_split_entries = [
            item for item in split_entries if _is_owned_clang_fn(item[1], item[5])
        ]

        # Pre-scan unmangled C definitions so a C++ compilation of a shared C header joins its C copy,
        # without ever merging distinct C++ overloads or float/double builds (N40, N48).
        c_locs: set[tuple[str, int, int, str]] = set()
        cpp_sigs_at_c_loc: dict[tuple[str, int, int, str], set[str]] = {}
        for _idx, _fe, _raw, tu_prefix, sym, main_loc in owned_split_entries:
            if main_loc is None:
                continue
            def_file, def_ls, def_cs = main_loc
            if not sym.startswith("_Z"):
                c_locs.add((def_file, def_ls, def_cs, sym))
        for _idx, _fe, _raw, tu_prefix, sym, main_loc in owned_split_entries:
            if main_loc is None or not sym.startswith("_Z"):
                continue
            dem = demangled_syms.get(sym, sym)
            if _is_tu_local_clang(tu_prefix, sym, dem) or _is_template_demangled(dem, sym):
                continue
            def_file, def_ls, def_cs = main_loc
            base = _extract_nontpl_base_name(sym, dem)
            c_key = (def_file, def_ls, def_cs, base)
            if c_key in c_locs:
                cpp_sigs_at_c_loc.setdefault(c_key, set()).add(dem)
        joinable_c_locs = {k for k in c_locs if len(cpp_sigs_at_c_loc.get(k, ())) <= 1}

        grouped_clang: dict[
            FnId, list[tuple[int, dict[str, Any], str, str, str, tuple[str, int, int] | None]]
        ] = {}
        for fn_idx, fn_entry, raw_name, tu_prefix, sym, main_loc in owned_split_entries:
            dem = demangled_syms.get(sym, sym)
            if main_loc is None:
                fn_id = ("raw", "", 0, 0, raw_name)
                disp = f"{tu_prefix}:{dem}" if tu_prefix else dem
                canon_sym = raw_name
            else:
                def_file, def_ls, def_cs = main_loc
                if _is_tu_local_clang(tu_prefix, sym, dem):
                    prefixed = f"{tu_prefix}:{sym}"
                    fn_id = ("local", def_file, def_ls, def_cs, prefixed)
                    disp = f"{tu_prefix}:{dem}"
                    canon_sym = prefixed
                elif not sym.startswith("_Z"):
                    fn_id = ("c", def_file, def_ls, def_cs, sym)
                    disp = sym
                    canon_sym = f"{def_file}:{def_ls}:{def_cs}:{sym}"
                else:
                    base = _extract_nontpl_base_name(sym, dem)
                    c_key = (def_file, def_ls, def_cs, base)
                    if not _is_template_demangled(dem, sym) and c_key in joinable_c_locs:
                        fn_id = ("c", def_file, def_ls, def_cs, base)
                        disp = dem
                        canon_sym = f"{def_file}:{def_ls}:{def_cs}:{base}"
                    else:
                        fn_id = ("cpp", def_file, def_ls, def_cs, sym)
                        disp = dem
                        canon_sym = sym
            grouped_clang.setdefault(fn_id, []).append((fn_idx, fn_entry, tu_prefix, sym, disp, main_loc))
            # Prefer unmangled C display name when merging C and C++ compilations of the same header function.
            if fn_id not in fn_display_names or (fn_id[0] == "c" and not sym.startswith("_Z")):
                fn_display_names[fn_id] = disp
            fn_canonical_syms.setdefault(fn_id, canon_sym)

        canonical_groups = []
        for fn_id, items in grouped_clang.items():
            # Suppress uncalled TU placeholder records when the same canonical function has >= 1 real record (N40).
            # If every record is a placeholder (function never called anywhere), keep one zero-count record so
            # strict coverage still reports the uncalled function as uncovered.
            real_items = [it for it in items if not _is_clang_placeholder(it[1])]
            kept_items = real_items if real_items else items[:1]
            canonical_groups.append((fn_id, kept_items))

    for fn_id, kept_items in canonical_groups:
        if not is_gcov_export:
            main_loc_first = next((it[5] for it in kept_items if it[5] is not None), None)
            if main_loc_first is not None:
                def_file, def_ls, def_cs = main_loc_first
                if def_file in included_files:
                    has_func_insts = True
                    inst_exec = sum(int(it[1].get("count", 0)) for it in kept_items)
                    per_inst_fn_counts[(def_file, fn_id)] = inst_exec
                    def_k = (def_file, def_ls, def_cs)
                    per_def_fn_counts[def_k] = per_def_fn_counts.get(def_k, 0) + inst_exec

        for fn_idx, fn_entry, tu_prefix, sym, _disp, main_loc in kept_items:
            fnames = fn_entry.get("filenames") or []
            main_fid = _clang_fn_main_fid(fn_entry) if not is_gcov_export else None

            if not is_gcov_export:
                fn_tu_mode = _resolve_clang_fn_c_tu_mode(
                    tu_prefix=tu_prefix,
                    sym=sym,
                    main_loc=main_loc,
                    c_tu_mode=c_tu_mode,
                    c_tu_mode_by_basename=c_tu_mode_by_basename,
                    root=manifest.root,
                    source_roots=source_roots,
                )
                skip_region_indices, skip_branch_indices, skip_mcdc_indices = _find_glibc_c_assert_sizeof_skips(
                    manifest=manifest,
                    sym=sym,
                    tu_mode=fn_tu_mode,
                    mcdc_enabled=mcdc_enabled,
                    fn_idx=fn_idx,
                    fn_entry=fn_entry,
                    fnames=fnames,
                    included_files=included_files,
                    source_roots=source_roots,
                    branch_show_flags=branch_show_flags,
                    mcdc_resolved_fid=mcdc_resolved_fid,
                    mcdc_show_entries=mcdc_show_entries,
                    src_cache=src_cache,
                    assert_macros_box=assert_macros_box,
                    warned_assert_sites=warned_assert_sites,
                    warnings=warnings,
                )
            else:
                skip_region_indices = set()
                skip_branch_indices = set()
                skip_mcdc_indices = set()

            if not is_gcov_export:
                fn_regions = fn_entry.get("regions")
                if isinstance(fn_regions, list) and fn_regions:
                    reg_occ: dict[tuple[str, int, int, int, int], int] = {}
                    owned_fids: dict[int, str] = {}
                    for fid_i, raw_fn in enumerate(fnames):
                        frel_i = normalize_rel_path(raw_fn, manifest.root, source_roots)
                        if frel_i in included_files:
                            owned_fids[fid_i] = frel_i
                    for reg_idx, reg in enumerate(fn_regions):
                        if reg_idx in skip_region_indices:
                            continue
                        if not isinstance(reg, list) or len(reg) < 8:
                            continue
                        if int(reg[7]) != _LLVM_CODE:  # CodeRegion only
                            continue
                        fid = int(reg[5])
                        frel = owned_fids.get(fid)
                        if frel is None:
                            continue
                        has_func_regions = True
                        rspan = (frel, int(reg[0]), int(reg[1]), int(reg[2]), int(reg[3]))
                        occ = reg_occ.get(rspan, 0)
                        reg_occ[rspan] = occ + 1
                        rkey = (frel, fn_id, rspan[1], rspan[2], rspan[3], rspan[4], occ)
                        per_inst_regions[rkey] = per_inst_regions.get(rkey, 0) + int(reg[4])
                    # Count lines on the function's primary file only (matching `llvm-cov report --show-functions`
                    # so macro lines defined inside `.c` files are not multiplied per caller, N46).
                    if main_fid is not None and main_fid in owned_fids:
                        main_frel = owned_fids[main_fid]
                        for lno, lcnt in _count_fn_lines_from_regions(fn_regions, main_fid).items():
                            has_func_lines = True
                            lkey = (main_frel, fn_id, lno)
                            per_inst_lines[lkey] = per_inst_lines.get(lkey, 0) + lcnt

            fn_branches = fn_entry.get("branches")
            if isinstance(fn_branches, list) and fn_branches:
                span_occ: dict[tuple[str, int, int, int, int, int], int] = {}
                for br_idx, br in enumerate(fn_branches):
                    if br_idx in skip_branch_indices:
                        continue
                    if not isinstance(br, list) or len(br) < 9:
                        continue
                    kind = int(br[8])
                    if kind not in (4, 6):  # BranchRegion (4) or MCDCBranchRegion (6)
                        continue
                    fid = int(br[6])
                    if not (0 <= fid < len(fnames)):
                        continue
                    bls, bcs, ble, bce = int(br[0]), int(br[1]), int(br[2]), int(br[3])
                    frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
                    if frel not in included_files:
                        continue
                    has_func_branches = True
                    # Count occurrences per (span, kind) so C++ `static_cast<bool>` kind-4 branches on an
                    # assert do not misalign against C kind-6 MC/DC condition branches when merging (N57).
                    span_k = (frel, bls, bcs, ble, bce, kind)
                    occ = span_occ.get(span_k, 0)
                    span_occ[span_k] = occ + 1
                    tc, fc = int(br[4]), int(br[5])

                    if not is_gcov_export:
                        t_folded, f_folded = branch_show_flags.get((fn_idx, br_idx), (False, False))
                    else:
                        t_folded, f_folded = False, False

                    bkey = (frel, fn_id, bls, bcs, ble, bce, kind, occ)
                    if bkey not in per_inst_branches:
                        per_inst_branches[bkey] = [tc, fc, t_folded, f_folded]
                    else:
                        prev = per_inst_branches[bkey]
                        prev[0] += tc
                        prev[1] += fc
                        prev[2] = bool(prev[2]) and t_folded and prev[0] == 0
                        prev[3] = bool(prev[3]) and f_folded and prev[1] == 0

            if not mcdc_enabled:
                continue
            fn_recs = fn_entry.get("mcdc_records")
            if not isinstance(fn_recs, list) or not fn_recs:
                continue
            mcdc_span_occ: dict[tuple[str, int, int, int, int], int] = {}
            for rec_idx, rec in enumerate(fn_recs):
                if rec_idx in skip_mcdc_indices:
                    continue
                if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                    continue
                if not is_gcov_export:
                    fid = mcdc_resolved_fid.get((fn_idx, rec_idx))
                    if fid is None:
                        continue
                else:
                    fid = int(rec[4]) if isinstance(rec[4], int) else 0
                if not (0 <= fid < len(fnames)):
                    continue
                frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
                if frel not in included_files:
                    continue
                has_func_mcdc = True
                ls, cs, le, ce = int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3])
                mspan = (frel, ls, cs, le, ce)
                m_occ = mcdc_span_occ.get(mspan, 0)
                mcdc_span_occ[mspan] = m_occ + 1
                conds = [bool(c) for c in rec[-1]]
                # Macro variants at the same location can have different arities.
                # Never drop the second decision or union incompatible vectors.
                key = (frel, fn_id, ls, cs, le, ce, m_occ, len(conds))
                if key not in per_inst_raw:
                    per_inst_raw[key] = conds
                else:
                    per_inst_raw[key] = [a or b for a, b in zip(per_inst_raw[key], conds)]

                if not is_gcov_export:
                    show_entry = mcdc_show_entries.get((fn_idx, rec_idx))
                    rec_folded: set[int] = set(show_entry["folded"]) if show_entry is not None else set()
                    if key not in per_inst_mcdc_folded:
                        per_inst_mcdc_folded[key] = rec_folded
                    else:
                        per_inst_mcdc_folded[key] &= rec_folded
                    if show_entry is not None and show_entry["vectors"] and len(kept_items) > 1:
                        per_inst_mcdc_vecs.setdefault(key, set()).update(show_entry["vectors"])

    # When multiple TU copies of the same canonical function (e.g. C `static inline` in a.c & b.c)
    # contributed complementary executed MC/DC test vectors, re-evaluate independence pairs on the union (N40).
    for key, vecs in per_inst_mcdc_vecs.items():
        if key in per_inst_raw and vecs:
            cur_conds = per_inst_raw[key]
            merged_conds = _eval_mcdc_independence_pairs(len(cur_conds), vecs)
            per_inst_raw[key] = [a or b for a, b in zip(cur_conds, merged_conds)]

    per_inst_reg_by_file: dict[str, list[int]] = {}
    for (frel, *_), cnt in per_inst_regions.items():
        per_inst_reg_by_file.setdefault(frel, []).append(cnt)

    per_inst_line_by_file: dict[str, list[int]] = {}
    for (frel, *_), cnt in per_inst_lines.items():
        per_inst_line_by_file.setdefault(frel, []).append(cnt)

    per_inst_br_by_file: dict[str, list[list[Any]]] = {}
    for (frel, *_), counts in per_inst_branches.items():
        per_inst_br_by_file.setdefault(frel, []).append(counts)

    per_inst_fn_by_file: dict[str, list[int]] = {}
    for (frel, _fid), cnt in per_inst_fn_counts.items():
        per_inst_fn_by_file.setdefault(frel, []).append(cnt)

    per_def_fn_by_file: dict[str, list[int]] = {}
    for (frel, _dls, _dcs), cnt in per_def_fn_counts.items():
        per_def_fn_by_file.setdefault(frel, []).append(cnt)

    per_inst_by_file: dict[str, list[dict[str, Any]]] = {}
    for key, conds in sorted(per_inst_raw.items()):
        frel, fn_id, ls, cs, le, ce, _m_occ, _arity = key
        folded = per_inst_mcdc_folded.get(key) or set()
        # Exclude constant-folded conditions matching llvm-cov (N47).
        active_conds = [b for idx, b in enumerate(conds) if idx not in folded]
        if not active_conds:
            continue
        cov_n = sum(1 for b in active_conds if b)
        per_inst_by_file.setdefault(frel, []).append(
            {
                "file": frel,
                "function": fn_display_names.get(fn_id, fn_id[4]),
                "mangled_function": fn_canonical_syms.get(fn_id, fn_id[4]),
                "start_line": ls,
                "start_col": cs,
                "end_line": le,
                "end_col": ce,
                "conditions": len(active_conds),
                "covered": cov_n,
                "missed": len(active_conds) - cov_n,
                "condition_covered": active_conds,
                "folded_conditions": len(conds) - len(active_conds),
                "expression": extract_source_snippet(manifest.root, frel, ls, cs, le, ce, src_cache),
            }
        )

    total_mcdc_count = 0
    total_mcdc_covered = 0
    total_br_count = 0
    total_br_covered = 0
    total_reg_count = 0
    total_reg_covered = 0
    total_line_count = 0
    total_line_covered = 0
    total_fn_count = 0
    total_fn_covered = 0
    total_inst_count = 0
    total_inst_covered = 0
    used_file_records_mcdc = False

    for fentry in sorted(d0["files"], key=lambda x: normalize_rel_path(x["filename"], manifest.root, source_roots)):
        rel = normalize_rel_path(fentry["filename"], manifest.root, source_roots)
        fs = fentry["summary"]
        line_cnt = int(fs.get("lines", {}).get("count", 0))
        fn_cnt = int(fs.get("functions", {}).get("count", 0))
        # Retain macro-only owned headers that have expansion regions, branches, or MC/DC decisions (N46).
        has_per_inst_data = bool(
            per_inst_reg_by_file.get(rel)
            or per_inst_line_by_file.get(rel)
            or per_inst_br_by_file.get(rel)
            or per_inst_by_file.get(rel)
        )
        if line_cnt == 0 and fn_cnt == 0 and not has_per_inst_data:
            continue

        file_decisions: list[dict[str, Any]] = []
        if mcdc_enabled:
            if has_func_mcdc:
                file_decisions = per_inst_by_file.get(rel, [])
                f_mcdc_cnt = sum(d["conditions"] for d in file_decisions)
                f_mcdc_cov = sum(d["covered"] for d in file_decisions)
                file_mcdc = clean_metric({"count": f_mcdc_cnt, "covered": f_mcdc_cov})
                total_mcdc_count += f_mcdc_cnt
                total_mcdc_covered += f_mcdc_cov
            elif "mcdc_records" in fentry and fentry["mcdc_records"]:
                # Fallback when `functions[].mcdc_records` is absent (e.g. synthetic JSON):
                # keep each instantiation record separate (never OR-merge distinct records at the same span, N11).
                used_file_records_mcdc = True
                for idx_r, rec in enumerate(fentry["mcdc_records"]):
                    if not isinstance(rec, list) or len(rec) < 7 or not isinstance(rec[-1], list):
                        continue
                    ls, cs, le, ce = int(rec[0]), int(rec[1]), int(rec[2]), int(rec[3])
                    conds = [bool(c) for c in rec[-1]]
                    cov_n = sum(1 for b in conds if b)
                    file_decisions.append(
                        {
                            "file": rel,
                            "function": f"<instantiation #{idx_r + 1}>",
                            "start_line": ls,
                            "start_col": cs,
                            "end_line": le,
                            "end_col": ce,
                            "conditions": len(conds),
                            "covered": cov_n,
                            "missed": len(conds) - cov_n,
                            "condition_covered": conds,
                            "expression": extract_source_snippet(manifest.root, rel, ls, cs, le, ce, src_cache),
                        }
                    )
                f_mcdc_cnt = sum(d["conditions"] for d in file_decisions)
                f_mcdc_cov = sum(d["covered"] for d in file_decisions)
                file_mcdc = clean_metric({"count": f_mcdc_cnt, "covered": f_mcdc_cov})
                total_mcdc_count += f_mcdc_cnt
                total_mcdc_covered += f_mcdc_cov
            else:
                file_mcdc = clean_metric(fs.get("mcdc"))
        else:
            file_mcdc = clean_metric(None)

        if has_func_regions:
            f_regs = per_inst_reg_by_file.get(rel, [])
            f_reg_cnt = len(f_regs)
            f_reg_cov = sum(1 for c in f_regs if c > 0)
            file_regions = clean_metric({"count": f_reg_cnt, "covered": f_reg_cov})
            total_reg_count += f_reg_cnt
            total_reg_covered += f_reg_cov
        else:
            file_regions = clean_metric(fs.get("regions"))

        if has_func_lines:
            f_lns = per_inst_line_by_file.get(rel, [])
            f_ln_cnt = len(f_lns)
            f_ln_cov = sum(1 for c in f_lns if c > 0)
            file_lines_metric = clean_metric({"count": f_ln_cnt, "covered": f_ln_cov})
            total_line_count += f_ln_cnt
            total_line_covered += f_ln_cov
        else:
            file_lines_metric = clean_metric(fs.get("lines"))

        if has_func_branches:
            f_brs = per_inst_br_by_file.get(rel, [])
            f_br_cnt = 0
            f_br_cov = 0
            for tc, fc, t_folded, f_folded in f_brs:
                if not t_folded:
                    f_br_cnt += 1
                    if tc > 0:
                        f_br_cov += 1
                if not f_folded:
                    f_br_cnt += 1
                    if fc > 0:
                        f_br_cov += 1
            file_branches = clean_metric({"count": f_br_cnt, "covered": f_br_cov})
            total_br_count += f_br_cnt
            total_br_covered += f_br_cov
        else:
            file_branches = clean_metric(fs.get("branches"))

        if has_func_insts:
            f_defs = per_def_fn_by_file.get(rel, [])
            f_def_cnt = len(f_defs)
            f_def_cov = sum(1 for c in f_defs if c > 0)
            file_functions = clean_metric({"count": f_def_cnt, "covered": f_def_cov})
            total_fn_count += f_def_cnt
            total_fn_covered += f_def_cov

            f_insts = per_inst_fn_by_file.get(rel, [])
            f_inst_cnt = len(f_insts)
            f_inst_cov = sum(1 for c in f_insts if c > 0)
            file_instantiations = clean_metric({"count": f_inst_cnt, "covered": f_inst_cov})
            total_inst_count += f_inst_cnt
            total_inst_covered += f_inst_cov
        else:
            file_functions = clean_metric(fs.get("functions"))
            file_instantiations = clean_metric(fs.get("instantiations"))

        mcdc_decisions.extend(file_decisions)

        files_summary.append(
            {
                "file": rel,
                "regions": file_regions,
                "functions": file_functions,
                "instantiations": file_instantiations,
                "lines": file_lines_metric,
                "branches": file_branches,
                "mcdc": file_mcdc,
                "mcdc_decisions": summarize_mcdc_decisions(file_decisions),
            }
        )

    fn_txt_path = cov_dir / "functions.txt"
    functions_by_file = (
        parse_functions_report(fn_txt_path.read_text(encoding="utf-8"), manifest.root, source_roots)
        if fn_txt_path.is_file()
        else {}
    )

    instantiated_spans: dict[str, list[tuple[int, int, int, int]]] = {}
    for fn_entry in raw_fn_entries:
        fnames = fn_entry.get("filenames") or []
        regions = fn_entry.get("regions") or []
        if not fnames or not regions:
            continue
        r0 = regions[0]
        if not isinstance(r0, list) or len(r0) < 6:
            continue
        fid = int(r0[5])
        if 0 <= fid < len(fnames):
            frel = normalize_rel_path(fnames[fid], manifest.root, source_roots)
            instantiated_spans.setdefault(frel, []).append((int(r0[0]), int(r0[1]), int(r0[2]), int(r0[3])))

    uninstantiated_templates: list[dict[str, Any]] = []
    inv_path = cov_dir / "template_inventory.json"
    if inv_path.is_file():
        try:
            inv_data = json.loads(inv_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Corrupt template inventory file '{inv_path}': {exc}") from exc
        for tmpl in inv_data.get("templates") or []:
            tfile = str(tmpl.get("file", ""))
            spans = instantiated_spans.get(tfile, [])
            if not any(_template_span_matches(tmpl, sp) for sp in spans):
                uninstantiated_templates.append(tmpl)

    totals_raw = d0["totals"]
    if mcdc_enabled and (has_func_mcdc or used_file_records_mcdc):
        totals_mcdc = clean_metric({"count": total_mcdc_count, "covered": total_mcdc_covered})
    elif mcdc_enabled:
        totals_mcdc = clean_metric(totals_raw.get("mcdc"))
    else:
        totals_mcdc = clean_metric(None)

    totals_regions = (
        clean_metric({"count": total_reg_count, "covered": total_reg_covered})
        if has_func_regions
        else clean_metric(totals_raw.get("regions"))
    )
    totals_lines = (
        clean_metric({"count": total_line_count, "covered": total_line_covered})
        if has_func_lines
        else clean_metric(totals_raw.get("lines"))
    )
    totals_branches = (
        clean_metric({"count": total_br_count, "covered": total_br_covered})
        if has_func_branches
        else clean_metric(totals_raw.get("branches"))
    )
    totals_functions = (
        clean_metric({"count": total_fn_count, "covered": total_fn_covered})
        if has_func_insts
        else clean_metric(totals_raw.get("functions"))
    )
    totals_instantiations = (
        clean_metric({"count": total_inst_count, "covered": total_inst_covered})
        if has_func_insts
        else clean_metric(totals_raw.get("instantiations"))
    )

    totals = {
        "regions": totals_regions,
        "functions": totals_functions,
        "instantiations": totals_instantiations,
        "lines": totals_lines,
        "branches": totals_branches,
        "mcdc": totals_mcdc,
    }

    for warning in warnings:
        print(f"[COV] WARNING: {warning}", file=sys.stderr)
    return {
        "name": config_name,
        "warnings": warnings,
        "description": config_description or f"SFWA coverage config ({config_name})",
        "defines": list(manifest.coverage.defines),
        "ldflags": [],
        "totals": totals,
        "files": files_summary,
        "functions": functions_by_file,
        "mcdc_decisions": mcdc_decisions,
        "mcdc_decisions_summary": summarize_mcdc_decisions(mcdc_decisions),
        "uninstantiated_templates": uninstantiated_templates,
    }


def _metric_display_pct(m: dict[str, Any]) -> float | None:
    count = int(m.get("count", 0))
    if count <= 0:
        return None
    return floor_percent(int(m.get("covered", 0)), count)


def _fmt_metric(m: dict[str, Any]) -> str:
    pct = _metric_display_pct(m)
    if pct is None:
        return "—"
    return f"{m['covered']} / {m['count']} ({pct:.2f}%)"


def _fmt_compact(m: dict[str, Any]) -> str:
    pct = _metric_display_pct(m)
    if pct is None:
        return "—"
    return f"{m['covered']}/{m['count']} ({pct:.2f}%)"


def _loc(d: dict[str, Any]) -> str:
    if d["start_line"] == d["end_line"]:
        return f"`{d['file']}:{d['start_line']}`"
    return f"`{d['file']}:{d['start_line']}-{d['end_line']}`"


def build_baseline_payload(summary: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "counting_rules_version": int(summary.get("counting_rules_version", COVERAGE_COUNTING_RULES_VERSION)),
        "counting_rules": str(summary.get("counting_rules", COVERAGE_COUNTING_RULES_ID)),
        "project": summary["project"],
        "suite": summary["suite"],
        "toolchain": summary.get("toolchain", "clang"),
        "mcdc_enabled": summary["mcdc_enabled"],
        "statement_policy": "per-instantiation",
        "branch_policy": "per-instantiation",
        "mcdc_policy": "per-instantiation",
        "git_commit": summary["git_commit"],
        "compiler": summary["compiler"],
        "llvm_cov": summary["llvm_cov"],
        "primary_config": summary["primary_config"],
        "configs": {},
    }
    for name, cfg in summary["configs"].items():
        payload["configs"][name] = {
            "description": cfg["description"],
            "warnings": cfg.get("warnings", []),
            "defines": cfg["defines"],
            "ldflags": cfg["ldflags"],
            "totals": cfg["totals"],
            "files": cfg["files"],
            "mcdc_decisions_summary": cfg["mcdc_decisions_summary"],
        }
    return payload


def render_markdown(summary: dict[str, Any]) -> str:
    project_name = summary["project"]
    primary = summary["configs"][summary["primary_config"]]
    pt = primary["totals"]
    ds = primary["mcdc_decisions_summary"]
    toolchain = summary.get("toolchain", "clang")
    tc_label = "GCC 14 + -fcondition-coverage MC/DC" if toolchain == "gcc" else "Clang + MC/DC"
    inst_flags = (
        "-O0 -g --coverage -fcondition-coverage"
        if (toolchain == "gcc" and summary["mcdc_enabled"])
        else ("-O0 -g --coverage" if toolchain == "gcc" else (
            "-O0 -g -fprofile-instr-generate -fcoverage-mapping"
            + (" -fcoverage-mcdc" if summary["mcdc_enabled"] else "")
        ))
    )

    lines: list[str] = []
    lines.append(f"# {project_name} — Code Coverage Baseline ({tc_label})")
    lines.append("")
    lines.append("## Capture Metadata")
    lines.append("")
    lines.append(f"- **Git commit:** `{summary.get('git_commit') or 'unknown'}`")
    lines.append(f"- **Test suite:** `{summary['suite']}`")
    lines.append(f"- **Compiler & tools:** `{summary['compiler']}` / `{summary['llvm_cov']}`")
    lines.append(f"- **Instrumentation flags:** `{inst_flags}`")
    lines.append(
        f"- **Counting rules:** `{summary.get('counting_rules', COVERAGE_COUNTING_RULES_ID)}` "
        f"(version `{summary.get('counting_rules_version', COVERAGE_COUNTING_RULES_VERSION)}`)"
    )
    lines.append(
        "- **Template coverage policy:** `per-instantiation` (every template instantiation must independently "
        "satisfy statement (region/line), decision/branch, and MC/DC coverage; compile-time-only `constexpr` "
        "functions count as uncovered unless called at runtime)"
    )
    lines.append(f"- **Primary config:** `{summary['primary_config']}` — {primary['description']}")
    lines.append("- **Machine-readable snapshot:** [`docs/coverage_baseline.json`](coverage_baseline.json)")
    lines.append("")
    for name, cfg in summary["configs"].items():
        for warning in cfg.get("warnings", []):
            lines.append(f"> **Warning ({name})** {warning}")
            lines.append("")
    lines.append("### Reproduction")
    lines.append("")
    lines.append("```sh")
    lines.append("sfwa-qa coverage --no-html")
    lines.append("sfwa-qa coverage --write-baseline")
    lines.append("```")
    lines.append("")

    lines.append("## Summary Table")
    lines.append("")
    lines.append("| File | Regions | Functions | Lines | Branches | MC/DC Conditions |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
    for f in primary["files"]:
        lines.append(
            f"| `{f['file']}` | {_fmt_metric(f['regions'])} | {_fmt_metric(f['functions'])} | "
            f"{_fmt_metric(f['lines'])} | {_fmt_metric(f['branches'])} | {_fmt_metric(f['mcdc'])} |"
        )
    lines.append(
        f"| **TOTAL** | **{_fmt_metric(pt['regions'])}** | **{_fmt_metric(pt['functions'])}** | "
        f"**{_fmt_metric(pt['lines'])}** | **{_fmt_metric(pt['branches'])}** | **{_fmt_metric(pt['mcdc'])}** |"
    )
    lines.append("")

    lines.append("## MC/DC Decision Breakdown (Per Instantiation)")
    lines.append("")
    lines.append(
        f"Across `{project_name}` there are **{ds['total']}** instrumented multi-condition decision instantiation(s) "
        f"comprising **{pt['mcdc']['count']}** conditions "
        f"(**{ds['fully_covered']}** fully covered, **{ds['partially_covered']}** partially covered, "
        f"**{ds['uncovered']}** at 0%):"
    )
    lines.append("")
    lines.append("| File | Decisions | Fully Covered | Partially Covered | 0% Covered | Conditions Covered |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
    for f in primary["files"]:
        fd = f["mcdc_decisions"]
        if fd["total"] == 0:
            continue
        lines.append(
            f"| `{f['file']}` | {fd['total']} | {fd['fully_covered']} | "
            f"{fd['partially_covered']} | {fd['uncovered']} | {_fmt_metric(f['mcdc'])} |"
        )
    lines.append(
        f"| **TOTAL** | **{ds['total']}** | **{ds['fully_covered']}** | "
        f"**{ds['partially_covered']}** | **{ds['uncovered']}** | **{_fmt_metric(pt['mcdc'])}** |"
    )
    lines.append("")

    uncov_mcdc = [d for d in primary["mcdc_decisions"] if d["missed"] > 0]
    lines.append("## Uncovered MC/DC Decisions")
    lines.append("")
    lines.append(
        f"**{len(uncov_mcdc)}** decision instantiation(s) have uncovered MC/DC independence pairs "
        f"(**{pt['mcdc']['missed']}** missed conditions)."
    )
    lines.append("")
    if uncov_mcdc:
        lines.append("| Location | Instantiation / Function | Covered / Total | Vector | Decision Expression |")
        lines.append("| :--- | :--- | ---: | :---: | :--- |")
        for d in uncov_mcdc:
            vec = "".join("C" if b else "." for b in d["condition_covered"])
            expr = d["expression"].replace("|", "\\|").replace("`", "'")
            if len(expr) > 100:
                expr = expr[:97] + "..."
            fn_disp = str(d.get("function") or "—").replace("|", "\\|").replace("`", "'")
            lines.append(f"| {_loc(d)} | `{fn_disp}` | {d['covered']} / {d['conditions']} | `{vec}` | `{expr}` |")
        lines.append("")
    return "\n".join(lines)


def check_against_baseline(
    current: dict[str, Any],
    baseline_path: Path,
    *,
    config_map: dict[str, str] | None = None,
    single_config_mode: bool = False,
) -> bool:
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    cur_toolchain = str(current.get("toolchain") or "clang")
    base_toolchain = baseline.get("toolchain")
    if base_toolchain is not None and str(base_toolchain) != cur_toolchain:
        print(
            f"ERROR: Coverage baseline '{baseline_path}' was captured with toolchain {base_toolchain!r}, "
            f"but current coverage uses toolchain {cur_toolchain!r}. Refusing cross-toolchain baseline comparison — "
            "rewrite the baseline with `sfwa-qa coverage --write-baseline` or pass `--no-check-baseline`.",
            file=sys.stderr,
        )
        return False

    cur_rules = current.get("counting_rules_version", COVERAGE_COUNTING_RULES_VERSION)
    base_rules = baseline.get("counting_rules_version")
    if base_rules != cur_rules:
        base_desc = repr(base_rules) if base_rules is not None else "1 (legacy unversioned)"
        print(
            f"ERROR: Coverage baseline '{baseline_path}' was captured under counting_rules_version={base_desc}, "
            f"which does not match current counting_rules_version={cur_rules!r} ({COVERAGE_COUNTING_RULES_ID}). "
            "Refusing to compare across incompatible coverage counting rules — rewrite the baseline with "
            "`sfwa-qa coverage --write-baseline`.",
            file=sys.stderr,
        )
        return False

    base_configs = baseline.get("configs", {})
    if (not isinstance(base_configs, dict) or
            baseline.get("project") != current.get("project") or
            baseline.get("mcdc_enabled") != current.get("mcdc_enabled")):
        print("ERROR: Incompatible project or MC/DC mode in coverage baseline.", file=sys.stderr)
        return False
    ok = True
    print(f"\nBaseline comparison against {baseline_path}:")
    print(f"{'Config':18s} | {'Metric':9s} | {'Baseline':>18s} | {'Current':>18s} | {'Delta':>10s}")
    print("-" * 85)

    checked_base_keys: set[str] = set()
    for name, cfg in current["configs"].items():
        base_key = (config_map or {}).get(name, name)
        if base_key not in base_configs:
            ok = False
            print(f"{name:18s} | config {base_key!r} missing from baseline")
            continue
        checked_base_keys.add(base_key)
        b_cfg = base_configs[base_key]
        if b_cfg.get("defines", []) != cfg.get("defines", []):
            print(f"{name:18s} | coverage defines differ from baseline")
            ok = False
        b_totals = b_cfg["totals"]
        c_totals = cfg["totals"]
        for key in ("regions", "functions", "lines", "branches", "mcdc"):
            bm = b_totals.get(key) or clean_metric(None)
            cm = c_totals.get(key) or clean_metric(None)
            b_cnt = int(bm.get("count", 0))
            c_cnt = int(cm.get("count", 0))
            if b_cnt == 0 and c_cnt == 0:
                delta_str = "n/a"
            elif b_cnt == 0:
                delta_str = "new"
            elif c_cnt == 0:
                ok = False
                delta_str = "MISSING"
            else:
                b_raw = 100.0 * int(bm["covered"]) / b_cnt
                c_raw = 100.0 * int(cm["covered"]) / c_cnt
                delta = c_raw - b_raw
                delta_str = f"{delta:+.2f}%"
                if _metric_regressed(bm, cm):
                    ok = False
                    delta_str += " REGR"
            print(f"{name:18s} | {key:9s} | {_fmt_compact(bm):>18s} | {_fmt_compact(cm):>18s} | {delta_str:>10s}")

        # Per-file regression & missing-file checks (C2).
        base_files = {f["file"]: f for f in b_cfg.get("files") or [] if isinstance(f, dict) and "file" in f}
        cur_files = {f["file"]: f for f in cfg.get("files") or [] if isinstance(f, dict) and "file" in f}
        for rel_file, bf in sorted(base_files.items()):
            cf = cur_files.get(rel_file)
            if cf is None:
                ok = False
                print(f"{name:18s} | file      | {rel_file} MISSING from current coverage")
                continue
            for key in ("regions", "functions", "lines", "branches", "mcdc"):
                bm = bf.get(key) or clean_metric(None)
                cm = cf.get(key) or clean_metric(None)
                if _metric_regressed(bm, cm):
                    ok = False
                    print(
                        f"{name:18s} | {key:9s} | {_fmt_compact(bm):>18s} | "
                        f"{_fmt_compact(cm):>18s} | REGR ({rel_file})"
                    )

    unchecked = [name for name in base_configs if name not in checked_base_keys]
    if unchecked:
        if not single_config_mode:
            ok = False
            for name in unchecked:
                print(f"{name:18s} | (missing from current coverage)")
        else:
            print(f"[COV] Note: single-config mode skipped baseline comparison for config(s): {unchecked}")
    return ok


_HEADER_FUNC_BODY_RE = re.compile(
    r"\)\s*"
    r"(?:(?:const|volatile|noexcept(?:\s*\([^)]*\))?|override|final|mutable|&|&&|try"
    r"|__attribute__\s*\(\([^)]*\)\))\s*)*"
    r"(?:->\s*[^{;=]+|:\s*[^{;]+)?"
    r"\s*\{"
)


def _strip_comments_strings_and_pp(text: str) -> str:
    """Strip C/C++ comments, string/char literals, and preprocessor directives."""
    # Remove block comments, line comments, and string/char literals first.
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)

    # Drop preprocessor directive lines (including backslash continuations).
    clean_lines: list[str] = []
    in_pp = False
    for line in no_comments.splitlines():
        stripped = line.lstrip()
        if in_pp:
            in_pp = line.rstrip().endswith("\\")
            continue
        if stripped.startswith("#"):
            in_pp = line.rstrip().endswith("\\")
            continue
        clean_lines.append(line)
    return "\n".join(clean_lines)


def _header_has_executable_code(path: Path) -> bool:
    """Return True if a C/C++ header defines at least one inline/constexpr/template function body."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    stripped = _strip_comments_strings_and_pp(raw)
    return bool(_HEADER_FUNC_BODY_RE.search(stripped))


def _coverage_sources(manifest: Manifest) -> set[Path]:
    """Implementation files and executable headers selected by the project."""
    files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    return {p for p in files if p.suffix.lower() in COMPILED_SOURCE_EXTS
            or (p.suffix.lower() in HEADER_SOURCE_EXTS and _header_has_executable_code(p))}


def _check_all_sources_mapped(manifest: Manifest, cfg_summary: dict[str, Any]) -> list[str]:
    """Ensure each project implementation appears in the coverage report."""
    expected = sorted(p.relative_to(manifest.root).as_posix() for p in _coverage_sources(manifest))
    present = {f["file"] for f in cfg_summary["files"]}
    return [rel for rel in expected if rel not in present]


def _collect_template_inventory(
    manifest: Manifest,
    *,
    build_dir: Path,
    cov_dir: Path,
    cxx_bin: str | None,
) -> None:
    """Use in-process libclang (fallback Clang JSON AST) to inventory all template bodies in owned files (N1, N14, N20)."""
    root_res = manifest.root.resolve()
    owned_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    owned_abs: dict[str, str] = {}
    for p in owned_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    mapped_owned: set[str] = set()
    cov_json = cov_dir / "coverage.json"
    if cov_json.is_file():
        try:
            exp = json.loads(cov_json.read_text(encoding="utf-8"))
            for fe in exp.get("data", [{}])[0].get("files", []):
                rel = normalize_rel_path(fe["filename"], manifest.root, (root_res,))
                if rel in owned_abs.values():
                    mapped_owned.add(rel)
        except (OSError, json.JSONDecodeError, KeyError, IndexError):
            pass

    templates = collect_templates_from_ccdb(
        ccdb_path=build_dir / "compile_commands.json",
        owned_abs=owned_abs,
        mapped_owned=mapped_owned,
        cxx_bin=cxx_bin,
    )
    inv_payload = {
        "schema_version": 2,
        "templates": templates,
    }
    (cov_dir / "template_inventory.json").write_text(json.dumps(inv_payload, indent=2) + "\n", encoding="utf-8")


def _export_gcc_gcov_dir(
    *,
    manifest: Manifest,
    build_dir: Path,
    cov_dir: Path,
    cov_files: list[Path],
    gcov_bin: str,
    compiler_ver: str,
    mcdc: bool,
) -> str:
    """Parse `gcov-14 --json-format --conditions --branch-probabilities` and emit standard `coverage.json` (N22)."""
    gcnos = sorted(build_dir.rglob("*.gcno"))
    if not gcnos:
        raise RuntimeError(f"No .gcno coverage graph files found under {build_dir}")
    if not cov_files:
        raise RuntimeError(f"No source files matched {list(manifest.project.sources)}")

    cov_dir.mkdir(parents=True, exist_ok=True)
    root_res = manifest.root.resolve()
    owned_abs: dict[str, str] = {}
    for p in cov_files:
        rel = p.relative_to(root_res).as_posix()
        owned_abs[str(p)] = rel
        owned_abs[str(p.resolve())] = rel

    # Aggregated per-file maps (merging identical instantiations across multiple TUs/binaries,
    # while keeping distinct template instantiations separate by `function_name`, N11).
    # lines: rel -> (fn_name, line_no) -> {count, seen_clean, tus_seen, has_branches}
    file_lines: dict[str, dict[tuple[str, int], dict[str, Any]]] = {}
    # functions: rel -> mangled_name -> {demangled, start_line, start_col, end_line, end_col, count}
    file_funcs: dict[str, dict[str, dict[str, Any]]] = {}
    # branches: rel -> (fn_name, line_no, branch_idx) -> count
    file_branches: dict[str, dict[tuple[str, int, int], int]] = {}
    # conditions (MC/DC): rel -> (fn_name, line_no, cond_idx) -> {count, not_true: set[int], not_false: set[int]}
    file_conds: dict[str, dict[tuple[str, int, int], dict[str, Any]]] = {}

    parsed_owned_entries: list[tuple[str, dict[str, Any]]] = []
    gcov_c_locs: set[tuple[str, int, int, str]] = set()
    gcov_cpp_sigs: dict[tuple[str, int, int, str], set[str]] = {}

    for gcno in gcnos:
        cmd = [gcov_bin, "--json-format", "--stdout", "--branch-probabilities"]
        if mcdc:
            cmd.append("--conditions")
        cmd.append(str(gcno))
        res = subprocess.run(cmd, cwd=str(gcno.parent), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"gcov failed on {gcno} (exit {res.returncode}):\n{res.stderr}")
        if not res.stdout.strip():
            continue
        data = json.loads(res.stdout)
        gcov_cwd = Path(data.get("current_working_directory") or gcno.parent)
        for fentry in data.get("files") or []:
            raw_fname = fentry.get("file")
            if not raw_fname:
                continue
            cand = Path(raw_fname)
            if not cand.is_absolute():
                cand = (gcov_cwd / cand).resolve()
            else:
                cand = cand.resolve()
            rel = owned_abs.get(str(cand)) or owned_abs.get(raw_fname)
            if rel is None:
                continue
            parsed_owned_entries.append((rel, fentry))
            for fn in fentry.get("functions") or []:
                mangled = str(fn.get("name") or "")
                if not mangled:
                    continue
                sl = int(fn.get("start_line", 0))
                sc = int(fn.get("start_column", 0))
                if sl <= 0:
                    continue
                if not mangled.startswith("_Z"):
                    gcov_c_locs.add((rel, sl, sc, mangled))

    for rel, fentry in parsed_owned_entries:
        for fn in fentry.get("functions") or []:
            mangled = str(fn.get("name") or "")
            if not mangled.startswith("_Z"):
                continue
            sl = int(fn.get("start_line", 0))
            sc = int(fn.get("start_column", 0))
            if sl <= 0:
                continue
            dem = str(fn.get("demangled_name") or mangled)
            if _is_template_demangled(dem, mangled):
                continue
            base = _extract_nontpl_base_name(mangled, dem)
            c_key = (rel, sl, sc, base)
            if c_key in gcov_c_locs:
                gcov_cpp_sigs.setdefault(c_key, set()).add(dem)

    # Only join C++ compilations onto an unmangled C definition at the same (file, line, col, base_name)
    # when there is at most one C++ signature there; distinct C++ overloads or float/double builds stay separate (N48).
    joinable_gcov_c_locs = {k for k in gcov_c_locs if len(gcov_cpp_sigs.get(k, ())) <= 1}

    for rel, fentry in parsed_owned_entries:
        fl = file_lines.setdefault(rel, {})
        ff = file_funcs.setdefault(rel, {})
        fb = file_branches.setdefault(rel, {})
        fc = file_conds.setdefault(rel, {})

        # Do not merge copies with different branch topology or MC/DC arity.
        # Only structural fields are included, never observed execution counts.
        shapes: dict[str, list[Any]] = {}
        for ln in fentry.get("lines") or []:
            branches = [
                (b.get("source_block_id"), b.get("destination_block_id"), b.get("fallthrough"))
                for b in ln.get("branches") or [] if not b.get("throw")
            ]
            arities = [c["count"] for c in ln.get("conditions") or []]
            if branches or arities:
                shapes.setdefault(ln.get("function_name", ""), []).append(
                    (ln["line_number"], branches, arities)
                )

        tu_fn_map: dict[str, str] = {}
        for fn in fentry.get("functions") or []:
            mangled = str(fn.get("name") or "")
            if not mangled:
                continue
            dem = str(fn.get("demangled_name") or mangled)
            sl = int(fn.get("start_line", 0))
            sc = int(fn.get("start_column", 0))
            if not mangled.startswith("_Z") and sl > 0 and (rel, sl, sc, mangled) in joinable_gcov_c_locs:
                canon_key = f"c:{sl}:{sc}:{mangled}"
            elif mangled.startswith("_Z") and sl > 0 and not _is_template_demangled(dem, mangled):
                base = _extract_nontpl_base_name(mangled, dem)
                if (rel, sl, sc, base) in joinable_gcov_c_locs:
                    canon_key = f"c:{sl}:{sc}:{base}"
                else:
                    canon_key = mangled
            else:
                canon_key = mangled
            if mangled in shapes:
                canon_key += "#" + digest(shapes[mangled])[:16]
            tu_fn_map[mangled] = canon_key
            cnt = int(fn.get("execution_count", 0))
            if canon_key not in ff:
                ff[canon_key] = {
                    "name": canon_key,
                    "demangled": dem,
                    "start_line": sl,
                    "start_col": sc,
                    "end_line": int(fn.get("end_line", 0)),
                    "end_col": int(fn.get("end_column", 0)),
                    "count": cnt,
                }
            else:
                ff[canon_key]["count"] += cnt
                if not mangled.startswith("_Z"):
                    ff[canon_key]["demangled"] = dem

        for ln in fentry.get("lines") or []:
            lno = int(ln.get("line_number", 0))
            if lno <= 0:
                continue
            lcnt = int(ln.get("count", 0))
            unexec_blk = bool(ln.get("unexecuted_block", False))
            raw_fn_name = str(ln.get("function_name") or "<global>")
            fn_name = tu_fn_map.get(raw_fn_name, raw_fn_name)
            lkey = (fn_name, lno)
            l_info = fl.setdefault(
                lkey,
                {"count": 0, "seen_clean": False, "tus_seen": 0, "branch_count": 0},
            )
            l_info["count"] += lcnt
            l_info["tus_seen"] += 1
            if lcnt > 0 and not unexec_blk:
                l_info["seen_clean"] = True

            b_idx = 0
            for br in ln.get("branches") or []:
                if br.get("throw"):
                    continue
                bkey = (fn_name, lno, b_idx)
                fb[bkey] = fb.get(bkey, 0) + int(br.get("count", 0))
                b_idx += 1
            if b_idx > l_info["branch_count"]:
                l_info["branch_count"] = b_idx

            if mcdc:
                for c_idx, cond in enumerate(ln.get("conditions") or []):
                    c_tot = int(cond.get("count", 0))
                    n_true = {int(x) for x in (cond.get("not_covered_true") or [])}
                    n_false = {int(x) for x in (cond.get("not_covered_false") or [])}
                    if (c_tot <= 0 or c_tot % 2 or
                            any(i < 0 or i >= c_tot // 2 for i in n_true | n_false) or
                            cond.get("covered") != c_tot - len(n_true) - len(n_false)):
                        raise RuntimeError(f"Inconsistent gcov condition counts at {rel}:{lno}")
                    ckey = (fn_name, lno, c_idx)
                    if ckey not in fc:
                        fc[ckey] = {"count": c_tot, "not_true": n_true, "not_false": n_false}
                    elif fc[ckey]["count"] != c_tot:
                        raise RuntimeError(f"Conflicting gcov decision shapes at {rel}:{lno}")
                    else:
                        # Same instantiation across two TUs: an outcome covered in either TU is covered.
                        fc[ckey]["not_true"] &= n_true
                        fc[ckey]["not_false"] &= n_false

    # Build llvm-cov-compatible `coverage.json` payload so downstream pipeline is unified.
    files_json: list[dict[str, Any]] = []
    functions_json: list[dict[str, Any]] = []
    tot_lines = [0, 0]
    tot_funcs = [0, 0]
    tot_insts = [0, 0]
    tot_branches = [0, 0]
    tot_mcdc = [0, 0]

    report_lines = [
        f"{'Filename':40s} {'Funcs':>12s} {'Lines':>14s} {'Branches':>14s} {'MC/DC Conds':>14s}",
        "-" * 100,
    ]

    for rel in sorted(set(file_lines) | set(file_funcs)):
        abs_file = str((root_res / rel).resolve())
        fl = file_lines.get(rel, {})
        ff = file_funcs.get(rel, {})
        fb = file_branches.get(rel, {})
        fc = file_conds.get(rel, {})

        # Count statement/line coverage per function/template instantiation `(fn_name, lno)`
        # (matching Clang's per-instantiation region/line policy and handling multi-TU inline functions, N28, N38).
        l_cnt = 0
        l_cov = 0
        for (fn_name, lno), info in fl.items():
            l_cnt += 1
            if info["count"] <= 0:
                inst_cov = False
            elif info["seen_clean"]:
                inst_cov = True
            elif info["tus_seen"] > 1 and info["branch_count"] > 0:
                inst_cov = all(fb.get((fn_name, lno, bi), 0) > 0 for bi in range(info["branch_count"]))
            else:
                inst_cov = False
            if inst_cov:
                l_cov += 1
        # Group functions by (start_line, start_col) for `functions` vs individual `instantiations`.
        fn_locs: dict[tuple[int, int], int] = {}
        for fobj in ff.values():
            loc_k = (fobj["start_line"], fobj["start_col"])
            fn_locs[loc_k] = fn_locs.get(loc_k, 0) + fobj["count"]
        f_cnt = len(fn_locs)
        f_cov = sum(1 for c in fn_locs.values() if c > 0)
        i_cnt = len(ff)
        i_cov = sum(1 for fobj in ff.values() if fobj["count"] > 0)
        b_cnt = len(fb)
        b_cov = sum(1 for c in fb.values() if c > 0)

        # Build per-instantiation mcdc_records for each function.
        fn_mcdc_map: dict[str, list[list[Any]]] = {}
        file_mcdc_records: list[list[Any]] = []
        m_cnt = 0
        m_cov = 0
        for (fn_name, lno, _c_idx), cinfo in sorted(fc.items()):
            c_tot = int(cinfo["count"])
            n_atoms = max(1, c_tot // 2)
            # Represent each condition outcome (atom_0_T, atom_0_F, atom_1_T, atom_1_F, ...)
            # so `len(vec) == c_tot` and `sum(vec) == c_cov` matches GCC's exact condition count!
            vec: list[bool] = []
            for atom in range(n_atoms):
                vec.append(atom not in cinfo["not_true"])
                vec.append(atom not in cinfo["not_false"])
            vec = vec[:c_tot]
            cov_n = sum(1 for b in vec if b)
            m_cnt += len(vec)
            m_cov += cov_n
            rec = [lno, 1, lno, 1, 0, 5, vec]
            fn_mcdc_map.setdefault(fn_name, []).append(rec)
            file_mcdc_records.append(rec)

        for mangled, fobj in sorted(ff.items()):
            sl, sc, el, ec = fobj["start_line"], fobj["start_col"], fobj["end_line"], fobj["end_col"]
            functions_json.append(
                {
                    "name": mangled,
                    "display_name": fobj["demangled"],
                    "count": fobj["count"],
                    "filenames": [abs_file],
                    "regions": [[sl, max(1, sc), max(sl, el), max(1, ec), fobj["count"], 0, 0, 0]],
                    "mcdc_records": fn_mcdc_map.get(mangled, []),
                }
            )
        # Also attach any conditions whose function_name wasn't in `ff`.
        for fn_name, recs in sorted(fn_mcdc_map.items()):
            if fn_name not in ff:
                functions_json.append(
                    {
                        "name": fn_name,
                        "count": 1,
                        "filenames": [abs_file],
                        "regions": [],
                        "mcdc_records": recs,
                    }
                )

        tot_lines[0] += l_cnt
        tot_lines[1] += l_cov
        tot_funcs[0] += f_cnt
        tot_funcs[1] += f_cov
        tot_insts[0] += i_cnt
        tot_insts[1] += i_cov
        tot_branches[0] += b_cnt
        tot_branches[1] += b_cov
        tot_mcdc[0] += m_cnt
        tot_mcdc[1] += m_cov

        files_json.append(
            {
                "filename": abs_file,
                "segments": [],
                "mcdc_records": file_mcdc_records,
                "summary": {
                    "regions": {"count": 0, "covered": 0, "notcovered": 0, "percent": 0.0},
                    "functions": {"count": f_cnt, "covered": f_cov, "percent": floor_percent(f_cov, f_cnt) or 0.0},
                    "instantiations": {"count": i_cnt, "covered": i_cov, "percent": floor_percent(i_cov, i_cnt) or 0.0},
                    "lines": {"count": l_cnt, "covered": l_cov, "percent": floor_percent(l_cov, l_cnt) or 0.0},
                    "branches": {
                        "count": b_cnt,
                        "covered": b_cov,
                        "notcovered": b_cnt - b_cov,
                        "percent": floor_percent(b_cov, b_cnt) or 0.0,
                    },
                    "mcdc": {
                        "count": m_cnt,
                        "covered": m_cov,
                        "notcovered": m_cnt - m_cov,
                        "percent": floor_percent(m_cov, m_cnt) or 0.0,
                    },
                },
            }
        )
        report_lines.append(
            f"{rel:40s} {f_cov:5d}/{f_cnt:<6d} {l_cov:6d}/{l_cnt:<7d} {b_cov:6d}/{b_cnt:<7d} {m_cov:6d}/{m_cnt:<7d}"
        )

    totals_obj = {
        "regions": {"count": 0, "covered": 0, "notcovered": 0, "percent": 0.0},
        "functions": {"count": tot_funcs[0], "covered": tot_funcs[1], "percent": floor_percent(tot_funcs[1], tot_funcs[0]) or 0.0},
        "instantiations": {"count": tot_insts[0], "covered": tot_insts[1], "percent": floor_percent(tot_insts[1], tot_insts[0]) or 0.0},
        "lines": {"count": tot_lines[0], "covered": tot_lines[1], "percent": floor_percent(tot_lines[1], tot_lines[0]) or 0.0},
        "branches": {
            "count": tot_branches[0],
            "covered": tot_branches[1],
            "notcovered": tot_branches[0] - tot_branches[1],
            "percent": floor_percent(tot_branches[1], tot_branches[0]) or 0.0,
        },
        "mcdc": {
            "count": tot_mcdc[0],
            "covered": tot_mcdc[1],
            "notcovered": tot_mcdc[0] - tot_mcdc[1],
            "percent": floor_percent(tot_mcdc[1], tot_mcdc[0]) or 0.0,
        },
    }

    cov_payload = {
        "type": "sfwa.gcov.export",
        "version": "1.0.0",
        "data": [{"files": files_json, "functions": functions_json, "totals": totals_obj}],
    }
    (cov_dir / "coverage.json").write_text(json.dumps(cov_payload, indent=2) + "\n", encoding="utf-8")
    (cov_dir / "summary.json").write_text(
        json.dumps({"data": [{"totals": totals_obj}]}, indent=2) + "\n", encoding="utf-8"
    )
    report_text = "\n".join(report_lines) + "\n"
    (cov_dir / "report.txt").write_text(report_text, encoding="utf-8")
    print(report_text, end="")

    gcov_ver = probe_tool_version(gcov_bin) or "unknown"
    (cov_dir / "metadata.json").write_text(
        json.dumps(
            {
                "toolchain": "gcc",
                "compiler": compiler_ver,
                "llvm_cov": gcov_ver,
                "gcov": gcov_ver,
                "mcdc_enabled": mcdc,
                "mcdc_policy": "per-instantiation",
                "source_dir": str(root_res),
                "git_commit": get_git_commit(manifest.root),
                "git_dirty": is_git_dirty(manifest.root),
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return gcov_ver


def _clean_stale_cmake_cache(
    build_dir: Path,
    *,
    expected_c: str | None,
    expected_cxx: str | None,
) -> None:
    """Remove CMakeCache.txt and CMakeFiles when switching compilers so CMake does not drop coverage flags (N36)."""
    cache_path = build_dir / "CMakeCache.txt"
    if not cache_path.is_file():
        return
    cache = parse_cmake_cache(cache_path)

    def _same_tool(cached: str | None, expected: str | None) -> bool:
        if not cached or not expected:
            return True
        try:
            return Path(cached).resolve() == Path(expected).resolve()
        except OSError:
            return cached == expected

    c_mismatch = not _same_tool(cache.get("CMAKE_C_COMPILER"), expected_c)
    cxx_mismatch = not _same_tool(cache.get("CMAKE_CXX_COMPILER"), expected_cxx)
    if c_mismatch or cxx_mismatch:
        print(f"[COV] Compiler changed in {build_dir}; clearing stale CMake cache to preserve coverage flags.")
        try:
            cache_path.unlink()
        except OSError:
            pass
        cmf = build_dir / "CMakeFiles"
        if cmf.is_dir():
            shutil.rmtree(cmf, ignore_errors=True)


def _coverage_build(cmd: list[str], *, mcdc: bool) -> None:
    """Watch for instrumentation refusals even when the compiler exits zero.

    Clang's unsupported-expression diagnostics have no warning group and
    survive -Werror. Replay compilation so a repeated run cannot reuse an
    object whose missing instrumentation was already diagnosed.
    """
    if not mcdc:
        _run(cmd, capture=False)
        return
    skipped = False
    with subprocess.Popen([*cmd, "--clean-first"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace") as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            print(line, end="")
            if re.search(r"unsupported MC/DC|will not be covered|giving up coverage", line, re.I):
                skipped = True
    if proc.returncode:
        raise RuntimeError(f"Coverage build failed (exit {proc.returncode}): {shlex.join(cmd)}")
    if skipped:
        raise RuntimeError("Compiler skipped MC/DC instrumentation. Review the build diagnostics.")


def _output_option(args: list[str], flag: str) -> str | None:
    """Handle both '-MF file' and '-MFfile' in compiler argv."""
    for i in range(len(args) - 1, 0, -1):
        if args[i] == flag and i + 1 < len(args):
            return args[i + 1]
        if args[i].startswith(flag) and args[i] != flag:
            return args[i][len(flag):]
    return None


def _compilation_dependencies(
    directory: Path, source: Path, output: str | None, args: list[str],
) -> set[Path]:
    """Use retained dependencies when possible, otherwise preprocess this variant."""
    name = _output_option(args, "-MF") or (output + ".d" if output else None)
    if name and "-MMD" not in args:
        depfile = directory / name
        try:
            if depfile.is_file():
                deps = dependency_paths(depfile.read_text(encoding="utf-8"), directory)
                if source in deps:
                    return deps
        except (OSError, ValueError):
            pass  # Regenerate the dependency list on an unusable Make depfile.
    try:
        # Ninja consumes the depfile. -MMD can also omit project headers
        # supplied via -isystem, so use the full preprocessor dependency list.
        return compiler_dependencies(args, directory) | {source}
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"Cannot determine coverage dependencies for {source}: {exc}") from exc


def _check_instrumentation(build_dir: Path, manifest: Manifest, toolchain: str, mcdc: bool) -> _Compilation:
    """Capture dependencies of built variants and check flags on variants compiling project code."""
    build_dir = build_dir.resolve()
    root = manifest.root.resolve()
    ccdb = build_dir / "compile_commands.json"
    if not ccdb.is_file():
        raise RuntimeError("Cannot verify instrumentation without compile_commands.json")
    flags = ["-fcondition-coverage"] if toolchain == "gcc" else ["-fcoverage-mcdc"]
    if not mcdc:
        flags.clear()
    if toolchain == "gcc":
        flags.extend(["-fkeep-inline-functions", "-fkeep-static-functions"])
    else:
        flags.append("-fcoverage-mapping")
    owned = _coverage_sources(manifest)
    required = flags + ["-D" + d for d in manifest.coverage.defines]
    raw = ccdb.read_bytes()
    commands = json.loads(raw)
    built: dict[int, str] = {}
    dependencies: set[Path] = set()
    included_c: dict[int, set[Path]] = {}
    for index, entry in enumerate(commands):
        directory = Path(entry["directory"])
        source = (directory / entry["file"]).resolve()
        if source.suffix.lower() not in COMPILED_SOURCE_EXTS:
            continue
        args = entry.get("arguments") or shlex.split(entry["command"])
        output = entry.get("output") or _output_option(args, "-o")
        if output and not (directory / output).is_file():
            continue
        deps = _compilation_dependencies(directory, source, output, args)
        # A new higher-priority include can change what a command compiles
        # even when all previously resolved files are still unchanged.
        built[index] = digest(sorted(map(str, deps)))
        dependencies.update(deps)
        dependencies.update(response_files(args, directory))
        included_c[index] = {p for p in deps if p != source and p.suffix == ".c"}
        # A test can exercise an owned library by linking it, without
        # including any implementation. It still affects measured coverage.
        if owned.isdisjoint(deps):
            continue
        for flag in required:
            if flag.startswith("-D"):
                key = flag.split("=", 1)[0][2:]
                matches = [a for a in args if a.split("=", 1)[0] in ("-D" + key, "-U" + key)]
            else:
                matches = [a for a in args if a in (flag, "-fno-" + flag[2:])]
            if not matches or matches[-1] != flag:
                raise RuntimeError(f"{source}: coverage compile option {flag!r} missing or overridden")

    if not built:
        raise RuntimeError(f"No built C/C++ commands in {ccdb}. Check coverage build targets and object outputs.")

    # Replay only requires project files. Generated artifacts are bound
    # separately for consumers using the original live CMake build tree.
    project_inputs: dict[str, str] = {}
    build_inputs: dict[str, str] = {}
    cache = build_dir / "CMakeCache.txt"
    if cache.is_file():
        dependencies.add(cache)
    nested_build = build_dir != root and build_dir.is_relative_to(root)
    for path in sorted(dependencies):
        in_build = path.is_relative_to(build_dir)
        try:
            if path != cache and path.is_relative_to(root) and not (nested_build and in_build):
                project_inputs[path.relative_to(root).as_posix()] = file_digest(path)
            elif in_build and path.is_file():
                build_inputs[path.relative_to(build_dir).as_posix()] = file_digest(path)
        except OSError as exc:
            raise RuntimeError(f"Cannot read coverage input {path}: {exc}") from exc
    return _Compilation(commands, hashlib.sha256(raw).hexdigest(), built, project_inputs, build_inputs, included_c)


def _run_single_config_build(
    manifest: Manifest,
    entry: CoverageMatrixEntry,
    *,
    build_dir: Path,
    cmake: str,
    ctest: str,
    cc: str,
    cxx: str,
    toolchain: str,
    mcdc: bool,
    no_html: bool,
    extra_cmake_args: list[str],
    parallel_jobs: int | None = None,
) -> tuple[Path, str, str, _Compilation]:
    cov_cfg = manifest.coverage
    define_flags = shlex.join(["-D" + d for d in cov_cfg.defines])
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake executable not found: {cmake!r}")
    jobs = str(parallel_jobs or cov_cfg.parallel_jobs or os.cpu_count() or 2)

    if toolchain == "gcc":
        # Auto-pick gcc-14/g++-14 if caller left the default clang compiler names.
        eff_cc = "gcc-14" if cc in ("clang-20", "clang") else cc
        eff_cxx = "g++-14" if cxx in ("clang++-20", "clang++") else cxx
        cc_bin = shutil.which(eff_cc) or (eff_cc if Path(eff_cc).is_file() else None) or shutil.which("gcc")
        cxx_bin = shutil.which(eff_cxx) or (eff_cxx if Path(eff_cxx).is_file() else None) or shutil.which("g++")
        if manifest.project.has_c and cc_bin is None:
            raise RuntimeError(f"GCC 14 C compiler not found: {eff_cc!r}")
        if manifest.project.has_cpp and cxx_bin is None:
            raise RuntimeError(f"GCC 14 C++ compiler not found: {eff_cxx!r}")

        probe_bin = cxx_bin if manifest.project.has_cpp else cc_bin
        assert probe_bin is not None
        if mcdc:
            if manifest.project.has_c and cc_bin and not _check_gcc_mcdc_support(cc_bin, "c"):
                raise RuntimeError(f"GCC MC/DC coverage requires GCC >= 14 with -fcondition-coverage ({cc_bin})")
            if manifest.project.has_cpp and cxx_bin and not _check_gcc_mcdc_support(cxx_bin, "cxx"):
                raise RuntimeError(f"GCC MC/DC coverage requires GCC >= 14 with -fcondition-coverage ({cxx_bin})")

        gcov_bin = resolve_gcov_tool(probe_bin)
        if not gcov_bin:
            raise RuntimeError("gcov-14 (or matching gcov) is required for GCC coverage")
        compiler_ver = probe_tool_version(probe_bin) or "unknown"

        # GCC normally elides unreferenced inline and compile-time-only
        # constexpr definitions entirely, leaving no zero-hit gcov records.
        cov_flags = "-O0 -g --coverage -fkeep-inline-functions -fkeep-static-functions"
        if mcdc:
            cov_flags += " -fcondition-coverage -Werror=coverage-too-many-conditions"
        if define_flags:
            cov_flags += " " + define_flags

        _clean_stale_cmake_cache(build_dir, expected_c=cc_bin, expected_cxx=cxx_bin)

        # Clean stale .gcda files from prior runs in build_dir before executing tests.
        if build_dir.exists():
            for old_gcda in build_dir.rglob("*.gcda"):
                try:
                    old_gcda.unlink()
                except OSError:
                    pass

        cfg_cmd = [
            cmake_bin,
            "-S",
            str(manifest.root),
            "-B",
            str(build_dir),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
            "-DCMAKE_BUILD_TYPE=Debug",
        ]
        # Always pass both C and C++ compilers when available so subprojects calling `project(foo)`
        # without `LANGUAGES CXX` never pick a mismatched compiler (N29).
        if cc_bin:
            cfg_cmd.extend([f"-DCMAKE_C_COMPILER={cc_bin}", f"-DCMAKE_C_FLAGS={cov_flags}"])
        if cxx_bin:
            cfg_cmd.extend([f"-DCMAKE_CXX_COMPILER={cxx_bin}", f"-DCMAKE_CXX_FLAGS={cov_flags}"])
        cfg_cmd.extend(
            [
                "-DCMAKE_EXE_LINKER_FLAGS=--coverage",
                *manifest.build_cmake_args,
                *cov_cfg.cmake_args,
                *entry.cmake_args,
                *extra_cmake_args,
            ]
        )
        _run(cfg_cmd, capture=False)

        if cov_cfg.runner == "executable_target":
            assert cov_cfg.target is not None
            _coverage_build([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], mcdc=mcdc)
            exe = _find_built_executable(build_dir, cov_cfg.target)
            _run([str(exe)], cwd=manifest.root, capture=False)
        elif cov_cfg.runner == "cmake_target":
            assert cov_cfg.target is not None
            _coverage_build([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], mcdc=mcdc)
        else:
            build_cmd = [cmake_bin, "--build", str(build_dir), "--parallel", jobs]
            targets = entry.build_targets or cov_cfg.build_targets
            for t in targets:
                build_cmd.extend(["--target", t])
            _coverage_build(build_cmd, mcdc=mcdc)
            ctest_bin = shutil.which(ctest) or (ctest if Path(ctest).is_file() else None)
            if ctest_bin is None:
                raise RuntimeError(f"ctest executable not found: {ctest!r}")
            regex = entry.ctest_regex or cov_cfg.ctest_regex
            test_cmd = [ctest_bin, "--test-dir", str(build_dir), "--output-on-failure", "--no-tests=error"]
            if regex:
                test_cmd.extend(["-R", regex])
            _run(test_cmd, capture=False)

        compilation = _check_instrumentation(build_dir, manifest, toolchain, mcdc)
        cov_dir = build_dir / "coverage"
        cov_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
        gcov_ver = _export_gcc_gcov_dir(
            manifest=manifest,
            build_dir=build_dir,
            cov_dir=cov_dir,
            cov_files=cov_files,
            gcov_bin=gcov_bin,
            compiler_ver=compiler_ver,
            mcdc=mcdc,
        )
        if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates:
            clang_cxx = shutil.which("clang++-20") or shutil.which("clang++")
            _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=clang_cxx)
        return cov_dir, compiler_ver, gcov_ver, compilation

    # Default Clang source-based coverage toolchain
    cc_bin = shutil.which(cc) or (cc if Path(cc).is_file() else None) or shutil.which("clang")
    cxx_bin = shutil.which(cxx) or (cxx if Path(cxx).is_file() else None) or shutil.which("clang++")
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError(f"Clang C compiler not found: {cc!r}")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError(f"Clang C++ compiler not found: {cxx!r}")

    probe_bin = cxx_bin if manifest.project.has_cpp else cc_bin
    assert probe_bin is not None
    if mcdc:
        if manifest.project.has_c and cc_bin and not _check_mcdc_support(cc_bin, "c"):
            raise RuntimeError(f"MC/DC coverage requires Clang >= 18 with -fcoverage-mcdc ({cc_bin})")
        if manifest.project.has_cpp and cxx_bin and not _check_mcdc_support(cxx_bin, "cxx"):
            raise RuntimeError(f"MC/DC coverage requires Clang >= 18 with -fcoverage-mcdc ({cxx_bin})")

    llvm_profdata = resolve_llvm_tool("llvm-profdata", probe_bin)
    llvm_cov = resolve_llvm_tool("llvm-cov", probe_bin)
    cxxfilt = resolve_llvm_tool("llvm-cxxfilt", probe_bin) or shutil.which("c++filt")
    if cov_cfg.runner != "cmake_target" and (not llvm_profdata or not llvm_cov):
        raise RuntimeError("llvm-profdata and llvm-cov are required for Clang coverage")

    compiler_ver = probe_tool_version(probe_bin) or "unknown"
    llvm_cov_ver = probe_tool_version(llvm_cov) or "unknown"

    cov_flags = "-O0 -g -fprofile-instr-generate -fcoverage-mapping"
    if mcdc:
        cov_flags += " -fcoverage-mcdc"
    if define_flags:
        cov_flags += " " + define_flags

    _clean_stale_cmake_cache(build_dir, expected_c=cc_bin, expected_cxx=cxx_bin)

    query = build_dir / ".cmake/api/v1/query/client-sfwa-qa/codemodel-v2"
    query.parent.mkdir(parents=True, exist_ok=True)
    query.touch()
    cfg_cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(build_dir),
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ]
    # Always pass both C and C++ Clang compilers when installed so subprojects calling `project(unittest)`
    # without `LANGUAGES CXX` do not probe GCC with Clang's `-fprofile-instr-generate` link flag (N29).
    if cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")

    if cov_cfg.runner == "cmake_target":
        if define_flags:
            cfg_cmd.extend([f"-DCMAKE_C_FLAGS={define_flags}", f"-DCMAKE_CXX_FLAGS={define_flags}"])
        cfg_cmd.extend(
            [
                *manifest.build_cmake_args,
                *cov_cfg.cmake_args,
                *entry.cmake_args,
                *extra_cmake_args,
            ]
        )
        _run(cfg_cmd, capture=False)
        assert cov_cfg.target is not None
        _coverage_build([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], mcdc=mcdc)
        compilation = _check_instrumentation(build_dir, manifest, toolchain, mcdc)
        cov_dir = build_dir / "coverage"
        if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates and cxx_bin:
            _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=cxx_bin)
        return cov_dir, compiler_ver, llvm_cov_ver, compilation

    # `executable_target` or `ctest`: sfwa-qa injects coverage flags and orchestrates llvm-cov directly.
    cfg_cmd.append("-DCMAKE_BUILD_TYPE=Debug")
    if cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_FLAGS={cov_flags}")
    if cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_FLAGS={cov_flags}")
    cfg_cmd.extend(
        [
            "-DCMAKE_EXE_LINKER_FLAGS=-fprofile-instr-generate",
            *manifest.build_cmake_args,
            *cov_cfg.cmake_args,
            *entry.cmake_args,
            *extra_cmake_args,
        ]
    )
    _run(cfg_cmd, capture=False)

    cov_dir = build_dir / "coverage"
    profraw_dir = cov_dir / "profraw"
    if profraw_dir.exists():
        shutil.rmtree(profraw_dir)
    profraw_dir.mkdir(parents=True, exist_ok=True)

    run_env = os.environ.copy()

    if cov_cfg.runner == "executable_target":
        assert cov_cfg.target is not None
        _coverage_build([cmake_bin, "--build", str(build_dir), "--target", cov_cfg.target, "--parallel", jobs], mcdc=mcdc)
        exe = _find_built_executable(build_dir, cov_cfg.target)
        run_env["LLVM_PROFILE_FILE"] = str(profraw_dir / f"{cov_cfg.target}_%m_%p.profraw")
        _run([str(exe)], env=run_env, cwd=manifest.root, capture=False)
        binaries = [exe]
    else:
        # runner == "ctest" (works out-of-the-box for GoogleTest and CTest suites)
        build_cmd = [cmake_bin, "--build", str(build_dir), "--parallel", jobs]
        targets = entry.build_targets or cov_cfg.build_targets
        for t in targets:
            build_cmd.extend(["--target", t])
        _coverage_build(build_cmd, mcdc=mcdc)

        ctest_bin = shutil.which(ctest) or (ctest if Path(ctest).is_file() else None)
        if ctest_bin is None:
            raise RuntimeError(f"ctest executable not found: {ctest!r}")
        regex = entry.ctest_regex or cov_cfg.ctest_regex
        run_env["LLVM_PROFILE_FILE"] = str(profraw_dir / "ctest_%m_%p.profraw")
        test_cmd = [ctest_bin, "--test-dir", str(build_dir), "--output-on-failure", "--no-tests=error"]
        if regex:
            test_cmd.extend(["-R", regex])
        _run(test_cmd, env=run_env, capture=False)

        if cov_cfg.objects:
            binaries = []
            seen_b: set[Path] = set()
            for pat in cov_cfg.objects:
                for cand in sorted(build_dir.glob(pat)):
                    rp = cand.resolve()
                    if rp.is_file() and os.access(rp, os.X_OK) and rp not in seen_b:
                        seen_b.add(rp)
                        binaries.append(rp)
        else:
            binaries = _discover_ctest_binaries(ctest_bin, build_dir, regex)

    compilation = _check_instrumentation(build_dir, manifest, toolchain, mcdc)
    cov_files = resolve_project_files(manifest.root, manifest.project.sources, manifest.project.exclude)
    profraw_files = sorted(profraw_dir.glob("*.profraw"))
    assert llvm_profdata is not None and llvm_cov is not None
    _export_llvm_cov_dir(
        manifest=manifest,
        cov_dir=cov_dir,
        profraw_files=profraw_files,
        binaries=binaries,
        cov_files=cov_files,
        llvm_profdata=llvm_profdata,
        llvm_cov=llvm_cov,
        cxxfilt=cxxfilt,
        compiler_ver=compiler_ver,
        mcdc=mcdc,
        no_html=no_html,
        build_dir=build_dir,
        compilation=compilation,
    )
    if manifest.project.has_cpp and cov_cfg.check_uninstantiated_templates and cxx_bin:
        _collect_template_inventory(manifest, build_dir=build_dir, cov_dir=cov_dir, cxx_bin=cxx_bin)
    return cov_dir, compiler_ver, llvm_cov_ver, compilation


def _export_checksums(cov_dir: Path) -> dict[str, str]:
    """Bind all files used for offline counting, including optional sidecars."""
    names = ("coverage.json", "mcdc.txt", "functions.txt", "template_inventory.json")
    return {name: file_digest(cov_dir / name) for name in names if (cov_dir / name).is_file()}


def _seal_export(manifest: Manifest, cov_dir: Path, entry: CoverageMatrixEntry, *,
                 compilation: _Compilation,
                 toolchain: str, compiler: str, reporter: str, mcdc: bool,
                 extra_cmake_args: list[str], revision: str | None,
                 inputs: dict[str, str], dirty: bool) -> dict[str, Any]:
    """Capture origin once, on the producing machine. A replay is read-only."""
    metadata = load_coverage_metadata(cov_dir)
    files = _export_checksums(cov_dir)
    if "coverage.json" not in files:
        raise RuntimeError(f"Missing full coverage export at {cov_dir}")
    if toolchain == "clang" and "c_tu_mode" not in metadata:
        # Custom CMake targets may produce only the LLVM export. Store the
        # dialect map now so a replay never depends on an adjacent build tree.
        modes, basenames = _extract_c_tu_gnu_mode(
            cov_dir.parent / "compile_commands.json", root=manifest.root, compilation=compilation
        )
        metadata.update(c_tu_mode=modes, c_tu_mode_by_basename=basenames)
    if manifest.project.has_cpp and manifest.coverage.check_uninstantiated_templates and "template_inventory.json" not in files:
        raise RuntimeError(f"Missing required template inventory at {cov_dir}")
    metadata.update({
        "status": "PASS",  # Capture succeeded. Gate status lives in coverage_result.json.
        "project": manifest.project.name,
        "config": entry.name,
        "cmake_args": [*manifest.build_cmake_args, *manifest.coverage.cmake_args, *entry.cmake_args, *extra_cmake_args],
        "defines": list(manifest.coverage.defines),
        "toolchain": toolchain,
        "compiler": compiler,
        "llvm_cov": reporter,
        "mcdc_enabled": mcdc,
        "counting_rules_version": COVERAGE_COUNTING_RULES_VERSION,
        "source_dir": str(manifest.root.resolve()),
        "git_commit": get_git_commit(manifest.root),
        "git_dirty": dirty or is_git_dirty(manifest.root),
        "files_sha256": files,
        "compile_commands_sha256": compilation.commands_sha256,
        "built_commands": {str(i): h for i, h in compilation.built_commands.items()},
        "compilation_inputs": compilation.project_inputs,
        "build_inputs": compilation.build_inputs,
    })
    stamp(manifest, "coverage-export", metadata, inputs=inputs, revision=revision)
    (cov_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


def _verify_export(manifest: Manifest, cov_dir: Path) -> dict[str, Any]:
    metadata = load_coverage_metadata(cov_dir)
    if metadata.get("toolchain", "clang") == "clang" and manifest.project.has_c and "c_tu_mode" not in metadata:
        print("[COV] WARNING: No saved C dialect map. GNU assert filtering may be incomplete.", file=sys.stderr)
    origin = metadata.get("evidence")
    if not isinstance(origin, dict) or metadata.get("counting_rules_version") != COVERAGE_COUNTING_RULES_VERSION:
        raise RuntimeError("Missing, corrupt or legacy coverage metadata. Regenerate coverage before offline verification.")
    # When Git is absent (the empty-PATH CI check), compare the original
    # inventory and checksum, retaining the producer's revision and platform.
    head = git_head(manifest.root)
    verdict = evaluate("coverage-export", metadata, manifest=manifest, head=head, strict=head is not None)
    if not verdict.passed:
        raise RuntimeError("Offline coverage rejected: " + ", ".join(verdict.reasons))
    if origin.get("inputs") != input_inventory(manifest) or not origin.get("platform"):
        raise RuntimeError("Offline coverage input inventory or producer platform is missing or differs")
    if (metadata.get("toolchain") not in ("clang", "gcc") or
            not isinstance(metadata.get("mcdc_enabled"), bool) or
            (not isinstance(metadata.get("git_dirty"), bool) and metadata.get("git_commit") is not None) or
            "git_commit" not in metadata or
            not all(isinstance(metadata.get(k), str) and metadata[k]
                    for k in ("config", "compiler", "llvm_cov", "source_dir"))):
        raise RuntimeError("Incomplete offline coverage origin")
    if metadata.get("files_sha256") != _export_checksums(cov_dir):
        raise RuntimeError("Offline coverage file checksum mismatch")
    return metadata


def run_coverage(
    manifest: Manifest,
    *,
    config_names: list[str] | None = None,
    build_dir: Path | None = None,
    from_dir: Path | None = None,
    cmake: str = "cmake",
    ctest: str = "ctest",
    cc: str = "clang-20",
    cxx: str = "clang++-20",
    toolchain: str | None = None,
    parallel_jobs: int | None = None,
    no_mcdc: bool = False,
    no_html: bool = False,
    extra_cmake_args: list[str] | None = None,
    write_baseline: Path | None = None,
    write_baseline_md: Path | None = None,
    check_baseline: Path | None = None,
    no_check_baseline: bool = False,
    min_region: float | None = None,
    min_line: float | None = None,
    min_branch: float | None = None,
    min_mcdc: float | None = None,
) -> int:
    cov_cfg = manifest.coverage
    if not cov_cfg.enabled:
        print(f"[COV] Disabled in {manifest.path}; skipping.")
        return 0

    entries = {entry.name: entry for entry in cov_cfg.configs}
    if config_names is not None:
        if not config_names or len(config_names) != len(set(config_names)):
            raise RuntimeError("Expected a nonempty list of distinct coverage configuration names")
        unknown = sorted(set(config_names) - entries.keys())
        if unknown:
            raise RuntimeError(f"Unknown coverage config(s) {unknown} (valid: {list(entries)})")
        if from_dir is not None and len(config_names) != 1:
            raise RuntimeError("--from-dir verifies exactly one coverage configuration")

    eff_toolchain = toolchain or cov_cfg.toolchain
    mcdc_requested = cov_cfg.mcdc and not no_mcdc
    eff_min_region = min_region if min_region is not None else cov_cfg.min_region
    eff_min_line = min_line if min_line is not None else cov_cfg.min_line
    eff_min_branch = min_branch if min_branch is not None else cov_cfg.min_branch
    eff_min_mcdc = min_mcdc if min_mcdc is not None else cov_cfg.min_mcdc

    if no_check_baseline:
        eff_baseline: Path | None = None
    elif check_baseline is not None:
        if not check_baseline.is_file():
            raise RuntimeError(f"Coverage baseline not found: {check_baseline}")
        eff_baseline = check_baseline
    elif cov_cfg.baseline:
        cand_base = manifest.root / cov_cfg.baseline
        if cand_base.is_file():
            eff_baseline = cand_base
        elif cov_cfg.mode == "ratchet" and write_baseline is None:
            raise RuntimeError(
                f"Coverage ratchet mode requires baseline file '{cov_cfg.baseline}', which was not found "
                "(generate with '--write-baseline' or explicitly pass '--no-check-baseline')."
            )
        else:
            eff_baseline = None
    else:
        if cov_cfg.mode == "ratchet" and write_baseline is None:
            raise RuntimeError("Coverage ratchet mode requires 'coverage.baseline' to be configured and present.")
        eff_baseline = None

    configs_summary: dict[str, Any] = {}
    config_baseline_map: dict[str, str] = {}
    cov_dirs_written: list[Path] = []
    compiler_ver = "unknown"
    llvm_cov_ver = "unknown"
    mcdc_effective = mcdc_requested
    single_config_mode = False
    exports: dict[str, str] = {}

    if from_dir is not None:
        single_config_mode = True
        cov_dir = from_dir.resolve()
        metadata = _verify_export(manifest, cov_dir)
        protected = {*metadata["files_sha256"], "metadata.json", "coverage_result.json", "summary.json", "report.txt"}
        for path in (write_baseline, write_baseline_md):
            if path and path.resolve() in {(cov_dir / name).resolve() for name in protected}:
                raise RuntimeError("Offline analysis cannot overwrite input coverage evidence")
        cfg_name = metadata["config"]
        if cfg_name not in entries or (config_names and config_names[0] != cfg_name):
            raise RuntimeError(f"Offline coverage was generated for config {cfg_name!r}")
        eff_toolchain = metadata["toolchain"]
        if toolchain is not None and toolchain != eff_toolchain:
            raise RuntimeError(f"Offline coverage was generated by {eff_toolchain!r}")
        entry_match = entries[cfg_name]
        compiler_ver = metadata["compiler"]
        llvm_cov_ver = metadata["llvm_cov"]
        mcdc_effective = metadata["mcdc_enabled"] and not no_mcdc
        eff_git_commit = metadata["git_commit"]
        eff_git_dirty = metadata["git_dirty"]
        if entry_match.baseline_config:
            config_baseline_map[cfg_name] = entry_match.baseline_config
        configs_summary[cfg_name] = load_coverage_dir(
            cov_dir,
            manifest=manifest,
            config_name=cfg_name,
            config_description=entry_match.description,
            compiler_ver=compiler_ver,
            llvm_cov_ver=llvm_cov_ver,
            mcdc_enabled=mcdc_effective,
            source_roots=(Path(metadata["source_dir"]),),
        )
    else:
        selected = [entries[name] for name in (config_names or entries)]
        single_config_mode = config_names is not None and len(selected) < len(entries)
        revision = git_head(manifest.root)
        eff_git_commit = get_git_commit(manifest.root)
        eff_git_dirty = is_git_dirty(manifest.root)
        inputs = input_inventory(manifest)
        manifest_hash = file_digest(manifest.path)

        for entry in selected:
            if build_dir is not None:
                bdir = build_dir.resolve() if len(selected) == 1 else (build_dir.resolve() / entry.name)
            else:
                tc_tag = "gcc-" if eff_toolchain == "gcc" else ""
                bdir = (manifest.root / f"build-coverage-{tc_tag}{entry.name}").resolve()
            # Invalidate previous outputs before any failing build/test can
            # leave a stale PASS behind or a custom target can reuse old data.
            for filename in ("coverage_result.json", "metadata.json", "coverage.json",
                             "mcdc.txt", "functions.txt", "template_inventory.json"):
                (bdir / "coverage" / filename).unlink(missing_ok=True)
            cov_dir, c_ver, lc_ver, compilation = _run_single_config_build(
                manifest,
                entry,
                build_dir=bdir,
                cmake=cmake,
                ctest=ctest,
                cc=cc,
                cxx=cxx,
                toolchain=eff_toolchain,
                mcdc=mcdc_requested,
                no_html=no_html,
                extra_cmake_args=extra_cmake_args or [],
                parallel_jobs=parallel_jobs,
            )
            cov_dirs_written.append(cov_dir)
            if (git_head(manifest.root) != revision or input_inventory(manifest) != inputs or
                    file_digest(manifest.path) != manifest_hash):
                raise RuntimeError(f"Coverage inputs changed during build of {entry.name!r}")
            metadata = _seal_export(
                manifest, cov_dir, entry, toolchain=eff_toolchain, compiler=c_ver, reporter=lc_ver,
                compilation=compilation,
                mcdc=mcdc_requested, extra_cmake_args=extra_cmake_args or [], revision=revision,
                inputs=inputs, dirty=eff_git_dirty,
            )
            exports[entry.name] = metadata["evidence"]["sha256"]
            compiler_ver, llvm_cov_ver = c_ver, lc_ver
            eff_git_dirty = metadata["git_dirty"]
            if entry.baseline_config:
                config_baseline_map[entry.name] = entry.baseline_config
            configs_summary[entry.name] = load_coverage_dir(
                cov_dir,
                manifest=manifest,
                config_name=entry.name,
                config_description=entry.description,
                compiler_ver=compiler_ver,
                llvm_cov_ver=llvm_cov_ver,
                mcdc_enabled=mcdc_effective,
                source_roots=(manifest.root.resolve(),),
            )

    primary_cfg = next(iter(configs_summary))
    summary = {
        "schema_version": 1,
        "counting_rules_version": COVERAGE_COUNTING_RULES_VERSION,
        "counting_rules": COVERAGE_COUNTING_RULES_ID,
        "project": manifest.project.name,
        "suite": "unit",
        "toolchain": eff_toolchain,
        "mcdc_enabled": mcdc_effective,
        "statement_policy": "per-instantiation",
        "branch_policy": "per-instantiation",
        "mcdc_policy": "per-instantiation",
        "git_commit": eff_git_commit,
        "git_dirty": eff_git_dirty,
        "compiler": compiler_ver,
        "llvm_cov": llvm_cov_ver,
        "primary_config": primary_cfg,
        "configs": configs_summary,
    }

    for cfg_name, cfg in configs_summary.items():
        t = cfg["totals"]
        print(
            f"[COV] {cfg_name:18s} | "
            f"Regions {_fmt_compact(t['regions']):>18s} | "
            f"Funcs {_fmt_compact(t['functions']):>14s} | "
            f"Lines {_fmt_compact(t['lines']):>18s} | "
            f"Branches {_fmt_compact(t['branches']):>18s} | "
            f"MC/DC {_fmt_compact(t['mcdc']):>15s}"
        )

    if (eff_baseline and write_baseline and check_baseline is None
            and eff_baseline.resolve() == write_baseline.resolve()):
        # An explicit refresh replaces the old rules, never compares the
        # just-written snapshot to itself or claims a successful ratchet.
        eff_baseline = None

    if write_baseline_md is not None:
        write_baseline_md.parent.mkdir(parents=True, exist_ok=True)
        write_baseline_md.write_text(render_markdown(summary), encoding="utf-8")
        print(f"Wrote Markdown baseline: {write_baseline_md}")

    exit_code = 0
    missing_sources_by_cfg: dict[str, list[str]] = {}
    uninstantiated_by_cfg: dict[str, list[dict[str, Any]]] = {}
    threshold_failures: list[str] = []
    baseline_ok: bool | None = None

    if cov_cfg.require_all_sources_mapped:
        for cfg_name, cfg in configs_summary.items():
            missing = _check_all_sources_mapped(manifest, cfg)
            if missing:
                missing_sources_by_cfg[cfg_name] = missing
                print(
                    f"ERROR: [{cfg_name}] source/header file(s) with executable code missing from coverage mapping: "
                    f"{missing}",
                    file=sys.stderr,
                )
                exit_code = 1

    if cov_cfg.check_uninstantiated_templates:
        for cfg_name, cfg in configs_summary.items():
            uninst = cfg.get("uninstantiated_templates") or []
            if uninst:
                uninstantiated_by_cfg[cfg_name] = uninst
                names = [f"{u['file']}:{u['decl_line']} ({u['name']})" for u in uninst]
                print(
                    f"ERROR: [{cfg_name}] uninstantiated template function/method(s) absent from coverage: "
                    f"{names}. Add explicit template instantiation(s) or call them in tests.",
                    file=sys.stderr,
                )
                exit_code = 1

    if eff_baseline is not None:
        baseline_ok = check_against_baseline(
            summary,
            eff_baseline,
            config_map=config_baseline_map,
            single_config_mode=single_config_mode,
        )
        if not baseline_ok:
            print("\nERROR: Coverage baseline check failed (regression or incompatible baseline).", file=sys.stderr)
            exit_code = 1

    for cfg_name, cfg in configs_summary.items():
        t = cfg["totals"]
        for metric, threshold in (
            ("regions", eff_min_region),
            ("lines", eff_min_line),
            ("branches", eff_min_branch),
            ("mcdc", eff_min_mcdc if mcdc_effective else None),
        ):
            if threshold is None:
                continue
            m = t[metric]
            if int(m["count"]) == 0:
                print(
                    f"[COV] [{cfg_name}] {metric}: n/a (0 instrumented items); "
                    f"threshold {threshold:.2f}% vacuously met."
                )
                continue
            if not _metric_meets_threshold(m, threshold):
                disp_pct = floor_percent(int(m["covered"]), int(m["count"]))
                raw_pct = min(99.9999, 100.0 * int(m["covered"]) / int(m["count"])) if int(m["missed"]) > 0 else 100.0
                msg = (
                    f"[{cfg_name}] {metric} coverage {m['covered']}/{m['count']} "
                    f"({raw_pct:.4f}%, floored={disp_pct:.2f}%, missed={m['missed']}) < required {threshold:.2f}%"
                )
                threshold_failures.append(msg)
                print(f"ERROR: {msg}", file=sys.stderr)
                exit_code = 1

    if write_baseline is not None and exit_code == 0:
        write_baseline.parent.mkdir(parents=True, exist_ok=True)
        write_baseline.write_text(
            json.dumps(build_baseline_payload(summary), indent=2) + "\n", encoding="utf-8"
        )
        print(f"Wrote JSON baseline    : {write_baseline}")

    if from_dir is not None:
        print("[COV] Offline analysis only. Live coverage evidence remains unchanged.")
        return exit_code

    for cdir, cfg in zip(cov_dirs_written, configs_summary.values(), strict=True):
        if cfg["warnings"]:
            with (cdir / "report.txt").open("a", encoding="utf-8") as report:
                for warning in cfg["warnings"]:
                    report.write(f"\nWARNING: {warning}\n")
            summary_path = cdir / "summary.json"
            if summary_path.is_file():
                raw_summary = json.loads(summary_path.read_text(encoding="utf-8"))
                raw_summary["sfwa_warnings"] = cfg["warnings"]
                summary_path.write_text(json.dumps(raw_summary, indent=2) + "\n", encoding="utf-8")

    # Emit live coverage_result.json into every coverage output directory for scorecard & release-pack (S3).
    result_payload = {
        "schema_version": 2,
        "counting_rules_version": COVERAGE_COUNTING_RULES_VERSION,
        "counting_rules": COVERAGE_COUNTING_RULES_ID,
        "project": manifest.project.name,
        "mode": cov_cfg.mode,
        "toolchain": eff_toolchain,
        "status": "PASS" if exit_code == 0 else "FAIL",
        "git_commit": eff_git_commit,
        "git_dirty": eff_git_dirty,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "compiler": compiler_ver,
        "llvm_cov": llvm_cov_ver,
        "mcdc_enabled": mcdc_effective,
        "statement_policy": "per-instantiation",
        "branch_policy": "per-instantiation",
        "mcdc_policy": "per-instantiation",
        "primary_config": primary_cfg,
        "thresholds": {
            "min_region": eff_min_region,
            "min_line": eff_min_line,
            "min_branch": eff_min_branch,
            "min_mcdc": eff_min_mcdc if mcdc_effective else None,
        },
        "missing_sources": missing_sources_by_cfg,
        "uninstantiated_templates": uninstantiated_by_cfg,
        "baseline_ok": baseline_ok,
        "threshold_failures": threshold_failures,
        "warnings": {name: cfg["warnings"] for name, cfg in configs_summary.items() if cfg["warnings"]},
        "export_sha256": exports,
        "configs": build_baseline_payload(summary)["configs"],
    }
    stamp(manifest, "coverage", result_payload, revision=revision, inputs=inputs)
    for cdir in cov_dirs_written:
        try:
            cdir.mkdir(parents=True, exist_ok=True)
            (cdir / "coverage_result.json").write_text(
                json.dumps(result_payload, indent=2) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            raise RuntimeError(f"Cannot write live coverage evidence in {cdir}: {exc}") from exc

    return exit_code
