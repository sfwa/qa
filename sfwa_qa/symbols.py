"""Embedded cross-compilation and forbidden symbol verification."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import CONFIGS_DIR
from .coverage import get_git_commit, is_git_dirty
from .evidence import evaluate, file_digest, stamp
from .manifest import Manifest, ManifestError

_GLOB_CHARS = frozenset({"*", "?", "["})


def resolve_artifacts(build_dir: Path, patterns: tuple[str, ...]) -> list[Path]:
    """Every configured pattern describes required evidence. Never substitute a different artifact."""
    matches: dict[Path, None] = {}
    for pattern in patterns:
        paths = [p.resolve() for p in sorted(build_dir.glob(pattern)) if p.is_file()]
        if not paths:
            raise RuntimeError(f"No build artifacts matched embedded.artifacts pattern {pattern!r} in {build_dir}")
        for path in paths:
            if not path.is_relative_to(build_dir.resolve()):
                raise RuntimeError(f"Artifact outside build directory: {path}")
            matches[path] = None
    return list(matches)


def load_symbol_profiles(path: Path | None = None) -> dict[str, dict[str, Any]]:
    prof_path = path or (CONFIGS_DIR / "forbidden-symbols.json")
    data = json.loads(prof_path.read_text(encoding="utf-8"))
    profiles = data.get("profiles")
    if not isinstance(profiles, dict):
        raise ManifestError(f"Invalid forbidden-symbols.json at {prof_path}")
    return profiles


def resolve_forbidden_symbols(
    profile_names: tuple[str, ...],
    extra_symbols: tuple[str, ...] = (),
) -> tuple[set[str], dict[str, str]]:
    """Return (forbidden_symbol_or_pattern_set, symbol_or_pattern_to_profile_map)."""
    profiles = load_symbol_profiles()
    forbidden: set[str] = set()
    origin: dict[str, str] = {}
    for pname in profile_names:
        if pname not in profiles:
            raise ManifestError(
                f"Unknown forbidden symbol profile {pname!r} (valid: {sorted(profiles)})"
            )
        for sym in profiles[pname]["symbols"]:
            forbidden.add(sym)
            origin.setdefault(sym, pname)
    for sym in extra_symbols:
        forbidden.add(sym)
        origin.setdefault(sym, "repo-extra")
    return forbidden, origin


def _match_forbidden_symbol(
    sym: str,
    exact_forbidden: set[str],
    glob_patterns: list[str],
) -> str | None:
    """Return matching rule/pattern if `sym` is forbidden, else None."""
    if sym in exact_forbidden:
        return sym
    for pat in glob_patterns:
        if fnmatch.fnmatchcase(sym, pat):
            return pat
    # Handle Mach-O single-leading-underscore C ABI prefix (e.g. `_malloc` -> `malloc`)
    # without stripping leading underscores from Itanium C++ / AEABI / reentrant symbols.
    if sym.startswith("_") and not sym.startswith("__"):
        unprefixed = sym[1:]
        if unprefixed in exact_forbidden:
            return unprefixed
        for pat in glob_patterns:
            if not pat.startswith("_") and fnmatch.fnmatchcase(unprefixed, pat):
                return pat
    return None


def check_artifacts_symbols(
    artifacts: list[Path],
    *,
    nm_tool: str = "arm-none-eabi-nm",
    profiles: tuple[str, ...] = (),
    extra_symbols: tuple[str, ...] = (),
    forbid_all_undefined: bool = False,
    allow_undefined: tuple[str, ...] = (),
) -> list[dict[str, str]]:
    """Inspect imports and linked definitions. A resolved allocator can still consume heap."""
    nm_bin = shutil.which(nm_tool) or (nm_tool if Path(nm_tool).is_file() else None)
    if nm_bin is None:
        raise RuntimeError(f"Symbol inspection tool not found: {nm_tool!r}")
    if not artifacts:
        raise RuntimeError("No artifacts matched for symbol verification")

    forbidden, origin = resolve_forbidden_symbols(profiles, extra_symbols)
    exact_forbidden = {s for s in forbidden if not any(ch in s for ch in _GLOB_CHARS)}
    glob_patterns = sorted(s for s in forbidden if any(ch in s for ch in _GLOB_CHARS))
    allowed_set = set(allow_undefined)
    violations: list[dict[str, str]] = []

    for artifact in artifacts:
        if not artifact.is_file():
            raise RuntimeError(f"Artifact not found: {artifact}")
        # A linked ELF can resolve every reference statically. Inspect the entire
        # symbol table, retaining the distinction for --no-undefined.
        res = subprocess.run(
            [nm_bin, str(artifact)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0 or res.stderr.strip():
            raise RuntimeError(
                f"{nm_bin} {artifact} could not verify all symbols (exit {res.returncode}):\n{res.stderr.strip()}"
            )
        current_member = artifact.name
        inspected = 0
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.endswith(":"):
                current_member = line[:-1]
                continue
            entry = re.fullmatch(r"(?:[a-fA-F0-9]+\s+)?([a-zA-Z?])\s+(.+)", line)
            if not entry:
                raise RuntimeError(f"Unrecognized nm output for {artifact}: {line}")
            inspected += 1
            symbol_type, raw_symbol = entry.groups()
            # GNU versioned imports such as malloc@GLIBC_2.2.5 and exports @@VERSION.
            sym = raw_symbol.partition("@")[0]
            matched_rule = _match_forbidden_symbol(sym, exact_forbidden, glob_patterns)
            if matched_rule is None and raw_symbol != sym:
                matched_rule = _match_forbidden_symbol(raw_symbol, exact_forbidden, glob_patterns)
            if matched_rule is not None:
                violations.append(
                    {
                        "artifact": str(artifact),
                        "member": current_member,
                        "symbol": sym,
                        "pattern": matched_rule,
                        "profile": origin.get(matched_rule, "forbidden"),
                    }
                )
            elif (forbid_all_undefined and symbol_type in ("U", "w", "v")
                  and sym not in allowed_set and raw_symbol not in allowed_set):
                violations.append(
                    {
                        "artifact": str(artifact),
                        "member": current_member,
                        "symbol": sym,
                        "pattern": "*",
                        "profile": "no-undefined",
                    }
                )
        if not inspected:
            raise RuntimeError(f"No symbols available to verify in {artifact}. Supply unstripped artifacts.")
    return violations


def run_embedded_check(
    manifest: Manifest,
    *,
    build_dir: Path | None = None,
    out_dir: Path | None = None,
    cmake: str = "cmake",
) -> int:
    emb = manifest.embedded
    if not emb.enabled:
        print(f"[EMBEDDED] Disabled in {manifest.path}; skipping.")
        return 0
    check_symbols = bool(emb.forbidden_profiles or emb.extra_forbidden_symbols)
    if check_symbols and not emb.artifacts:
        raise ManifestError("embedded.artifacts is required for forbidden symbol checks")

    bdir = (build_dir or (manifest.root / f"build-{emb.name}")).resolve()
    cmake_bin = shutil.which(cmake) or (cmake if Path(cmake).is_file() else None)
    if cmake_bin is None:
        raise RuntimeError(f"CMake executable not found: {cmake!r}")

    cc_bin = shutil.which(emb.c_compiler) or (emb.c_compiler if Path(emb.c_compiler).is_file() else None)
    cxx_bin = shutil.which(emb.cxx_compiler) or (emb.cxx_compiler if Path(emb.cxx_compiler).is_file() else None)
    if manifest.project.has_c and cc_bin is None:
        raise RuntimeError(f"Embedded C compiler not found: {emb.c_compiler!r}")
    if manifest.project.has_cpp and cxx_bin is None:
        raise RuntimeError(f"Embedded C++ compiler not found: {emb.cxx_compiler!r}")

    cfg_cmd = [
        cmake_bin,
        "-S",
        str(manifest.root),
        "-B",
        str(bdir),
        "-DCMAKE_SYSTEM_NAME=Generic",
        "-DCMAKE_SYSTEM_PROCESSOR=arm",
        "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
    ]
    if cc_bin:
        cfg_cmd.append(f"-DCMAKE_C_COMPILER={cc_bin}")
    if cxx_bin:
        cfg_cmd.append(f"-DCMAKE_CXX_COMPILER={cxx_bin}")
    if emb.c_flags:
        cfg_cmd.append(f"-DCMAKE_C_FLAGS={emb.c_flags}")
    if emb.cxx_flags:
        cfg_cmd.append(f"-DCMAKE_CXX_FLAGS={emb.cxx_flags}")
    cfg_cmd.extend(manifest.build_cmake_args)
    cfg_cmd.extend(emb.cmake_args)

    print(f"[EMBEDDED] Configuring {emb.name} in {bdir}")
    subprocess.run(cfg_cmd, check=True)

    build_cmd = [cmake_bin, "--build", str(bdir), "--parallel", str(os.cpu_count() or 2)]
    for target in emb.build_targets:
        build_cmd.extend(["--target", target])
    subprocess.run(build_cmd, check=True)

    direct_objects: set[Path] = set()
    for cc in emb.compile_checks:
        src_path = manifest.root / cc.source
        if not src_path.is_file():
            raise RuntimeError(f"Embedded compile_check source not found: {src_path}")
        out_obj = bdir / f"{src_path.stem}.o"
        if out_obj in direct_objects:
            raise ManifestError(f"Duplicate compile_check object name {out_obj.name}")
        direct_objects.add(out_obj)
        compiler = cxx_bin if cc.lang == "cxx" else cc_bin
        assert compiler is not None
        base_flags = shlex.split(emb.cxx_flags if cc.lang == "cxx" else emb.c_flags)
        cmd = [
            compiler,
            f"-std={cc.std}",
            *base_flags,
            *cc.extra_flags,
            "-c",
            str(src_path),
            "-o",
            str(out_obj),
        ]
        print(f"[EMBEDDED] Compile check: {cc.source} -> {out_obj.name}")
        subprocess.run(cmd, cwd=str(manifest.root), check=True)

    matched_artifacts = resolve_artifacts(bdir, emb.artifacts)
    violations: list[dict[str, str]] = []
    if check_symbols:
        print(
            f"[EMBEDDED] Checking {len(matched_artifacts)} artifact(s) against profiles "
            f"{list(emb.forbidden_profiles)}"
        )
        violations = check_artifacts_symbols(
            matched_artifacts,
            nm_tool=emb.nm_tool,
            profiles=emb.forbidden_profiles,
            extra_symbols=emb.extra_forbidden_symbols,
        )

    def _profile_verified(profile_name: str) -> bool | None:
        if not matched_artifacts or profile_name not in emb.forbidden_profiles:
            return None
        return not any(v.get("profile") == profile_name for v in violations)

    odir = (out_dir or (bdir / "embedded")).resolve()
    odir.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "schema_version": 1,
        "status": "PASS" if not violations else "FAIL",
        "project": manifest.project.name,
        "target": emb.name,
        "git_commit": get_git_commit(manifest.root),
        "git_dirty": is_git_dirty(manifest.root),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profiles": list(emb.forbidden_profiles),
        "artifacts_checked": [p.relative_to(bdir).as_posix() for p in matched_artifacts] if check_symbols else [],
        "artifact_sha256": {p.relative_to(bdir).as_posix(): file_digest(p) for p in matched_artifacts},
        "zero_heap": _profile_verified("zero-heap"),
        "no_libm": _profile_verified("no-libm"),
        "no_exceptions": _profile_verified("no-exceptions"),
        "no_double_softfloat": _profile_verified("no-double-softfloat"),
        "violations": violations,
    }
    stamp(manifest, "embedded", report)
    (odir / "embedded.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[EMBEDDED] Wrote {odir / 'embedded.json'}")

    if violations:
        print("\nERROR: Forbidden symbols detected in embedded build:", flush=True)
        for v in violations:
            print(
                f"  - [{v['profile']}] {v['symbol']} in {Path(v['artifact']).name} ({v['member']})",
                flush=True,
            )
    elif check_symbols:
        print(f"[EMBEDDED] PASS: 0 forbidden symbols across {len(matched_artifacts)} artifact(s).")
    return evaluate("embedded", report).exit_code
