"""Schema parsing and strict validation for `.sfwa-qa.toml` and `misra_deviations.toml`."""

from __future__ import annotations

import fnmatch
import math
import re
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

DEFAULT_TEST_FILES = tuple(f"{d}/**/*.{ext}" for d in ("tests", "test") for ext in ("c", "cc", "cpp", "cxx"))
VALID_LANGUAGES = frozenset({"c99", "c11", "c17", "c++17", "c++20"})
VALID_MODES = frozenset({"strict", "ratchet"})
VALID_COVERAGE_RUNNERS = frozenset({"ctest", "executable_target", "cmake_target"})
VALID_COVERAGE_TOOLCHAINS = frozenset({"clang", "gcc"})
VALID_C_STANDARDS = frozenset({"none", "c2012", "external-c2012"})
VALID_CPP_STANDARDS = frozenset({"none", "clang-tidy-safety", "external-cpp2023"})
VALID_HOST_COMPILERS = frozenset({"gcc", "clang"})


def match_rel_glob(rel_path: str, pattern: str) -> bool:
    """Segment-aware POSIX glob match where `*` and `?` never cross `/` (N16)."""
    norm_path = rel_path.replace("\\", "/").lstrip("./")
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    parts: list[str] = ["^"]
    i = 0
    n = len(norm_pat)
    while i < n:
        ch = norm_pat[i]
        if ch == "*":
            if i + 1 < n and norm_pat[i + 1] == "*":
                if i + 2 < n and norm_pat[i + 2] == "/":
                    parts.append("(?:.+/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and norm_pat[j] in ("!", "^"):
                j += 1
            if j < n and norm_pat[j] == "]":
                j += 1
            while j < n and norm_pat[j] != "]":
                j += 1
            if j >= n:
                parts.append(re.escape(ch))
                i += 1
            else:
                body = norm_pat[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                # Never match '/' inside a character class.
                if body.startswith("^"):
                    parts.append(f"[{body}/]")
                else:
                    parts.append(f"(?!/)([{body}])")
                i = j + 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.match("".join(parts), norm_path) is not None

# Official MISRA C:2012 (+ Amendment 1/2) Mandatory rules — cannot be deviated
# under MISRA Compliance:2020.
MISRA_C_2012_MANDATORY_RULES: frozenset[str] = frozenset(
    {
        "9.1",
        "12.5",
        "13.6",
        "17.3",
        "17.4",
        "17.6",
        "19.1",
        "21.13",
        "21.17",
        "21.18",
        "21.19",
        "21.20",
        "22.2",
        "22.4",
        "22.5",
        "22.6",
    }
)


def is_mandatory_misra_rule(rule_id: str) -> bool:
    """Return True if `rule_id` refers to a Mandatory MISRA C:2012 rule."""
    norm = rule_id.strip().lower()
    norm = re.sub(r"^misra[-_ ]?c(?:[-_: ]?(?:2012|2023))?[-_: ]+(?:rule[-_ ]+)?", "", norm)
    return norm in MISRA_C_2012_MANDATORY_RULES


class ManifestError(ValueError):
    """Raised when `.sfwa-qa.toml` or a deviation manifest fails validation."""


@dataclass(frozen=True)
class ProjectConfig:
    name: str
    languages: tuple[str, ...]
    sources: tuple[str, ...]
    exclude: tuple[str, ...] = ()

    @property
    def has_c(self) -> bool:
        return any(lang.startswith("c") and not lang.startswith("c++") for lang in self.languages)

    @property
    def has_cpp(self) -> bool:
        return any(lang.startswith("c++") for lang in self.languages)

    @property
    def c_std(self) -> str | None:
        for lang in self.languages:
            if lang in ("c99", "c11", "c17"):
                return lang
        return None

    @property
    def cpp_std(self) -> str | None:
        for lang in self.languages:
            if lang in ("c++17", "c++20"):
                return lang
        return None


@dataclass(frozen=True)
class CoverageMatrixEntry:
    name: str
    description: str = ""
    cmake_args: tuple[str, ...] = ()
    baseline_config: str | None = None
    ctest_regex: str | None = None
    build_targets: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoverageConfig:
    enabled: bool = True
    mode: str = "strict"
    toolchain: str = "clang"
    runner: str = "ctest"
    target: str | None = None
    build_targets: tuple[str, ...] = ()
    objects: tuple[str, ...] = ()
    ctest_regex: str | None = None
    defines: tuple[str, ...] = ()
    mcdc: bool = True
    min_region: float | None = 100.0
    min_line: float | None = 100.0
    min_branch: float | None = 100.0
    min_mcdc: float | None = 100.0
    baseline: str | None = "docs/coverage_baseline.json"
    baseline_md: str | None = "docs/coverage_baseline.md"
    cmake_args: tuple[str, ...] = ()
    require_all_sources_mapped: bool = True
    check_uninstantiated_templates: bool = True
    parallel_jobs: int | None = None
    configs: tuple[CoverageMatrixEntry, ...] = (CoverageMatrixEntry(name="default"),)


@dataclass(frozen=True)
class MisraConfig:
    enabled: bool = True
    mode: str = "strict"
    c_standard: str = "none"
    cpp_standard: str = "none"
    deviations: str | None = "docs/misra_deviations.toml"
    baseline: str | None = None
    sync_clang_tidy: str | None = None
    cmake_args: tuple[str, ...] = ()
    header_filter_extra: tuple[str, ...] = ()
    fail_on_stale_deviations: bool = True
    require_all_sources_analyzed: bool = True
    cppcheck_platform: str = "auto"
    fail_on_loose_baseline: bool = False
    unincluded_h_language: str = "auto"
    external_c_success_codes: tuple[int, ...] = (0,)
    external_cpp_success_codes: tuple[int, ...] = (0,)
    external_c_checker: tuple[str, ...] = ()
    external_c_sarif: str | None = None
    external_cpp_checker: tuple[str, ...] = ()
    external_cpp_sarif: str | None = None
    external_path_prefix_map: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class HostTestEntry:
    name: str
    compiler: str
    build_type: str = "Debug"
    cmake_args: tuple[str, ...] = ()
    build_targets: tuple[str, ...] = ()
    ctest_regex: str | None = None


@dataclass(frozen=True)
class CompileCheck:
    source: str
    lang: str = "cxx"
    std: str = "c++17"
    extra_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class EmbeddedConfig:
    enabled: bool = False
    name: str = "cortex-m7"
    c_compiler: str = "arm-none-eabi-gcc"
    cxx_compiler: str = "arm-none-eabi-g++"
    nm_tool: str = "arm-none-eabi-nm"
    c_flags: str = ""
    cxx_flags: str = ""
    cmake_args: tuple[str, ...] = ()
    build_targets: tuple[str, ...] = ()
    compile_checks: tuple[CompileCheck, ...] = ()
    artifacts: tuple[str, ...] = ()
    forbidden_profiles: tuple[str, ...] = ()
    extra_forbidden_symbols: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResourcesConfig:
    enabled: bool = False
    size_tool: str = "arm-none-eabi-size"
    readelf_tool: str = "arm-none-eabi-readelf"
    forbid_dynamic_stack: bool = True
    forbid_recursion: bool = True
    forbid_unbounded_calls: bool = True
    max_function_stack_bytes: int | None = None
    max_call_path_stack_bytes: int | None = None
    max_text_bytes: int | None = None
    max_rodata_bytes: int | None = None
    max_data_bytes: int | None = None
    max_bss_bytes: int | None = None
    max_flash_bytes: int | None = None
    max_ram_bytes: int | None = None
    external_stack_bounds: tuple[tuple[str, int], ...] = ()
    indirect_call_targets: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class PrequalConfig:
    spdx_license: str | None = None
    safety_manual: str | None = None
    spec_files: tuple[str, ...] = ("spec/**/*",)
    test_files: tuple[str, ...] = ("tests/**/*", "test/**/*")
    opr_safety_labels: tuple[str, ...] = ("safety-impact", "bug", "defect", "critical")


REQUIRED_SAFETY_MANUAL_HEADINGS: tuple[str, ...] = (
    "Scope & Pre-Qualification Boundary",
    "Target Environment & Compiler Constraints",
    "Execution, Concurrency & Timing Assumptions",
    "Memory & Resource Guarantees",
    "Input Validation & Defensive Preconditions",
    "Known Limitations, Deviations & Open Problem Reports",
    "Integrator Verification Responsibilities",
)


@dataclass(frozen=True)
class TraceConfig:
    enabled: bool = False
    specs: tuple[str, ...] = ("spec/reqs/*.toml",)
    test_files: tuple[str, ...] = DEFAULT_TEST_FILES
    test_exclude: tuple[str, ...] = ()
    require_robustness_tests: bool = True
    require_all_sources_traced: bool = True
    require_all_tests_traced: bool = True


@dataclass(frozen=True)
class TargetTestConfig:
    enabled: bool = False
    mode: str = "qemu_cortex_m"  # "qemu_cortex_m" | "custom_command"
    machine: str = "mps2-an500"
    cpu: str = "cortex-m7"
    qemu_bin: str = "qemu-system-arm"
    c_flags: str = ""
    cxx_flags: str = ""
    cmake_args: tuple[str, ...] = ()
    runner_target: str | None = None
    test_sources: tuple[str, ...] = ()
    library_targets: tuple[str, ...] = ()
    include_dirs: tuple[str, ...] = ("include",)
    trap_unaligned: bool = False
    trap_div_zero: bool = True
    use_rdimon: bool = True
    max_stack_hwm_bytes: int | None = None
    timeout_seconds: int = 60
    command: tuple[str, ...] = ()


@dataclass(frozen=True)
class CouplingConfig:
    enabled: bool = False
    require_all_controls_covered: bool = True
    forbid_mutable_globals: bool = True
    cmake_args: tuple[str, ...] = ()


@dataclass(frozen=True)
class Do332Config:
    enabled: bool = False
    deactivated_code: str | None = "docs/deactivated_code.toml"
    forbid_virtual_dispatch: bool = False
    forbid_rtti: bool = True
    forbid_exceptions: bool = True
    forbid_dynamic_cast: bool = True
    forbid_multiple_inheritance: bool = True
    forbid_init_array: bool = True
    max_inheritance_depth: int = 1
    fail_on_undocumented_ifdefs: bool = True
    fail_on_stale_deactivated: bool = True
    cmake_args: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScorecardConfig:
    enabled: bool = True
    default_dal: str = "A"


@dataclass(frozen=True)
class Manifest:
    root: Path
    path: Path
    project: ProjectConfig
    build_cmake_args: tuple[str, ...]
    coverage: CoverageConfig
    misra: MisraConfig
    host_tests: tuple[HostTestEntry, ...]
    embedded: EmbeddedConfig
    host_tests_enabled: bool = True
    resources: ResourcesConfig = field(default_factory=ResourcesConfig)
    prequal: PrequalConfig = field(default_factory=PrequalConfig)
    trace: TraceConfig = field(default_factory=TraceConfig)
    target_test: TargetTestConfig = field(default_factory=TargetTestConfig)
    coupling: CouplingConfig = field(default_factory=CouplingConfig)
    do332: Do332Config = field(default_factory=Do332Config)
    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)


@dataclass(frozen=True)
class Deviation:
    id: str
    rule: str
    files: tuple[str, ...]
    rationale: str
    mitigation: str
    approved_by: str
    lines: tuple[int, ...] = ()
    message_contains: str | None = None
    allow_unused: bool = False

    def matches(self, rel_file: str, rule_id: str, line: int | None, message: str) -> bool:
        if rule_id != self.rule:
            return False
        if not any(match_rel_glob(rel_file, pat) for pat in self.files):
            return False
        if self.lines and (line is None or line not in self.lines):
            return False
        if self.message_contains and self.message_contains not in message:
            return False
        return True


def _as_str_tuple(raw: Any, field_name: str, *, required: bool = False) -> tuple[str, ...]:
    if raw is None:
        if required:
            raise ManifestError(f"Missing required list field '{field_name}'")
        return ()
    if not isinstance(raw, list) or (required and not raw) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ManifestError(f"Field '{field_name}' must be a list of non-empty strings")
    return tuple(raw)


def _as_opt_str(raw: Any, field_name: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ManifestError(f"Field '{field_name}' must be a string")
    return raw.strip() or None


def _as_opt_float(raw: Any, field_name: str) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ManifestError(f"Field '{field_name}' must be a number")
    val = float(raw)
    if not math.isfinite(val) or val < 0.0 or val > 100.0:
        raise ManifestError(f"Field '{field_name}' must be between 0 and 100, got {val}")
    return val


def _success_codes(raw: dict, name: str) -> tuple[int, ...]:
    values = raw.get(name, [0])
    if not isinstance(values, list) or not values or any(type(n) is not int or not 0 <= n <= 255 for n in values):
        raise ManifestError(f"misra.{name} must contain process exit codes (0-255)")
    return tuple(dict.fromkeys(values))


def _check_table(raw: dict, name: str, schema: type) -> None:
    if not isinstance(raw, dict):
        raise ManifestError(f"{name} must be a table")
    known = {f.name: f.type for f in fields(schema)}
    for key, value in raw.items():
        field_type = known.get(key)
        if field_type is None:
            raise ManifestError(f"Unknown field {name}.{key}")
        scalar = {"bool": bool, "str": str, "int": int}.get(field_type)
        if scalar is not None and type(value) is not scalar:
            raise ManifestError(f"{name}.{key} must be {field_type}")


def _validate_schema(data: dict) -> None:
    sections = {"project": ProjectConfig, "coverage": CoverageConfig, "misra": MisraConfig,
                "trace": TraceConfig, "embedded": EmbeddedConfig, "resources": ResourcesConfig,
                "prequal": PrequalConfig, "target_test": TargetTestConfig, "do332": Do332Config,
                "coupling": CouplingConfig, "scorecard": ScorecardConfig}
    unknown = set(data) - sections.keys() - {"schema_version", "build", "host_tests"}
    if unknown:
        raise ManifestError(f"Unknown top-level keys: {sorted(unknown)}")
    build = data.get("build", {})
    if not isinstance(build, dict) or set(build) - {"cmake_args", "system"} or build.get("system", "cmake") != "cmake":
        raise ManifestError("[build] accepts only system = 'cmake' and cmake_args")
    host = data.get("host_tests", {})
    if not isinstance(host, dict) or set(host) - {"matrix", "enabled"} or type(host.get("enabled", True)) is not bool:
        raise ManifestError("[host_tests] accepts only a boolean enabled and a matrix")
    trace = data.get("trace")
    if isinstance(trace, dict):
        for old, current in (("requirements_glob", "specs"), ("test_sources", "test_files"), ("tests", "test_files")):
            if old in trace:
                if current in trace:
                    raise ManifestError(f"Conflicting trace keys {old} and {current}")
                trace[current] = trace.pop(old)
    cov = data.get("coverage")
    if isinstance(cov, dict) and "suite" in cov:
        if cov.pop("suite") != cov.get("runner", "ctest"):
            raise ManifestError("Legacy coverage.suite must agree with coverage.runner")
    for section, schema in sections.items():
        _check_table(data.get(section, {}), section, schema)
    for section, key, schema in (("coverage", "configs", CoverageMatrixEntry),
                                 ("host_tests", "matrix", HostTestEntry),
                                 ("embedded", "compile_checks", CompileCheck)):
        entries = data.get(section, {}).get(key, [])
        if not isinstance(entries, list):
            raise ManifestError(f"{section}.{key} must be an array of tables")
        for index, entry in enumerate(entries):
            _check_table(entry, f"{section}.{key}[{index}]", schema)
            if "name" in entry and ("--" in entry["name"] or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._+-]*", entry["name"])):
                raise ManifestError(f"Invalid matrix name {entry['name']!r}")


def load_manifest(manifest_path: Path) -> Manifest:
    path = manifest_path.resolve()
    if not path.is_file():
        raise ManifestError(f"Manifest not found: {path}")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"Failed to parse {path}: {exc}") from exc

    _validate_schema(data)
    schema_version = data.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise ManifestError(f"Unsupported or missing schema_version (expected 1, got {schema_version!r})")

    proj_raw = data.get("project")
    if not isinstance(proj_raw, dict):
        raise ManifestError("Missing required [project] table")
    proj_name = _as_opt_str(proj_raw.get("name"), "project.name")
    if not proj_name:
        raise ManifestError("Missing required 'project.name'")
    languages = _as_str_tuple(proj_raw.get("languages"), "project.languages", required=True)
    bad_langs = [lang for lang in languages if lang not in VALID_LANGUAGES]
    if bad_langs:
        raise ManifestError(f"Unsupported project.languages: {bad_langs} (valid: {sorted(VALID_LANGUAGES)})")
    sources = _as_str_tuple(proj_raw.get("sources"), "project.sources", required=True)
    exclude = _as_str_tuple(proj_raw.get("exclude"), "project.exclude")
    project = ProjectConfig(name=proj_name, languages=languages, sources=sources, exclude=exclude)

    build_raw = data.get("build", {})
    if not isinstance(build_raw, dict):
        raise ManifestError("[build] must be a table")
    build_cmake_args = _as_str_tuple(build_raw.get("cmake_args"), "build.cmake_args")

    cov_raw = data.get("coverage", {})
    if not isinstance(cov_raw, dict):
        raise ManifestError("[coverage] must be a table")
    cov_mode = cov_raw.get("mode", "strict")
    if cov_mode not in VALID_MODES:
        raise ManifestError(f"Invalid coverage.mode {cov_mode!r} (valid: {sorted(VALID_MODES)})")
    cov_toolchain = cov_raw.get("toolchain", "clang")
    if cov_toolchain not in VALID_COVERAGE_TOOLCHAINS:
        raise ManifestError(
            f"Invalid coverage.toolchain {cov_toolchain!r} (valid: {sorted(VALID_COVERAGE_TOOLCHAINS)})"
        )
    cov_runner = cov_raw.get("runner", "ctest")
    if cov_runner not in VALID_COVERAGE_RUNNERS:
        raise ManifestError(
            f"Invalid coverage.runner {cov_runner!r} (valid: {sorted(VALID_COVERAGE_RUNNERS)})"
        )
    cov_configs_raw = cov_raw.get("configs")
    cov_configs: list[CoverageMatrixEntry] = []
    if cov_configs_raw is None:
        cov_configs.append(CoverageMatrixEntry(name="default"))
    else:
        if not isinstance(cov_configs_raw, list) or not cov_configs_raw:
            raise ManifestError("coverage.configs must be a non-empty array of tables")
        seen_names: set[str] = set()
        for idx, item in enumerate(cov_configs_raw):
            if not isinstance(item, dict):
                raise ManifestError(f"coverage.configs[{idx}] must be a table")
            cname = _as_opt_str(item.get("name"), f"coverage.configs[{idx}].name")
            if not cname:
                raise ManifestError(f"coverage.configs[{idx}] missing 'name'")
            if cname in seen_names:
                raise ManifestError(f"Duplicate coverage config name: {cname!r}")
            seen_names.add(cname)
            cov_configs.append(
                CoverageMatrixEntry(
                    name=cname,
                    description=_as_opt_str(item.get("description"), f"coverage.configs[{idx}].description") or "",
                    cmake_args=_as_str_tuple(item.get("cmake_args"), f"coverage.configs[{idx}].cmake_args"),
                    baseline_config=_as_opt_str(
                        item.get("baseline_config"), f"coverage.configs[{idx}].baseline_config"
                    ),
                    ctest_regex=_as_opt_str(item.get("ctest_regex"), f"coverage.configs[{idx}].ctest_regex"),
                    build_targets=_as_str_tuple(
                        item.get("build_targets"), f"coverage.configs[{idx}].build_targets"
                    ),
                )
            )
    cov_target = _as_opt_str(cov_raw.get("target"), "coverage.target")
    if cov_runner in ("executable_target", "cmake_target") and not cov_target:
        raise ManifestError(f"coverage.runner={cov_runner!r} requires 'coverage.target'")
    cov_jobs_raw = cov_raw.get("parallel_jobs")
    cov_jobs: int | None = None
    if cov_jobs_raw is not None:
        if isinstance(cov_jobs_raw, bool) or not isinstance(cov_jobs_raw, int) or cov_jobs_raw < 1:
            raise ManifestError("Field 'coverage.parallel_jobs' must be a positive integer")
        cov_jobs = cov_jobs_raw
    coverage = CoverageConfig(
        enabled=bool(cov_raw.get("enabled", True)),
        mode=cov_mode,
        toolchain=cov_toolchain,
        runner=cov_runner,
        target=cov_target,
        build_targets=_as_str_tuple(cov_raw.get("build_targets"), "coverage.build_targets"),
        objects=_as_str_tuple(cov_raw.get("objects"), "coverage.objects"),
        ctest_regex=_as_opt_str(cov_raw.get("ctest_regex"), "coverage.ctest_regex"),
        defines=_as_str_tuple(cov_raw.get("defines"), "coverage.defines"),
        mcdc=bool(cov_raw.get("mcdc", True)),
        min_region=_as_opt_float(
            cov_raw.get("min_region", 100.0 if cov_mode == "strict" else None), "coverage.min_region"
        ),
        min_line=_as_opt_float(cov_raw.get("min_line", 100.0 if cov_mode == "strict" else None), "coverage.min_line"),
        min_branch=_as_opt_float(
            cov_raw.get("min_branch", 100.0 if cov_mode == "strict" else None), "coverage.min_branch"
        ),
        min_mcdc=_as_opt_float(cov_raw.get("min_mcdc", 100.0 if cov_mode == "strict" else None), "coverage.min_mcdc"),
        baseline=_as_opt_str(cov_raw.get("baseline", "docs/coverage_baseline.json"), "coverage.baseline"),
        baseline_md=_as_opt_str(cov_raw.get("baseline_md", "docs/coverage_baseline.md"), "coverage.baseline_md"),
        cmake_args=_as_str_tuple(cov_raw.get("cmake_args"), "coverage.cmake_args"),
        require_all_sources_mapped=bool(cov_raw.get("require_all_sources_mapped", True)),
        check_uninstantiated_templates=bool(cov_raw.get("check_uninstantiated_templates", True)),
        parallel_jobs=cov_jobs,
        configs=tuple(cov_configs),
    )

    misra_raw = data.get("misra", {})
    if not isinstance(misra_raw, dict):
        raise ManifestError("[misra] must be a table")
    misra_mode = misra_raw.get("mode", "strict")
    if misra_mode not in VALID_MODES:
        raise ManifestError(f"Invalid misra.mode {misra_mode!r} (valid: {sorted(VALID_MODES)})")
    c_std = misra_raw.get("c_standard", "c2012" if project.has_c else "none")
    cpp_std = misra_raw.get("cpp_standard", "clang-tidy-safety" if project.has_cpp else "none")
    if c_std == "c2023":
        raise ManifestError(
            "misra.c_standard='c2023' is not supported by open-source cppcheck (which checks MISRA C:2012 only). "
            "Use 'c2012', 'external-c2012', or 'none'."
        )
    if c_std not in VALID_C_STANDARDS:
        raise ManifestError(f"Invalid misra.c_standard {c_std!r} (valid: {sorted(VALID_C_STANDARDS)})")
    if cpp_std == "cpp2023":
        raise ManifestError(
            "misra.cpp_standard='cpp2023' has been renamed because the built-in clang-tidy baseline is not a "
            "certified MISRA C++:2023 checker. Use 'clang-tidy-safety' (DO-178C A-5.4 capped at PARTIAL; see "
            "configs/misra-cpp2023-coverage-matrix.md) or 'external-cpp2023' with misra.external_cpp_checker."
        )
    if cpp_std not in VALID_CPP_STANDARDS:
        raise ManifestError(f"Invalid misra.cpp_standard {cpp_std!r} (valid: {sorted(VALID_CPP_STANDARDS)})")
    unincl_h_lang = _as_opt_str(misra_raw.get("unincluded_h_language"), "misra.unincluded_h_language") or "auto"
    if unincl_h_lang not in ("auto", "c", "cpp"):
        raise ManifestError(f"Invalid misra.unincluded_h_language {unincl_h_lang!r} (valid: ['auto', 'c', 'cpp'])")
    ext_map_raw = misra_raw.get("external_path_prefix_map", {})
    if not isinstance(ext_map_raw, dict):
        raise ManifestError("Field 'misra.external_path_prefix_map' must be a table of {prefix = replacement}")
    ext_path_map: list[tuple[str, str]] = []
    for k, v in ext_map_raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
            raise ManifestError("Entries in 'misra.external_path_prefix_map' must be non-empty string -> string")
        ext_path_map.append((k.strip(), v.strip()))
    external_c_checker = _as_str_tuple(misra_raw.get("external_c_checker"), "misra.external_c_checker")
    external_c_sarif = _as_opt_str(misra_raw.get("external_c_sarif"), "misra.external_c_sarif")
    external_cpp_checker = _as_str_tuple(misra_raw.get("external_cpp_checker"), "misra.external_cpp_checker")
    external_cpp_sarif = _as_opt_str(misra_raw.get("external_cpp_sarif"), "misra.external_cpp_sarif")
    misra = MisraConfig(
        enabled=bool(misra_raw.get("enabled", True)),
        mode=misra_mode,
        c_standard=c_std,
        cpp_standard=cpp_std,
        deviations=_as_opt_str(misra_raw.get("deviations", "docs/misra_deviations.toml"), "misra.deviations"),
        baseline=_as_opt_str(misra_raw.get("baseline"), "misra.baseline"),
        sync_clang_tidy=_as_opt_str(misra_raw.get("sync_clang_tidy"), "misra.sync_clang_tidy"),
        cmake_args=_as_str_tuple(misra_raw.get("cmake_args"), "misra.cmake_args"),
        header_filter_extra=_as_str_tuple(misra_raw.get("header_filter_extra"), "misra.header_filter_extra"),
        fail_on_stale_deviations=bool(misra_raw.get("fail_on_stale_deviations", True)),
        require_all_sources_analyzed=bool(misra_raw.get("require_all_sources_analyzed", True)),
        cppcheck_platform=_as_opt_str(misra_raw.get("cppcheck_platform"), "misra.cppcheck_platform") or "auto",
        fail_on_loose_baseline=bool(misra_raw.get("fail_on_loose_baseline", False)),
        unincluded_h_language=unincl_h_lang,
        external_c_success_codes=_success_codes(misra_raw, "external_c_success_codes"),
        external_cpp_success_codes=_success_codes(misra_raw, "external_cpp_success_codes"),
        external_c_checker=external_c_checker,
        external_c_sarif=external_c_sarif,
        external_cpp_checker=external_cpp_checker,
        external_cpp_sarif=external_cpp_sarif,
        external_path_prefix_map=tuple(ext_path_map),
    )
    if misra.enabled and misra.mode == "ratchet" and not misra.baseline:
        raise ManifestError("misra.mode='ratchet' requires 'misra.baseline' path")
    if misra.enabled and misra.c_standard == "external-c2012" and not misra.external_c_checker:
        raise ManifestError(
            "misra.c_standard='external-c2012' requires non-empty 'misra.external_c_checker' command"
        )
    if misra.enabled and misra.cpp_standard == "external-cpp2023" and not misra.external_cpp_checker:
        raise ManifestError(
            "misra.cpp_standard='external-cpp2023' requires non-empty 'misra.external_cpp_checker' command"
        )

    host_raw = data.get("host_tests", {})
    if not isinstance(host_raw, dict):
        raise ManifestError("[host_tests] must be a table")
    host_entries: list[HostTestEntry] = []
    for idx, item in enumerate(host_raw.get("matrix", [])):
        if not isinstance(item, dict):
            raise ManifestError(f"host_tests.matrix[{idx}] must be a table")
        hname = _as_opt_str(item.get("name"), f"host_tests.matrix[{idx}].name")
        hcomp = _as_opt_str(item.get("compiler"), f"host_tests.matrix[{idx}].compiler")
        if not hname or not hcomp:
            raise ManifestError(f"host_tests.matrix[{idx}] requires 'name' and 'compiler'")
        if hcomp not in VALID_HOST_COMPILERS:
            raise ManifestError(
                f"host_tests.matrix[{idx}].compiler must be one of {sorted(VALID_HOST_COMPILERS)}, got {hcomp!r}"
            )
        if any(entry.name == hname for entry in host_entries):
            raise ManifestError(f"Duplicate host_tests.matrix name {hname!r}")
        host_entries.append(
            HostTestEntry(
                name=hname,
                compiler=hcomp,
                build_type=_as_opt_str(item.get("build_type"), f"host_tests.matrix[{idx}].build_type") or "Debug",
                cmake_args=_as_str_tuple(item.get("cmake_args"), f"host_tests.matrix[{idx}].cmake_args"),
                build_targets=_as_str_tuple(item.get("build_targets"), f"host_tests.matrix[{idx}].build_targets"),
                ctest_regex=_as_opt_str(item.get("ctest_regex"), f"host_tests.matrix[{idx}].ctest_regex"),
            )
        )

    emb_raw = data.get("embedded", {})
    if not isinstance(emb_raw, dict):
        raise ManifestError("[embedded] must be a table")
    compile_checks: list[CompileCheck] = []
    for idx, cc_item in enumerate(emb_raw.get("compile_checks", [])):
        if not isinstance(cc_item, dict):
            raise ManifestError(f"embedded.compile_checks[{idx}] must be a table")
        src = _as_opt_str(cc_item.get("source"), f"embedded.compile_checks[{idx}].source")
        if not src:
            raise ManifestError(f"embedded.compile_checks[{idx}] requires 'source'")
        lang = _as_opt_str(cc_item.get("lang"), f"embedded.compile_checks[{idx}].lang") or "cxx"
        if lang not in ("c", "cxx"):
            raise ManifestError(f"embedded.compile_checks[{idx}].lang must be 'c' or 'cxx'")
        compile_checks.append(
            CompileCheck(
                source=src,
                lang=lang,
                std=_as_opt_str(cc_item.get("std"), f"embedded.compile_checks[{idx}].std") or ("c++17" if lang == "cxx" else "c99"),
                extra_flags=_as_str_tuple(cc_item.get("extra_flags"), f"embedded.compile_checks[{idx}].extra_flags"),
            )
        )
    embedded = EmbeddedConfig(
        enabled=bool(emb_raw.get("enabled", False)),
        name=_as_opt_str(emb_raw.get("name"), "embedded.name") or "cortex-m7",
        c_compiler=_as_opt_str(emb_raw.get("c_compiler"), "embedded.c_compiler") or "arm-none-eabi-gcc",
        cxx_compiler=_as_opt_str(emb_raw.get("cxx_compiler"), "embedded.cxx_compiler") or "arm-none-eabi-g++",
        nm_tool=_as_opt_str(emb_raw.get("nm_tool"), "embedded.nm_tool") or "arm-none-eabi-nm",
        c_flags=_as_opt_str(emb_raw.get("c_flags"), "embedded.c_flags") or "",
        cxx_flags=_as_opt_str(emb_raw.get("cxx_flags"), "embedded.cxx_flags") or "",
        cmake_args=_as_str_tuple(emb_raw.get("cmake_args"), "embedded.cmake_args"),
        build_targets=_as_str_tuple(emb_raw.get("build_targets"), "embedded.build_targets"),
        compile_checks=tuple(compile_checks),
        artifacts=_as_str_tuple(emb_raw.get("artifacts"), "embedded.artifacts"),
        forbidden_profiles=_as_str_tuple(emb_raw.get("forbidden_profiles"), "embedded.forbidden_profiles"),
        extra_forbidden_symbols=_as_str_tuple(
            emb_raw.get("extra_forbidden_symbols"), "embedded.extra_forbidden_symbols"
        ),
    )

    res_raw = data.get("resources", {})
    if not isinstance(res_raw, dict):
        raise ManifestError("[resources] must be a table")

    def _opt_nonneg_int(val: Any, fname: str) -> int | None:
        if val is None:
            return None
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ManifestError(f"Field '{fname}' must be a non-negative integer")
        return val

    ext_bounds_raw = res_raw.get("external_stack_bounds", {})
    if not isinstance(ext_bounds_raw, dict):
        raise ManifestError("resources.external_stack_bounds must be a table mapping symbol -> bytes")
    ext_bounds: list[tuple[str, int]] = []
    for k, v in sorted(ext_bounds_raw.items()):
        bv = _opt_nonneg_int(v, f"resources.external_stack_bounds.{k}")
        assert bv is not None
        ext_bounds.append((str(k).strip(), bv))

    ind_targets_raw = res_raw.get("indirect_call_targets", {})
    if not isinstance(ind_targets_raw, dict):
        raise ManifestError("resources.indirect_call_targets must be a table mapping caller -> [callees]")
    ind_targets: list[tuple[str, tuple[str, ...]]] = []
    for k, v in sorted(ind_targets_raw.items()):
        callees = _as_str_tuple(v, f"resources.indirect_call_targets.{k}", required=True)
        ind_targets.append((str(k).strip(), callees))

    resources = ResourcesConfig(
        enabled=bool(res_raw.get("enabled", embedded.enabled)),
        size_tool=_as_opt_str(res_raw.get("size_tool"), "resources.size_tool") or "arm-none-eabi-size",
        readelf_tool=_as_opt_str(res_raw.get("readelf_tool"), "resources.readelf_tool") or "arm-none-eabi-readelf",
        forbid_dynamic_stack=bool(res_raw.get("forbid_dynamic_stack", True)),
        forbid_recursion=bool(res_raw.get("forbid_recursion", True)),
        forbid_unbounded_calls=bool(res_raw.get("forbid_unbounded_calls", True)),
        max_function_stack_bytes=_opt_nonneg_int(
            res_raw.get("max_function_stack_bytes"), "resources.max_function_stack_bytes"
        ),
        max_call_path_stack_bytes=_opt_nonneg_int(
            res_raw.get("max_call_path_stack_bytes"), "resources.max_call_path_stack_bytes"
        ),
        max_text_bytes=_opt_nonneg_int(res_raw.get("max_text_bytes"), "resources.max_text_bytes"),
        max_rodata_bytes=_opt_nonneg_int(res_raw.get("max_rodata_bytes"), "resources.max_rodata_bytes"),
        max_data_bytes=_opt_nonneg_int(res_raw.get("max_data_bytes"), "resources.max_data_bytes"),
        max_bss_bytes=_opt_nonneg_int(res_raw.get("max_bss_bytes"), "resources.max_bss_bytes"),
        max_flash_bytes=_opt_nonneg_int(res_raw.get("max_flash_bytes"), "resources.max_flash_bytes"),
        max_ram_bytes=_opt_nonneg_int(res_raw.get("max_ram_bytes"), "resources.max_ram_bytes"),
        external_stack_bounds=tuple(ext_bounds),
        indirect_call_targets=tuple(ind_targets),
    )

    pq_raw = data.get("prequal", {})
    if not isinstance(pq_raw, dict):
        raise ManifestError("[prequal] must be a table")
    prequal = PrequalConfig(
        spdx_license=_as_opt_str(pq_raw.get("spdx_license"), "prequal.spdx_license"),
        safety_manual=_as_opt_str(pq_raw.get("safety_manual"), "prequal.safety_manual"),
        spec_files=_as_str_tuple(pq_raw.get("spec_files"), "prequal.spec_files") or ("spec/**/*",),
        test_files=_as_str_tuple(pq_raw.get("test_files"), "prequal.test_files") or ("tests/**/*", "test/**/*"),
        opr_safety_labels=_as_str_tuple(pq_raw.get("opr_safety_labels"), "prequal.opr_safety_labels")
        or ("safety-impact", "bug", "defect", "critical"),
    )

    tr_raw = data.get("trace", {})
    if not isinstance(tr_raw, dict):
        raise ManifestError("[trace] must be a table")
    trace = TraceConfig(
        enabled=bool(tr_raw.get("enabled", False)),
        specs=_as_str_tuple(tr_raw.get("specs"), "trace.specs") or ("spec/reqs/*.toml",),
        test_files=_as_str_tuple(tr_raw.get("test_files"), "trace.test_files")
        or DEFAULT_TEST_FILES,
        test_exclude=_as_str_tuple(tr_raw.get("test_exclude"), "trace.test_exclude"),
        require_robustness_tests=bool(tr_raw.get("require_robustness_tests", True)),
        require_all_sources_traced=bool(tr_raw.get("require_all_sources_traced", True)),
        require_all_tests_traced=bool(tr_raw.get("require_all_tests_traced", True)),
    )

    tt_raw = data.get("target_test", {})
    if not isinstance(tt_raw, dict):
        raise ManifestError("[target_test] must be a table")
    tt_mode = tt_raw.get("mode", "qemu_cortex_m")
    if tt_mode not in ("qemu_cortex_m", "custom_command"):
        raise ManifestError(f"Invalid target_test.mode {tt_mode!r} (valid: qemu_cortex_m, custom_command)")
    target_test = TargetTestConfig(
        enabled=bool(tt_raw.get("enabled", False)),
        mode=tt_mode,
        machine=_as_opt_str(tt_raw.get("machine"), "target_test.machine") or "mps2-an500",
        cpu=_as_opt_str(tt_raw.get("cpu"), "target_test.cpu") or "cortex-m7",
        qemu_bin=_as_opt_str(tt_raw.get("qemu_bin"), "target_test.qemu_bin") or "qemu-system-arm",
        c_flags=_as_opt_str(tt_raw.get("c_flags"), "target_test.c_flags") or embedded.c_flags,
        cxx_flags=_as_opt_str(tt_raw.get("cxx_flags"), "target_test.cxx_flags") or embedded.cxx_flags,
        cmake_args=_as_str_tuple(tt_raw.get("cmake_args"), "target_test.cmake_args"),
        runner_target=_as_opt_str(tt_raw.get("runner_target"), "target_test.runner_target"),
        test_sources=_as_str_tuple(tt_raw.get("test_sources"), "target_test.test_sources"),
        library_targets=_as_str_tuple(tt_raw.get("library_targets"), "target_test.library_targets"),
        include_dirs=_as_str_tuple(tt_raw.get("include_dirs"), "target_test.include_dirs") or ("include",),
        trap_unaligned=bool(tt_raw.get("trap_unaligned", False)),
        trap_div_zero=bool(tt_raw.get("trap_div_zero", True)),
        use_rdimon=bool(tt_raw.get("use_rdimon", True)),
        max_stack_hwm_bytes=_opt_nonneg_int(tt_raw.get("max_stack_hwm_bytes"), "target_test.max_stack_hwm_bytes"),
        timeout_seconds=int(tt_raw.get("timeout_seconds", 60)),
        command=_as_str_tuple(tt_raw.get("command"), "target_test.command"),
    )
    if target_test.enabled and target_test.mode == "custom_command" and not target_test.command:
        raise ManifestError("target_test.mode='custom_command' requires non-empty 'target_test.command'")

    cp_raw = data.get("coupling", {})
    if not isinstance(cp_raw, dict):
        raise ManifestError("[coupling] must be a table")
    coupling = CouplingConfig(
        enabled=bool(cp_raw.get("enabled", False)),
        require_all_controls_covered=bool(cp_raw.get("require_all_controls_covered", True)),
        forbid_mutable_globals=bool(cp_raw.get("forbid_mutable_globals", True)),
        cmake_args=_as_str_tuple(cp_raw.get("cmake_args"), "coupling.cmake_args"),
    )

    d3_raw = data.get("do332", {})
    if not isinstance(d3_raw, dict):
        raise ManifestError("[do332] must be a table")
    do332 = Do332Config(
        enabled=bool(d3_raw.get("enabled", False)),
        deactivated_code=_as_opt_str(d3_raw.get("deactivated_code"), "do332.deactivated_code"),
        forbid_virtual_dispatch=d3_raw.get("forbid_virtual_dispatch", False),
        forbid_rtti=bool(d3_raw.get("forbid_rtti", True)),
        forbid_exceptions=bool(d3_raw.get("forbid_exceptions", True)),
        forbid_dynamic_cast=bool(d3_raw.get("forbid_dynamic_cast", True)),
        forbid_multiple_inheritance=bool(d3_raw.get("forbid_multiple_inheritance", True)),
        forbid_init_array=bool(d3_raw.get("forbid_init_array", True)),
        max_inheritance_depth=int(d3_raw.get("max_inheritance_depth", 1)),
        fail_on_undocumented_ifdefs=bool(d3_raw.get("fail_on_undocumented_ifdefs", True)),
        fail_on_stale_deactivated=bool(d3_raw.get("fail_on_stale_deactivated", True)),
        cmake_args=_as_str_tuple(d3_raw.get("cmake_args"), "do332.cmake_args"),
    )

    sc_raw = data.get("scorecard", {})
    if not isinstance(sc_raw, dict):
        raise ManifestError("[scorecard] must be a table")
    dal = str(sc_raw.get("default_dal", "A")).upper()
    if dal not in ("A", "B", "C", "D"):
        raise ManifestError(f"Invalid scorecard.default_dal {dal!r} (valid: A, B, C, D)")
    scorecard = ScorecardConfig(enabled=sc_raw.get("enabled", True), default_dal=dal)
    if embedded.enabled and (embedded.forbidden_profiles or embedded.extra_forbidden_symbols) and not embedded.artifacts:
        raise ManifestError("Embedded symbol policies require embedded.artifacts")
    if resources.enabled and not embedded.enabled:
        raise ManifestError("resources.enabled requires embedded.enabled")
    if embedded.forbidden_profiles:
        from .symbols import resolve_forbidden_symbols
        resolve_forbidden_symbols(embedded.forbidden_profiles, embedded.extra_forbidden_symbols)
    if len({d.split("=", 1)[0] for d in coverage.defines}) != len(coverage.defines):
        raise ManifestError("Duplicate names in coverage.defines")
    for define in coverage.defines:
        if not re.fullmatch(r"[A-Za-z_]\w*(?:=[^\s;]+)?", define):
            raise ManifestError(f"Invalid coverage.defines entry {define!r}, use NAME or NAME=value")
    if target_test.timeout_seconds <= 0 or do332.max_inheritance_depth < 0:
        raise ManifestError("target_test.timeout_seconds must be positive and do332.max_inheritance_depth non-negative")


    return Manifest(
        root=path.parent,
        path=path,
        project=project,
        build_cmake_args=build_cmake_args,
        coverage=coverage,
        misra=misra,
        host_tests=tuple(host_entries) if host_raw.get("enabled", True) else (),
        host_tests_enabled=host_raw.get("enabled", True),
        embedded=embedded,
        resources=resources,
        prequal=prequal,
        trace=trace,
        target_test=target_test,
        coupling=coupling,
        do332=do332,
        scorecard=scorecard,
    )


def validate_safety_manual(path: Path) -> None:
    """Ensure a configured AC 20-148 safety manual exists and contains all required headings."""
    if not path.is_file():
        raise ManifestError(f"Configured safety manual not found: {path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    headings = {
        line.lstrip("#").strip()
        for line in text.splitlines()
        if line.lstrip().startswith("## ")
    }
    missing = [h for h in REQUIRED_SAFETY_MANUAL_HEADINGS if h not in headings]
    if missing:
        raise ManifestError(
            f"Safety manual {path} is missing required AC 20-148 section heading(s): {missing}"
        )


def _is_repo_wide_file_pattern(pattern: str) -> bool:
    norm = pattern.strip().replace("\\", "/").lstrip("./")
    if not norm:
        return True
    if "**" in norm:
        return True
    if norm in ("*", "*/*", "*.*"):
        return True
    if norm.startswith("*/"):
        return True
    if all(ch in "*?/.[]" for ch in norm):
        return True
    # Reject directory-wide or extension-wide wildcards like `*.c`, `src/*`, `src/*.c`, `include/*.hpp`.
    basename = norm.rsplit("/", 1)[-1]
    if not basename or basename in ("*", "*.*") or basename.startswith("*."):
        return True
    if all(ch in "*?.[]" for ch in basename):
        return True
    return False


def load_deviations(path: Path) -> tuple[Deviation, ...]:
    if not path.is_file():
        raise ManifestError(f"MISRA deviation manifest not found: {path}")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"Failed to parse {path}: {exc}") from exc

    if data.get("schema_version") != 1:
        raise ManifestError(f"{path}: expected schema_version = 1")

    raw_list = data.get("deviation", [])
    if not isinstance(raw_list, list):
        raise ManifestError(f"{path}: [[deviation]] must be an array of tables")

    out: list[Deviation] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise ManifestError(f"{path}: deviation[{idx}] must be a table")
        _check_table(item, f"deviation[{idx}]", Deviation)
        if item.get("global_clang_tidy_disable"):
            raise ManifestError(
                f"{path}: deviation[{idx}] sets forbidden 'global_clang_tidy_disable = true'; "
                "deviations must scope to specific files and rules rather than disabling checks repo-wide"
            )
        dev_id = _as_opt_str(item.get("id"), f"deviation[{idx}].id")
        rule = _as_opt_str(item.get("rule"), f"deviation[{idx}].rule")
        rationale = _as_opt_str(item.get("rationale"), f"deviation[{idx}].rationale")
        mitigation = _as_opt_str(item.get("mitigation"), f"deviation[{idx}].mitigation")
        approved_by = _as_opt_str(item.get("approved_by"), f"deviation[{idx}].approved_by")
        files = _as_str_tuple(item.get("files"), f"deviation[{idx}].files", required=True)
        if not dev_id or not rule or not rationale or not mitigation or not approved_by:
            raise ManifestError(
                f"{path}: deviation[{idx}] requires non-empty id, rule, files, rationale, mitigation, and approved_by"
            )
        if any(ch in rule for ch in "*?[]"):
            raise ManifestError(
                f"{path}: deviation[{idx}] ({dev_id}) rule {rule!r} must be an exact rule identifier "
                "(wildcards are forbidden)"
            )
        if is_mandatory_misra_rule(rule):
            raise ManifestError(
                f"{path}: deviation[{idx}] ({dev_id}) attempts to deviate Mandatory MISRA rule {rule!r}, "
                "which is forbidden under MISRA Compliance:2020"
            )
        for fpat in files:
            if _is_repo_wide_file_pattern(fpat):
                raise ManifestError(
                    f"{path}: deviation[{idx}] ({dev_id}) uses forbidden repo-wide file pattern {fpat!r}; "
                    "scope deviations to specific source files or subdirectories"
                )
        if dev_id in seen_ids:
            raise ManifestError(f"{path}: duplicate deviation id {dev_id!r}")
        seen_ids.add(dev_id)

        raw_lines = item.get("lines")
        lines: tuple[int, ...] = ()
        if raw_lines is not None:
            if not isinstance(raw_lines, list) or not all(
                isinstance(n, int) and not isinstance(n, bool) and n > 0 for n in raw_lines
            ):
                raise ManifestError(f"{path}: deviation[{idx}].lines must be a list of positive integers")
            lines = tuple(raw_lines)

        out.append(
            Deviation(
                id=dev_id,
                rule=rule,
                files=files,
                rationale=rationale,
                mitigation=mitigation,
                approved_by=approved_by,
                lines=lines,
                message_contains=_as_opt_str(item.get("message_contains"), f"deviation[{idx}].message_contains"),
                allow_unused=bool(item.get("allow_unused", False)),
            )
        )
    return tuple(out)


def resolve_project_files(root: Path, sources: tuple[str, ...], exclude: tuple[str, ...] = ()) -> list[Path]:
    """Return sorted absolute paths matching `sources` globs while excluding `exclude` globs."""
    matched: dict[str, Path] = {}
    for pattern in sources:
        if Path(pattern).is_absolute() or ".." in Path(pattern).parts:
            raise ManifestError(f"Source glob must be project-relative: {pattern!r}")
        # A trailing ** matches directories only before Python 3.13.
        for candidate in root.glob(pattern + "/*" if pattern == "**" or pattern.endswith("/**") else pattern):
            if not candidate.is_file():
                continue
            if not candidate.resolve().is_relative_to(root.resolve()):
                raise ManifestError(f"Source resolves outside project: {candidate}")
            rel = candidate.resolve().relative_to(root.resolve()).as_posix()
            if any(fnmatch.fnmatchcase(rel, ex) for ex in exclude):
                continue
            matched[rel] = candidate.resolve()
    return [matched[k] for k in sorted(matched)]
