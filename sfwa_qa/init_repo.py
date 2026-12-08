"""Repository onboarding scaffolder (`sfwa-qa init`)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from . import CONFIGS_DIR
from .badges import DEFAULT_BADGE_SERVICE_URL, render_badge_markdown
from .manifest import VALID_COVERAGE_RUNNERS, VALID_LANGUAGES, ManifestError, load_manifest
from .sync import sync_repo_configs


def _infer_project_name(root: Path) -> str:
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            url = res.stdout.strip()
            m = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?$", url)
            if m:
                return m.group(1)
    except OSError:
        pass
    return f"sfwa/{root.resolve().name}"


def _infer_languages(root: Path) -> list[str]:
    has_c = False
    has_cpp = False
    for sub in ("src", "include"):
        d = root / sub
        if not d.is_dir():
            continue
        for p in d.rglob("*"):
            if not p.is_file():
                continue
            ext = p.suffix.lower()
            if ext == ".c":
                has_c = True
            elif ext in (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"):
                has_cpp = True
    langs: list[str] = []
    if has_c:
        langs.append("c11" if not has_cpp else "c99")
    if has_cpp or not langs:
        langs.append("c++17")
    return langs


def _write_if_allowed(path: Path, content: str, *, force: bool) -> bool:
    if path.exists() and not force:
        print(f"[INIT] skip (exists): {path}")
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    print(f"[INIT] wrote: {path}")
    return True


def _render_manifest(
    *,
    name: str,
    languages: list[str],
    runner: str,
    target: str | None,
    misra_mode: str,
    embedded: bool,
    prequal: bool,
    dal: str,
) -> str:
    has_c = any(l.startswith("c") and not l.startswith("c++") for l in languages)
    has_cpp = any(l.startswith("c++") for l in languages)

    sources: list[str] = []
    if has_c:
        sources.extend(["include/**/*.h", "src/**/*.c"])
    if has_cpp:
        sources.extend(["include/**/*.hpp", "src/**/*.cpp"])
    if not sources:
        sources = ["include/**/*.hpp", "src/**/*.cpp"]

    lines: list[str] = [
        "schema_version = 1",
        "",
        "[project]",
        f'name = "{name}"',
        "languages = [" + ", ".join(f'"{l}"' for l in languages) + "]",
        "sources = [",
        *[f'  "{s}",' for s in sources],
        "]",
        "exclude = []",
        "",
        "[build]",
        "cmake_args = []",
        "",
        "[coverage]",
        'mode = "strict"',
        f'runner = "{runner}"',
    ]
    if target:
        lines.append(f'target = "{target}"')
    lines.extend(
        [
            "mcdc = true",
            "min_region = 100.0",
            "min_line = 100.0",
            "min_branch = 100.0",
            "min_mcdc = 100.0",
            'baseline = "docs/coverage_baseline.json"',
            'baseline_md = "docs/coverage_baseline.md"',
            "require_all_sources_mapped = true",
            "check_uninstantiated_templates = true",
            "",
            "[misra]",
            f'mode = "{misra_mode}"',
            f'c_standard = "{"c2012" if has_c else "none"}"',
            f'cpp_standard = "{"clang-tidy-safety" if has_cpp else "none"}"',
            'deviations = "docs/misra_deviations.toml"',
            "require_all_sources_analyzed = true",
        ]
    )
    if misra_mode == "ratchet":
        lines.append('baseline = "docs/misra_baseline.json"')
    if has_cpp:
        lines.append('sync_clang_tidy = ".clang-tidy"')
    lines.extend(
        [
            "fail_on_stale_deviations = true",
            "",
            "[host_tests]",
            "[[host_tests.matrix]]",
            'name = "gcc-debug"',
            'compiler = "gcc"',
            'build_type = "Debug"',
            "",
            "[[host_tests.matrix]]",
            'name = "clang-release"',
            'compiler = "clang"',
            'build_type = "Release"',
        ]
    )

    if embedded:
        profiles = ['"zero-heap"', '"no-double-softfloat"']
        if has_cpp:
            profiles.insert(1, '"no-exceptions"')
        lines.extend(
            [
                "",
                "[embedded]",
                "enabled = true",
                'name = "cortex-m7"',
                'c_compiler = "arm-none-eabi-gcc"',
                'cxx_compiler = "arm-none-eabi-g++"',
                'nm_tool = "arm-none-eabi-nm"',
                'c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"',
                'cxx_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2 -fno-exceptions -fno-rtti -fno-threadsafe-statics"',
                'artifacts = ["lib*.a"]',
                f'forbidden_profiles = [{", ".join(profiles)}]',
                "",
                "[resources]",
                "enabled = true",
                'size_tool = "arm-none-eabi-size"',
                'readelf_tool = "arm-none-eabi-readelf"',
                "forbid_dynamic_stack = true",
                "forbid_recursion = true",
                "max_function_stack_bytes = 2048",
                "max_call_path_stack_bytes = 4096",
                "max_flash_bytes = 65536",
                "max_ram_bytes = 32768",
            ]
        )

    lines.extend(
        [
            "",
            "[prequal]",
            'spdx_license = "MIT"',
            'safety_manual = "docs/safety_manual.md"',
            'spec_files = ["spec/**"]',
            'test_files = ["tests/**"]',
            'opr_safety_labels = ["safety-impact", "bug", "defect", "critical"]',
        ]
    )

    if prequal:
        test_globs = []
        if has_c:
            test_globs.append('"tests/**/*.c"')
        if has_cpp:
            test_globs.append('"tests/**/*.cpp"')
        lines.extend(
            [
                "",
                "[trace]",
                "enabled = true",
                'specs = ["spec/reqs/*.toml"]',
                f'test_files = [{", ".join(test_globs)}]',
                "require_robustness_tests = true",
                "require_all_sources_traced = true",
                "require_all_tests_traced = true",
            ]
        )
        if embedded:
            lines.extend(
                [
                    "",
                    "[target_test]",
                    "enabled = false  # Set true and list bare-metal test_sources (or mode = \"custom_command\")",
                    'mode = "qemu_cortex_m"',
                    'machine = "mps2-an500"',
                    'cpu = "cortex-m7"',
                    'include_dirs = ["include"]',
                    "test_sources = []",
                    "trap_div_zero = true",
                    "trap_unaligned = false",
                    "use_rdimon = true",
                ]
            )
        lines.extend(
            [
                "",
                "[coupling]",
                "enabled = true",
                "require_all_controls_covered = true",
                "forbid_mutable_globals = true",
                "",
                "[do332]",
                "enabled = true",
                'deactivated_code = "docs/deactivated_code.toml"',
                "forbid_rtti = true",
                "forbid_exceptions = true",
                "forbid_dynamic_cast = true",
                "forbid_multiple_inheritance = true",
                "forbid_init_array = true",
                "max_inheritance_depth = 1",
                "fail_on_undocumented_ifdefs = true",
                "fail_on_stale_deactivated = true",
                "",
                "[scorecard]",
                f'default_dal = "{dal}"',
            ]
        )

    return "\n".join(lines) + "\n"


def _render_ci_workflow(*, embedded: bool, ci_ref: str, badges: bool = False) -> str:
    emb_line = "" if embedded else "\n      run_embedded: false"
    tags_line = '\n    tags: ["v*"]' if badges else ""
    badges_job = ""
    if badges:
        badges_job = (
            "\n"
            "  badges:\n"
            "    needs: qa\n"
            "    if: ${{ !cancelled() && github.event_name == 'push' && needs.qa.result != 'cancelled' && needs.qa.result != 'skipped' }}\n"
            "    permissions:\n"
            "      contents: read\n"
            "      id-token: write\n"
            f"    uses: sfwa/qa/.github/workflows/publish-badges.yml@{ci_ref}\n"
            "    with:\n"
            "      qa_result: ${{ needs.qa.result }}\n"
        )
    return (
        "name: CI\n\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]"
        f"{tags_line}\n"
        "  pull_request:\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  packages: read\n\n"
        "concurrency:\n"
        "  group: ci-${{ github.workflow }}-${{ github.ref }}\n"
        "  cancel-in-progress: true\n\n"
        "jobs:\n"
        "  qa:\n"
        f"    uses: sfwa/qa/.github/workflows/embedded-qa.yml@{ci_ref}\n"
        "    with:\n"
        "      coverage_configs: '[\"default\"]'"
        f"{emb_line}\n"
        f"{badges_job}"
    )


def _render_deviations_stub() -> str:
    return (
        "# Audited MISRA-C / C++ safety deviations for this repository.\n"
        "# Every entry must specify an exact rule ID (no wildcards), scoped file path(s),\n"
        "# rationale, mitigation, and approved_by. Mandatory MISRA C:2012 rules cannot be deviated.\n"
        "# Every entry must match at least one finding (CI fails on stale deviations).\n"
        "schema_version = 1\n\n"
        "# Example:\n"
        "# [[deviation]]\n"
        '# id = "DEV-001"\n'
        '# rule = "misra-c2012-8.7"\n'
        '# files = ["src/api.c"]\n'
        '# rationale = "Public library entry point called by external firmware."\n'
        '# mitigation = "Declared in include/api.h and covered by unit tests."\n'
        '# approved_by = "Safety Engineer <name@example.org>"\n'
    )


def _render_deactivated_stub() -> str:
    return (
        "# DO-178C 6.4.4.3.d Deactivated Code & Compile-Time Configuration Registry.\n"
        "# Register any non-guard #if/#ifdef directives or CMake build options here.\n"
        "schema_version = 1\n\n"
        "# Example:\n"
        "# [[entry]]\n"
        '# id = "DEACT-001"\n'
        '# kind = "compile_option"\n'
        '# symbol = "MY_LIB_NO_EXCEPTIONS"\n'
        '# files = ["CMakeLists.txt"]\n'
        '# rationale = "Disables C++ exceptions/RTTI for bare-metal flight builds."\n'
        '# verification = "Verified in both default and no-exceptions coverage configs."\n'
    )


def _render_req_stub(name: str) -> str:
    return (
        f"# Requirements specification for {name} (DO-178C bidirectional RTM).\n"
        "# Tag sources with `// @implements REQ-001` and tests with `// @verifies REQ-001 [normal, robustness]`.\n"
        "schema_version = 1\n\n"
        "[[requirement]]\n"
        'id = "REQ-001"\n'
        'level = "HLR"\n'
        'title = "Replace with first high-level requirement"\n'
        'text = "The library shall ..."\n'
        'rationale = "Trace component behavior to specifications and verification tests."\n'
        'verification = ["test"]\n'
        'test_types = ["normal", "robustness"]\n\n'
        "[[requirement]]\n"
        'id = "CON-001"\n'
        'level = "CON"\n'
        'title = "Integrator verification responsibility"\n'
        'text = "The certification applicant owns target-hardware execution and DO-330 tool qualification."\n'
        'verification = ["inspection"]\n'
    )


def _render_template_instantiation_stub(name: str) -> str:
    return (
        f"// Explicit template instantiation translation unit for {name}.\n"
        "// Required so Clang coverage + MC/DC instruments every member of every public\n"
        "// class template rather than silently omitting uninstantiated members (R1).\n"
        "//\n"
        "// Example:\n"
        "//   #include \"my_lib/filter.hpp\"\n"
        "//   template class my_lib::Filter<float>;\n"
    )


def run_init(
    root: Path,
    *,
    manifest_path: Path,
    name: str | None = None,
    languages: list[str] | None = None,
    runner: str = "ctest",
    target: str | None = None,
    misra_mode: str = "ratchet",
    embedded: bool = False,
    prequal: bool = False,
    dal: str = "A",
    ci_ref: str = "main",
    badges: bool = False,
    force: bool = False,
) -> int:
    root_res = root.resolve()
    eff_name = name or _infer_project_name(root_res)
    eff_langs = languages if languages else _infer_languages(root_res)

    bad_langs = [l for l in eff_langs if l not in VALID_LANGUAGES]
    if bad_langs:
        raise ManifestError(f"Unsupported --lang value(s): {bad_langs} (valid: {sorted(VALID_LANGUAGES)})")
    if runner not in VALID_COVERAGE_RUNNERS:
        raise ManifestError(f"Unsupported --runner {runner!r} (valid: {sorted(VALID_COVERAGE_RUNNERS)})")
    if runner in ("executable_target", "cmake_target") and not target:
        raise ManifestError(f"--runner={runner} requires --target <cmake-target-name>")
    if misra_mode not in ("strict", "ratchet"):
        raise ManifestError(f"Unsupported --misra-mode {misra_mode!r} (valid: strict, ratchet)")
    eff_dal = dal.upper()
    if eff_dal not in ("A", "B", "C", "D"):
        raise ManifestError(f"Unsupported --dal {dal!r} (valid: A, B, C, D)")

    mpath = manifest_path if manifest_path.is_absolute() else (root_res / manifest_path)
    _write_if_allowed(
        mpath,
        _render_manifest(
            name=eff_name,
            languages=eff_langs,
            runner=runner,
            target=target,
            misra_mode=misra_mode,
            embedded=embedded,
            prequal=prequal,
            dal=eff_dal,
        ),
        force=force,
    )
    _write_if_allowed(root_res / "docs" / "misra_deviations.toml", _render_deviations_stub(), force=force)
    if misra_mode == "ratchet":
        empty_baseline = {
            "schema_version": 2,
            "project": eff_name,
            "findings": {},
            "fingerprints": {},
        }
        _write_if_allowed(
            root_res / "docs" / "misra_baseline.json",
            json.dumps(empty_baseline, indent=2) + "\n",
            force=force,
        )

    sm_template = (CONFIGS_DIR / "safety-manual-template.md").read_text(encoding="utf-8")
    sm_rendered = sm_template.replace("<repo-name>", eff_name)
    _write_if_allowed(root_res / "docs" / "safety_manual.md", sm_rendered, force=force)
    _write_if_allowed(
        root_res / ".github" / "workflows" / "ci.yml",
        _render_ci_workflow(embedded=embedded, ci_ref=ci_ref, badges=badges),
        force=force,
    )

    if prequal:
        _write_if_allowed(root_res / "docs" / "deactivated_code.toml", _render_deactivated_stub(), force=force)
        _write_if_allowed(root_res / "spec" / "reqs" / "core.toml", _render_req_stub(eff_name), force=force)
        has_cpp = any(l.startswith("c++") for l in eff_langs)
        if has_cpp:
            _write_if_allowed(
                root_res / "tests" / "test_instantiations.cpp",
                _render_template_instantiation_stub(eff_name),
                force=force,
            )

    manifest = load_manifest(mpath)
    if manifest.misra.sync_clang_tidy:
        sync_repo_configs(manifest, check_only=False)

    badge_tip = ""
    if badges and "/" in eff_name:
        badge_tip = (
            f"\n  4. Add live status badges ({DEFAULT_BADGE_SERVICE_URL}) to README.md:\n\n"
            + "\n".join(f"     {ln}" for ln in render_badge_markdown(eff_name).splitlines())
        )
    elif not badges:
        badge_tip = f"\n  Tip: pass `--badges` to also scaffold live status badges ({DEFAULT_BADGE_SERVICE_URL})."

    print(
        f"\n[INIT] Ready for {eff_name} ({', '.join(eff_langs)}). Next steps:\n"
        "  1. Review .sfwa-qa.toml and docs/safety_manual.md\n"
        "  2. Run `sfwa-qa validate && sfwa-qa check-sync`\n"
        "  3. Capture baselines: `sfwa-qa coverage --write-baseline --write-baseline-md`"
        + (" && `sfwa-qa misra --write-baseline`" if misra_mode == "ratchet" else "")
        + badge_tip
    )
    return 0
