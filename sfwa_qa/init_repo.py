"""Repository onboarding scaffolder (`sfwa-qa init`)."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
from pathlib import Path

from . import CONFIGS_DIR, __version__
from .badges import DEFAULT_BADGE_SERVICE_URL, render_badge_markdown
from .evidence import VerificationPlan
from .manifest import DEFAULT_TEST_FILES, VALID_COVERAGE_RUNNERS, VALID_LANGUAGES, ManifestError, load_manifest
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
    has_h = False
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
            elif ext == ".h":
                has_h = True
            elif ext in (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"):
                has_cpp = True
    langs: list[str] = []
    if has_c or (has_h and not has_cpp):
        langs.append("c11" if not has_cpp else "c99")
    if has_cpp or not langs:
        langs.append("c++17")
    return langs


def _write_if_allowed(path: Path, content: str, *, force: bool) -> bool:
    if not force and (path.exists() or path.is_symlink()):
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
    template_helper: bool = False,
) -> str:
    has_c = any(l.startswith("c") and not l.startswith("c++") for l in languages)
    has_cpp = any(l.startswith("c++") for l in languages)

    # Keep the generated scope consistent with language detection and with
    # the source/header extensions understood by coverage and trace.
    compiled = (["c"] if has_c else []) + (["cpp", "cc", "cxx"] if has_cpp else [])
    headers = ["h"] + (["hpp", "hh", "hxx"] if has_cpp else [])
    sources = [f"{sub}/**/*.{ext}" for sub in ("include", "src") for ext in headers + compiled]

    lines: list[str] = [
        "schema_version = 1",
        "",
        "[project]",
        f"name = {json.dumps(name, ensure_ascii=False)}",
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
        lines.append(f"target = {json.dumps(target, ensure_ascii=False)}")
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
                'artifacts = ["**/lib*.a"]',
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
            '# spdx_license = "MIT"  # Set this to the actual project license.',
            'safety_manual = "docs/safety_manual.md"',
            'spec_files = ["spec/**/*"]',
            'test_files = ["tests/**/*", "test/**/*"]',
            'opr_safety_labels = ["safety-impact", "bug", "defect", "critical"]',
        ]
    )

    if prequal:
        lines.extend(
            [
                "",
                "[trace]",
                "enabled = true",
                'specs = ["spec/reqs/*.toml"]',
                f"test_files = {json.dumps(DEFAULT_TEST_FILES)}",
                "require_robustness_tests = true",
                "require_all_sources_traced = true",
                "require_all_tests_traced = true",
            ]
        )
        if has_cpp and template_helper:
            lines.extend([
                "# This generated translation unit instantiates templates and contains no test cases.",
                'test_exclude = ["tests/test_instantiations.cpp"]',
            ])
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


def _render_ci_workflow(
    *, embedded: bool, ci_ref: str, badges: bool = False, prequal: bool = False,
    manifest_path: str = ".sfwa-qa.toml",
    configs: tuple[str, ...] = ("default",),
) -> str:
    manifest_line = f"      manifest: {json.dumps(manifest_path)}\n"
    # DO-332 also runs in the embedded job for a host-only prequal project.
    gate_inputs = "" if embedded or prequal else "      run_embedded: false\n"
    if prequal:
        opr_path = Path(manifest_path).parent / "docs" / "opr.json"
        gate_inputs += (
            "      # Supply an export of open problem reports, then enable strict scoring\n"
            "      # once trace, target tests and the remaining objectives are ready.\n"
            f"      # opr_file: {json.dumps(opr_path.as_posix())}\n"
            "      scorecard_fail_on_missing: false\n"
        )
    else:
        gate_inputs += "      run_release_pack: false\n"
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
            f"{manifest_line}"
            f"      qa_ref: {json.dumps(ci_ref)}\n"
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
        f"{manifest_line}"
        f"      coverage_configs: '{json.dumps(configs)}'\n"
        f"{gate_inputs}"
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
        "# Tag sources with `// @implements REQ-001, LLR-001` and tests with\n"
        "# `// @verifies REQ-001, LLR-001 [normal, robustness] (TestCaseName)`.\n"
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
        'id = "LLR-001"\n'
        'level = "LLR"\n'
        'parent = "REQ-001"\n'
        'title = "Replace with the corresponding low-level requirement"\n'
        'text = "The function shall ..."\n'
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
    ci_ref: str = f"v{__version__}",
    badges: bool = False,
    force: bool = False,
) -> int:
    root_res = root.resolve()
    mpath = manifest_path if manifest_path.is_absolute() else (root_res / manifest_path)
    if not mpath.resolve().is_relative_to(root_res):
        raise ManifestError("The manifest must be inside --dir for the generated CI workflow.")
    project_dir = mpath.parent
    eff_name = name or _infer_project_name(root_res)
    eff_langs = languages if languages else _infer_languages(project_dir)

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

    # Read assets before writing any files so an incomplete install fails cleanly.
    sm_template = (CONFIGS_DIR / "safety-manual-template.md").read_text(encoding="utf-8")
    helper = project_dir / "tests" / "test_instantiations.cpp"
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
            template_helper=force or not (helper.exists() or helper.is_symlink()),
        ),
        force=force,
    )
    manifest = load_manifest(mpath)
    plan = VerificationPlan.from_manifest(manifest)
    _write_if_allowed(project_dir / "docs" / "misra_deviations.toml", _render_deviations_stub(), force=force)
    if misra_mode == "ratchet":
        empty_baseline = {
            "schema_version": 2,
            "project": eff_name,
            "findings": {},
            "fingerprints": {},
        }
        _write_if_allowed(
            project_dir / "docs" / "misra_baseline.json",
            json.dumps(empty_baseline, indent=2) + "\n",
            force=force,
        )

    sm_rendered = sm_template.replace("<repo-name>", eff_name)
    _write_if_allowed(project_dir / "docs" / "safety_manual.md", sm_rendered, force=force)
    _write_if_allowed(
        root_res / ".github" / "workflows" / "ci.yml",
        _render_ci_workflow(
            embedded=bool(plan.enabled & {"embedded", "target_test", "resources", "do332"}),
            ci_ref=ci_ref, badges=badges, prequal=prequal,
            manifest_path=mpath.relative_to(root_res).as_posix(),
            configs=plan.coverage_configs or ("default",),
        ),
        force=force,
    )

    if prequal:
        _write_if_allowed(project_dir / "docs" / "deactivated_code.toml", _render_deactivated_stub(), force=force)
        _write_if_allowed(project_dir / "spec" / "reqs" / "core.toml", _render_req_stub(eff_name), force=force)
        has_cpp = any(l.startswith("c++") for l in eff_langs)
        if has_cpp:
            _write_if_allowed(
                helper,
                _render_template_instantiation_stub(eff_name),
                force=force,
            )

    if manifest.misra.sync_clang_tidy:
        sync_path = manifest.root / manifest.misra.sync_clang_tidy
        if force or not (sync_path.exists() or sync_path.is_symlink()):
            sync_repo_configs(manifest, check_only=False)
        else:
            print(f"[INIT] skip (exists): {sync_path}. Run sfwa-qa sync to replace it explicitly.")

    badge_tip = ""
    if badges and "/" in eff_name:
        badge_tip = (
            f"\n  4. Add live status badges ({DEFAULT_BADGE_SERVICE_URL}) to README.md:\n\n"
            + "\n".join(f"     {ln}" for ln in render_badge_markdown(eff_name).splitlines())
        )
    elif not badges:
        badge_tip = f"\n  Tip: pass `--badges` to also scaffold live status badges ({DEFAULT_BADGE_SERVICE_URL})."

    rel_manifest = mpath.relative_to(root_res).as_posix()
    cli = "sfwa-qa" if rel_manifest == ".sfwa-qa.toml" else f"sfwa-qa --manifest {shlex.quote(rel_manifest)}"
    print(
        f"\n[INIT] Ready for {eff_name} ({', '.join(eff_langs)}). Next steps:\n"
        f"  1. Review {rel_manifest}, source globs and the safety manual\n"
        f"  2. Run `{cli} validate && {cli} check-sync`\n"
        f"  3. Capture baselines with `{cli} coverage --write-baseline --write-baseline-md`"
        + (f" && `{cli} misra --write-baseline`" if misra_mode == "ratchet" else "")
        + badge_tip
    )
    return 0
