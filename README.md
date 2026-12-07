# sfwa/qa

Centralized verification, **100% region/line/branch/MC/DC coverage**, **MISRA-C:2012 & C++ safety checks**, bare-metal **Cortex-M** symbol/call-graph stack/QEMU testing, and **DO-178C / FAA AC 20-148 pre-qualification** tooling for SFWA on-device C and C++ libraries.

Instead of duplicating coverage scripts, `.clang-tidy` configs, `cppcheck` rules, QEMU harnesses, and CI YAML across every repo, each repository declares **what it is** in a small `.sfwa-qa.toml` manifest and calls `sfwa/qa` locally and in GitHub Actions.

---

## Quickstart: Onboard a Repository in One Command

### Option A — Using the prebuilt toolchain container (zero local tool setup)

Run from the root of any C/C++ repository:

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.2.0 \
  init --name sfwa/my-lib --lang c++17 --embedded --prequal
```

### Option B — Local Python install (Python ≥ 3.11, zero PyPI dependencies)

```sh
pip install --no-build-isolation -e /path/to/sfwa/qa

# Inside your C/C++ repository:
sfwa-qa init --name sfwa/my-lib --lang c++17 --embedded --prequal
```

Common `sfwa-qa init` flags:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--name <org/repo>` | inferred from `git origin` | Project identifier used in baselines, reports, and QDP |
| `--lang <std>` *(repeatable)* | auto-detected from `src/`/`include/` | `c99`, `c11`, `c++17`, or `c++20` (e.g., `--lang c99 --lang c++17`) |
| `--runner <mode>` | `ctest` | `ctest` (GoogleTest & standard CTest), `executable_target`, or `cmake_target` |
| `--target <name>` | — | CMake target name when using `executable_target` or `cmake_target` |
| `--misra-mode <mode>` | `ratchet` | `ratchet` (lock existing findings & block regressions) or `strict` (zero undeviated findings) |
| `--embedded` | off | Enables Cortex-M7 cross-compile, forbidden-symbol, and `-fcallgraph-info=su`/Flash/RAM gates |
| `--prequal` | off | Scaffolds Phase 2–3 pre-qualification configs (`trace`, `target_test`, `coupling`, `do332`, `scorecard`) |
| `--dal <A\|B\|C\|D>` | `A` | Target DO-178C Design Assurance Level for the Annex A scorecard |
| `--ci-ref <ref>` | `v0.2.0` | `sfwa/qa` tag/branch pinned in the generated `.github/workflows/ci.yml` |
| `--force` | off | Overwrite existing files (by default `init` skips any file that already exists) |

### Generated Repository Structure

`sfwa-qa init --embedded --prequal` scaffolds the standard layout without modifying your source code or `CMakeLists.txt`:

```text
my-lib/
├── .sfwa-qa.toml                     # Declarative QA manifest (single source of truth)
├── .clang-tidy                       # Synced from sfwa/qa central C++ safety profile (C++ repos)
├── .github/workflows/ci.yml          # ~20-line call to sfwa/qa reusable workflow
├── docs/
│   ├── safety_manual.md              # AC 20-148 integration & safety manual template
│   ├── misra_deviations.toml         # Audited deviations (requires approved_by; Mandatory rules non-deviable)
│   ├── misra_baseline.json           # Ratchet baseline with line fingerprints (when misra.mode = "ratchet")
│   ├── deactivated_code.toml         # DO-178C §6.4.4.3.d compile-flag / #ifdef registry (--prequal)
│   ├── coverage_baseline.json        # Captured via `sfwa-qa coverage --write-baseline`
│   └── coverage_baseline.md          # Captured via `sfwa-qa coverage --write-baseline-md`
├── tests/
│   └── test_instantiations.cpp       # Explicit template-instantiation stub for header-only C++ (--prequal)
└── spec/
    └── reqs/core.toml                # Starter HLR/LLR/CON requirements spec (--prequal)
```

After running `init`, capture your initial baselines:

```sh
sfwa-qa validate && sfwa-qa check-sync
sfwa-qa coverage --no-html --write-baseline --write-baseline-md
sfwa-qa misra --write-baseline   # only when misra.mode = "ratchet"
```

---

## Typical Developer Workflows

### Before opening a PR

```sh
sfwa-qa validate                  # Check .sfwa-qa.toml, deviations, safety manual, reqs, deactivated_code
sfwa-qa check-sync                # Ensure .clang-tidy hasn't drifted from sfwa/qa
sfwa-qa coverage --no-html        # Run Clang region/line/branch/MC/DC coverage + template completeness
sfwa-qa misra                     # Run whole-program cppcheck MISRA-C:2012, C++ safety profile, structural checks
sfwa-qa host-tests                # Run GCC/Clang × Debug/Release CTest matrix
```

To run the exact same checks inside the pinned toolchain container (no host `clang-20`, `cppcheck`, `arm-none-eabi-gcc`, or `qemu-system-arm` required):

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.2.0 coverage --no-html
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.2.0 misra
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.2.0 target-test
```

### Burning down static-analysis findings or adding a deviation

- **Inspect every undeviated finding:**
  ```sh
  sfwa-qa misra --verbose --out-dir build-misra/misra
  ```
- **Tighten the ratchet baseline after fixing findings:**
  ```sh
  sfwa-qa misra --write-baseline
  ```
- **Document an intentional deviation** in `docs/misra_deviations.toml` (`id`, `rule`, `files`, `rationale`, `mitigation`, `approved_by`). Wildcard rule IDs (`*`), repo-wide `files` globs (`**/*`), and MISRA C:2012 **Mandatory** rules are rejected. CI fails automatically if a deviation becomes stale (matches zero findings).
- **Keep local IDE `.clang-tidy` in sync** after updating `sfwa/qa`:
  ```sh
  sfwa-qa sync
  ```

### Running embedded & pre-qualification checks locally

```sh
sfwa-qa embedded                                                  # Cortex-M cross-compile + glob forbidden symbols
sfwa-qa resources --out-dir build-resources/resources             # -fcallgraph-info=su worst-case stack + ELF SHF_ALLOC RAM/Flash
sfwa-qa target-test --out-dir build-target-svr/target_svr         # Bare-metal QEMU Cortex-M tests + DIV_0_TRP + exact stack HWM
sfwa-qa test-report --out-dir build-svr/svr                       # Structured Software Verification Results (svr.json + provenance)
sfwa-qa trace --svr-dir build-svr/svr --out-dir build-trace/trace # Bidirectional RTM linked to passing SVR test cases
sfwa-qa coupling --coverage-dir build-coverage-default/coverage   # LLVM IR Data & Control Coupling verified at call sites
sfwa-qa do332 --coverage-dir build-coverage-default/coverage      # Clang AST C++ OOT inventory + recursive archive & deactivated_code audit
sfwa-qa scorecard --dal A --coverage-dir build-coverage-default/coverage \
  --misra-dir build-misra/misra --trace-dir build-trace/trace \
  --svr-dir build-svr/svr --target-svr-dir build-target-svr/target_svr \
  --resources-dir build-resources/resources --coupling-dir build-coupling/coupling \
  --do332-dir build-do332/do332 --fail-on-missing                 # All 71 DO-178C Annex A objectives from live evidence
sfwa-qa release-pack --tarball build-qdp.tar.gz \
  --coverage-dir build-coverage-default/coverage \
  --misra-dir build-misra/misra ...                               # Provenance-verified Pre-Qualification Data Package
```

### Requirements traceability comment syntax

Add lightweight comments to source and test files (no impact on compiled code, MC/DC, or MISRA counts). Bind `@verifies` to an explicit `(TestCaseName)` or place it immediately before a `TEST(...)`/function definition so `sfwa-qa trace --svr-dir` can verify passing test execution:

```cpp
// In src/my_module.cpp:
// @implements REQ-CORE-001, REQ-CORE-002

// In tests/test_my_module.cpp:
// @verifies REQ-CORE-001 [normal, robustness] (CoreTest.ClampsBounds)
// @verifies REQ-CORE-002 [normal, robustness] (CoreTest.HandlesNaN)
```

---

## CI Integration (GitHub Actions)

Consumer repositories call the reusable workflow `sfwa/qa/.github/workflows/embedded-qa.yml@<tag>`. Every job invokes `sfwa-qa` directly from the pinned multi-arch toolchain container (eliminating action/container version drift), and `release-pack` depends on **all** verification jobs including `misra`.

### Minimal workflow (C++17 GoogleTest library, e.g., `sfwa/ukf`, `sfwa/nmpc`)

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  qa:
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@v0.2.0
    with:
      coverage_configs: '["default"]'
```

### Multi-config C99/C++17 library (e.g., `sfwa/protocol`)

```yaml
jobs:
  qa:
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@v0.2.0
    with:
      coverage_configs: '["default", "no-exceptions"]'
```

### Reusable workflow inputs (`embedded-qa.yml`)

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `manifest` | `.sfwa-qa.toml` | Path to repository QA manifest |
| `toolchain_image` | `ghcr.io/sfwa/qa-toolchain@sha256:...` | Pinned multi-arch container digest used across all CI jobs (also recorded in QDP `SCI.json`) |
| `coverage_configs` | `'["default"]'` | JSON array of `[[coverage.configs]]` names to gate |
| `coverage_runners` | `x86_64` + `arm64` Ubuntu 24.04 | JSON array of `{label, runner}` for coverage matrix |
| `host_runners` | `x86_64` + `arm64` Ubuntu 24.04 | JSON array of `{label, runner}` for host compiler matrix |
| `embedded_runner` | `ubuntu-24.04` | Runner label for cross-compile, resources, QEMU, and DO-332 |
| `run_sync_check` | `true` | Run `validate`, `check-sync`, and `trace` |
| `run_coverage` | `true` | Run `coverage` (+ offline `--from-dir` verification), upload live coverage, and run `coupling` |
| `run_misra` | `true` | Run `misra` and upload live `misra.json` / `misra.md` |
| `run_host_tests` | `true` | Run `host-tests` and `test-report` (SVR) |
| `run_embedded` | `true` | Run `embedded`, `resources`, `target-test`, and `do332` |
| `run_release_pack` | `true` | Verify RTM↔SVR linkage, generate 71-objective DO-178C `scorecard`, and upload hashed QDP |
| `scorecard_fail_on_missing` | `true` | Fail CI if any pre-qualifiable DO-178C Annex A objective is `MISSING` |

You can also invoke individual commands directly in a custom job via the root composite action `uses: sfwa/qa@v0.2.0`:

```yaml
- uses: sfwa/qa@v0.2.0
  with:
    command: misra
    toolchain: misra
```

---

## Coverage Runners, MISRA Standards & Pre-Qualification Scope

### Coverage Runner Modes (`[coverage].runner`)

| Mode | Use Case | CMake Changes Needed |
| :--- | :--- | :--- |
| `ctest` *(default)* | **GoogleTest repos** and single-binary CTest suites | **None.** Injects Clang coverage flags, runs `ctest --no-tests=error`, unwraps wrapper commands (`cmake -E env`, `env`, `timeout`, scripts) via `ctest --show-only=json-v1`, merges `%m-%p.profraw`, and filters strictly to `[project].sources`. |
| `executable_target` | **Multi-binary custom runners** linked into one whole-archive executable (`sfwa/protocol`) | Unified runner target; `sfwa-qa` handles flags, `llvm-profdata`, `llvm-cov`, baselines, and thresholds. |
| `cmake_target` | Repos with a custom `coverage` target | Builds `--target coverage` and evaluates `<build-dir>/coverage`. |

- **Coverage toolchains (`[coverage].toolchain` or `--toolchain`):**
  - `clang` *(default)*: Clang 20 source-based coverage (`-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc`) measuring regions, lines, branches, and **per-instantiation** MC/DC (every C++ template instantiation must independently satisfy MC/DC in both the gate and the report).
  - `gcc`: GCC 14 `-fcondition-coverage` MC/DC (`--coverage -fcondition-coverage` + `gcov-14 --json-format --conditions`), measuring lines, branches, and per-instantiation MC/DC conditions.
- **Exact raw counts & floor formatting:** Threshold checks (`min_region`, `min_line`, `min_branch`, `min_mcdc`) and per-file + aggregate baseline comparisons evaluate raw `covered`/`missed` counts (100% requires `missed == 0`, zero-count metrics report `n/a`, and displayed percentages floor down so `missed > 0` never prints as `100.00%`).
- **Header & template completeness (`libclang`):** `require_all_sources_mapped = true` verifies both compiled `.c`/`.cpp` files and headers with executable code appear in coverage. `check_uninstantiated_templates = true` (default for C++) walks owned source/header files in-process via `libclang` (`python3-clang-20`, skipping external dependency ASTs such as Eigen), matching template bodies by `(line, column)` and failing closed on parse/compile-database errors.

### Static Analysis & MISRA Standards (`[misra]`)

- **C (`c_standard = "c2012"` or `"external-c2012"`):**
  - `c2012` runs a **two-pass** `cppcheck --addon=misra --platform=arm32-wchar_t4`: Pass 1 uses `--project=` over a filtered `compile_commands.json` to preserve exact per-TU `-D`/`-I` flags, and Pass 2 runs across all owned `.c` files with common-only defines for cross-TU rules (`5.x`, `8.3`, `8.5`, `8.6`, `8.7`), merged by fingerprint. Any owned header not included by any TU is probed via a synthesized standalone `#include` TU. Because open-source `cppcheck` covers a subset of MISRA C:2012 rules and no directives, DO-178C `A-5.4` is capped at **`PARTIAL`**. (`"c2023"` is rejected.)
  - `external-c2012` integrates a dedicated MISRA C checker via `[misra].external_c_checker` emitting SARIF 2.1.0 or SFWA JSON (tool name, version, and findings are parsed through the standard deviation/ratchet/strict pipeline).
- **C++ (`cpp_standard = "clang-tidy-safety"` or `"external-cpp2023"`):**
  - `clang-tidy-safety` runs [`configs/clang-tidy-safety.yml`](configs/clang-tidy-safety.yml) plus structural preprocessor checks (`19.0.2`, `19.2.1`, `19.3.1`, `19.6.1`) and probes unincluded owned headers. See the clause-aligned coverage matrix in [`configs/misra-cpp2023-coverage-matrix.md`](configs/misra-cpp2023-coverage-matrix.md); DO-178C `A-5.4` is capped at **`PARTIAL`**.
  - `external-cpp2023` integrates a dedicated MISRA C++:2023 analyzer (e.g., Cppcheck Premium, Helix QAC, Parasoft C/C++test, PC-lint Plus) via `[misra].external_cpp_checker`, requiring parseable SARIF 2.1.0 / JSON output with recorded tool name and version before `A-5.4` can reach `PREQUALIFIED`.
- **Modes (`[misra].mode`):** `strict` (zero undeviated findings) or `ratchet` (line-content fingerprinted baseline in `docs/misra_baseline.json`; optional `--fail-on-loose-baseline`). Deviation `files` globs use segment-aware matching (`*` does not cross `/`) and reject broad wildcards (`*.c`, `src/*`, `**`).

### Pre-Qualification Artifacts (DO-178C §12.1 / FAA AC 20-148 / RTEMS 6.1 Model)

`sfwa/qa` generates version-controlled, provenance-verified pre-qualification data to reduce baseline-upgrade effort when integrating SFWA libraries into DO-178C certified systems, **without claiming standalone certification or DO-330 tool qualification**:

- **Phase 1 — Packaging, SVR, Resources & Safety Manual:** `resources` (`-fcallgraph-info=su` worst-case call-path stack depth with fail-closed enforcement of unresolved indirect/external calls via `forbid_unbounded_calls = true`, `[resources.indirect_call_targets]`, and `[resources.external_stack_bounds]`, plus ELF `SHF_ALLOC` section RAM/Flash budgets including `.noinit`), `test-report` (CTest/JUnit SVR with per-binary pass counts, SHA-256 provenance sidecar, and zero-skip enforcement), `release-pack` (safe atomic QDP assembly rejecting dirty trees/evidence and failed sub-reports: `SCI`, `VDD`, `OPR`, live `evidence/`, `SHA256SUMS.txt`, `.tar.gz`), and AC 20-148 Safety Manual validation.
- **Phase 2 — Traceability & Target Execution:** `trace` (bidirectional RTM covering compiled sources and executable headers, LLR→HLR parent chain checks, and `--svr-dir` exact `(suite, case)` / per-binary passing test linkage) and `target-test` (bare-metal QEMU Cortex-M with `DIV_0_TRP` enabled by default, flight-aligned `trap_unaligned = false` default, and exact stack HWM from `&_estack`).
- **Phase 3 — Coupling, DO-332 & 71-Objective Scorecard:** `coupling` (LLVM IR cross-module Data & Control Coupling verified at call-site `llvm-cov` regions including macro-expansion resolution and TU-qualified `static` globals), `do332` (`libclang` AST OOT inventory including explicit template specializations, transitive `max_inheritance_depth`, recursive `*.a` inspection, live `--coverage-dir` deactivated-code audit), and `scorecard` (complete **71-objective** DO-178C Annex A Tables A-1..A-10 matrix for DAL A–D evaluated strictly from live commit-matched, clean-git JSON evidence).

---

## Repository Layout (`sfwa/qa`)

```text
sfwa/qa/
├── action.yml                          # Root composite GitHub Action (`uses: sfwa/qa@v0.2.0`)
├── Dockerfile                          # Pinned multi-arch toolchain (Ubuntu 24.04 digest + snapshot.ubuntu.com, Clang 20 + libclang, GCC 14.2, Arm GNU 14.3.Rel1, cppcheck, QEMU)
├── configs/
│   ├── clang-tidy-safety.yml           # Central C++17 safety-oriented clang-tidy profile
│   ├── misra-cpp2023-coverage-matrix.md # Honest rule-by-rule MISRA C++:2023 coverage matrix
│   ├── cppcheck-misra.json             # Central C99/C11 MISRA C:2012 addon config
│   ├── do178c-objectives.toml          # Complete 71-objective DO-178C Annex A (Tables A-1..A-10) catalog
│   ├── forbidden-symbols.json          # Bare-metal glob symbol profiles (zero-heap, no-exceptions, no-double-softfloat, no-libm)
│   ├── safety-manual-template.md       # AC 20-148 Safety Manual template & required sections
│   └── warnings.cmake                  # Optional shared CMake strict warning helper
├── target/qemu/                        # Shared Cortex-M QEMU linker script & startup (DIV_0_TRP + exact stack HWM)
├── cmake/                              # Optional CMake coverage helpers
├── sfwa_qa/                            # Zero-dependency Python >= 3.11 CLI (`sfwa-qa`)
└── .github/workflows/
    ├── embedded-qa.yml                 # Reusable CI workflow for SFWA embedded repositories
    ├── ci.yml                          # Self-test + Dockerfile + E2E workflow for sfwa/qa
    └── release-toolchain.yml           # Publishes multi-arch ghcr.io/sfwa/qa-toolchain
```

---

## Cutting a Release (Zero-Lag Container Pinning)

Because [`.dockerignore`](.dockerignore) excludes `.github/`, `README.md`, and `tests/`, workflow/doc edits do not alter the container digest, allowing release `vX.Y.Z` to cryptographically pin its own `X.Y.Z` image:

1. **Bump version** (`sfwa_qa/__init__.py`, `pyproject.toml`) in a PR and merge to `main`.
2. **Pre-build multi-arch container:** Run `gh workflow run release-toolchain.yml -R sfwa/qa --ref main` and note the published `sha256:<digest>` from the `merge` job.
3. **Pin & verify:** Open a PR pinning `ghcr.io/sfwa/qa-toolchain@sha256:<digest>` in `.github/workflows/embedded-qa.yml` and `.github/workflows/ci.yml` — CI tests that exact digest on `x86_64` and `arm64` — then merge to `main`.
4. **Tag `vX.Y.Z`:** Push `git tag -a vX.Y.Z && git push origin vX.Y.Z`. `release-toolchain.yml` verifies `sfwa-qa --version` inside `sha256:<digest>` matches `X.Y.Z`, aliases `:X.Y.Z`, `:X.Y`, `:X`, and `:latest` onto that exact digest in ~20 seconds, and asserts byte-identical digest equality.

