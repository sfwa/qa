# sfwa/qa

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-SFWA%20Embedded%20QA-d46200?logo=github)](https://github.com/marketplace/actions/sfwa-embedded-qa)

Centralized verification for embedded C and C++ libraries: **100% region/line/branch/MC/DC coverage**, **bidirectional requirements traceability**, **static analysis**, **zero-heap & call-graph stack budgets**, **bare-metal Cortex-M QEMU tests**, **DO-178C / FAA AC 20-148 pre-qualification packaging**, and **live status badges** at [`sfwa-qa.e76.ch`](https://sfwa-qa.e76.ch).

Instead of duplicating coverage scripts, `.clang-tidy` configs, `cppcheck` rules, QEMU harnesses, and CI YAML across every repository, each repo declares **what it is** in a small `.sfwa-qa.toml` manifest and calls `sfwa/qa` locally or in GitHub Actions.

- [Quick Start (GitHub Actions)](#quick-start-github-actions)
- [Live Status Badges (`sfwa-qa.e76.ch`)](#live-status-badges-sfwa-qae76ch)
- [Local CLI & One-Command Onboarding](#local-cli--one-command-onboarding)
- [GitHub Actions Reference](#github-actions-reference)
- [Technical Reference (Coverage, Static Analysis & Pre-Qualification)](#technical-reference-coverage-static-analysis--pre-qualification)
- [Repository Layout & Cutting a Release](#repository-layout-sfwaqa)

---

## Quick Start (GitHub Actions)

Go from zero to automated QA gates and live README badges in **3 steps**.

### 1. Create `.sfwa-qa.toml`

The fastest way is the built-in scaffolder (no local tools required — runs inside the prebuilt toolchain container):

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.3.0 \
  init --embedded --prequal --badges
```

Or create a minimal `.sfwa-qa.toml` by hand:

```toml
schema_version = 1

[project]
name = "your-org/your-lib"
languages = ["c++17"]
sources = ["include/**/*.hpp", "src/**/*.cpp"]

[coverage]
mode = "strict"
runner = "ctest"          # ctest | executable_target | cmake_target
mcdc = true
min_region = 100.0
min_line = 100.0
min_branch = 100.0
min_mcdc = 100.0

[[coverage.configs]]
name = "default"
description = "Default build"

[misra]
enabled = true
mode = "ratchet"          # switch to "strict" once findings reach 0
baseline = "docs/misra_baseline.json"
deviations = "docs/misra_deviations.toml"

[embedded]
enabled = true
name = "cortex-m7"
c_compiler = "arm-none-eabi-gcc"
cxx_compiler = "arm-none-eabi-g++"
nm_tool = "arm-none-eabi-nm"
c_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2"
cxx_flags = "-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -O2 -fno-exceptions -fno-rtti"
artifacts = ["lib*.a"]
forbidden_profiles = ["zero-heap", "no-exceptions", "no-double-softfloat"]

[resources]
enabled = true
forbid_dynamic_stack = true
forbid_recursion = true
max_call_path_stack_bytes = 4096
max_ram_bytes = 32768
```

### 2. Add `.github/workflows/ci.yml`

#### Option A — Recommended: Full parallel pipeline + live badges

Call the reusable workflow `embedded-qa.yml` to run all gates in parallel inside the pinned multi-arch toolchain container, followed by `publish-badges.yml` on branch/tag pushes:

```yaml
name: CI

on:
  push:
    branches: [main]
    tags: ["v*"]
  pull_request:

permissions:
  contents: read
  packages: read

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  qa:
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@v0.3.0
    with:
      coverage_configs: '["default"]'

  # Optional: publishes live SVG badges & report page to https://sfwa-qa.e76.ch
  # Uses GitHub Actions OIDC — zero secrets, tokens, or extra branches required.
  badges:
    needs: qa
    if: ${{ !cancelled() && github.event_name == 'push' && needs.qa.result != 'cancelled' && needs.qa.result != 'skipped' }}
    permissions:
      contents: read
      id-token: write
    uses: sfwa/qa/.github/workflows/publish-badges.yml@v0.3.0
    with:
      qa_result: ${{ needs.qa.result }}
```

> **Why is `badges` a separate job?** Keeping `id-token: write` scoped strictly to the `badges` job on `push` events preserves least privilege: pull requests never request an OIDC token, and existing `embedded-qa.yml` users do not have to change permissions unless they opt into badges.

#### Option B — Run individual gates with the Marketplace Action (`uses: sfwa/qa@v0.3.0`)

Prefer to run specific gates inside your own custom job? Use the root composite action directly:

```yaml
jobs:
  qa:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write   # only needed if you run `publish-badges`
    steps:
      - uses: actions/checkout@v4

      - name: Run MC/DC coverage
        uses: sfwa/qa@v0.3.0
        with:
          command: coverage
          toolchain: coverage
          args: --config default --build-dir build-coverage --no-html

      - name: Run bare-metal symbol & stack checks
        uses: sfwa/qa@v0.3.0
        with:
          command: embedded
          toolchain: embedded
          args: --out-dir build-embedded

      - name: Measure RAM & call-graph stack
        uses: sfwa/qa@v0.3.0
        with:
          command: resources
          toolchain: embedded
          args: --out-dir build-resources

      - name: Publish live status badges
        if: github.event_name == 'push'
        uses: sfwa/qa@v0.3.0
        with:
          command: publish-badges
          toolchain: none
          args: >-
            --require-git-commit
            --skip-unsupported-ref
            --coverage-dir build-coverage/coverage
            --embedded-dir build-embedded
            --resources-dir build-resources
```

### 3. Paste the status badges into your `README.md`

Replace `OWNER/REPO` with your GitHub repository (for example `sfwa/TRICAL`):

```markdown
[![sfwa/qa](https://sfwa-qa.e76.ch/v1/OWNER/REPO/qa.svg)](https://github.com/sfwa/qa)
[![MC/DC](https://sfwa-qa.e76.ch/v1/OWNER/REPO/mcdc.svg)](https://sfwa-qa.e76.ch/OWNER/REPO)
[![Traceability](https://sfwa-qa.e76.ch/v1/OWNER/REPO/trace.svg)](https://sfwa-qa.e76.ch/OWNER/REPO)
[![RAM](https://sfwa-qa.e76.ch/v1/OWNER/REPO/ram.svg)](https://sfwa-qa.e76.ch/OWNER/REPO)
[![Stack](https://sfwa-qa.e76.ch/v1/OWNER/REPO/stack.svg)](https://sfwa-qa.e76.ch/OWNER/REPO)
```

Push to your default branch (or tag a release) and your badges and live report page at `https://sfwa-qa.e76.ch/OWNER/REPO` update automatically.

---

## Live Status Badges (`sfwa-qa.e76.ch`)

The hosted badge service at **[`https://sfwa-qa.e76.ch`](https://sfwa-qa.e76.ch)** is free and open to **any public GitHub repository** running `sfwa/qa`. Every badge includes the SFWA Signal Orange mark and links to a full verification report showing the exact commit SHA, gate breakdown, and workflow provenance.

### Core 5 Badges

| Badge | Slug | What it shows | Example |
| :--- | :--- | :--- | :--- |
| **`sfwa/qa`** | `qa` | Overall QA pass/fail status (links to `sfwa/qa`) | `sfwa/qa \| passing` |
| **`MC/DC`** | `mcdc` | Exact MC/DC coverage across all configs (never rounded up to 100%) | `MC/DC \| 100% · 4 configs` |
| **`Traceability`** | `trace` | Bidirectional requirements-to-code-to-test traceability | `Traceability \| 100%` |
| **`RAM`** | `ram` | Verified zero-heap symbol hygiene + static RAM (`.data` + `.bss`) | `RAM \| 0 heap · 0 B static` |
| **`Stack`** | `stack` | Worst-case `-fcallgraph-info=su` call-path stack depth | `Stack \| ≤ 384 B` |

### Optional Additional Badges

Every optional badge uses the same URL pattern (`https://sfwa-qa.e76.ch/v1/OWNER/REPO/<slug>.svg`):

| Slug | Label | What it shows |
| :--- | :--- | :--- |
| `mcu` | `MCU` | Bare-metal target execution status (e.g. `Cortex-M7 pass`) |
| `static` | `Static` | Static analysis summary (`clean`, `0 undeviated`, or failing count) |
| `libm` | `libm` | Self-contained math check (`none` when `no-libm` profile passes) |
| `heap` | `heap` | Standalone zero-heap symbol check (`zero` / `allocated`) |
| `coverage` | `coverage` | Headline coverage metric (`100% MC/DC`, branch, or line fallback) |
| `coupling` | `coupling` | Dynamic call-site control coupling coverage |
| `do332` | `DO-332` | C++ OOT safety & deactivated-code registry audit |
| `scorecard` | `DO-178C` | Pre-qualification scorecard status (`DAL A evidence`) |

### Query Parameters & Shields.io Endpoints

- **Style:** append `?style=flat-square` (default is `flat`).
- **Pin to a ref or release:** append `?ref=release` (latest tag) or `?ref=<branch-or-tag>`.
- **Extra detail:**
  - `trace.svg?detail=counts` → `100% · 42/42 reqs`
  - `static.svg?detail=deviations` → `pass · 2 dev`
  - `qa.svg?version=1` → `v0.3.0 · pass`
  - `qa.svg?color=orange` → Signal Orange passing fill
- **Shields.io JSON:** swap `.svg` for `.json` to use any badge with Shields.io:
  ```text
  https://img.shields.io/endpoint?url=https://sfwa-qa.e76.ch/v1/OWNER/REPO/mcdc.json
  ```

### Security & Evidence Integrity

- **Zero secrets:** Authentication uses GitHub Actions' built-in OIDC token (`id-token: write`, audience `https://sfwa-qa.e76.ch`). No repository secrets, PATs, GitHub Apps, Gists, or badge branches are needed.
- **Commit-bound & tamper-resistant:** The badge service cryptographically verifies the OIDC JWT against GitHub's JWKS, binds the report to the signed repository and commit SHA, and only accepts branch/tag pushes from public repositories.
- **Provenance verified:** `sfwa-qa publish-badges --require-git-commit` refuses dirty working-tree evidence or commit mismatches, never rounds `< 100%` up to `100%`, and always forces overall status to `fail` if any gate fails.
- **Test locally before pushing:**
  ```sh
  sfwa-qa publish-badges --dry-run \
    --coverage-dir build-coverage-default/coverage \
    --trace-dir build-trace/trace \
    --embedded-dir build-embedded/embedded \
    --resources-dir build-resources/resources
  ```

---

## Local CLI & One-Command Onboarding

### Option A — Using the prebuilt toolchain container (zero local tool setup)

Run from the root of any C/C++ repository:

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.3.0 \
  init --name sfwa/my-lib --lang c++17 --embedded --prequal --badges
```

### Option B — Local Python install (Python ≥ 3.11, zero PyPI dependencies)

```sh
pip install --no-build-isolation -e /path/to/sfwa/qa

# Inside your C/C++ repository:
sfwa-qa init --name sfwa/my-lib --lang c++17 --embedded --prequal --badges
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
| `--badges` | off | Adds live status badge publishing (`publish-badges.yml`) to `.github/workflows/ci.yml` and prints README badge Markdown |
| `--dal <A\|B\|C\|D>` | `A` | Target DO-178C Design Assurance Level for the Annex A scorecard |
| `--ci-ref <ref>` | `v0.3.0` | `sfwa/qa` tag/branch pinned in the generated `.github/workflows/ci.yml` |
| `--force` | off | Overwrite existing files (by default `init` skips any file that already exists) |

### Generated Repository Structure

`sfwa-qa init --embedded --prequal --badges` scaffolds the standard layout without modifying your source code or `CMakeLists.txt`:

```text
my-lib/
├── .sfwa-qa.toml                     # Declarative QA manifest (single source of truth)
├── .clang-tidy                       # Synced from sfwa/qa central C++ safety profile (C++ repos)
├── .github/workflows/ci.yml          # Compact call to embedded-qa.yml (+ publish-badges.yml)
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

### Typical Developer Workflows

#### Before opening a PR

```sh
sfwa-qa validate                  # Check .sfwa-qa.toml, deviations, safety manual, reqs, deactivated_code
sfwa-qa check-sync                # Ensure .clang-tidy hasn't drifted from sfwa/qa
sfwa-qa coverage --no-html        # Run Clang region/line/branch/MC/DC coverage + template completeness
sfwa-qa misra                     # Run whole-program cppcheck, C++ safety profile, structural checks
sfwa-qa host-tests                # Run GCC/Clang × Debug/Release CTest matrix
```

To run the exact same checks inside the pinned toolchain container (no host `clang-20`, `cppcheck`, `arm-none-eabi-gcc`, or `qemu-system-arm` required):

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.3.0 coverage --no-html
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.3.0 misra
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.3.0 target-test
```

#### Burning down static-analysis findings or adding a deviation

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

#### Running embedded & pre-qualification checks locally

```sh
sfwa-qa embedded --out-dir build-embedded/embedded                # Cortex-M cross-compile + forbidden symbols + embedded.json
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

#### Requirements traceability comment syntax

Add lightweight comments to source and test files (no impact on compiled code, MC/DC, or static-analysis counts). Bind `@verifies` to an explicit `(TestCaseName)` or place it immediately before a `TEST(...)`/function definition so `sfwa-qa trace --svr-dir` can verify passing test execution:

```cpp
// In src/my_module.cpp:
// @implements REQ-CORE-001, REQ-CORE-002

// In tests/test_my_module.cpp:
// @verifies REQ-CORE-001 [normal, robustness] (CoreTest.ClampsBounds)
// @verifies REQ-CORE-002 [normal, robustness] (CoreTest.HandlesNaN)
```

---

## GitHub Actions Reference

### Reusable workflow: `embedded-qa.yml`

Consumer repositories call `sfwa/qa/.github/workflows/embedded-qa.yml@<tag>`. Every job invokes `sfwa-qa` directly from the pinned multi-arch toolchain container (eliminating action/container version drift), and `release-pack` depends on **all** verification jobs.

Multi-config C99/C++17 repositories (e.g., `sfwa/protocol`, `sfwa/TRICAL`) pass all config names in `coverage_configs`:

```yaml
jobs:
  qa:
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@v0.3.0
    with:
      coverage_configs: '["default", "no-exceptions"]'
```

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `manifest` | `.sfwa-qa.toml` | Path to repository QA manifest |
| `toolchain_image` | `ghcr.io/sfwa/qa-toolchain@sha256:eda1149...` | Pinned multi-arch `0.3.0` container digest used across all CI jobs (also recorded in QDP `SCI.json`) |
| `coverage_configs` | `'["default"]'` | JSON array of `[[coverage.configs]]` names to gate |
| `coverage_jobs` | `""` *(manifest / CPU default)* | Optional positive integer cap on parallel coverage compile jobs (`--jobs`, useful on memory-bounded runners) |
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

### Reusable workflow: `publish-badges.yml`

Call `sfwa/qa/.github/workflows/publish-badges.yml@<tag>` after `qa:` to publish live badges to `https://sfwa-qa.e76.ch` using GitHub Actions OIDC (`permissions: { contents: read, id-token: write }`):

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `manifest` | `.sfwa-qa.toml` | Path to repository QA manifest |
| `qa_result` | `"success"` | Pass `${{ needs.qa.result }}` so failed QA runs update badges to `failing` |
| `service_url` | `https://sfwa-qa.e76.ch` | Hosted badge service base URL |
| `qa_ref` | `"v0.3.0"` | `sfwa/qa` git ref used to run `publish-badges` |
| `dry_run` | `false` | Assemble and validate payload without OIDC upload |

### Composite Marketplace Action: `uses: sfwa/qa@<tag>`

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `command` *(required)* | — | `init`, `validate`, `sync`, `check-sync`, `coverage`, `misra`, `host-tests`, `embedded`, `resources`, `test-report`, `trace`, `target-test`, `coupling`, `do332`, `scorecard`, `release-pack`, `publish-badges`, `symbols`, or `setup` |
| `manifest` | `.sfwa-qa.toml` | Path to repository `.sfwa-qa.toml` manifest |
| `args` | `""` | Additional CLI flags forwarded to `sfwa-qa <command>` |
| `toolchain` | `none` | Auto-install Ubuntu toolchain bundle: `none`, `coverage`, `misra`, `host-tests`, `embedded`, `target-test`, `coupling`, `do332`, `all` |
| `install-tools` | `auto` | Set to `never` when running inside a pre-provisioned container or runner |

---

## Technical Reference: Coverage, Static Analysis & Pre-Qualification

### Coverage Runner Modes (`[coverage].runner`)

| Mode | Use Case | CMake Changes Needed |
| :--- | :--- | :--- |
| `ctest` *(default)* | **GoogleTest repos** and single-binary CTest suites | **None.** Injects Clang/GCC coverage flags for both C and C++, runs `ctest --no-tests=error`, unwraps wrapper commands (`cmake -E env`, `env`, `timeout`, scripts) via `ctest --show-only=json-v1`, merges `%m-%p.profraw`, and filters strictly to `[project].sources`. |
| `executable_target` | **Multi-binary custom runners** linked into one whole-archive executable (`sfwa/protocol`) | Unified runner target; `sfwa-qa` handles flags, `llvm-profdata`, `llvm-cov`, baselines, and thresholds. |
| `cmake_target` | Repos with a custom `coverage` target | Builds `--target coverage` and evaluates `<build-dir>/coverage`. |

- **Coverage toolchains (`[coverage].toolchain` or `--toolchain`):**
  - `clang` *(default)*: Clang 20 source-based coverage (`-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc`) measuring **per-instantiation** regions/lines (using LLVM 20's exact line-mapping rules, retaining macro-only owned headers, attributing macro MC/DC decisions to their true macro file, and counting expansions only from functions defined in `[project].sources` so test-code uses of project macros do not inflate or fail project headers), **per-instantiation** decision/branch coverage, and **per-instantiation** MC/DC (keeping multiple decisions that share a source span in one function—such as C++ fold expressions—distinct). Constant-folded branch sides and MC/DC conditions (such as `while (1)`, `do { ... } while (0)`, `sizeof(...)`, `assert(cond && "msg")`, and constant template conditions) are excluded in export order to match `llvm-cov`. For translation units compiled in GNU C mode (read per TU from `compile_commands.json` and saved in `metadata.json`), `sfwa-qa` structurally pairs and filters glibc's unevaluated `sizeof ((expr) ? 1 : 0)` duplicate regions, branches, and MC/DC decisions at `assert(...)` sites while leaving the real `assert` check active and leaving strict ISO C (`-std=c99`..`-std=c23`, `CMAKE_C_EXTENSIONS OFF`) and C++ units untouched (projects that want flight-aligned `NDEBUG` coverage or strict ISO C single-evaluation `assert` can set `defines = ["NDEBUG"]` in `[coverage]` or `CMAKE_C_EXTENSIONS OFF` / `-std=c99` in CMake). Non-template `static inline` header functions (including namespaced C++ `static` functions with templated parameter types) merge across translation units (dropping uncalled TU placeholders when a real record exists, and keying merged branches by kind alongside span), while distinct C++ parameter signatures (e.g. `float` vs `double` builds), template instantiations, and TU-local lambdas stay separate.
  - `gcc`: GCC 14 `-fcondition-coverage` MC/DC (`--coverage -fcondition-coverage` + `gcov-14 --json-format --conditions`), measuring **per-instantiation** block-complete lines (`unexecuted_block` lines count as uncovered), per-instantiation branches, and per-instantiation MC/DC conditions (keeping multiple decisions on the same source line distinct and preserving distinct C++ parameter signatures such as `float` vs `double` builds while joining shared C/C++ header copies). Switching `--toolchain` uses separate default build directories (`build-coverage-gcc-*`) and clears stale CMake caches when compilers differ.
  - **Parallel job cap:** Set `[coverage].parallel_jobs = N` in `.sfwa-qa.toml`, pass `sfwa-qa coverage --jobs N`, or set workflow input `coverage_jobs: "1"` on memory-constrained runners (e.g. heavy C++ template MC/DC builds).
- **Exact raw counts, floor formatting & baseline compatibility:** Threshold checks (`min_region`, `min_line`, `min_branch`, `min_mcdc`) and per-file + aggregate baseline comparisons evaluate raw `covered`/`missed` counts (100% requires `missed == 0`, zero-count metrics report `n/a`, and displayed percentages floor down so `missed > 0` never prints as `100.00%`). Baselines record `toolchain` and `counting_rules_version` (`2` / `per-instantiation-v2`); ratchet comparisons refuse mismatches across toolchains or counting-rule versions and instruct regenerating with `sfwa-qa coverage --write-baseline`.
- **Header, template & `constexpr` completeness (`libclang`):** `require_all_sources_mapped = true` verifies both compiled `.c`/`.cpp` files and headers with executable code appear in coverage. `check_uninstantiated_templates = true` (default for C++) requires `python3-clang-20` / `libclang` (failing closed if unavailable), skips external dependency ASTs such as Eigen, matches template bodies by `(line, column)` under both Clang and GCC, and rejects uninstantiated templates. `constexpr` functions that run only at compile time (`static_assert`) count as uncovered under both toolchains and must be called at runtime by the test suite.

### Static Analysis & Coding Standards (`[misra]`)

- **Header language classification:** In mixed C/C++ repositories, owned headers are classified from `-M` include dependencies across C and C++ TUs so C++ `.h` headers included only by C++ TUs are analyzed as C++ rather than probed as C. In C-only libraries (`cpp_standard = "none"`) tested from C++, owned `.h` headers included only by C++ tests are probed as C. Truly unincluded headers are probed by extension (`.hpp`/`.hh`/`.hxx` as C++; `.h` controlled by `[misra].unincluded_h_language = "auto" | "c" | "cpp"`).
- **C (`c_standard = "c2012"` or `"external-c2012"`):**
  - `c2012` runs a **two-pass** `cppcheck --addon=misra --platform=arm32-wchar_t4`: Pass 1 uses `--project=` over a filtered `compile_commands.json` to preserve exact per-TU `-D`/`-I` flags (analyzing test C TUs for header-only C libraries while filtering findings strictly to `[project].sources`), and Pass 2 runs across owned `.c` files with common-only defines for cross-TU rules (`5.x`, `8.3`, `8.5`, `8.6`, `8.7`), merged by fingerprint. Because open-source `cppcheck` covers a subset of MISRA C:2012 rules and no directives, DO-178C `A-5.4` is capped at **`PARTIAL`**. (`"c2023"` is rejected; setting `c_standard = "none"` when C is in `project.languages` also caps `A-5.4` at `PARTIAL`.)
  - `external-c2012` integrates a dedicated MISRA C checker via `[misra].external_c_checker` emitting SARIF 2.1.0 or SFWA JSON. Reports must record `tool.driver.name`/`version` and `runs[].artifacts` (or `analyzed_files`), resolve `physicalLocation.artifactLocation.index` through `runs[].artifacts`, and fail closed on `executionSuccessful = false` or any `physicalLocation` that cannot resolve inside the repo (remap container/build paths via `[misra.external_path_prefix_map]`). Findings without a `physicalLocation` (project/directive notes) are recorded under `<project>` (deviable via `files = ["<project>"]`).
- **C++ (`cpp_standard = "clang-tidy-safety"` or `"external-cpp2023"`):**
  - `clang-tidy-safety` runs [`configs/clang-tidy-safety.yml`](configs/clang-tidy-safety.yml) plus structural preprocessor checks (`19.0.2`, `19.2.1`, `19.3.1`, `19.6.1`) and probes unincluded owned headers. See the clause-aligned coverage matrix in [`configs/misra-cpp2023-coverage-matrix.md`](configs/misra-cpp2023-coverage-matrix.md); DO-178C `A-5.4` is capped at **`PARTIAL`** (as is `cpp_standard = "none"` when C++ is in `project.languages`).
  - `external-cpp2023` integrates a dedicated MISRA C++:2023 analyzer (e.g., Cppcheck Premium, Helix QAC, Parasoft C/C++test, PC-lint Plus) via `[misra].external_cpp_checker`, requiring parseable SARIF 2.1.0 / JSON output with recorded tool name, version, `artifacts`, and resolved paths before `A-5.4` can reach `PREQUALIFIED`.
- **Modes (`[misra].mode`):** `strict` (zero undeviated findings) or `ratchet` (line-content fingerprinted baseline in `docs/misra_baseline.json`; optional `--fail-on-loose-baseline`). `[misra].deviations` defaults to `docs/misra_deviations.toml` when omitted and is loaded automatically when present (set `deviations = ""` to disable). Deviation `files` globs use segment-aware matching (`*` does not cross `/`) and reject broad wildcards (`*.c`, `src/*`, `**`).

### Pre-Qualification Artifacts (DO-178C §12.1 / FAA AC 20-148 / RTEMS 6.1 Model)

`sfwa/qa` generates version-controlled, provenance-verified pre-qualification data to reduce baseline-upgrade effort when integrating SFWA libraries into DO-178C certified systems, **without claiming standalone certification or DO-330 tool qualification**:

- **Phase 1 — Packaging, SVR, Resources & Safety Manual:** `resources` (`-fcallgraph-info=su` worst-case call-path stack depth traversing the full call graph reachable from owned functions — including non-owned vendor/HAL code — with fail-closed enforcement of unresolved indirect/external calls via `forbid_unbounded_calls = true`, `[resources.indirect_call_targets]`, and `[resources.external_stack_bounds]`, plus ELF `SHF_ALLOC` section RAM/Flash budgets including `.noinit`), `test-report` (CTest/JUnit SVR with per-binary pass counts, SHA-256 provenance sidecar, and zero-skip enforcement), `release-pack` (safe atomic QDP assembly rejecting dirty trees/evidence and failed sub-reports: `SCI`, `VDD`, `OPR`, live `evidence/`, `SHA256SUMS.txt`, `.tar.gz`), and AC 20-148 Safety Manual validation.
- **Phase 2 — Traceability & Target Execution:** `trace` (bidirectional RTM covering compiled sources and executable headers, LLR→HLR parent chain checks, and `--svr-dir` exact `(suite, case)` / per-binary passing test linkage) and `target-test` (bare-metal QEMU Cortex-M with `DIV_0_TRP` enabled by default, flight-aligned `trap_unaligned = false` default, and exact stack HWM from `&_estack`).
- **Phase 3 — Coupling, DO-332 & 71-Objective Scorecard:** `coupling` (LLVM IR cross-module Data & Control Coupling verified at call-site `llvm-cov` regions including macro-expansion resolution and TU-qualified `static` globals), `do332` (`libclang` AST OOT inventory including explicit template specializations, transitive `max_inheritance_depth`, recursive `*.a` inspection, live `--coverage-dir` deactivated-code audit), and `scorecard` (complete **71-objective** DO-178C Annex A Tables A-1..A-10 matrix for DAL A–D evaluated strictly from live commit-matched, clean-git JSON evidence).

---

## Repository Layout (`sfwa/qa`)

```text
sfwa/qa/
├── action.yml                          # Root composite GitHub Action (`uses: sfwa/qa@v0.3.0`)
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
    ├── publish-badges.yml              # Reusable OIDC status badge publisher for sfwa-qa.e76.ch
    ├── ci.yml                          # Self-test + Dockerfile + E2E workflow for sfwa/qa
    └── release-toolchain.yml           # Publishes multi-arch ghcr.io/sfwa/qa-toolchain
```

---

## Cutting a Release (Zero-Lag Container Pinning & Marketplace)

Because [`.dockerignore`](.dockerignore) excludes `.github/`, `README.md`, and `tests/`, workflow/doc edits do not alter the container digest, allowing release `vX.Y.Z` to cryptographically pin its own `X.Y.Z` image:

1. **Bump version** (`sfwa_qa/__init__.py`, `pyproject.toml`) in a PR and merge to `main`.
2. **Pre-build multi-arch container:** Run `gh workflow run release-toolchain.yml -R sfwa/qa --ref main` and note the published `sha256:<digest>` from the `merge` job.
3. **Pin & verify:** Open a PR pinning `ghcr.io/sfwa/qa-toolchain@sha256:<digest>` in `.github/workflows/embedded-qa.yml` and `.github/workflows/ci.yml` (and updating `qa_ref` in `.github/workflows/publish-badges.yml` to `vX.Y.Z`) — CI tests that exact digest on `x86_64` and `arm64` — then merge to `main`.
4. **Tag `vX.Y.Z` & publish to GitHub Marketplace:** Push `git tag -a vX.Y.Z && git push origin vX.Y.Z`. `release-toolchain.yml` verifies `sfwa-qa --version` inside `sha256:<digest>` matches `X.Y.Z`, aliases `:X.Y.Z`, `:X.Y`, `:X`, and `:latest` onto that exact digest in ~20 seconds, and asserts byte-identical digest equality. When drafting the GitHub Release for `vX.Y.Z`, check **"Publish this Action to the GitHub Marketplace"** and choose **Primary category:** `Code quality` and **Secondary category:** `Testing`.
