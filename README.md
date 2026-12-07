# sfwa/qa

Centralized verification, **100% line/branch/MC/DC coverage**, **MISRA-C/C++**, bare-metal **Cortex-M** symbol/stack/QEMU testing, and **DO-178C / FAA AC 20-148 pre-qualification** tooling for SFWA on-device C and C++ libraries.

Instead of duplicating coverage scripts, `.clang-tidy` configs, `cppcheck` rules, QEMU harnesses, and CI YAML across every repo, each repository declares **what it is** in a small `.sfwa-qa.toml` manifest and calls `sfwa/qa` locally and in GitHub Actions.

---

## Quickstart: Onboard a Repository in One Command

### Option A — Using the prebuilt toolchain container (zero local tool setup)

Run from the root of any C/C++ repository:

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.1.1 \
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
| `--embedded` | off | Enables Cortex-M7 cross-compile, forbidden-symbol, and `-fstack-usage`/Flash/RAM gates |
| `--prequal` | off | Scaffolds Phase 2–3 pre-qualification configs (`trace`, `target_test`, `coupling`, `do332`, `scorecard`) |
| `--dal <A\|B\|C\|D>` | `A` | Target DO-178C Design Assurance Level for the Annex A scorecard |
| `--ci-ref <ref>` | `v0.1.1` | `sfwa/qa` tag/branch pinned in the generated `.github/workflows/ci.yml` |
| `--force` | off | Overwrite existing files (by default `init` skips any file that already exists) |

### Generated Repository Structure

`sfwa-qa init --embedded --prequal` scaffolds the standard layout without modifying your source code or `CMakeLists.txt`:

```text
my-lib/
├── .sfwa-qa.toml                     # Declarative QA manifest (single source of truth)
├── .clang-tidy                       # Synced from sfwa/qa central MISRA C++ profile (C++ repos)
├── .github/workflows/ci.yml          # ~20-line call to sfwa/qa reusable workflow
├── docs/
│   ├── safety_manual.md              # AC 20-148 integration & safety manual template
│   ├── misra_deviations.toml         # Audited MISRA deviations (stale entries fail CI)
│   ├── misra_baseline.json           # Ratchet baseline (when misra.mode = "ratchet")
│   ├── deactivated_code.toml         # DO-178C 6.4.4.3.d compile-flag / #ifdef registry (--prequal)
│   ├── coverage_baseline.json        # Captured via `sfwa-qa coverage --write-baseline`
│   └── coverage_baseline.md          # Captured via `sfwa-qa coverage --write-baseline-md`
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
sfwa-qa coverage --no-html        # Run Clang coverage + MC/DC and check against baseline & thresholds
sfwa-qa misra                     # Run cppcheck MISRA-C, clang-tidy MISRA-C++, and structural checks
sfwa-qa host-tests                # Run GCC/Clang × Debug/Release CTest matrix
```

To run the exact same checks inside the pinned toolchain container (no host `clang-20`, `cppcheck`, `arm-none-eabi-gcc`, or `qemu-system-arm` required):

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.1.1 coverage --no-html
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.1.1 misra
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:0.1.1 target-test
```

### Burning down MISRA findings or adding a deviation

- **Inspect every undeviated finding:**
  ```sh
  sfwa-qa misra --verbose
  ```
- **Tighten the ratchet baseline after fixing findings:**
  ```sh
  sfwa-qa misra --write-baseline
  ```
- **Document an intentional deviation** in `docs/misra_deviations.toml` (`id`, `rule`, `files`, `rationale`, `mitigation`). CI fails automatically if a deviation becomes stale (matches zero findings).
- **Keep local IDE `.clang-tidy` in sync** after updating `sfwa/qa` or deviations:
  ```sh
  sfwa-qa sync
  ```

### Running embedded & pre-qualification checks locally

```sh
sfwa-qa embedded                                                  # Cortex-M cross-compile + forbidden symbols
sfwa-qa resources                                                 # -fstack-usage + Flash/RAM footprint budgets
sfwa-qa target-test                                               # Bare-metal QEMU Cortex-M tests + UNALIGN_TRP + stack HWM
sfwa-qa trace                                                     # Bidirectional RTM (spec/reqs/*.toml <-> @implements <-> @verifies)
sfwa-qa coupling --coverage-dir build-coverage-default/coverage   # LLVM IR Data & Control Coupling + dynamic coverage
sfwa-qa do332                                                     # C++ OOT inventory (virtuals/RTTI/exc/.init_array) + deactivated_code.toml
sfwa-qa test-report                                               # Structured Software Verification Results (svr.json + svr.md)
sfwa-qa scorecard --dal A                                         # DO-178C Annex A (Tables A-1..A-10) compliance scorecard
sfwa-qa release-pack --tarball build-qdp.tar.gz                   # Hashed Pre-Qualification Data Package (SCI, VDD, OPR, evidence)
```

### Requirements traceability comment syntax

Add lightweight comments to source and test files (no impact on compiled code, MC/DC, or MISRA counts):

```cpp
// In src/my_module.cpp:
// @implements REQ-CORE-001, REQ-CORE-002

// In tests/test_my_module.cpp:
// @verifies REQ-CORE-001 [normal, robustness]
// @verifies REQ-CORE-002 [normal, robustness]
```

---

## CI Integration (GitHub Actions)

Consumer repositories call the reusable workflow `sfwa/qa/.github/workflows/embedded-qa.yml@<tag>`.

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
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@v0.1.1
    with:
      coverage_configs: '["default"]'
```

### Multi-config C99/C++17 library (e.g., `sfwa/protocol`)

```yaml
jobs:
  qa:
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@v0.1.1
    with:
      coverage_configs: '["default", "no-exceptions"]'
```

### Reusable workflow inputs (`embedded-qa.yml`)

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `manifest` | `.sfwa-qa.toml` | Path to repository QA manifest |
| `toolchain_image` | `ghcr.io/sfwa/qa-toolchain@sha256:795674b...` | Pinned multi-arch `0.1.1` container digest used across all CI jobs (also recorded in QDP `SCI.json`) |
| `coverage_configs` | `'["default"]'` | JSON array of `[[coverage.configs]]` names to gate |
| `coverage_runners` | `x86_64` + `arm64` Ubuntu 24.04 | JSON array of `{label, runner}` for coverage matrix |
| `host_runners` | `x86_64` + `arm64` Ubuntu 24.04 | JSON array of `{label, runner}` for host compiler matrix |
| `embedded_runner` | `ubuntu-24.04` | Runner label for cross-compile, resources, QEMU, and DO-332 |
| `run_sync_check` | `true` | Run `validate`, `check-sync`, and `trace` |
| `run_coverage` | `true` | Run `coverage` (+ offline `--from-dir` verification) and `coupling` |
| `run_misra` | `true` | Run `misra` |
| `run_host_tests` | `true` | Run `host-tests` and `test-report` (SVR) |
| `run_embedded` | `true` | Run `embedded`, `resources`, `target-test`, and `do332` |
| `run_release_pack` | `true` | Generate DO-178C `scorecard` and upload hashed QDP (`prequal-data-package`) |

You can also invoke individual commands directly in a custom job via the root composite action `uses: sfwa/qa@v0.1.1`:

```yaml
- uses: sfwa/qa@v0.1.1
  with:
    command: misra
    toolchain: misra
```

---

## Coverage Runners, MISRA Modes & Pre-Qualification Scope

### Coverage Runner Modes (`[coverage].runner`)

| Mode | Use Case | CMake Changes Needed |
| :--- | :--- | :--- |
| `ctest` *(default)* | **GoogleTest repos** and single-binary CTest suites | **None.** Injects Clang coverage flags, runs `ctest`, discovers binaries via `ctest --show-only=json-v1`, merges `%m-%p.profraw`, and filters strictly to `[project].sources`. |
| `executable_target` | **Multi-binary custom runners** linked into one whole-archive executable (`sfwa/protocol`) | Unified runner target; `sfwa-qa` handles flags, `llvm-profdata`, `llvm-cov`, baselines, and thresholds. |
| `cmake_target` | Repos with a custom `coverage` target | Builds `--target coverage` and evaluates `<build-dir>/coverage`. |

`require_all_sources_mapped = true` (default) ensures every `.c`/`.cpp` file in `[project].sources` appears in `llvm-cov`'s output so unlinked files cannot silently vanish.

### MISRA-C / MISRA-C++ Modes (`[misra].mode`)

- **`strict`**: Fails on any undeviated finding from `cppcheck --addon=misra` (C), central `clang-tidy` MISRA profile (C++), or lexical structural checks (`#pragma once`, missing include guards, function-like macros, `#`/`##`).
- **`ratchet`**: Locks per-`(file, rule)` counts against `docs/misra_baseline.json` so new violations are blocked immediately while existing findings are burned down incrementally.

### Pre-Qualification Artifacts (DO-178C §12.1 / FAA AC 20-148 / RTEMS 6.1 Model)

`sfwa/qa` generates version-controlled, standard-agnostic pre-qualification data to reduce baseline-upgrade effort when integrating SFWA libraries into DO-178C certified systems, **without claiming standalone certification or DO-330 tool qualification**:

- **Phase 1 — Packaging, SVR, Resources & Safety Manual:** `resources` (`-fstack-usage` + Flash/RAM budgets), `test-report` (CTest/JUnit SVR with binary SHA-256), `release-pack` (QDP: `SCI`, `VDD`, `OPR`, `evidence/`, `SHA256SUMS.txt`, `.tar.gz`), and AC 20-148 Safety Manual schema validation.
- **Phase 2 — Traceability & Target Execution:** `trace` (bidirectional RTM with `[normal, robustness]` checks) and `target-test` (bare-metal QEMU Cortex-M with `UNALIGN_TRP` and `0xA5A5A5A5` stack-painting HWM, or `custom_command` runner).
- **Phase 3 — Coupling, DO-332 & Scorecard:** `coupling` (LLVM IR cross-module Data & Control Coupling + `coverage.json` cross-check), `do332` (C++ OOT virtual/RTTI/exception/`.init_array` audit + `docs/deactivated_code.toml`), and `scorecard` (DO-178C Annex A Tables A-1..A-10 status matrix for DAL A–D).

---

## Repository Layout (`sfwa/qa`)

```text
sfwa/qa/
├── action.yml                          # Root composite GitHub Action (`uses: sfwa/qa@v0.1.1`)
├── Dockerfile                          # Multi-arch QA toolchain (clang-20, clang-tidy-20, cppcheck, arm-none-eabi, qemu-system-arm)
├── configs/
│   ├── clang-tidy-misra.yml            # Central C++17 MISRA-aligned clang-tidy baseline
│   ├── cppcheck-misra.json             # Central C99/C11 MISRA C addon config
│   ├── do178c-objectives.toml          # DO-178C Annex A Tables A-1..A-10 objective catalog
│   ├── forbidden-symbols.json          # Bare-metal symbol profiles (zero-heap, no-exceptions, no-double-softfloat, no-libm)
│   ├── safety-manual-template.md       # AC 20-148 Safety Manual template & required sections
│   └── warnings.cmake                  # Optional shared CMake strict warning helper
├── target/qemu/                        # Shared Cortex-M QEMU linker script & startup (UNALIGN_TRP + stack HWM)
├── cmake/                              # Optional CMake coverage helpers
├── sfwa_qa/                            # Zero-dependency Python >= 3.11 CLI (`sfwa-qa`)
└── .github/workflows/
    ├── embedded-qa.yml                 # Reusable CI workflow for SFWA embedded repositories
    ├── ci.yml                          # Self-test workflow for sfwa/qa
    └── release-toolchain.yml           # Publishes multi-arch ghcr.io/sfwa/qa-toolchain
```

---

## Cutting a Release (Zero-Lag Container Pinning)

Because [`.dockerignore`](.dockerignore) excludes `.github/`, `README.md`, and `tests/`, workflow/doc edits do not alter the container digest, allowing release `vX.Y.Z` to cryptographically pin its own `X.Y.Z` image:

1. **Bump version** (`sfwa_qa/__init__.py`, `pyproject.toml`) in a PR and merge to `main`.
2. **Pre-build multi-arch container:** Run `gh workflow run release-toolchain.yml -R sfwa/qa --ref main` and note the published `sha256:<digest>` from the `merge` job.
3. **Pin & verify:** Open a PR pinning `ghcr.io/sfwa/qa-toolchain@sha256:<digest>` (and `@vX.Y.Z` action refs) in `.github/workflows/embedded-qa.yml` and `.github/workflows/ci.yml` — CI tests that exact digest on `x86_64` and `arm64` — then merge to `main`.
4. **Tag `vX.Y.Z`:** Push `git tag -a vX.Y.Z && git push origin vX.Y.Z`. `release-toolchain.yml` verifies `sfwa-qa --version` inside `sha256:<digest>` matches `X.Y.Z`, aliases `:X.Y.Z`, `:X.Y`, `:X`, and `:latest` onto that exact digest in ~20 seconds, and asserts byte-identical digest equality.

