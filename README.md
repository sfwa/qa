# sfwa/qa

Centralized verification, code coverage (including MC/DC), MISRA-C/C++ linting, and bare-metal symbol gating for SFWA on-device C and C++ repositories.

## Architecture

Instead of copying coverage scripts, `.clang-tidy` configs, `cppcheck` flags, and CI YAML into every repository, each SFWA C/C++ repository declares **what it is** in a small `.sfwa-qa.toml` manifest and documents intentional MISRA exceptions in `docs/misra_deviations.toml`. All execution logic, tool versions, baseline schemas, and reusable workflows live here.

```text
sfwa/qa/
├── action.yml                          # Root composite GitHub Action (`uses: sfwa/qa@main`)
├── Dockerfile                          # Pinned multi-arch QA toolchain (clang-20, clang-tidy-20, cppcheck, arm-none-eabi)
├── configs/
│   ├── clang-tidy-misra.yml            # Organization C++17 MISRA-aligned clang-tidy baseline
│   ├── cppcheck-misra.json             # Organization C99/C11 MISRA C addon config
│   ├── forbidden-symbols.json          # Named bare-metal symbol profiles (zero-heap, no-exceptions, no-double-softfloat, no-libm)
│   └── warnings.cmake                  # Shared optional CMake warning helper
├── cmake/
│   ├── SfwaCoverage.cmake              # Optional CMake helpers (Clang coverage + portable whole-archive linking)
│   └── run_coverage.cmake              # Generic multi-binary Clang coverage/MC/DC runner script
├── sfwa_qa/                            # Zero-dependency Python >= 3.11 CLI (`sfwa-qa`)
└── .github/workflows/
    ├── embedded-qa.yml                 # Reusable CI workflow for all SFWA embedded repos
    ├── ci.yml                          # Self-test workflow for sfwa/qa
    └── release-toolchain.yml           # Publishes multi-arch ghcr.io/sfwa/qa-toolchain
```

## GitHub Access Prerequisite (While `sfwa/qa` Is Private)

To allow private SFWA repositories (e.g. `sfwa/protocol`) to call `sfwa/qa/.github/workflows/embedded-qa.yml` and `uses: sfwa/qa@main`:

1. Open **Settings → Actions → General → Access** on `sfwa/qa`.
2. Select **Accessible from repositories in the 'sfwa' organization** and save.

When ready to onboard public repositories (`sfwa/mcu-geo`, `sfwa/ukf`, `sfwa/nmpc`), switch `sfwa/qa` visibility to **public** (GitHub Actions only allows private-to-private org sharing).

## Consumer Repository Setup

Each repository needs only:

1. **`.sfwa-qa.toml`** — declarative manifest (languages, source globs, coverage runner & thresholds, MISRA standards & mode, host compiler matrix, optional Cortex-M cross-compile & forbidden symbol profiles).
2. **`docs/misra_deviations.toml`** — auditable MISRA deviations (`id`, `rule`, `files`, `rationale`, `mitigation`). CI fails on stale deviations that no longer match any finding.
3. **`.clang-tidy`** *(optional, generated)* — materialized via `sfwa-qa sync` and drift-checked in CI via `sfwa-qa check-sync`.
4. **`.github/workflows/ci.yml`** (~20 lines):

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
    uses: sfwa/qa/.github/workflows/embedded-qa.yml@main
    with:
      coverage_configs: '["default", "no-exceptions"]'
```

## Coverage Runner Modes (GoogleTest vs. Custom Runners)

`sfwa-qa coverage` works identically across all repository styles:

| Runner Mode | Use Case | CMake Changes Needed |
| :--- | :--- | :--- |
| `runner = "ctest"` | **GoogleTest repos** (`sfwa/ukf`, `sfwa/nmpc`) and single-binary CTest suites | **Zero.** `sfwa-qa` injects Clang coverage flags globally, runs `ctest`, discovers executed binaries via `ctest --show-only=json-v1`, merges `%m-%p.profraw`, and filters `llvm-cov` strictly to `[project].sources` (excluding Eigen/GoogleTest). |
| `runner = "executable_target"` | **Multi-binary custom runners** (`sfwa/protocol`) linked into one whole-archive executable | Just the unified runner executable target; `sfwa-qa` handles compiler flags, `llvm-profdata`, `llvm-cov`, baseline JSON/MD, and thresholds. |
| `runner = "cmake_target"` | Repos with an existing custom `coverage` target | Builds `--target coverage` and inspects `<build-dir>/coverage`. |

In all modes, `require_all_sources_mapped = true` (default) cross-checks every `.c`/`.cpp` file matching `[project].sources` against `llvm-cov`'s output so unlinked files cannot silently vanish.

## MISRA-C / MISRA-C++ Modes (`strict` vs. `ratchet`)

- **`mode = "strict"`**: Fails on any undeviated finding from `cppcheck --addon=misra` (C), `clang-tidy` central MISRA profile (C++), or lexical structural checks (`#pragma once`, missing include guards, function-like macros, `#`/`##`).
- **`mode = "ratchet"`**: Compares current undeviated per-`(file, rule)` counts against `docs/misra_baseline.json`. Blocks any new or increased violations immediately while letting teams burn down legacy findings incrementally (`sfwa-qa misra --write-baseline`) until ready to flip to `strict`.

## Pre-Qualification Artifacts (DO-178C §12.1 / FAA AC 20-148)

`sfwa/qa` generates standard-agnostic, version-controlled pre-qualification data to reduce baseline-upgrade effort when SFWA libraries are integrated into DO-178C certified systems (without claiming standalone certification or DO-330 tool qualification):

- **`sfwa-qa resources`**: Cross-compiles with `-fstack-usage` and inspects target `.text`/`.rodata`/`.data`/`.bss` footprint via `arm-none-eabi-size`, forbids dynamic/unbounded stack frames (`alloca`/VLAs), enforces optional Flash/RAM/stack budgets, and emits `resources.json` + `resources.md`.
- **`sfwa-qa test-report`**: Runs CTest with `--output-junit` (uniform across GoogleTest and custom runners), hashes every executed test binary (SHA-256), and emits structured Software Verification Results (`svr.json` + `svr.md`) with an explicit DO-330 tool-boundary notice.
- **`sfwa-qa release-pack`**: Builds a self-contained Pre-Qualification Data Package (`SCI.json`/`SCI.md`, `VDD.md`, `OPR.json`/`OPR.md`, `evidence/`, `SHA256SUMS.txt`, and an optional reproducible `.tar.gz`).
- **AC 20-148 Safety Manual validation**: `configs/safety-manual-template.md` defines required integration-constraint sections, validated automatically by `sfwa-qa validate` and `sfwa-qa release-pack` whenever `[prequal].safety_manual` is set.

## Local Usage

Run directly from a sibling checkout of `sfwa/qa` (zero third-party Python dependencies, Python ≥ 3.11):

```sh
# Install editable once, or prefix commands with PYTHONPATH=/path/to/sfwa/qa python3 -m sfwa_qa
pip install --no-build-isolation -e /path/to/sfwa/qa

# Inside any SFWA repository containing .sfwa-qa.toml:
sfwa-qa validate
sfwa-qa check-sync
sfwa-qa coverage --no-html
sfwa-qa misra
sfwa-qa host-tests
sfwa-qa test-report
sfwa-qa embedded
sfwa-qa resources
sfwa-qa release-pack --tarball build-qdp.tar.gz
```

Or run inside the pinned container image for byte-for-byte CI parity:

```sh
docker run --rm -v "$PWD:/workspace" ghcr.io/sfwa/qa-toolchain:v0.1.0 coverage --no-html
```
