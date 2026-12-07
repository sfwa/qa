# sfwa/ci-sample — Integration & Safety Manual (Pre-Qualification / AC 20-148)

> **Pre-Qualification Notice:** This fixture library is used to verify the `sfwa/qa`
> reusable workflow end-to-end and does not claim standalone DO-178C certification.

## Scope & Pre-Qualification Boundary

- Covers `calc_clamp()` declared in `include/calc.h` and implemented in `src/calc.c`.
- System-level integration, target qualification, and certification credit belong to the integrator.

## Target Environment & Compiler Constraints

- Language standard: ISO C11 (`-std=c11`).
- Target build flags: `-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard -ffreestanding -O2`.

## Execution, Concurrency & Timing Assumptions

- `calc_clamp()` is pure, reentrant, lock-free, and executes in constant bounded time with no global state.

## Memory & Resource Guarantees

- Zero dynamic allocation (`zero-heap`), zero static RAM, bounded stack verified via `-fstack-usage -fcallgraph-info=su`.

## Input Validation & Defensive Preconditions

- Callers must satisfy `lo <= hi` when calling `calc_clamp(x, lo, hi)`.

## Known Limitations, Deviations & Open Problem Reports

- Zero deviations in `docs/misra_deviations.toml`.
- Open-source `cppcheck` caps DO-178C `A-5.4` at `PARTIAL`.
- Structural coverage evaluates decision/branch and MC/DC per instantiation; compile-time-only `constexpr` functions count as uncovered unless exercised at runtime.

## Integrator Verification Responsibilities

- Perform target hardware verification, DO-330 tool qualification (or independent review), and system certification artifacts (PSAC, SAS, SQA).
