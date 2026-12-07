# <PROJECT_NAME> — Integration & Safety Manual (Pre-Qualification / AC 20-148)

> **Pre-Qualification Notice:** This library is **not** standalone DO-178C certified.
> It is developed with pre-qualification engineering artifacts (coding standards,
> structural coverage, resource bounds, configuration indices) to reduce the
> baseline-upgrade effort when integrated into a certified system under
> DO-178C §12.1 / FAA AC 20-148.

## Scope & Pre-Qualification Boundary

- Describe the library scope, public entrypoints, and version baseline.
- State explicitly what is covered by upstream pre-qualification artifacts vs.
  what belongs to the system integrator.

## Target Environment & Compiler Constraints

- Required language standard(s) (e.g. C99 / C11 / C++17).
- Mandatory compiler flags for on-device builds (e.g. `-fno-exceptions -fno-rtti
  -fno-threadsafe-statics -Wdouble-promotion -Werror`).
- Target architecture, endianness, alignment, and floating-point ABI assumptions.

## Execution, Concurrency & Timing Assumptions

- Thread-safety, reentrancy, and interrupt-context constraints.
- Required clock properties (e.g. monotonic tick/microsecond sources, wraparound
  horizons, watchdog/timeout assumptions).

## Memory & Resource Guarantees

- Heap allocation policy (e.g. zero dynamic allocation, verified via `zero-heap`).
- Static memory layout, worst-case per-function and call-path stack usage
  (`-fstack-usage -fcallgraph-info=su`), declared bounds for any indirect or
  external calls (`[resources.indirect_call_targets]`, `[resources.external_stack_bounds]`),
  and pointer to the captured `resources.json` / `resources.md` report.

## Input Validation & Defensive Preconditions

- Caller-owned preconditions (pointer non-nullability, buffer capacities,
  random-access index bounds, initialization order).
- Untrusted external/wire input handling boundaries.

## Known Limitations, Deviations & Open Problem Reports

- Reference `docs/misra_deviations.toml` (approved deviations) and
  `docs/misra_baseline.json` (if in ratchet mode).
- Coding-standard scope: open-source `cppcheck` (MISRA C:2012 subset) and
  `clang-tidy-safety` (C++ safety profile) cap DO-178C `A-5.4` at `PARTIAL`;
  full `A-5.4` pre-qualification requires a dedicated MISRA checker emitting
  SARIF 2.1.0 / JSON (`external-c2012` / `external-cpp2023`) or manual rule audit.
- Structural coverage policy: C++ template **statement (region/line),
  decision/branch, and MC/DC** coverage are all evaluated **per instantiation**
  under both Clang and GCC (every template instantiation must independently
  satisfy statement, decision/branch, and MC/DC criteria in both the gate and
  the report; uninstantiated template members are rejected). `constexpr`
  functions that execute only at compile time (e.g. `static_assert`) count as
  uncovered under both Clang and GCC and must be called at runtime by the test
  suite to be verified.
- Reference Open Problem Reports (`OPR.json` / GitHub Issues) and any known
  numerical or protocol limitations.

## Integrator Verification Responsibilities

- Execute requirements-based verification (normal-range and robustness tests) on
  the target hardware (DO-178C §6.4.3).
- Establish system-level requirements traceability (HLR/LLR), data/control
  coupling analysis, and DO-332 C++ verification as required by the system DAL.
- Qualify verification tools per DO-330 (TQL-5) or perform independent manual
  review of verification outputs; produce PSAC, SAS, and independent SQA records.
