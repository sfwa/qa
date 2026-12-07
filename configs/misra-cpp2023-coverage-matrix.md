# MISRA C++:2023 & MISRA C:2012 Coverage Matrix for `sfwa/qa`

This document states **what `sfwa-qa misra` actually checks** and **what it does not check** under the built-in open-source profiles (`c_standard = "c2012"` via `cppcheck`, `cpp_standard = "clang-tidy-safety"` via `clang-tidy` + lexical checks).

> **Important (DO-178C Table A-5, Objective 4):**
> - Open-source **`clang-tidy`** (`clang-tidy-safety`) does **not** implement the MISRA C++:2023 rule set.
> - Open-source **`cppcheck`** (`c2012`) implements ~131 MISRA C:2012 rule checks and **0** MISRA C:2012 directives.
> - Accordingly, `sfwa-qa scorecard` caps DO-178C `A-5.4` (*Source Code conforms to standards*) at **`PARTIAL`** for both open-source profiles.
> - Reaching **`PREQUALIFIED`** on `A-5.4` requires a dedicated MISRA analyzer configured via `c_standard = "external-c2012"` and/or `cpp_standard = "external-cpp2023"`, emitting parseable **SARIF 2.1.0** (or SFWA JSON) output with recorded tool name and version, passing `strict` mode with 0 undeviated findings.

---

## Summary by MISRA C++:2023 Section (ISO/IEC 14882:2017 Clause Numbering)

MISRA C++:2023 organizes guidelines by C++17 standard clause (`§0`, `§4`–`§19`, `§21`–`§30`):

| MISRA C++:2023 Section | Guideline Family (C++17 Clause Alignment) | Coverage Status | Enforcing `sfwa/qa` Mechanism | Key Gaps / Unchecked Rules |
| :--- | :--- | :---: | :--- | :--- |
| **§0** | Unreachable / unused code, discarded values, preconditions (`0.0.x`–`0.3.x`) | **Partial (proxy)** | `clang-analyzer-deadcode.*`, `bugprone-*`, compiler `-Wall -Wextra -Werror` | No formal MISRA decidability classification; unused types/parameters/returns (`0.1.2`, `0.2.x`) only partially checked |
| **§4** | Standard C++17, undefined behavior, sequencing (`4.1.x`, `4.6.x`) | **Partial (proxy)** | `clang-analyzer-core.*`, `bugprone-unsequenced` / compiler `-Wsequence-point` | Implementation-defined / unspecified behavior inventory (`4.1.x`) is not audited automatically |
| **§5** | Lexical conventions — comments, literals, character sets (`5.0.x`, `5.7.x`, `5.10.x`, `5.13.x`) | **Unchecked / Minimal** | Compiler warnings only | Octal/suffix literal rules (`5.13.x`), comment nesting (`5.7.x`), identifier confusability (`5.10.x`) are not enforced |
| **§6** | Basic concepts — ODR, linkage, scopes, name hiding, storage duration, object lifetimes, fixed-width types (`6.0.x`–`6.9.x`) | **Partial (proxy)** | `bugprone-use-after-move`, `clang-analyzer-cplusplus.*`, `sfwa-qa do332` `.init_array` check | Cross-TU ODR & linkage consistency (`6.2.x`), scope shadowing (`6.4.x`), exact-width type enforcement (`6.9.x`), lifetime/dangling reference rules (`6.8.x`) |
| **§7** | Standard conversions — `bool`/char/numeric/bitwise conversions, `nullptr`, array-to-pointer decay (`7.0.1`–`7.0.6`, `7.11.1`–`7.11.3`) | **Partial (proxy)** | `bugprone-narrowing-conversions`, `bugprone-implicit-widening-of-multiplication-result`, `hicpp-signed-bitwise`, `hicpp-no-array-decay` | Full MISRA C++:2023 numeric conversion / essential-type rules (`7.0.1`–`7.0.6`) and `nullptr` checks (`7.11.1`) are not completely implemented |
| **§8** | Expressions — parentheses (`8.0.1`), lambdas (`8.1.x`), casts (`8.2.1`–`8.2.9`), recursion (`8.2.10`), ellipsis (`8.2.11`), unary/pointer arithmetic (`8.3.x`, `8.7.x`, `8.9.1`), side effects in `&&`/`\|\|` (`8.14.1`), assignment (`8.18.x`), comma (`8.19.1`), unsigned wrap (`8.20.1`) | **Partial (proxy)** | `cppcoreguidelines-pro-type-{cstyle,const,reinterpret}-cast`, `cert-dcl50-cpp` (variadics), `bugprone-integer-division`, `sfwa-qa do332` (`dynamic_cast`/`typeid`), `sfwa-qa resources` (`-fcallgraph-info=su` recursion) | Lambda capture/lifetime rules (`8.1.1`–`8.1.2`), explicit operator precedence (`8.0.1`), pointer arithmetic (`8.7.x`), side effects in logical ops (`8.14.1`), comma operator (`8.19.1`), unsigned wrap (`8.20.1`) |
| **§9** | Statements — compound bodies (`9.3.1`), `if ... else if ... else` (`9.4.1`), `switch` (`9.4.2`), `for` loops (`9.5.1`–`9.5.2`), `goto`/`[[noreturn]]`/return paths (`9.6.1`–`9.6.5`) | **Partial (proxy)** | `hicpp-braces-around-statements`, `hicpp-multiway-paths-covered`, `bugprone-branch-clone`, `bugprone-switch-missing-default-case`, `cert-flp30-c`, compiler `-Wreturn-type` | Mandatory trailing `else` (`9.4.1`), well-formed `for` loop counter rules (`9.5.1`–`9.5.2`), `goto` restrictions (`9.6.1`–`9.6.2`) |
| **§10** | Declarations — single declarator (`10.0.1`), `const`/`volatile` (`10.1.x`), enums (`10.2.x`), unnamed namespace in header (`10.3.1`), `asm` (`10.4.1`) | **Unchecked / Minimal** | `cert-dcl*`, `misc-const-correctness` (where enabled) | Scoped enum underlying types (`10.2.x`), single-declaration-per-statement (`10.0.1`), unnamed namespace in headers (`10.3.1`), inline `asm` (`10.4.1`) |
| **§11** | Declarators & initialization — arrays/pointers (`11.3.x`), mandatory initialization & no uninitialized reads (`11.6.1`–`11.6.3`) | **Partial (proxy)** | `cppcoreguidelines-init-variables`, `clang-analyzer-core.uninitialized.*` | Complete initialization rules (`11.6.1`–`11.6.3`, including Mandatory `11.6.2`) are not proven sound across all control paths |
| **§12** | Classes — bit-fields (`12.2.x`), unions (`12.3.1`) | **Unchecked / Minimal** | Compiler warnings only | Bit-field signedness/width (`12.2.x`) and `union` restrictions (`12.3.1`) are not enforced |
| **§13** | Derived classes — virtual inheritance (`13.1.x`), `virtual`/`override`/`final` (`13.3.x`) | **Partial (DO-332 AST)** | `sfwa-qa do332` Clang AST checks (single inheritance, `max_inheritance_depth`, no virtual inheritance, vtable audit), `cppcoreguidelines-slicing` | `override`/`final` annotation enforcement (`13.3.1`), virtual calls from constructors/destructors (`13.3.2`) |
| **§14** | Member access control (`14.1.1`) | **Unchecked** | None | Public data members in non-aggregate / invariant-bearing classes (`14.1.1`) are not enforced |
| **§15** | Special member functions — Rule of Zero/Five, `explicit` constructors, copy/move assignment (`15.0.x`, `15.1.x`, `15.8.1`) | **Partial (proxy)** | `hicpp-special-member-functions`, `bugprone-copy-constructor-init` | Implicit converting constructors (`15.1.3`), self-assignment / user-defined copy/move nuances (`15.0.x`, `15.8.1`) |
| **§16** | Overloading — operator overloading constraints (`16.5.x`, `16.6.1`) | **Unchecked** | None | Overloading `&&`, `\|\|`, `,`, unary `&` (`16.5.x`), symmetric binary operators (`16.6.1`) are not enforced |
| **§17** | Templates — forwarding references, overload resolution, specialization visibility (`17.8.1`) | **Unchecked / Minimal** | `sfwa-qa coverage` uninstantiated template detection (structural coverage only, via `libclang`) | Template overload/forwarding rules (`17.8.1`) are not checked |
| **§18** | Exception handling (`18.1.x`, `18.3.x`, `18.4.1`, `18.5.x`) | **Subset Enforced (No-Exceptions)** | `sfwa-qa do332` Clang AST forbids `try`/`catch`/`throw`; `sfwa-qa embedded` `no-exceptions` symbol profile + `-fno-exceptions`; `bugprone-exception-escape` | Only enforces the **no-exceptions** bare-metal profile; if exceptions were enabled, MISRA `18.x` rules are unchecked |
| **§19** | Preprocessing directives (`19.0.1`–`19.0.4`, `19.1.x`, `19.2.1`–`19.2.3`, `19.3.1`–`19.3.5`, `19.6.1`) | **Partial (deterministic lexical)** | `sfwa-qa misra` structural checks: `misra-cpp2023-19.0.2` (no function-like macros), `misra-cpp2023-19.2.1` (exact `#ifndef`/`#define`/`#endif` guard shape), `misra-cpp2023-19.3.1` (no `#`/`##` ops), `misra-cpp2023-19.6.1` (forbid all `#pragma` and `_Pragma`) | `#undef` (`19.0.3`), header-name characters (`19.2.2`), `#if` undefined identifiers (`19.1.x`), macro parameter parenthesization (`19.3.x`) |
| **§21–§30** | Standard library — dynamic memory (`21.6.x`), `<cstring>`/`<cstdlib>`/`<ctime>`/`<csignal>`/`<csetjmp>` (`21.2.x`, `21.10.x`), `std::move`/`std::forward` (`28.6.x`), `<cstdio>` (`30.0.x`) | **Partial (symbol + proxy)** | `sfwa-qa embedded` profiles (`zero-heap`, `no-exceptions`, `no-double-softfloat`, `no-libm`), `cert-err*`, `cert-msc*`, `bugprone-not-null-terminated-result` | Source-level header bans when symbols are inlined/unused, `<cstring>` overlap rules, `std::move`/`std::forward` (`28.6.x`), I/O & concurrency rules (`30.0.x`) |

---

## Deterministic MISRA C++:2023 Structural Rule IDs Emitted by `sfwa/qa`

Only the following four rule IDs are directly checked by `sfwa/qa`'s deterministic lexical checker:

| Rule ID | MISRA C++:2023 Reference | Check Performed |
| :--- | :--- | :--- |
| `misra-cpp2023-19.0.2` | Function-like macros shall not be defined | Flags any `#define NAME(` (after comment/string stripping and line-continuation joining) |
| `misra-cpp2023-19.2.1` | Header file include guards | Requires every C++ header's first preprocessing directive to be `#ifndef GUARD`, immediately followed by `#define GUARD`, matched by a final `#endif` with no code outside the guard |
| `misra-cpp2023-19.3.1` | `#` and `##` operators should not be used | Flags `#` or `##` inside `#define` replacement lists (outside comments/strings) |
| `misra-cpp2023-19.6.1` | `#pragma` and `_Pragma` shall not be used | Flags **every** `#pragma` directive and `_Pragma(...)` operator (outside comments/strings) |

All other C++ findings emitted under `clang-tidy-safety` carry their native `clang-tidy` check ID (e.g., `cppcoreguidelines-pro-type-const-cast`, `hicpp-braces-around-statements`, `bugprone-*`, `cert-*`, `clang-analyzer-*`).

---

## Path to Full MISRA C:2012 & MISRA C++:2023 Compliance (`A-5.4 = PREQUALIFIED`)

1. Use `c_standard = "c2012"` (two-pass `cppcheck`) and `cpp_standard = "clang-tidy-safety"` for day-to-day open-source CI hygiene and pre-qualification evidence (DO-178C `A-5.4` reported as **`PARTIAL`**).
2. For formal DO-178C DAL A/B/C certification credit on `A-5.4`, configure a full/certified MISRA analyzer (such as Cppcheck Premium, Perforce Helix QAC, Parasoft C/C++test, or Gimpel PC-lint Plus) via `c_standard = "external-c2012"` / `cpp_standard = "external-cpp2023"` with `external_c_checker` / `external_cpp_checker` emitting **SARIF 2.1.0** (with `tool.driver.name` and `tool.driver.version`), and pass `strict` mode with all deviations documented in `docs/misra_deviations.toml`.
