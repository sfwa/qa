# Generic Clang source-based code coverage (including MC/DC) runner script.
# Can be invoked directly by CMake `coverage` targets or via `sfwa-qa coverage`.

foreach(_var IN ITEMS SOURCE_DIR OUT_DIR LLVM_PROFDATA LLVM_COV)
    if(NOT DEFINED ${_var} OR "${${_var}}" STREQUAL "")
        message(FATAL_ERROR "run_coverage.cmake: missing required -D${_var}=...")
    endif()
endforeach()

if(NOT DEFINED PROJECT_TITLE OR "${PROJECT_TITLE}" STREQUAL "")
    set(PROJECT_TITLE "SFWA")
endif()

if(NOT DEFINED RUNNERS OR "${RUNNERS}" STREQUAL "")
    if(DEFINED RUNNER AND NOT "${RUNNER}" STREQUAL "")
        set(RUNNERS "${RUNNER}")
    else()
        message(FATAL_ERROR "run_coverage.cmake: missing required -DRUNNER=... or -DRUNNERS=...")
    endif()
endif()

set(_profraw_dir "${OUT_DIR}/profraw")
set(_profdata_file "${OUT_DIR}/coverage.profdata")
set(_html_dir "${OUT_DIR}/html")

file(REMOVE_RECURSE "${_profraw_dir}" "${_html_dir}")
file(MAKE_DIRECTORY "${_profraw_dir}")

# 1. Execute test runner(s) to collect raw profile counters.
set(_idx 0)
foreach(_bin IN LISTS RUNNERS)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env "LLVM_PROFILE_FILE=${_profraw_dir}/run_${_idx}_%m_%p.profraw" "${_bin}"
        RESULT_VARIABLE _rc
    )
    if(NOT _rc EQUAL 0)
        message(FATAL_ERROR "Coverage test runner '${_bin}' failed with exit code ${_rc}")
    endif()
    math(EXPR _idx "${_idx} + 1")
endforeach()

file(GLOB _profraw_files "${_profraw_dir}/*.profraw")
list(SORT _profraw_files)
if(NOT _profraw_files)
    message(FATAL_ERROR "No raw profile files created under ${_profraw_dir}")
endif()

# 2. Index raw profile data.
execute_process(
    COMMAND "${LLVM_PROFDATA}" merge -sparse ${_profraw_files} -o "${_profdata_file}"
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "llvm-profdata merge failed with exit code ${_rc}")
endif()

# 3. Collect library headers and sources in deterministic alphabetical order.
if(DEFINED SOURCE_FILES AND NOT "${SOURCE_FILES}" STREQUAL "")
    set(_cov_files ${SOURCE_FILES})
else()
    file(GLOB_RECURSE _cov_files
        "${SOURCE_DIR}/include/*.h"
        "${SOURCE_DIR}/include/*.hpp"
        "${SOURCE_DIR}/src/*.c"
        "${SOURCE_DIR}/src/*.cpp"
    )
endif()
if(DEFINED EXCLUDE_REGEX AND NOT "${EXCLUDE_REGEX}" STREQUAL "")
    list(FILTER _cov_files EXCLUDE REGEX "${EXCLUDE_REGEX}")
endif()
list(SORT _cov_files)
if(NOT _cov_files)
    message(FATAL_ERROR "No library source/header files found under ${SOURCE_DIR}")
endif()

list(GET RUNNERS 0 _primary_bin)
set(_extra_objects "")
list(LENGTH RUNNERS _num_runners)
if(_num_runners GREATER 1)
    list(SUBLIST RUNNERS 1 -1 _other_bins)
    foreach(_bin IN LISTS _other_bins)
        list(APPEND _extra_objects "-object" "${_bin}")
    endforeach()
endif()

set(_report_flags --show-branch-summary)
set(_show_flags --show-line-counts-or-regions --show-branches=count --show-branch-summary)
if(MCDC)
    list(APPEND _report_flags --show-mcdc-summary)
    list(APPEND _show_flags --show-mcdc --show-mcdc-summary)
endif()

set(_demangle_flags "")
if(DEFINED CXXFILT AND NOT "${CXXFILT}" STREQUAL "" AND EXISTS "${CXXFILT}")
    list(APPEND _demangle_flags "-Xdemangler=${CXXFILT}")
endif()

# 4. File summary report (fail on any llvm-cov warning).
execute_process(
    COMMAND "${LLVM_COV}" report
        "-instr-profile=${_profdata_file}"
        ${_report_flags}
        "${_primary_bin}"
        ${_extra_objects}
        --
        ${_cov_files}
    OUTPUT_VARIABLE _report_out
    ERROR_VARIABLE _report_err
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "llvm-cov report failed (exit ${_rc}):\n${_report_err}")
endif()
if(NOT "${_report_err}" STREQUAL "")
    message(FATAL_ERROR "llvm-cov report emitted warnings:\n${_report_err}")
endif()
file(WRITE "${OUT_DIR}/report.txt" "${_report_out}")
message(STATUS "\n${_report_out}")

# 5. Per-function summary report.
execute_process(
    COMMAND "${LLVM_COV}" report
        "-instr-profile=${_profdata_file}"
        --show-functions
        ${_report_flags}
        ${_demangle_flags}
        "${_primary_bin}"
        ${_extra_objects}
        --
        ${_cov_files}
    OUTPUT_VARIABLE _fn_out
    ERROR_VARIABLE _fn_err
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "llvm-cov report --show-functions failed (exit ${_rc}):\n${_fn_err}")
endif()
if(NOT "${_fn_err}" STREQUAL "")
    message(FATAL_ERROR "llvm-cov report --show-functions emitted warnings:\n${_fn_err}")
endif()
file(WRITE "${OUT_DIR}/functions.txt" "${_fn_out}")

# 6. Machine-readable summary JSON and full coverage JSON export.
execute_process(
    COMMAND "${LLVM_COV}" export
        -format=text
        --summary-only
        "-instr-profile=${_profdata_file}"
        "${_primary_bin}"
        ${_extra_objects}
        --
        ${_cov_files}
    OUTPUT_FILE "${OUT_DIR}/summary.json"
    ERROR_VARIABLE _exp_sum_err
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0 OR NOT "${_exp_sum_err}" STREQUAL "")
    message(FATAL_ERROR "llvm-cov export --summary-only failed (exit ${_rc}):\n${_exp_sum_err}")
endif()

execute_process(
    COMMAND "${LLVM_COV}" export
        -format=text
        "-instr-profile=${_profdata_file}"
        "${_primary_bin}"
        ${_extra_objects}
        --
        ${_cov_files}
    OUTPUT_FILE "${OUT_DIR}/coverage.json"
    ERROR_VARIABLE _exp_err
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0 OR NOT "${_exp_err}" STREQUAL "")
    message(FATAL_ERROR "llvm-cov export failed (exit ${_rc}):\n${_exp_err}")
endif()

# 7. Annotated text report (line counts, branches, and MC/DC truth tables).
execute_process(
    COMMAND "${LLVM_COV}" show
        -format=text
        --use-color=false
        "-instr-profile=${_profdata_file}"
        ${_show_flags}
        ${_demangle_flags}
        "${_primary_bin}"
        ${_extra_objects}
        --
        ${_cov_files}
    OUTPUT_FILE "${OUT_DIR}/mcdc.txt"
    ERROR_VARIABLE _show_err
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0 OR NOT "${_show_err}" STREQUAL "")
    message(FATAL_ERROR "llvm-cov show (text) failed (exit ${_rc}):\n${_show_err}")
endif()

# 8. Interactive HTML report (unless -DNO_HTML=ON).
if(NOT NO_HTML)
    file(MAKE_DIRECTORY "${_html_dir}")
    execute_process(
        COMMAND "${LLVM_COV}" show
            -format=html
            "-output-dir=${_html_dir}"
            "-project-title=${PROJECT_TITLE}"
            "-instr-profile=${_profdata_file}"
            ${_show_flags}
            ${_demangle_flags}
            "${_primary_bin}"
            ${_extra_objects}
            --
            ${_cov_files}
        ERROR_VARIABLE _html_err
        RESULT_VARIABLE _rc
    )
    if(NOT _rc EQUAL 0 OR NOT "${_html_err}" STREQUAL "")
        message(FATAL_ERROR "llvm-cov show (html) failed (exit ${_rc}):\n${_html_err}")
    endif()
endif()

# 9. Record toolchain and source-directory metadata for offline `--from-dir` analysis.
set(_compiler_ver "unknown")
set(_probe_cc "")
if(DEFINED CXX_COMPILER AND NOT "${CXX_COMPILER}" STREQUAL "" AND EXISTS "${CXX_COMPILER}")
    set(_probe_cc "${CXX_COMPILER}")
elseif(DEFINED C_COMPILER AND NOT "${C_COMPILER}" STREQUAL "" AND EXISTS "${C_COMPILER}")
    set(_probe_cc "${C_COMPILER}")
endif()
if(_probe_cc)
    execute_process(
        COMMAND "${_probe_cc}" --version
        OUTPUT_VARIABLE _cc_ver_out
        ERROR_QUIET
        RESULT_VARIABLE _cc_ver_rc
    )
    if(_cc_ver_rc EQUAL 0 AND _cc_ver_out MATCHES "^([^\r\n]+)")
        string(STRIP "${CMAKE_MATCH_1}" _compiler_ver)
    endif()
endif()
set(_llvm_cov_ver "unknown")
execute_process(
    COMMAND "${LLVM_COV}" --version
    OUTPUT_VARIABLE _lcov_ver_out
    ERROR_QUIET
    RESULT_VARIABLE _lcov_ver_rc
)
if(_lcov_ver_rc EQUAL 0 AND _lcov_ver_out MATCHES "^([^\r\n]+)")
    string(STRIP "${CMAKE_MATCH_1}" _llvm_cov_ver)
endif()
foreach(_v IN ITEMS _compiler_ver _llvm_cov_ver SOURCE_DIR)
    string(REPLACE "\\" "\\\\" "${_v}_json" "${${_v}}")
    string(REPLACE "\"" "\\\"" "${_v}_json" "${${_v}_json}")
endforeach()
if(MCDC)
    set(_mcdc_json "true")
else()
    set(_mcdc_json "false")
endif()
file(WRITE "${OUT_DIR}/metadata.json"
    "{\n"
    "  \"compiler\": \"${_compiler_ver_json}\",\n"
    "  \"llvm_cov\": \"${_llvm_cov_ver_json}\",\n"
    "  \"mcdc_enabled\": ${_mcdc_json},\n"
    "  \"source_dir\": \"${SOURCE_DIR_json}\"\n"
    "}\n"
)
