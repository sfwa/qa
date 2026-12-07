# Reusable Clang source-based coverage (including MC/DC) helpers for SFWA CMake repos.
#
# Supports C-only, C++-only, and mixed C/C++ repositories, both compiled libraries
# (with portable whole-archive linking) and header-only libraries.

include_guard(GLOBAL)

function(sfwa_qa_find_llvm_tool out_var tool_name)
    if(DEFINED ${out_var} AND EXISTS "${${out_var}}")
        return()
    endif()

    set(_probe_compiler "")
    if(CMAKE_CXX_COMPILER)
        set(_probe_compiler "${CMAKE_CXX_COMPILER}")
        set(_probe_version "${CMAKE_CXX_COMPILER_VERSION}")
    elseif(CMAKE_C_COMPILER)
        set(_probe_compiler "${CMAKE_C_COMPILER}")
        set(_probe_version "${CMAKE_C_COMPILER_VERSION}")
    endif()

    set(_hints "")
    if(_probe_compiler)
        execute_process(
            COMMAND "${_probe_compiler}" --version
            OUTPUT_VARIABLE _ver_out
            ERROR_QUIET
            RESULT_VARIABLE _ver_rc
        )
        if(_ver_rc EQUAL 0 AND _ver_out MATCHES "InstalledDir:[ \t]*([^\r\n]+)")
            string(STRIP "${CMAKE_MATCH_1}" _installed_dir)
            if(EXISTS "${_installed_dir}")
                list(APPEND _hints "${_installed_dir}")
            endif()
        endif()
        get_filename_component(_clang_dir "${_probe_compiler}" DIRECTORY)
        if(NOT (APPLE AND _clang_dir STREQUAL "/usr/bin"))
            list(APPEND _hints "${_clang_dir}")
        endif()
    endif()

    string(REGEX MATCH "^[0-9]+" _clang_major "${_probe_version}")
    set(_names "${tool_name}")
    if(_clang_major)
        list(PREPEND _names "${tool_name}-${_clang_major}")
    endif()

    if(_hints)
        find_program(${out_var}
            NAMES ${_names}
            HINTS ${_hints}
            NO_DEFAULT_PATH
        )
    endif()
    if(NOT ${out_var} AND APPLE)
        execute_process(
            COMMAND xcrun --find "${tool_name}"
            OUTPUT_VARIABLE _xcrun_tool
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
            RESULT_VARIABLE _xcrun_rc
        )
        if(_xcrun_rc EQUAL 0 AND EXISTS "${_xcrun_tool}")
            set(${out_var} "${_xcrun_tool}" CACHE FILEPATH "Path to ${tool_name}" FORCE)
        endif()
    endif()
    if(NOT ${out_var})
        find_program(${out_var} NAMES ${_names})
    endif()
endfunction()

macro(sfwa_qa_configure_coverage)
    cmake_parse_arguments(_SFWA_COV "" "MCDC" "" ${ARGN})
    if(NOT DEFINED _SFWA_COV_MCDC)
        set(_SFWA_COV_MCDC ON)
    endif()

    if(CMAKE_C_COMPILER_LOADED AND NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SFWA coverage requires Clang or AppleClang for C (detected: ${CMAKE_C_COMPILER_ID})")
    endif()
    if(CMAKE_CXX_COMPILER_LOADED AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SFWA coverage requires Clang or AppleClang for CXX (detected: ${CMAKE_CXX_COMPILER_ID})")
    endif()

    set(SFWA_QA_COVERAGE_COMPILE_OPTIONS
        -O0
        -g
        -fprofile-instr-generate
        -fcoverage-mapping
    )
    set(SFWA_QA_COVERAGE_LINK_OPTIONS -fprofile-instr-generate)

    if(_SFWA_COV_MCDC)
        set(_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
        set(_saved_req_link_opts "${CMAKE_REQUIRED_LINK_OPTIONS}")
        set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -fprofile-instr-generate -fcoverage-mapping")
        list(APPEND CMAKE_REQUIRED_LINK_OPTIONS "-fprofile-instr-generate")

        if(CMAKE_C_COMPILER_LOADED)
            include(CheckCCompilerFlag)
            check_c_compiler_flag("-fcoverage-mcdc" SFWA_QA_HAVE_C_COVERAGE_MCDC)
            if(NOT SFWA_QA_HAVE_C_COVERAGE_MCDC)
                message(FATAL_ERROR "MC/DC coverage requires Clang >= 18 with -fcoverage-mcdc for C")
            endif()
        endif()
        if(CMAKE_CXX_COMPILER_LOADED)
            include(CheckCXXCompilerFlag)
            check_cxx_compiler_flag("-fcoverage-mcdc" SFWA_QA_HAVE_CXX_COVERAGE_MCDC)
            if(NOT SFWA_QA_HAVE_CXX_COVERAGE_MCDC)
                message(FATAL_ERROR "MC/DC coverage requires Clang >= 18 with -fcoverage-mcdc for C++")
            endif()
        endif()

        set(CMAKE_REQUIRED_FLAGS "${_saved_req_flags}")
        set(CMAKE_REQUIRED_LINK_OPTIONS "${_saved_req_link_opts}")
        list(APPEND SFWA_QA_COVERAGE_COMPILE_OPTIONS -fcoverage-mcdc)
    endif()

    sfwa_qa_find_llvm_tool(SFWA_QA_LLVM_PROFDATA llvm-profdata)
    sfwa_qa_find_llvm_tool(SFWA_QA_LLVM_COV llvm-cov)
    sfwa_qa_find_llvm_tool(SFWA_QA_CXXFILT llvm-cxxfilt)
    if(NOT SFWA_QA_CXXFILT)
        find_program(SFWA_QA_CXXFILT NAMES c++filt)
    endif()
endmacro()

function(sfwa_qa_apply_coverage target)
    if(SFWA_QA_COVERAGE_COMPILE_OPTIONS)
        target_compile_options(${target} PRIVATE ${SFWA_QA_COVERAGE_COMPILE_OPTIONS})
    endif()
    if(SFWA_QA_COVERAGE_LINK_OPTIONS)
        get_target_property(_target_type ${target} TYPE)
        if(_target_type STREQUAL "EXECUTABLE")
            target_link_options(${target} PRIVATE ${SFWA_QA_COVERAGE_LINK_OPTIONS})
        else()
            target_link_options(${target} INTERFACE ${SFWA_QA_COVERAGE_LINK_OPTIONS})
        endif()
    endif()
endfunction()

function(sfwa_qa_link_whole_archive target)
    cmake_parse_arguments(ARG "" "" "LIBS" ${ARGN})
    if(NOT ARG_LIBS)
        return()
    endif()
    # Link each static archive by $<TARGET_FILE:...> with explicit build dependencies so
    # transitive PUBLIC edges between static libraries are not repeated inside --whole-archive.
    add_dependencies(${target} ${ARG_LIBS})
    if(APPLE)
        foreach(_lib IN LISTS ARG_LIBS)
            target_link_libraries(${target} PRIVATE "-Wl,-force_load,$<TARGET_FILE:${_lib}>")
        endforeach()
    elseif(MSVC)
        foreach(_lib IN LISTS ARG_LIBS)
            target_link_options(${target} PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:${_lib}>")
            target_link_libraries(${target} PRIVATE "$<TARGET_FILE:${_lib}>")
        endforeach()
    else()
        set(_archive_files "")
        foreach(_lib IN LISTS ARG_LIBS)
            list(APPEND _archive_files "$<TARGET_FILE:${_lib}>")
        endforeach()
        target_link_libraries(${target} PRIVATE
            "-Wl,--whole-archive"
            ${_archive_files}
            "-Wl,--no-whole-archive"
        )
    endif()
endfunction()
