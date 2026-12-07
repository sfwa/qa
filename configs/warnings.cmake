# Shared strict C/C++ compiler warning flags for SFWA on-device libraries.
# Consumed optionally by standalone builds; never injected into downstream
# consumers unless explicitly applied by the library's own CMakeLists.txt.

function(sfwa_qa_apply_warnings target)
    cmake_parse_arguments(ARG "STRICT;NO_EXCEPTIONS" "" "" ${ARGN})
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
        if(ARG_STRICT)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        if(ARG_STRICT)
            target_compile_options(${target} PRIVATE
                -Wdouble-promotion
                -Wshadow
                -Werror
            )
        endif()
        if(ARG_NO_EXCEPTIONS)
            target_compile_options(${target} PRIVATE
                $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
                $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
                $<$<COMPILE_LANGUAGE:CXX>:-fno-threadsafe-statics>
            )
        endif()
    endif()
endfunction()
