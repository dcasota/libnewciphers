# tpm-seal - seal a key-encryption key in a TPM 2.0 and use it with nc_keys (README.md)
#
# A project of its own: it is NOT part of the libnewciphers build, and nothing of the library,
# the OpenSSL provider or the ports links tpm2-tss. Configure it explicitly:
#
#   cmake -S tools/tpm-seal -B build-tpm-seal [-DTPMSEAL_BUILD_TESTS=ON]
#
# It builds against the libnewciphers source tree it lives in (only nc_keys, its envelope layer
# and nc_hash) and against tpm2-tss found with pkg-config (tss2-esys, tss2-mu, tss2-rc and the
# TCTIs: tss2-tcti-device on Linux, tss2-tcti-tbs on Windows, tss2-tcti-swtpm and
# tss2-tcti-mssim everywhere). Set PKG_CONFIG_PATH to a prefix of your own to choose another
# tpm2-tss. CI builds tpm2-tss 4.2.3 from its signed release (ci/pins.sh).
cmake_minimum_required(VERSION 3.16)
project(tpm_seal VERSION 0.1.3 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(TPMSEAL_BUILD_TESTS "Build the test helper and register the swtpm end-to-end test" OFF)
set(TPMSEAL_NEWCIPHERS_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH
    "Root of the libnewciphers source tree")
option(NC_WERROR "Treat compiler warnings as errors (GCC and clang; meant for CI)" OFF)
if(NC_WERROR)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options("$<$<COMPILE_LANGUAGE:C>:-Werror>")
  else()
    message(FATAL_ERROR "tpm-seal: NC_WERROR=ON supports GCC and clang only")
  endif()
endif()

find_package(PkgConfig REQUIRED)
set(_tss_mods tss2-esys tss2-mu tss2-rc tss2-tcti-swtpm tss2-tcti-mssim)
if(WIN32)
  list(APPEND _tss_mods tss2-tcti-tbs)
else()
  list(APPEND _tss_mods tss2-tcti-device)
endif()
pkg_check_modules(TSS2 REQUIRED ${_tss_mods})
# Not IMPORTED_TARGET: the .pc files of tpm2-tss 4.2.3 write "-ltss2-esys -L${libdir}" (the -l
# before the -L), and CMake then cannot resolve the library to a path. One interface target
# with the directories and the names instead.
add_library(tpmseal_tss2 INTERFACE)
target_include_directories(tpmseal_tss2 INTERFACE ${TSS2_INCLUDE_DIRS})
target_link_directories(tpmseal_tss2 INTERFACE ${TSS2_LIBRARY_DIRS})
target_link_libraries(tpmseal_tss2 INTERFACE ${TSS2_LIBRARIES})
target_compile_options(tpmseal_tss2 INTERFACE ${TSS2_CFLAGS_OTHER})
message(STATUS "tpm-seal: tpm2-tss esys ${TSS2_tss2-esys_VERSION}")

set(NC_ONLY "keys" CACHE STRING "libnewciphers schemes built for tpm-seal" FORCE)
set(NC_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(NC_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(${TPMSEAL_NEWCIPHERS_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/newciphers EXCLUDE_FROM_ALL)

add_executable(tpm-seal src/main.c src/tpm_ops.c src/sealfile.c src/util.c)
target_compile_definitions(tpm-seal PRIVATE TPMSEAL_VERSION="${PROJECT_VERSION}")
target_link_libraries(tpm-seal PRIVATE nc_keys_envelope nc_keys nc_hash nc_common tpmseal_tss2)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(tpm-seal PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wformat=2
    -Wstrict-prototypes -Wmissing-prototypes -fstack-protector-strong)
  if(NOT WIN32)
    target_link_options(tpm-seal PRIVATE -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
  endif()
endif()
install(TARGETS tpm-seal RUNTIME DESTINATION bin)

if(TPMSEAL_BUILD_TESTS)
  add_executable(tpm-seal-testhelper test/tpm_seal_testhelper.c)
  target_link_libraries(tpm-seal-testhelper PRIVATE tpmseal_tss2)
  enable_testing()
  # Starts its own swtpm (swtpm in PATH, or $SWTPM) on 127.0.0.1, port $TPMSEAL_TEST_PORT
  # (default 2321); see test/e2e.sh.
  add_test(NAME tpm_seal_e2e
           COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/test/e2e.sh
                   $<TARGET_FILE:tpm-seal> $<TARGET_FILE:tpm-seal-testhelper>
                   ${TPMSEAL_NEWCIPHERS_SOURCE_DIR})
endif()
