cmake_minimum_required(VERSION 3.16)
project(libnewciphers C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
option(NC_BUILD_TESTS "Build tests" ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Shared core: randombytes + common helpers
add_library(nc_common STATIC src/common/nc_randombytes.c src/common/nc_ct_audit.c)
target_include_directories(nc_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(WIN32)
  target_link_libraries(nc_common PUBLIC bcrypt)
endif()

if(NC_BUILD_TESTS)
  enable_testing()
endif()

# Constant-time verification build (Linux + Valgrind). Adds NC_CT_TESTING to every target and
# builds tests/ct/ct_check. Run: valgrind --error-exitcode=1 ./ct_check <target>
option(NC_CT_TESTING "Enable Valgrind constant-time annotations and the ct_check tool" OFF)
set(NC_VALGRIND_INCLUDE "" CACHE PATH "Directory containing valgrind/memcheck.h")
set(NC_CT_MODE "normal" CACHE STRING "Constant-time check mode: normal | strict (ignore all declassifications) | audit (record them)")
set_property(CACHE NC_CT_MODE PROPERTY STRINGS normal strict audit)
if(NC_CT_TESTING)
  add_compile_definitions(NC_CT_TESTING)
  if(NC_CT_MODE STREQUAL "strict")
    add_compile_definitions(NC_CT_STRICT)
  elseif(NC_CT_MODE STREQUAL "audit")
    add_compile_definitions(NC_CT_AUDIT)
  endif()
  if(NC_VALGRIND_INCLUDE)
    include_directories(SYSTEM ${NC_VALGRIND_INCLUDE})
  endif()
endif()

# Optional per-scheme build: -DNC_ONLY=<scheme> builds just one scheme
set(NC_ONLY "" CACHE STRING "Build only this scheme directory (empty = all)")
set(NC_SCHEMES mlkem mldsa slhdsa rijndael256 accordion wgcm ascon hqc faest mayo uov qruov snova mqom sdith sqisign)
# HAWK was withdrawn by its authors on 2026-07-29 after a key-recovery attack
# (SVP in dimension n/2+1). Kept for research only; off by default.
option(NC_ENABLE_WITHDRAWN "Build withdrawn/broken schemes (HAWK)" OFF)
if(NC_ENABLE_WITHDRAWN)
  list(APPEND NC_SCHEMES hawk)
  message(WARNING "Building HAWK: withdrawn from NIST process, security levels no longer met. Do not use in production.")
endif()
set(NC_EXCLUDE "" CACHE STRING "Semicolon list of schemes to skip")
if(NC_EXCLUDE)
  list(REMOVE_ITEM NC_SCHEMES ${NC_EXCLUDE})
endif()
set(NC_ALL_LIBS "")
foreach(s ${NC_SCHEMES})
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/src/${s}/CMakeLists.txt)
    if(NC_ONLY STREQUAL "" OR NC_ONLY STREQUAL s)
      add_subdirectory(src/${s})
      list(APPEND NC_ALL_LIBS nc_${s})
    endif()
  endif()
endforeach()

message(STATUS "libnewciphers schemes: ${NC_ALL_LIBS}")

# All-in-one link test: only when every scheme it references is being built
set(NC_ALL_TEST_NEEDS nc_mlkem nc_mldsa nc_slhdsa nc_rijndael256 nc_accordion nc_wgcm nc_ascon nc_hqc nc_faest nc_mayo nc_uov nc_qruov nc_snova nc_mqom nc_sdith nc_sqisign)
set(NC_ALL_TEST_OK ON)
foreach(t ${NC_ALL_TEST_NEEDS})
  if(NOT TARGET ${t})
    set(NC_ALL_TEST_OK OFF)
  endif()
endforeach()
if(NC_BUILD_TESTS AND NC_ALL_TEST_OK)
  add_executable(test_all tests/test_all.c)
  target_link_libraries(test_all PRIVATE ${NC_ALL_TEST_NEEDS} nc_common)
  add_test(NAME all_link COMMAND test_all)
endif()

if(NC_CT_TESTING AND NC_ALL_TEST_OK)
  add_executable(ct_check tests/ct/ct_check.c)
  target_link_libraries(ct_check PRIVATE ${NC_ALL_TEST_NEEDS} nc_common)
endif()

# Native statistical timing test (dudect). Not a ctest: timing results depend on machine load.
# Run: build/ct_dudect all 20000
if(NC_ALL_TEST_OK AND NOT NC_CT_TESTING AND CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|x86_64")
  add_executable(ct_dudect tests/ct/dudect.c)
  target_link_libraries(ct_dudect PRIVATE ${NC_ALL_TEST_NEEDS} nc_common m)
endif()

# Declassification audit (NC_CT_MODE=audit): runs natively, no Valgrind needed at run time.
if(NC_CT_TESTING AND NC_CT_MODE STREQUAL "audit" AND NC_ALL_TEST_OK)
  add_executable(ct_audit tests/ct/ct_audit.c)
  target_link_libraries(ct_audit PRIVATE ${NC_ALL_TEST_NEEDS} nc_common m)
endif()
