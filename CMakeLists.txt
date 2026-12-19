cmake_minimum_required(VERSION 3.16)
project(libnewciphers VERSION 0.1.0 LANGUAGES C)

# Is this the top-level project, or was it pulled in with add_subdirectory() / FetchContent?
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(NC_IS_TOP_LEVEL ON)
else()
  set(NC_IS_TOP_LEVEL OFF)
endif()

# Root of the libnewciphers tree. Scheme directories must use this (not CMAKE_SOURCE_DIR, which is
# the root of the *consuming* project when libnewciphers is a subproject).
set(NC_ROOT_DIR ${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT DEFINED CMAKE_POSITION_INDEPENDENT_CODE)
  # The static libraries must be usable inside shared objects and PIE executables.
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

option(NC_BUILD_TESTS "Build tests" ${NC_IS_TOP_LEVEL})
option(NC_INSTALL "Generate install rules and the newciphers CMake package" ${NC_IS_TOP_LEVEL})
option(NC_BUILD_SHARED "Also build one shared library (newciphers) that contains every scheme" OFF)

# An unoptimised build is several times slower and is not what the constant-time review looked at.
# Default to Release for single-configuration generators, but only when we own the build.
get_property(NC_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NC_IS_TOP_LEVEL AND NOT NC_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type (Release, RelWithDebInfo, MinSizeRel, Debug)" FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS Release RelWithDebInfo MinSizeRel Debug)
  message(STATUS "libnewciphers: CMAKE_BUILD_TYPE not set, using Release")
endif()
# No warning, optimisation or hardening flags are forced here: pass them through CMAKE_C_FLAGS
# (for example -D_FORTIFY_SOURCE=2 -fstack-protector-strong) and they apply to every target.

include(GNUInstallDirs)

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
  if(NC_INSTALL OR NC_BUILD_SHARED)
    message(STATUS "libnewciphers: NC_CT_TESTING is an instrumented test build, install rules and the shared library are disabled")
    set(NC_INSTALL OFF)
    set(NC_BUILD_SHARED OFF)
  endif()
endif()

# Shared core: randombytes + secure wiping. The declassification audit log is test
# instrumentation and is only part of the library in an NC_CT_TESTING build.
add_library(nc_common STATIC src/common/nc_randombytes.c)
if(NC_CT_TESTING)
  target_sources(nc_common PRIVATE src/common/nc_ct_audit.c)
endif()
target_include_directories(nc_common PUBLIC
  $<BUILD_INTERFACE:${NC_ROOT_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
if(WIN32)
  target_link_libraries(nc_common PUBLIC bcrypt)
endif()

if(NC_BUILD_TESTS)
  enable_testing()
endif()

# Scheme selection: -DNC_ONLY=<scheme> (or a semicolon list) builds just these; NC_EXCLUDE skips some.
set(NC_ONLY "" CACHE STRING "Build only these scheme directories (semicolon list; empty = all)")
set(NC_SCHEMES mlkem mldsa slhdsa rijndael256 accordion wgcm ascon hqc faest mayo uov qruov snova mqom sdith sqisign)
set(NC_EXCLUDE "" CACHE STRING "Semicolon list of schemes to skip")
if(NC_EXCLUDE)
  list(REMOVE_ITEM NC_SCHEMES ${NC_EXCLUDE})
endif()
foreach(s ${NC_ONLY})
  if(NOT s IN_LIST NC_SCHEMES)
    message(FATAL_ERROR "NC_ONLY: unknown or excluded scheme '${s}' (known: ${NC_SCHEMES})")
  endif()
endforeach()
set(NC_ALL_LIBS "")
set(NC_BUILT_SCHEMES "")
foreach(s ${NC_SCHEMES})
  if(EXISTS ${NC_ROOT_DIR}/src/${s}/CMakeLists.txt)
    if("${NC_ONLY}" STREQUAL "" OR s IN_LIST NC_ONLY)
      add_subdirectory(src/${s})
      list(APPEND NC_ALL_LIBS nc_${s})
      list(APPEND NC_BUILT_SCHEMES ${s})
    endif()
  endif()
endforeach()
# A scheme may pull in another one it depends on (wgcm -> rijndael256): it is part of the package too.
foreach(s ${NC_SCHEMES})
  if(TARGET nc_${s} AND NOT nc_${s} IN_LIST NC_ALL_LIBS)
    list(APPEND NC_ALL_LIBS nc_${s})
    list(APPEND NC_BUILT_SCHEMES ${s})
  endif()
endforeach()

message(STATUS "libnewciphers schemes: ${NC_ALL_LIBS}")

# Usage requirements. The scheme directories publish the absolute path of include/ in the source
# tree; an installed package must not refer to the source tree, so that entry is split into a
# build-tree and an install-tree form here. Each library also gets a namespaced alias, so that a
# consumer writes target_link_libraries(app PRIVATE newciphers::nc_mlkem) whether the library came
# from find_package(newciphers) or from add_subdirectory().
foreach(t nc_common ${NC_ALL_LIBS})
  get_target_property(_nc_inc ${t} INTERFACE_INCLUDE_DIRECTORIES)
  if(_nc_inc)
    set(_nc_new "")
    foreach(d ${_nc_inc})
      if(d STREQUAL "${NC_ROOT_DIR}/include")
        list(APPEND _nc_new "$<BUILD_INTERFACE:${d}>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
      else()
        list(APPEND _nc_new "${d}")
      endif()
    endforeach()
    list(REMOVE_DUPLICATES _nc_new)
    set_property(TARGET ${t} PROPERTY INTERFACE_INCLUDE_DIRECTORIES "${_nc_new}")
  endif()
  if(NOT TARGET newciphers::${t})
    add_library(newciphers::${t} ALIAS ${t})
  endif()
endforeach()

# newciphers: the whole library as one target.
#   default          an interface target that links every static scheme library
#   NC_BUILD_SHARED  one shared library (libnewciphers.so / .dylib / .dll) with every scheme inside
if(NC_BUILD_SHARED)
  if(MSVC)
    message(FATAL_ERROR "NC_BUILD_SHARED is supported with GCC and Clang only (the public functions carry no __declspec(dllexport)).")
  endif()
  # The exported interface is every external symbol of the static libraries; all of them start
  # with nc_<scheme>_ (see docs/CONVENTIONS.md), so nothing can clash with the application.
  add_library(newciphers SHARED src/common/nc_shared.c)
  set(_nc_whole "")
  foreach(t nc_common ${NC_ALL_LIBS})
    if(APPLE)
      list(APPEND _nc_whole "-Wl,-force_load,$<TARGET_FILE:${t}>")
    else()
      list(APPEND _nc_whole "$<TARGET_FILE:${t}>")
    endif()
  endforeach()
  if(NOT APPLE)
    set(_nc_whole "-Wl,--whole-archive" ${_nc_whole} "-Wl,--no-whole-archive")
  endif()
  target_link_libraries(newciphers PRIVATE ${_nc_whole})
  add_dependencies(newciphers nc_common ${NC_ALL_LIBS})
  if(WIN32)
    target_link_libraries(newciphers PRIVATE bcrypt)
  elseif(UNIX)
    target_link_libraries(newciphers PRIVATE m)
  endif()
  target_include_directories(newciphers PUBLIC
    $<BUILD_INTERFACE:${NC_ROOT_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
  target_compile_definitions(newciphers PRIVATE NC_VERSION_STRING="${PROJECT_VERSION}")
  set_target_properties(newciphers PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    OUTPUT_NAME newciphers)
else()
  add_library(newciphers INTERFACE)
  target_link_libraries(newciphers INTERFACE ${NC_ALL_LIBS} nc_common)
endif()
add_library(newciphers::newciphers ALIAS newciphers)

# Install: headers of the schemes that were built, the libraries, and a CMake package:
#   find_package(newciphers REQUIRED)
#   target_link_libraries(app PRIVATE newciphers::nc_mlkem)      # or newciphers::newciphers
if(NC_INSTALL)
  include(CMakePackageConfigHelpers)
  set(NC_PUBLIC_HEADERS ${NC_ROOT_DIR}/include/nc_common.h)
  foreach(s ${NC_BUILT_SCHEMES})
    list(APPEND NC_PUBLIC_HEADERS ${NC_ROOT_DIR}/include/nc_${s}.h)
  endforeach()
  install(FILES ${NC_PUBLIC_HEADERS} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  install(TARGETS newciphers nc_common ${NC_ALL_LIBS} EXPORT newciphersTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  set(NC_CMAKE_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/newciphers)
  install(EXPORT newciphersTargets NAMESPACE newciphers:: DESTINATION ${NC_CMAKE_DIR})
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/newciphersConfig.cmake
"# newciphers CMake package (generated). Schemes in this installation: ${NC_BUILT_SCHEMES}
include(\"\${CMAKE_CURRENT_LIST_DIR}/newciphersTargets.cmake\")
set(newciphers_SCHEMES \"${NC_BUILT_SCHEMES}\")
foreach(_nc_comp \${newciphers_FIND_COMPONENTS})
  if(NOT _nc_comp IN_LIST newciphers_SCHEMES)
    set(newciphers_FOUND FALSE)
    set(newciphers_NOT_FOUND_MESSAGE \"newciphers was built without the scheme '\${_nc_comp}'\")
  endif()
endforeach()
")
  write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/newciphersConfigVersion.cmake
    VERSION ${PROJECT_VERSION} COMPATIBILITY SameMinorVersion)
  install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/newciphersConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/newciphersConfigVersion.cmake
    DESTINATION ${NC_CMAKE_DIR})
endif()

# All-in-one link test: only when every scheme it references is being built
set(NC_ALL_TEST_NEEDS nc_mlkem nc_mldsa nc_slhdsa nc_rijndael256 nc_accordion nc_wgcm nc_ascon nc_hqc nc_faest nc_mayo nc_uov nc_qruov nc_snova nc_mqom nc_sdith nc_sqisign)
set(NC_ALL_TEST_OK ON)
foreach(t ${NC_ALL_TEST_NEEDS})
  if(NOT TARGET ${t})
    set(NC_ALL_TEST_OK OFF)
  endif()
endforeach()
if(NC_BUILD_TESTS)
  # RNG and wiping primitives of the shared core (always built: needs no scheme)
  add_executable(test_common tests/test_common.c)
  target_link_libraries(test_common PRIVATE nc_common)
  add_test(NAME common COMMAND test_common)
  if(NC_BUILD_SHARED)
    add_executable(test_common_shared tests/test_common.c)
    target_link_libraries(test_common_shared PRIVATE newciphers)
    add_test(NAME common_shared COMMAND test_common_shared)
  endif()
endif()
if(NC_BUILD_TESTS AND NC_ALL_TEST_OK)
  add_executable(test_all tests/test_all.c)
  target_link_libraries(test_all PRIVATE ${NC_ALL_TEST_NEEDS} nc_common)
  add_test(NAME all_link COMMAND test_all)
  if(NC_BUILD_SHARED)
    # The same program against the shared library alone: proves that it exports every scheme.
    add_executable(test_all_shared tests/test_all.c)
    target_link_libraries(test_all_shared PRIVATE newciphers)
    add_test(NAME all_link_shared COMMAND test_all_shared)
  endif()
endif()

if(NC_CT_TESTING AND NC_ALL_TEST_OK)
  add_executable(ct_check tests/ct/ct_check.c)
  target_link_libraries(ct_check PRIVATE ${NC_ALL_TEST_NEEDS} nc_common)
endif()

# Native statistical timing test (dudect). Not a ctest: timing results depend on machine load.
# Run: build/ct_dudect all 20000
if(NC_IS_TOP_LEVEL AND NC_ALL_TEST_OK AND NOT NC_CT_TESTING AND CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|x86_64")
  add_executable(ct_dudect tests/ct/dudect.c)
  target_link_libraries(ct_dudect PRIVATE ${NC_ALL_TEST_NEEDS} nc_common m)
endif()

# Declassification audit (NC_CT_MODE=audit): runs natively, no Valgrind needed at run time.
if(NC_CT_TESTING AND NC_CT_MODE STREQUAL "audit" AND NC_ALL_TEST_OK)
  add_executable(ct_audit tests/ct/ct_audit.c)
  target_link_libraries(ct_audit PRIVATE ${NC_ALL_TEST_NEEDS} nc_common m)
endif()
