cmake_minimum_required(VERSION 3.16)
project(libnewciphers VERSION 0.1.3 LANGUAGES C)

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

# Compiler warnings as errors, for the CI workflow (docs/CI.md). OFF by default: a compiler newer
# than the ones in CI may warn about code that is correct, and a user build must not fail on
# that. It applies to the C and preprocessed assembly sources of this directory tree only (the
# library, the vendored scheme code and the tests), not to a consuming project, and not to the
# feature checks of CMake (check_c_source_compiles does not see directory compile options).
option(NC_WERROR "Treat compiler warnings as errors (GCC and clang; meant for CI)" OFF)
if(NC_WERROR)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options("$<$<COMPILE_LANGUAGE:C,ASM>:-Werror>")
  else()
    message(FATAL_ERROR "libnewciphers: NC_WERROR=ON supports GCC and clang only, not ${CMAKE_C_COMPILER_ID}")
  endif()
endif()

include(GNUInstallDirs)

# Assembly sources. A scheme directory may assemble upstream .S files (assembly that goes through
# the C preprocessor) for an optional native backend that is selected at run time; src/mlkem does.
# The language is enabled here, once, because CMake wants enable_language() in the top directory
# of every target that uses it, also through link dependencies. Only GCC and clang (zig cc
# included) assemble .S files with the C compiler driver and the same preprocessor; with them
# CMake takes the C compiler as the assembler. With any other compiler NC_ASM_ENABLED is OFF and
# a scheme builds its portable code only. A scheme directory that adds .S files checks
# NC_ASM_ENABLED first.
set(NC_ASM_ENABLED OFF)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  enable_language(ASM)
  set(NC_ASM_ENABLED ON)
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
  if(NC_INSTALL OR NC_BUILD_SHARED)
    message(STATUS "libnewciphers: NC_CT_TESTING is an instrumented test build, install rules and the shared library are disabled")
    set(NC_INSTALL OFF)
    set(NC_BUILD_SHARED OFF)
  endif()
endif()

# Run-time CPU feature detection (src/common/nc_cpu.c) reads the environment variable
# NC_CPU_DISABLE once per process: a list of CPU features the library must not use (it can only
# remove features, i.e. select the portable code; it is ignored in set-user-ID programs).
# OFF compiles the lookup out: the library then never reads its environment.
option(NC_CPU_ENV "Honour the environment variable NC_CPU_DISABLE (can only switch accelerated code paths off)" ON)

# Arm DIT entry wrappers (the block "Arm DIT" further down has the details). The decision is
# taken here, before the scheme directories are read: one of them (src/sqisign) compiles its
# public functions differently when they are entered through wrappers.
option(NC_ARM_DIT "AArch64: set PSTATE.DIT (data-independent timing) for the duration of every public function, where the system reports FEAT_DIT" ON)
set(NC_ARM_DIT_ACTIVE OFF)
if(NC_ARM_DIT AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
  if(MSVC)
    message(STATUS "libnewciphers: NC_ARM_DIT needs GNU inline assembly (GCC or Clang); not built with this compiler")
  else()
    set(NC_ARM_DIT_ACTIVE ON)
  endif()
endif()

# Shared core: randombytes + secure wiping + CPU feature detection. The declassification audit
# log is test instrumentation and is only part of the library in an NC_CT_TESTING build.
add_library(nc_common STATIC src/common/nc_randombytes.c src/common/nc_cpu.c)
if(NOT NC_CPU_ENV)
  target_compile_definitions(nc_common PRIVATE NC_CPU_NO_ENV)
endif()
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
# Order matters only for readability: a directory pulls in the ones it depends on itself
# (if(NOT TARGET nc_x) add_subdirectory(...)), as wgcm does with rijndael256.
set(NC_SCHEMES hash kdf aead x25519 ecdh mlkem mldsa slhdsa lms rijndael256 accordion wgcm ascon hqc frodokem mceliece faest mayo uov qruov snova mqom sdith sqisign hybrid hpke keys)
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

# Extra libraries that a scheme directory defines besides nc_<scheme> (src/keys: the envelope
# layer and the optional per-scheme import checks). They are part of the package too.
foreach(t nc_keys_envelope nc_keys_mlkem nc_keys_mldsa nc_keys_slhdsa)
  if(TARGET ${t} AND NOT ${t} IN_LIST NC_ALL_LIBS)
    list(APPEND NC_ALL_LIBS ${t})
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
  add_library(newciphers SHARED src/common/nc_shared.c)
  # Exported interface: the public functions of include/nc_*.h, nothing else. The list is
  # src/common/nc_exports.txt, which src_python/native/gen_bindings.py writes from the same parse
  # of the headers that gives the API hash of the Python binding (its --check fails, in CI and
  # in the release build, when the file and the headers disagree). Every line names the target
  # that defines the function; with -DNC_ONLY / -DNC_EXCLUDE the functions of targets that are
  # not built are left out. A listed function that the libraries do not define stops the link.
  #   COFF (MinGW ld, zig's lld): a module-definition file. Without it the linker exports every
  #        external symbol of the static libraries, because none of them is __declspec(dllexport).
  #   ELF: a version script; everything else becomes local.
  #   Mach-O: by symbol visibility, because zig's Mach-O linker (the release toolchain) accepts
  #        -exported_symbols_list and ignores it, and rejects -unexported_symbol(s_list)
  #        (tools/release/README.md). Every C object of the libraries that go into the shared
  #        library is compiled with -fvisibility=hidden and force-includes a header generated
  #        here from the list, which declares each listed function again with default
  #        visibility; the linker then exports exactly these. The assembly kernels of ML-KEM
  #        and ML-DSA mark themselves .private_extern (src/mlkem, src/mldsa).
  # tools/release/check_exports.py compares the export table of the built library with the list
  # (CI: every job of the C library; release: every platform, tools/release/check_dist.py).
  set(_nc_exports_txt "${NC_ROOT_DIR}/src/common/nc_exports.txt")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_nc_exports_txt}")
  file(STRINGS "${_nc_exports_txt}" _nc_export_lines REGEX "^nc_[A-Za-z0-9_]+ nc_[A-Za-z0-9_]+$")
  set(_nc_exports "")
  set(_nc_exports_left_out 0)
  foreach(_l ${_nc_export_lines})
    string(REPLACE " " ";" _l "${_l}")
    list(GET _l 0 _sym)
    list(GET _l 1 _tgt)
    if(TARGET ${_tgt})
      list(APPEND _nc_exports ${_sym})
    else()
      math(EXPR _nc_exports_left_out "${_nc_exports_left_out} + 1")
    endif()
  endforeach()
  list(LENGTH _nc_exports _nc_n)
  if(_nc_n EQUAL 0)
    message(FATAL_ERROR "${_nc_exports_txt} lists no function of the libraries of this build")
  endif()
  if(WIN32)
    string(REPLACE ";" "\n  " _nc_body "${_nc_exports}")
    set(_nc_export_file "${CMAKE_BINARY_DIR}/newciphers.def")
    set(_nc_export_text "EXPORTS\n  ${_nc_body}\n")
    set(_nc_export_how "module-definition file")
  elseif(APPLE)
    # The public headers give the types (__typeof__); they are included before any code of the
    # translation unit, so no macro of a scheme (namespace headers) can change them. A function
    # declared again with an explicit visibility keeps it, also under a later
    # "#pragma GCC visibility push(hidden)" (src/mldsa) and at its definition.
    file(GLOB _nc_pub_headers "${NC_ROOT_DIR}/include/nc_*.h")
    list(REMOVE_ITEM _nc_pub_headers "${NC_ROOT_DIR}/include/nc_ct.h")   # macros only, no function
    list(SORT _nc_pub_headers)
    string(CONCAT _nc_export_text "/* GENERATED by CMakeLists.txt (NC_BUILD_SHARED, Mach-O) from src/common/nc_exports.txt.\n"
      " * Force-included into every C object of the shared library, which is compiled with\n"
      " * -fvisibility=hidden: the functions declared here are its complete export table.\n"
      " * With the Arm DIT wrappers (NC_ARM_DIT) the exported functions are the wrappers: a source\n"
      " * in which nc_dit_rename.h has renamed the public functions sees nothing of this header,\n"
      " * and its functions keep the hidden visibility of the command line. */\n"
      "#if !defined(NC_EXPORTS_VISIBILITY_H) && !defined(NC_DIT_RENAME_ACTIVE)\n#define NC_EXPORTS_VISIBILITY_H\n")
    foreach(_h ${_nc_pub_headers})
      string(APPEND _nc_export_text "#include \"${_h}\"\n")
    endforeach()
    foreach(_sym ${_nc_exports})
      string(APPEND _nc_export_text "__typeof__(${_sym}) ${_sym} __attribute__((visibility(\"default\")));\n")
    endforeach()
    string(APPEND _nc_export_text "#endif\n")
    set(_nc_export_file "${CMAKE_BINARY_DIR}/nc_exports_visibility.h")
    set(_nc_export_how "visibility: -fvisibility=hidden and the generated nc_exports_visibility.h")
  else()
    string(REPLACE ";" ";\n    " _nc_body "${_nc_exports}")
    set(_nc_export_file "${CMAKE_BINARY_DIR}/newciphers.map")
    set(_nc_export_text "{\n  global:\n    ${_nc_body};\n  local: *;\n};\n")
    set(_nc_export_how "version script")
  endif()
  if(_nc_export_file)
    # written only when the content changes, so that a new configure run does not relink
    file(WRITE "${_nc_export_file}.new" "${_nc_export_text}")
    configure_file("${_nc_export_file}.new" "${_nc_export_file}" COPYONLY)
    file(REMOVE "${_nc_export_file}.new")
    if(WIN32)
      target_link_options(newciphers PRIVATE "${_nc_export_file}")
      set_property(TARGET newciphers APPEND PROPERTY LINK_DEPENDS "${_nc_export_file}")
    elseif(APPLE)
      # nc_common, every static and object library defined under src/<scheme> (the scheme
      # libraries and their object libraries) and the shared library itself. The options go in front of the
      # target's own ones, so the header comes before a scheme's force-included namespace header.
      # A change of the header recompiles (the compiler lists it in the dependency file).
      set(_nc_vis_targets newciphers)
      set(_nc_dirs "")
      foreach(s ${NC_BUILT_SCHEMES})
        list(APPEND _nc_dirs "${NC_ROOT_DIR}/src/${s}")
      endforeach()
      while(_nc_dirs)
        list(POP_FRONT _nc_dirs _d)
        get_property(_sub DIRECTORY "${_d}" PROPERTY SUBDIRECTORIES)
        list(APPEND _nc_dirs ${_sub})
        get_property(_tl DIRECTORY "${_d}" PROPERTY BUILDSYSTEM_TARGETS)
        foreach(t ${_tl})
          get_target_property(_ty ${t} TYPE)
          if(_ty STREQUAL "STATIC_LIBRARY" OR _ty STREQUAL "OBJECT_LIBRARY")
            list(APPEND _nc_vis_targets ${t})
          endif()
        endforeach()
      endwhile()
      list(APPEND _nc_vis_targets nc_common)
      list(REMOVE_DUPLICATES _nc_vis_targets)
      foreach(t ${_nc_vis_targets})
        get_target_property(_o ${t} COMPILE_OPTIONS)
        if(NOT _o)
          set(_o "")
        endif()
        set_property(TARGET ${t} PROPERTY COMPILE_OPTIONS
          "$<$<COMPILE_LANGUAGE:C>:SHELL:-include \"${_nc_export_file}\">" ${_o})
        set_property(TARGET ${t} PROPERTY C_VISIBILITY_PRESET hidden)
      endforeach()
      list(LENGTH _nc_vis_targets _nc_nt)
      set(_nc_export_how "${_nc_export_how}, ${_nc_nt} targets")
    else()
      target_link_options(newciphers PRIVATE "-Wl,--version-script=${_nc_export_file}")
      set_property(TARGET newciphers APPEND PROPERTY LINK_DEPENDS "${_nc_export_file}")
    endif()
    message(STATUS "libnewciphers: the shared library exports ${_nc_n} public functions (${_nc_export_how}; ${_nc_exports_left_out} functions of targets not built)")
  endif()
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

# Arm DIT (data-independent timing, PSTATE.DIT): on AArch64 every public function of a scheme
# header is entered through a wrapper that sets the bit and restores the caller's value on
# return (src/common/nc_dit.h). Nothing here applies to another architecture: an x86 build
# compiles exactly the commands it compiled without this block.
#   - the C sources of every static and object library under src/<scheme> are compiled with
#     nc_dit_rename.h force-included, which gives each public function the suffix _nodit
#     inside the library (calls between the libraries use these names);
#   - nc_dit_wrappers.c is compiled once per library and parameter set ("group") and added to
#     the library that defines the functions of the group. A library that is a second build of
#     the same sources (nc_aead_bitwise, nc_accordion_lowcaps) gets the objects of its original.
# Both files are generated by src_python/native/gen_bindings.py from the public headers, like
# src/common/nc_exports.txt; "gen_bindings.py --check" (the ci workflow) fails if they are stale.
if(NC_ARM_DIT_ACTIVE)
  set(_nc_dit_c "${NC_ROOT_DIR}/src/common/nc_dit_wrappers.c")
  set(_nc_dit_h "${NC_ROOT_DIR}/src/common/nc_dit_rename.h")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_nc_dit_c}")
  # the libraries of the scheme directories
  set(_nc_dit_targets "")
  set(_nc_dit_static "")
  set(_nc_dirs "")
  foreach(s ${NC_BUILT_SCHEMES})
    list(APPEND _nc_dirs "${NC_ROOT_DIR}/src/${s}")
  endforeach()
  while(_nc_dirs)
    list(POP_FRONT _nc_dirs _d)
    get_property(_sub DIRECTORY "${_d}" PROPERTY SUBDIRECTORIES)
    list(APPEND _nc_dirs ${_sub})
    get_property(_tl DIRECTORY "${_d}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach(t ${_tl})
      get_target_property(_ty ${t} TYPE)
      if(_ty STREQUAL "STATIC_LIBRARY" OR _ty STREQUAL "OBJECT_LIBRARY")
        list(APPEND _nc_dit_targets ${t})
      endif()
      if(_ty STREQUAL "STATIC_LIBRARY")
        list(APPEND _nc_dit_static ${t})
      endif()
    endforeach()
  endwhile()
  list(REMOVE_DUPLICATES _nc_dit_targets)
  list(REMOVE_DUPLICATES _nc_dit_static)
  foreach(t ${_nc_dit_targets})
    get_target_property(_o ${t} COMPILE_OPTIONS)
    if(NOT _o)
      set(_o "")
    endif()
    # in front of the target's own options and of the visibility header of a Mach-O shared build
    set_property(TARGET ${t} PROPERTY COMPILE_OPTIONS
      "$<$<COMPILE_LANGUAGE:C>:SHELL:-include \"${_nc_dit_h}\">" ${_o})
  endforeach()
  # the wrappers, one object library per group
  file(STRINGS "${_nc_dit_c}" _nc_dit_groups REGEX "^group: nc_[A-Za-z0-9_]+ NC_DIT_GROUP_[A-Za-z0-9_]+$")
  set(_nc_dit_group_targets "")
  foreach(_l ${_nc_dit_groups})
    string(REGEX REPLACE "^group: ([^ ]+) .*$" "\\1" _t "${_l}")
    list(APPEND _nc_dit_group_targets ${_t})
  endforeach()
  list(REMOVE_DUPLICATES _nc_dit_group_targets)
  set(_nc_dit_n 0)
  set(_nc_dit_left_out 0)
  foreach(_l ${_nc_dit_groups})
    string(REGEX REPLACE "^group: ([^ ]+) (.*)$" "\\1" _t "${_l}")
    string(REGEX REPLACE "^group: ([^ ]+) (.*)$" "\\2" _m "${_l}")
    if(NOT TARGET ${_t})
      math(EXPR _nc_dit_left_out "${_nc_dit_left_out} + 1")
      continue()
    endif()
    string(TOLOWER "${_m}" _obj)
    add_library(${_obj} OBJECT "${_nc_dit_c}")
    target_compile_definitions(${_obj} PRIVATE ${_m} NC_DIT_WRAPPER_TU)
    target_include_directories(${_obj} PRIVATE "${NC_ROOT_DIR}/include" "${NC_ROOT_DIR}/src/common")
    if(NC_BUILD_SHARED AND APPLE AND _nc_export_file)
      # exported from the shared library: the same treatment as the scheme libraries get above
      set_property(TARGET ${_obj} PROPERTY COMPILE_OPTIONS "$<$<COMPILE_LANGUAGE:C>:SHELL:-include \"${_nc_export_file}\">")
      set_property(TARGET ${_obj} PROPERTY C_VISIBILITY_PRESET hidden)
    endif()
    target_sources(${_t} PRIVATE $<TARGET_OBJECTS:${_obj}>)
    foreach(v ${_nc_dit_static})
      if(v MATCHES "^${_t}_" AND NOT v IN_LIST _nc_dit_group_targets)
        target_sources(${v} PRIVATE $<TARGET_OBJECTS:${_obj}>)
      endif()
    endforeach()
    math(EXPR _nc_dit_n "${_nc_dit_n} + 1")
  endforeach()
  list(LENGTH _nc_dit_targets _nc_dit_nt)
  message(STATUS "libnewciphers: Arm DIT entry wrappers: ${_nc_dit_n} groups (${_nc_dit_left_out} of libraries not built), public functions renamed in ${_nc_dit_nt} targets")
endif()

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

  # Licences. The libraries contain third-party scheme code, so every installation (and every
  # archive made from it with cpack) carries the MIT licence of libnewciphers and, for each
  # scheme that was built, every licence / notice / authors file of the code it is based on.
  set(NC_LICENSE_DIR ${CMAKE_INSTALL_DATADIR}/licenses/newciphers)
  # Schemes written for this library: covered by the root LICENSE, no upstream licence needed.
  set(NC_OWN_CODE_SCHEMES rijndael256 wgcm accordion hash kdf aead hybrid hpke keys lms)
  install(FILES ${NC_ROOT_DIR}/LICENSE ${NC_ROOT_DIR}/LIMITATIONS.md DESTINATION ${NC_LICENSE_DIR})
  set(NC_LICENSE_INDEX
"Licences of this libnewciphers installation (version ${PROJECT_VERSION})
======================================================================

LICENSE            MIT licence of the code written for libnewciphers
LIMITATIONS.md     verification status and known limitations

Third-party code in the libraries, one directory per scheme under third_party/.
The schemes keep the licence of the code they are based on.

")
  foreach(s ${NC_BUILT_SCHEMES})
    file(GLOB_RECURSE _nc_lic RELATIVE ${NC_ROOT_DIR}/src/${s}
      ${NC_ROOT_DIR}/src/${s}/LICENSE* ${NC_ROOT_DIR}/src/${s}/LICENCE*
      ${NC_ROOT_DIR}/src/${s}/NOTICE* ${NC_ROOT_DIR}/src/${s}/COPYING*
      ${NC_ROOT_DIR}/src/${s}/AUTHORS* ${NC_ROOT_DIR}/src/${s}/COPYRIGHT*)
    list(SORT _nc_lic)
    if(NOT _nc_lic AND NOT s IN_LIST NC_OWN_CODE_SCHEMES)
      message(FATAL_ERROR "libnewciphers: src/${s} contains third-party code but no licence file; "
                          "refusing to generate install rules without it")
    endif()
    if(_nc_lic)
      string(APPEND NC_LICENSE_INDEX "${s}\n")
    else()
      string(APPEND NC_LICENSE_INDEX "${s}\n    written for libnewciphers, see LICENSE\n")
    endif()
    foreach(f ${_nc_lic})
      get_filename_component(_nc_d "${f}" DIRECTORY)
      install(FILES ${NC_ROOT_DIR}/src/${s}/${f} DESTINATION ${NC_LICENSE_DIR}/third_party/${s}/${_nc_d})
      string(APPEND NC_LICENSE_INDEX "    third_party/${s}/${f}\n")
    endforeach()
  endforeach()
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/THIRD_PARTY_LICENSES.txt "${NC_LICENSE_INDEX}")
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/THIRD_PARTY_LICENSES.txt DESTINATION ${NC_LICENSE_DIR})

  # Binary archives: "cpack" in the build directory (or "cmake --build . --target package")
  # packs exactly what "cmake --install" installs, licences included.
  if(NC_IS_TOP_LEVEL)
    set(CPACK_PACKAGE_NAME "libnewciphers")
    set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Recent NIST post-quantum and symmetric schemes behind one C API")
    set(CPACK_RESOURCE_FILE_LICENSE ${NC_ROOT_DIR}/LICENSE)
    set(CPACK_GENERATOR "TGZ;ZIP")
    # Archive name: libnewciphers-<version>-<suffix>. The release workflow passes the suffix
    # (-DNC_PACKAGE_SUFFIX=linux-x86_64); the default describes the build machine.
    if(NOT NC_PACKAGE_SUFFIX)
      string(TOLOWER "${CMAKE_SYSTEM_NAME}-${CMAKE_SYSTEM_PROCESSOR}-${CMAKE_C_COMPILER_ID}${CMAKE_C_COMPILER_VERSION}" NC_PACKAGE_SUFFIX)
    endif()
    set(CPACK_PACKAGE_FILE_NAME "libnewciphers-${PROJECT_VERSION}-${NC_PACKAGE_SUFFIX}")
    set(CPACK_PACKAGE_CHECKSUM SHA256)
    include(CPack)
  endif()
endif()

# All-in-one link test: only when every scheme it references is being built
set(NC_ALL_TEST_NEEDS nc_mlkem nc_mldsa nc_slhdsa nc_rijndael256 nc_accordion nc_wgcm nc_ascon nc_hqc nc_frodokem nc_mceliece nc_faest nc_mayo nc_uov nc_qruov nc_snova nc_mqom nc_sdith nc_sqisign
    nc_hash nc_kdf nc_aead nc_x25519 nc_ecdh nc_hybrid nc_hpke nc_keys nc_keys_envelope nc_keys_mlkem nc_lms)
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
  # CPU feature detection (always built). The program prints what it found on the machine it
  # runs on: on the CI runners that output is the record of what each platform detected. It
  # uses the private header src/common/nc_cpu.h. NC_CPU_DISABLE is read once per process, so
  # each setting of it is a run of its own; the program puts the variable into its own
  # environment before the first use of the library (no ctest ENVIRONMENT property, which
  # tools/release/run_tests.py does not implement).
  add_executable(test_cpu tests/test_cpu.c)
  target_link_libraries(test_cpu PRIVATE nc_common)
  target_include_directories(test_cpu PRIVATE ${NC_ROOT_DIR}/src/common)
  if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(test_cpu PRIVATE Threads::Threads)
  endif()
  add_test(NAME cpu COMMAND test_cpu)
  add_test(NAME cpu_env_list COMMAND test_cpu env-list)
  add_test(NAME cpu_env_invalid COMMAND test_cpu env-invalid)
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

# Arm DIT entry wrappers (tests/test_dit.c says what each program checks). test_dit_wrappers
# needs no scheme library; test_dit_lib needs all of them, because its link check names every
# public function. "bench" prints the cost of a wrapper on the machine of the run.
if(NC_BUILD_TESTS AND NC_ARM_DIT_ACTIVE)
  add_executable(test_dit_wrappers tests/test_dit.c ${_nc_dit_c})
  target_compile_definitions(test_dit_wrappers PRIVATE NC_DIT_TEST_WRAPPERS NC_DIT_SELFTEST NC_DIT_WRAPPER_TU)
  target_include_directories(test_dit_wrappers PRIVATE ${NC_ROOT_DIR}/include ${NC_ROOT_DIR}/src/common)
  target_link_libraries(test_dit_wrappers PRIVATE nc_common)
  add_test(NAME dit_wrappers COMMAND test_dit_wrappers)
  if(NC_ALL_TEST_OK AND _nc_dit_left_out EQUAL 0)
    add_executable(test_dit_lib tests/test_dit.c ${_nc_dit_c})
    target_compile_definitions(test_dit_lib PRIVATE NC_DIT_TEST_LIB NC_DIT_LINKCHECK NC_DIT_WRAPPER_TU)
    target_include_directories(test_dit_lib PRIVATE ${NC_ROOT_DIR}/include ${NC_ROOT_DIR}/src/common)
    target_link_libraries(test_dit_lib PRIVATE ${NC_ALL_LIBS} nc_common)
    add_test(NAME dit_lib COMMAND test_dit_lib bench)
  endif()
endif()

if(NC_CT_TESTING AND NC_ALL_TEST_OK)
  add_executable(ct_check tests/ct/ct_check.c)
  target_link_libraries(ct_check PRIVATE ${NC_ALL_TEST_NEEDS} nc_common)
endif()

# Native statistical timing test (dudect). Not a ctest: timing results depend on machine load.
# Run: build/ct_dudect all normal
# x86_64 (time-stamp counter) and arm64 (Linux, macOS, Windows; the time source per system is
# described in tests/ct/dudect.c). Other processors have no time source in that file.
if(NC_IS_TOP_LEVEL AND NC_ALL_TEST_OK AND NOT NC_CT_TESTING AND CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|x86_64|aarch64|arm64|ARM64")
  add_executable(ct_dudect tests/ct/dudect.c)
  target_link_libraries(ct_dudect PRIVATE ${NC_ALL_TEST_NEEDS} nc_common m)
endif()

# Declassification audit (NC_CT_MODE=audit): runs natively, no Valgrind needed at run time.
if(NC_CT_TESTING AND NC_CT_MODE STREQUAL "audit" AND NC_ALL_TEST_OK)
  add_executable(ct_audit tests/ct/ct_audit.c)
  target_link_libraries(ct_audit PRIVATE ${NC_ALL_TEST_NEEDS} nc_common m)
endif()
