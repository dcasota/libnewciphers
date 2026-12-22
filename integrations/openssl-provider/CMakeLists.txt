# ncprovider - OpenSSL 3 provider for libnewciphers (loadable module ncprovider.so / .dll / .dylib)
#
# A project of its own: it is NOT part of the libnewciphers build (the library must build
# without OpenSSL). It builds against
#   - the libnewciphers source tree it lives in (default), or
#   - an installed libnewciphers:  -DNCPROV_USE_INSTALLED_NEWCIPHERS=ON  (find_package(newciphers))
# and against the OpenSSL (>= 3.0) found by find_package(OpenSSL); select another one with
# -DOPENSSL_ROOT_DIR=<prefix>. The module must be loaded by the same libcrypto it was built for.
cmake_minimum_required(VERSION 3.16)
project(ncprovider VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(NCPROV_USE_INSTALLED_NEWCIPHERS "Use find_package(newciphers) instead of the source tree" OFF)
option(NCPROV_BUILD_TESTS "Build the provider tests" ON)
set(NCPROV_NEWCIPHERS_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH
    "Root of the libnewciphers source tree")
# The same switch as in the library (CMakeLists.txt there): warnings as errors, for CI, OFF by
# default. Here it covers the provider and its tests; the library from the source tree reads
# the same cache variable.
option(NC_WERROR "Treat compiler warnings as errors (GCC and clang; meant for CI)" OFF)
if(NC_WERROR)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options("$<$<COMPILE_LANGUAGE:C>:-Werror>")
  else()
    message(FATAL_ERROR "ncprovider: NC_WERROR=ON supports GCC and clang only, not ${CMAKE_C_COMPILER_ID}")
  endif()
endif()

find_package(OpenSSL 3.0 REQUIRED)
message(STATUS "ncprovider: OpenSSL ${OPENSSL_VERSION} (${OPENSSL_CRYPTO_LIBRARY})")

# The schemes the provider needs (hybrid pulls in x25519, ecdh and hash itself).
set(NCPROV_SCHEMES mlkem mldsa slhdsa hqc hybrid keys)
set(NCPROV_NC_LIBS "")
if(NCPROV_USE_INSTALLED_NEWCIPHERS)
  find_package(newciphers REQUIRED COMPONENTS ${NCPROV_SCHEMES})
  foreach(s ${NCPROV_SCHEMES})
    list(APPEND NCPROV_NC_LIBS newciphers::nc_${s})
  endforeach()
else()
  set(NC_ONLY "${NCPROV_SCHEMES}" CACHE STRING "libnewciphers schemes built for the provider" FORCE)
  set(NC_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(NC_INSTALL OFF CACHE BOOL "" FORCE)
  add_subdirectory(${NCPROV_NEWCIPHERS_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/newciphers EXCLUDE_FROM_ALL)
  foreach(s ${NCPROV_SCHEMES})
    list(APPEND NCPROV_NC_LIBS nc_${s})
  endforeach()
endif()

add_library(ncprovider MODULE
  src/ncprov.c
  src/ncprov_algs.c
  src/ncprov_keymgmt.c
  src/ncprov_ops.c
  src/ncprov_encdec.c)
set_target_properties(ncprovider PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
target_compile_definitions(ncprovider PRIVATE
  NCPROV_BUILDINFO="built for OpenSSL ${OPENSSL_VERSION}")
target_link_libraries(ncprovider PRIVATE ${NCPROV_NC_LIBS} OpenSSL::Crypto)
option(NCPROV_EXTRA_WARNINGS "Compile the provider with -Wconversion and friends" OFF)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(ncprovider PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  if(NCPROV_EXTRA_WARNINGS)
    target_compile_options(ncprovider PRIVATE -Wconversion -Wstrict-prototypes
      -Wmissing-prototypes -Wvla -Wformat=2 -Wundef)
  endif()
endif()
# Export only OSSL_provider_init: the nc_* symbols of the static libraries stay inside the
# module, so that they cannot clash with a libnewciphers the application links itself.
if(WIN32)
  target_sources(ncprovider PRIVATE src/ncprovider.def)
elseif(APPLE)
  target_link_options(ncprovider PRIVATE -Wl,-exported_symbol,_OSSL_provider_init)
else()
  target_link_options(ncprovider PRIVATE
    -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/ncprovider.map
    -Wl,--exclude-libs,ALL -Wl,--no-undefined)
endif()

# Install into OpenSSL's module directory (openssl version -m), or wherever
# -DNCPROV_MODULES_DIR=<dir> says.
if(NOT NCPROV_MODULES_DIR)
  if(OPENSSL_ROOT_DIR AND EXISTS "${OPENSSL_ROOT_DIR}/lib64/ossl-modules")
    set(_ncprov_mod "${OPENSSL_ROOT_DIR}/lib64/ossl-modules")
  elseif(OPENSSL_ROOT_DIR AND EXISTS "${OPENSSL_ROOT_DIR}/lib/ossl-modules")
    set(_ncprov_mod "${OPENSSL_ROOT_DIR}/lib/ossl-modules")
  else()
    get_filename_component(_ncprov_libdir "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)
    set(_ncprov_mod "${_ncprov_libdir}/ossl-modules")
  endif()
  set(NCPROV_MODULES_DIR "${_ncprov_mod}" CACHE PATH "Where to install the provider module")
endif()
install(TARGETS ncprovider LIBRARY DESTINATION "${NCPROV_MODULES_DIR}")

if(NCPROV_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
