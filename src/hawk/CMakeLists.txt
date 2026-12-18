# HAWK (lattice signature, LIP) -- libnewciphers integration
set(NC_HAWK_UPSTREAM
  upstream/hawk_kgen.c
  upstream/hawk_sign.c
  upstream/hawk_vrfy.c
  upstream/ng_fxp.c
  upstream/ng_hawk.c
  upstream/ng_mp31.c
  upstream/ng_ntru.c
  upstream/ng_poly.c
  upstream/ng_zint31.c
  upstream/sha3.c)

add_library(nc_hawk STATIC nc_hawk.c ${NC_HAWK_UPSTREAM})
target_link_libraries(nc_hawk PUBLIC nc_common)
target_include_directories(nc_hawk
  PUBLIC  ${CMAKE_SOURCE_DIR}/include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
# Force-include the namespace header (prefixes every global symbol with nc_hawk_,
# forces the portable non-AVX2 code path).
target_compile_options(nc_hawk PRIVATE
  -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_hawk_namespace.h)
# MinGW-w64 x86_64 defaults to -mcmodel=medium, which emits global
# ".refptr.<sym>" stubs for extern data; the small model avoids them.
if(MINGW AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  target_compile_options(nc_hawk PRIVATE -mcmodel=small)
endif()

if(NC_BUILD_TESTS)
  enable_testing()  # root enables testing only after add_subdirectory()
  add_executable(test_hawk
    ${CMAKE_SOURCE_DIR}/tests/test_hawk.c
    ${CMAKE_SOURCE_DIR}/tests/kat/hawk/nist_rng.c)
  target_include_directories(test_hawk PRIVATE ${CMAKE_SOURCE_DIR}/tests/kat/hawk)
  target_link_libraries(test_hawk PRIVATE nc_hawk)
  add_test(NAME hawk COMMAND test_hawk)
endif()
