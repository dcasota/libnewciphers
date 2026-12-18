# SDitH (round-3, upstream tag v3.0.0) -- portable reference build only.
set(SDITH_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)

set(NC_SDITH_SRCS
  nc_sdith.c
  # scheme (src/, *_avx2.c dropped)
  ${SDITH_UP}/src/commons.c
  ${SDITH_UP}/src/ct_utils.c
  ${SDITH_UP}/src/gf128.c
  ${SDITH_UP}/src/gf192.c
  ${SDITH_UP}/src/gf256.c
  ${SDITH_UP}/src/ggm.c
  ${SDITH_UP}/src/matrix_transpose_f2.c
  ${SDITH_UP}/src/matrix_vector_products_f2.c
  ${SDITH_UP}/src/piop_circuit.c
  ${SDITH_UP}/src/rsd.c
  ${SDITH_UP}/src/sdith_prng.c
  ${SDITH_UP}/src/sdith_signature.c
  ${SDITH_UP}/src/sdith_signature_parameters.c
  ${SDITH_UP}/src/vole_expansion.c
  ${SDITH_UP}/src/vole_parameters.c
  ${SDITH_UP}/src/vole_to_piop.c
  # XKCP Keccak (portable opt64 backend)
  ${SDITH_UP}/lib/sha3/KeccakHash.c
  ${SDITH_UP}/lib/sha3/KeccakSponge.c
  ${SDITH_UP}/lib/sha3/KeccakHashtimes4.c
  ${SDITH_UP}/lib/sha3/KeccakSpongetimes4.c
  ${SDITH_UP}/lib/sha3/opt64/KeccakP-1600-opt64.c
  ${SDITH_UP}/lib/sha3/opt64/KeccakP-1600-times4-on1.c
  # AES-128 / Rijndael-256: constant-time bitsliced replacement for upstream's T-table
  # lib/aes/{aes_ansi_littleendian_ref,rijndael256,*_ctrle_special_ref}.c (same API/output)
  ct/ct_rijndael.c
)

add_library(nc_sdith STATIC ${NC_SDITH_SRCS})
# upstream uses typeof(): needs GNU C11
set_target_properties(nc_sdith PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)
target_link_libraries(nc_sdith PUBLIC nc_common)
if(NOT WIN32)
  target_link_libraries(nc_sdith PRIVATE m)
endif()
target_include_directories(nc_sdith PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_include_directories(nc_sdith PRIVATE
  ${SDITH_UP}/src ${SDITH_UP}/lib/sha3 ${SDITH_UP}/lib/sha3/opt64 ${SDITH_UP}/lib/aes)
target_compile_definitions(nc_sdith PRIVATE ONLY_REF_IMPLEMENTATION NDEBUG)
target_compile_options(nc_sdith PRIVATE
  -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_sdith_namespace.h
  -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_sdith ${CMAKE_SOURCE_DIR}/tests/test_sdith.c)
  target_link_libraries(test_sdith PRIVATE nc_sdith)
  # KAT files are opened with relative names (the source path is non-ASCII).
  add_test(NAME sdith COMMAND test_sdith WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/sdith)
  set_tests_properties(sdith PROPERTIES TIMEOUT 1800)
endif()
