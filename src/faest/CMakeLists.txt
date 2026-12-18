# FAEST (NIST Additional PQC Signatures, round 3) - libnewciphers integration
set(NC_FAEST_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_FAEST_PARAMS 128s 128f 192s 192f 256s 256f em_128s em_128f em_192s em_192f em_256s em_256f)

set(NC_FAEST_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest.c
  ${NC_FAEST_UP}/aes.c
  ${NC_FAEST_UP}/bavc.c
  ${NC_FAEST_UP}/compat.c
  ${NC_FAEST_UP}/cpu.c
  ${NC_FAEST_UP}/faest_aes_128.c
  ${NC_FAEST_UP}/faest_aes_192.c
  ${NC_FAEST_UP}/faest_aes_256.c
  ${NC_FAEST_UP}/faest_impl.c
  ${NC_FAEST_UP}/fields.c
  ${NC_FAEST_UP}/instances.c
  ${NC_FAEST_UP}/owf.c
  ${NC_FAEST_UP}/random_oracle.c
  ${NC_FAEST_UP}/universal_hashing.c
  ${NC_FAEST_UP}/utils.c
  ${NC_FAEST_UP}/vole.c
  ${NC_FAEST_UP}/sha3/KeccakHash.c
  ${NC_FAEST_UP}/sha3/KeccakSponge.c
  ${NC_FAEST_UP}/sha3/KeccakP-1600-opt64.c
)
foreach(p ${NC_FAEST_PARAMS})
  list(APPEND NC_FAEST_SOURCES ${NC_FAEST_UP}/faest_${p}.c)
endforeach()

add_library(nc_faest STATIC ${NC_FAEST_SOURCES})
target_link_libraries(nc_faest PUBLIC nc_common)
if(WIN32)
  # upstream aes.c uses Windows CNG (BCrypt) AES-ECB for its PRG on _WIN32 (as upstream does)
  target_link_libraries(nc_faest PUBLIC bcrypt)
endif()
target_include_directories(nc_faest
  PUBLIC  ${CMAKE_SOURCE_DIR}/include
  PRIVATE ${NC_FAEST_UP} ${NC_FAEST_UP}/sha3)
# Portable build only: no HAVE_AESNI / HAVE_AVX2 / HAVE_SSE2 / HAVE_OPENSSL, opt64 Keccak in C.
target_compile_definitions(nc_faest PRIVATE NDEBUG FAEST_STATIC FAEST_EXPORT=)
if(NC_CT_TESTING)
  # upstream's faest_declassify() (macros.h) -> VALGRIND_MAKE_MEM_DEFINED, i.e. NC_CT_DECLASSIFY.
  # Upstream declassifies only public-by-design values: the keygen restart flag (whether the two
  # top bits of the AES key are zero), the OWF input/output (= public key) and chall_3 (the
  # Fiat-Shamir challenge, which is part of the signature and drives grinding + BAVC opening).
  target_compile_definitions(nc_faest PRIVATE WITH_VALGRIND)
endif()
target_compile_options(nc_faest PRIVATE
  -Wno-psabi -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest_namespace.h)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_faest ${CMAKE_SOURCE_DIR}/tests/test_faest.c)
  target_link_libraries(test_faest PRIVATE nc_faest)
  add_test(NAME faest COMMAND test_faest)
  set_tests_properties(faest PROPERTIES TIMEOUT 1800)
endif()
