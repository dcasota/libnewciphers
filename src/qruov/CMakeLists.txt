# libnewciphers - QR-UOV (upstream qruov/round3, portable "ref" build; OpenSSL replaced by
# portable SHAKE + fixsliced AES-128 in portable/)
set(NC_QRUOV_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream/src)
set(NC_QRUOV_NS ${CMAKE_CURRENT_SOURCE_DIR}/nc_qruov_namespace.h)
set(NC_QRUOV_PRIV_INC ${NC_QRUOV_UP} ${NC_QRUOV_UP}/ref ${CMAKE_CURRENT_SOURCE_DIR}/portable ${NC_ROOT_DIR}/include)
set(NC_QRUOV_PRIV_OPTS -include ${NC_QRUOV_NS})
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND NC_QRUOV_PRIV_OPTS -Wno-unused-parameter -Wno-unused-function)
endif()

# Signing mode. Default: leak-free (a rank-deficient oil system is never used; the vinegar is
# resampled, only the bit "rank == m" is public). NC_QRUOV_SPEC_COMPAT=ON restores the exact
# QR-UOV round-3 signing procedure (needed to reproduce the official KAT signatures).
# Verification and key generation are identical in both modes.
option(NC_QRUOV_SPEC_COMPAT "QR-UOV: spec-exact signing (rank leaks via timing)" OFF)

# nc_qruov_build(<target> <extra compile definitions...>)
function(nc_qruov_build tgt)
  set(defs ${ARGN})
  add_library(${tgt}_common_obj OBJECT
      ${CMAKE_CURRENT_SOURCE_DIR}/portable/nc_qruov_prim.c
      ${CMAKE_CURRENT_SOURCE_DIR}/portable/aes128_4r_ffs.c
      ${CMAKE_CURRENT_SOURCE_DIR}/portable/nc_qruov_randombytes.c)
  target_include_directories(${tgt}_common_obj PRIVATE ${NC_QRUOV_PRIV_INC})
  target_compile_options(${tgt}_common_obj PRIVATE ${NC_QRUOV_PRIV_OPTS})
  target_compile_definitions(${tgt}_common_obj PRIVATE ${defs})
  set(objs $<TARGET_OBJECTS:${tgt}_common_obj>)
  # All fifteen round-3 parameter sets (NIST levels 1, 3, 5) x {AES-128-CTR, SHAKE128}
  # public-seed expansion
  foreach(p 1q127L3 1q127L10 1q31L3 1q31L10 1q7L10
            3q127L3 3q127L10 3q31L3 3q31L10 3q7L10
            5q127L3 5q127L10 5q31L3 5q31L10 5q7L10)
    foreach(prg aes shake)
      string(TOLOWER "${p}_${prg}" ps)
      string(TOUPPER "${p}_${prg}" psu)
      if(prg STREQUAL "aes")
        set(prgdef PRG_IS_AES=1)
      else()
        set(prgdef PRG_IS_AES=0)
      endif()
      add_library(${tgt}_${ps}_obj OBJECT
          ${NC_QRUOV_UP}/sign.c
          ${NC_QRUOV_UP}/qruov_common.c
          ${NC_QRUOV_UP}/qrop.c
          ${NC_QRUOV_UP}/prg.c
          ${NC_QRUOV_UP}/linsys.c
          ${NC_QRUOV_UP}/ref/qruov.c
          ${CMAKE_CURRENT_SOURCE_DIR}/nc_qruov_api.c)
      target_include_directories(${tgt}_${ps}_obj PRIVATE ${NC_QRUOV_PRIV_INC})
      target_compile_definitions(${tgt}_${ps}_obj PRIVATE
          QRUOV_PARAM_${p} ${prgdef} NC_QRUOV_PS=${ps} NC_QRUOV_PSU=${psu} ${defs})
      target_compile_options(${tgt}_${ps}_obj PRIVATE ${NC_QRUOV_PRIV_OPTS})
      list(APPEND objs $<TARGET_OBJECTS:${tgt}_${ps}_obj>)
    endforeach()
  endforeach()
  add_library(${tgt} STATIC ${objs})
  target_link_libraries(${tgt} PUBLIC nc_common)
  target_include_directories(${tgt} PUBLIC ${NC_ROOT_DIR}/include)
endfunction()

if(NC_QRUOV_SPEC_COMPAT)
  nc_qruov_build(nc_qruov NC_QRUOV_SPEC_COMPAT)
else()
  nc_qruov_build(nc_qruov)
endif()

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  # Unit test of the constant-time rejection sampler against upstream's branching one, built
  # once per field size with the private headers.
  foreach(qp 1q7L10 1q31L3 1q127L3)
    string(TOLOWER "${qp}" qpl)
    add_executable(test_qruov_sampler_${qpl} ${NC_ROOT_DIR}/tests/test_qruov_sampler.c)
    target_include_directories(test_qruov_sampler_${qpl} PRIVATE ${NC_QRUOV_PRIV_INC})
    target_compile_definitions(test_qruov_sampler_${qpl} PRIVATE QRUOV_PARAM_${qp} PRG_IS_AES=1)
    target_link_libraries(test_qruov_sampler_${qpl} PRIVATE nc_common)
    add_test(NAME qruov_sampler_${qpl} COMMAND test_qruov_sampler_${qpl})
  endforeach()
  if(NC_QRUOV_SPEC_COMPAT)
    # library itself is spec-exact: full KAT
    add_executable(test_qruov ${NC_ROOT_DIR}/tests/test_qruov.c)
    target_link_libraries(test_qruov PRIVATE nc_qruov)
    add_test(NAME qruov COMMAND test_qruov)
    set_tests_properties(qruov PROPERTIES TIMEOUT 3600)
  else()
    # leak-free library: round-trip/tamper/error-path tests and a bit-exact key-generation check
    # against the official vectors (the signatures of this mode differ by design)
    add_executable(test_qruov ${NC_ROOT_DIR}/tests/test_qruov.c)
    target_compile_definitions(test_qruov PRIVATE NC_QRUOV_TEST_LEAKFREE)
    target_link_libraries(test_qruov PRIVATE nc_qruov)
    add_test(NAME qruov COMMAND test_qruov)
    set_tests_properties(qruov PROPERTIES TIMEOUT 3600)
    # separate spec-exact copy, only to prove keygen/verify/sign still match the official KATs
    nc_qruov_build(nc_qruov_spec NC_QRUOV_SPEC_COMPAT)
    set_target_properties(nc_qruov_spec PROPERTIES EXCLUDE_FROM_ALL ON)
    add_executable(test_qruov_spec ${NC_ROOT_DIR}/tests/test_qruov.c)
    target_link_libraries(test_qruov_spec PRIVATE nc_qruov_spec)
    add_test(NAME qruov_spec_kat COMMAND test_qruov_spec --kat-only)
    set_tests_properties(qruov_spec_kat PROPERTIES TIMEOUT 3600)
  endif()
endif()
