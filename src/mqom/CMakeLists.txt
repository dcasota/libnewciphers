# libnewciphers - MQOM (round-3, upstream v3.0.0), portable reference build.
# Each parameter set is compiled as its own OBJECT library with a distinct symbol prefix
# (nc_mqom_<ps>_), then everything is bundled into the static library nc_mqom.

set(NC_MQOM_UPSTREAM_SOURCES
  xof.c prg.c seed_expand.c expand_mq.c keygen.c sign.c sign_memopt.c sign_pre.c crypto_sign.c
  verify_stream_ot.c verify_stream_ct.c
  rijndael/rijndael_ref.c rijndael/rijndael_table.c rijndael/rijndael_ct64.c
  ggm_tree/ggm_tree_small.c ggm_tree/ggm_tree_small_incr.c ggm_tree/ggm_tree_small_incr_batch.c
  ggm_tree/ggm_tree_large_common_impl.c ggm_tree/ggm_tree_large_dfs.c ggm_tree/ggm_tree_large_incr.c
  ggm_tree/ggm_tree_large_incr_batch.c ggm_tree/ggm_tree_large_bfs.c
  blc/blc_ot_default.c blc/blc_ot_memopt.c blc/blc_ct_default.c blc/blc_ct_memopt.c
  piop/piop_default.c piop/piop_memopt.c piop/piop_bitslice.c
  sha3/KeccakHash.c sha3/KeccakSponge.c sha3/KeccakSpongetimes4.c sha3/KeccakHashtimes4.c
  sha3/opt64/KeccakP-1600-opt64.c sha3/opt64/KeccakP-1600-times4-on1.c
  nc_mqom_api.c
)

set(NC_MQOM_DIR ${CMAKE_CURRENT_SOURCE_DIR})
set(NC_MQOM_PRIVATE_INCLUDES
  ${NC_MQOM_DIR} ${NC_MQOM_DIR}/sha3 ${NC_MQOM_DIR}/sha3/opt64 ${NC_MQOM_DIR}/rijndael
  ${NC_MQOM_DIR}/ggm_tree ${NC_MQOM_DIR}/blc ${NC_MQOM_DIR}/piop ${NC_MQOM_DIR}/fields
  ${NC_MQOM_DIR}/fields_bitsliced)

# Portable configuration = upstream "FORCE_PLATFORM_REF=1" defaults:
# reference fields, constant-time bitsliced Rijndael, opt64 Keccak, default speed toggles.
set(NC_MQOM_COMMON_DEFS
  NDEBUG FIELDS_REF RIJNDAEL_BITSLICE KECCAK_PLATFORM=opt64
  USE_PIOP_CACHE USE_XOF_X4 AES_GRINDING_X4 USE_ENC_X8 LARGE_TREE_BFS LARGE_TREE_BFS_X8)

# name  security  base_field(log2)  tradeoff(0 fast,1 short,2 shorter)  ot_variant
set(NC_MQOM_PARAMSETS
  "cat1_gf16_fast_ct|128|4|0|0"
  "cat1_gf16_fast_ot|128|4|0|1"
  "cat1_gf16_short_ct|128|4|1|0"
  "cat1_gf16_short_ot|128|4|1|1"
  "cat1_gf2_shorter_ct|128|1|2|0"
  "cat1_gf2_shorter_ot|128|1|2|1"
  "cat3_gf16_fast_ct|192|4|0|0"
  "cat3_gf16_fast_ot|192|4|0|1"
  "cat3_gf16_short_ct|192|4|1|0"
  "cat3_gf16_short_ot|192|4|1|1"
  "cat3_gf2_shorter_ct|192|1|2|0"
  "cat3_gf2_shorter_ot|192|1|2|1"
  "cat5_gf16_fast_ct|256|4|0|0"
  "cat5_gf16_fast_ot|256|4|0|1"
  "cat5_gf16_short_ct|256|4|1|0"
  "cat5_gf16_short_ot|256|4|1|1"
  "cat5_gf2_shorter_ct|256|1|2|0"
  "cat5_gf2_shorter_ot|256|1|2|1")

set(NC_MQOM_OBJS "")
foreach(entry IN LISTS NC_MQOM_PARAMSETS)
  string(REPLACE "|" ";" fields "${entry}")
  list(GET fields 0 ps)
  list(GET fields 1 sec)
  list(GET fields 2 bf)
  list(GET fields 3 tradeoff)
  list(GET fields 4 ot)
  string(TOUPPER "${ps}" psu)
  set(objlib nc_mqom_obj_${ps})
  add_library(${objlib} OBJECT ${NC_MQOM_UPSTREAM_SOURCES})
  target_include_directories(${objlib} PRIVATE ${NC_MQOM_PRIVATE_INCLUDES} ${NC_ROOT_DIR}/include)
  target_compile_definitions(${objlib} PRIVATE ${NC_MQOM_COMMON_DEFS}
    MQOM3_PARAM_SECURITY=${sec} MQOM3_PARAM_BASE_FIELD=${bf}
    MQOM3_PARAM_TRADEOFF=${tradeoff} MQOM3_PARAM_OT_VARIANT=${ot}
    NC_MQOM_PFX=nc_mqom_${ps}_ NC_MQOM_PSU=${psu})
  # nc_mqom_namespace.h is found through the private include path (avoids quoting the non-ASCII path)
  # The -Wno-* options silence false positives of GCC on the upstream code (upstream says the
  # same for the tables in rijndael_table.c). -Wstringop-* are GCC options that clang does not
  # know (-Wunknown-warning-option, two warnings per file): GCC only.
  target_compile_options(${objlib} PRIVATE -include nc_mqom_namespace.h -Wno-array-bounds
    "$<$<C_COMPILER_ID:GNU>:-Wno-stringop-overflow;-Wno-stringop-overread>")
  list(APPEND NC_MQOM_OBJS $<TARGET_OBJECTS:${objlib}>)
endforeach()

add_library(nc_mqom STATIC ${NC_MQOM_OBJS} nc_mqom_randombytes.c)
target_link_libraries(nc_mqom PUBLIC nc_common)
target_include_directories(nc_mqom PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_mqom ${NC_ROOT_DIR}/tests/test_mqom.c)
  target_link_libraries(test_mqom PRIVATE nc_mqom)
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND NOT APPLE)
    # Allocation-failure test: GNU ld redirects malloc/calloc/free of everything linked into
    # the test to the counting wrappers in test_mqom.c. No hook exists in the library itself.
    target_link_options(test_mqom PRIVATE -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=free)
    target_compile_definitions(test_mqom PRIVATE NC_MQOM_TEST_WRAP_MALLOC)
  endif()
  add_test(NAME mqom COMMAND test_mqom WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mqom)
endif()
