# libnewciphers - UOV (upstream pqov, portable "ref" build: no OpenSSL, no AES-NI/AVX2)
set(NC_UOV_UP ${CMAKE_CURRENT_SOURCE_DIR}/pqov)
set(NC_UOV_NS ${CMAKE_CURRENT_SOURCE_DIR}/nc_uov_namespace.h)
set(NC_UOV_PRIV_INC ${NC_UOV_UP}/src ${NC_UOV_UP}/src/ref ${NC_UOV_UP}/utils ${NC_ROOT_DIR}/include)
set(NC_UOV_PRIV_OPTS -include ${NC_UOV_NS})
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND NC_UOV_PRIV_OPTS -Wno-unused-parameter -Wno-unused-function)
endif()

# Parameter-independent helpers (SHAKE, fixsliced AES-128)
add_library(nc_uov_common_obj OBJECT
    ${NC_UOV_UP}/utils/fips202.c
    ${NC_UOV_UP}/utils/aes128_4r_ffs.c)
target_include_directories(nc_uov_common_obj PRIVATE ${NC_UOV_PRIV_INC})
target_compile_options(nc_uov_common_obj PRIVATE ${NC_UOV_PRIV_OPTS})
set(NC_UOV_OBJS $<TARGET_OBJECTS:nc_uov_common_obj>)

# ps | PSU | upstream parameter macro | upstream variant macro
set(NC_UOV_VARIANTS
    "ip|IP|_OV256_119_45|_OV_CLASSIC"
    "ip_pkc|IP_PKC|_OV256_119_45|_OV_PKC"
    "ip_pkc_skc|IP_PKC_SKC|_OV256_119_45|_OV_PKC_SKC"
    "is|IS|_OV16_160_64|_OV_CLASSIC"
    "is_pkc|IS_PKC|_OV16_160_64|_OV_PKC"
    "is_pkc_skc|IS_PKC_SKC|_OV16_160_64|_OV_PKC_SKC"
    "iii|III|_OV256_193_72|_OV_CLASSIC"
    "iii_pkc|III_PKC|_OV256_193_72|_OV_PKC"
    "iii_pkc_skc|III_PKC_SKC|_OV256_193_72|_OV_PKC_SKC"
    "v|V|_OV256_259_96|_OV_CLASSIC"
    "v_pkc|V_PKC|_OV256_259_96|_OV_PKC"
    "v_pkc_skc|V_PKC_SKC|_OV256_259_96|_OV_PKC_SKC")

foreach(entry ${NC_UOV_VARIANTS})
  string(REPLACE "|" ";" f "${entry}")
  list(GET f 0 ps)
  list(GET f 1 psu)
  list(GET f 2 pdef)
  list(GET f 3 vdef)
  add_library(nc_uov_${ps}_obj OBJECT
      ${NC_UOV_UP}/src/blas_matrix.c
      ${NC_UOV_UP}/src/gf16.c
      ${NC_UOV_UP}/src/ov.c
      ${NC_UOV_UP}/src/ov_keypair.c
      ${NC_UOV_UP}/src/ov_keypair_computation.c
      ${NC_UOV_UP}/src/ov_publicmap.c
      ${NC_UOV_UP}/src/parallel_matrix_op.c
      ${NC_UOV_UP}/src/sign.c
      ${NC_UOV_UP}/src/ref/blas_matrix_ref.c
      ${NC_UOV_UP}/utils/utils_hash.c
      ${NC_UOV_UP}/utils/utils_prng.c
      ${NC_UOV_UP}/utils/utils_randombytes.c
      ${CMAKE_CURRENT_SOURCE_DIR}/nc_uov_api.c)
  target_include_directories(nc_uov_${ps}_obj PRIVATE ${NC_UOV_PRIV_INC})
  target_compile_definitions(nc_uov_${ps}_obj PRIVATE ${pdef} ${vdef} NC_UOV_PS=${ps} NC_UOV_PSU=${psu})
  target_compile_options(nc_uov_${ps}_obj PRIVATE ${NC_UOV_PRIV_OPTS})
  list(APPEND NC_UOV_OBJS $<TARGET_OBJECTS:nc_uov_${ps}_obj>)
endforeach()

add_library(nc_uov STATIC ${NC_UOV_OBJS})
target_link_libraries(nc_uov PUBLIC nc_common)
target_include_directories(nc_uov PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  add_executable(test_uov ${NC_ROOT_DIR}/tests/test_uov.c)
  target_link_libraries(test_uov PRIVATE nc_uov)
  add_test(NAME uov COMMAND test_uov)
  set_tests_properties(uov PROPERTIES TIMEOUT 1800)
endif()
