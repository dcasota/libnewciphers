# libnewciphers - SQIsign (round-3 "nist-v3" reference implementation, portable "ref" build, no GMP)
#
# Upstream's CMake build is replaced by an explicit source list (mirrors upstream's
# SQISIGN_BUILD_TYPE=ref targets). Every parameter set is compiled as a separate OBJECT
# library with SQISIGN_VARIANT=<p> and SQISIGN_NAMESPACE_GENERIC_AS_VARIANT, so all
# upstream symbols become nc_sqisign_<p>_ref_* (see upstream/include/sqisign_namespace.h
# and nc_sqisign_namespace.h); the objects are merged into the single static nc_sqisign.

include(CheckTypeSize)

set(SQ_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(SQ_SRC ${SQ_UP}/src)

# parameter set name in the public API -> upstream variant
set(SQ_PARAMS lvl1 lvl3 lvl5)
set(SQ_VARIANT_lvl1 p324_3)
set(SQ_VARIANT_lvl3 p500_27)
set(SQ_VARIANT_lvl5 p664_17)

check_type_size("__uint128_t" NC_SQISIGN_UINT128)
if(HAVE_NC_SQISIGN_UINT128 AND NC_SQISIGN_UINT128 EQUAL 16)
  set(SQ_RADIX_DEFS HAVE_UINT128 RADIX_64)
else()
  set(SQ_RADIX_DEFS RADIX_32)
endif()

set(SQ_COMMON_SOURCES
  ${SQ_SRC}/common/generic/fips202.c
  ${SQ_SRC}/common/generic/mem.c
  ${SQ_SRC}/common/generic/prng.c
  ${SQ_SRC}/common/generic/tools.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_sqisign_rng.c        # replaces upstream randombytes_system.c
)
set(SQ_LVLX_SOURCES
  ${SQ_SRC}/mp/ref/lvlx/mp.c
  ${SQ_SRC}/mp/ref/lvlx/modqx.c
  ${SQ_SRC}/gf/ref/lvlx/fp.c
  ${SQ_SRC}/gf/ref/lvlx/fp2.c
  ${SQ_SRC}/quaternion/ref/lvlx/algebra.c
  ${SQ_SRC}/quaternion/ref/lvlx/dim4.c
  ${SQ_SRC}/quaternion/ref/lvlx/dim2.c
  ${SQ_SRC}/quaternion/ref/lvlx/integers.c
  ${SQ_SRC}/quaternion/ref/lvlx/lattice.c
  ${SQ_SRC}/quaternion/ref/lvlx/finit.c
  ${SQ_SRC}/quaternion/ref/lvlx/printer.c
  ${SQ_SRC}/quaternion/ref/lvlx/lll_applications.c
  ${SQ_SRC}/quaternion/ref/lvlx/lll/lll_lg2.c
  ${SQ_SRC}/quaternion/ref/lvlx/lll/lll_dim4.c
  ${SQ_SRC}/quaternion/ref/lvlx/lll/lehmer_xgcd.c
  ${SQ_SRC}/quaternion/ref/lvlx/lll/gaussian_xgcd.c
  ${SQ_SRC}/quaternion/ref/lvlx/stdorder.c
  ${SQ_SRC}/quaternion/ref/lvlx/qlapoty.c
  ${SQ_SRC}/quaternion/ref/lvlx/ideal.c
  ${SQ_SRC}/quaternion/ref/lvlx/protocol.c
  ${SQ_SRC}/quaternion/ref/lvlx/test/random_input_generation.c
  ${SQ_SRC}/ec/ref/lvlx/ec.c
  ${SQ_SRC}/ec/ref/lvlx/isog.c
  ${SQ_SRC}/ec/ref/lvlx/basis.c
  ${SQ_SRC}/ec/ref/lvlx/biextension.c
  ${SQ_SRC}/ec/ref/lvlx/normalize.c
  ${SQ_SRC}/hd/ref/lvlx/hd.c
  ${SQ_SRC}/hd/ref/lvlx/theta_structure.c
  ${SQ_SRC}/hd/ref/lvlx/gluing.c
  ${SQ_SRC}/hd/ref/lvlx/splitting.c
  ${SQ_SRC}/hd/ref/lvlx/theta_isogenies.c
  ${SQ_SRC}/verification/ref/lvlx/common.c
  ${SQ_SRC}/verification/ref/lvlx/encode_public.c
  ${SQ_SRC}/verification/ref/lvlx/verify.c
  ${SQ_SRC}/id2iso/ref/lvlx/id2iso.c
  ${SQ_SRC}/id2iso/ref/lvlx/dim2id2iso.c
  ${SQ_SRC}/signature/ref/lvlx/encode_secret.c
  ${SQ_SRC}/signature/ref/lvlx/keygen.c
  ${SQ_SRC}/signature/ref/lvlx/sign.c
  ${SQ_SRC}/sqisign.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_sqisign_api.c
)

# Constant-time modular exponentiation in the mp layer (primality tests and square roots modulo the
# secret-dependent ideal norms). ON = libnewciphers' fixed-window exponentiation (about 2x slower keygen/sign);
# OFF = upstream's variable-time sliding window. Outputs (KATs) are identical either way. See README.md.
option(NC_SQISIGN_VT_MODEXP "SQIsign: use upstream's variable-time modexp in the mp layer (faster, leaks)" OFF)

set(SQ_OBJS "")
foreach(ps ${SQ_PARAMS})
  set(v ${SQ_VARIANT_${ps}})
  set(t nc_sqisign_obj_${ps})
  add_library(${t} OBJECT
    ${SQ_COMMON_SOURCES} ${SQ_LVLX_SOURCES}
    ${SQ_SRC}/gf/ref/${v}/fp_${v}.c
    ${SQ_SRC}/precomp/ref/${v}/ec_params.c
    ${SQ_SRC}/precomp/ref/${v}/e0_basis.c
    ${SQ_SRC}/precomp/ref/${v}/torsion_constants.c
    ${SQ_SRC}/precomp/ref/${v}/quaternion_data.c
    ${SQ_SRC}/precomp/ref/${v}/endomorphism_action.c
  )
  target_compile_definitions(${t} PRIVATE
    SQISIGN_VARIANT=${v} SQISIGN_NAMESPACE_GENERIC_AS_VARIANT
    SQISIGN_BUILD_TYPE_REF SQISIGN_GF_IMPL_REF ENABLE_SIGN TARGET_OTHER NDEBUG
    ${SQ_RADIX_DEFS} NC_SQISIGN_PS=${ps})
  if(NC_SQISIGN_VT_MODEXP)
    target_compile_definitions(${t} PRIVATE NC_SQISIGN_VT_MODEXP)
  endif()
  if(NC_CT_TESTING)
    # Activate upstream's own ctgrind annotations (include/ct_testing.h): CT_TESTING_MAKE_PUBLIC on
    # public-by-design bits (basis hints, validity/rejection flags) - each annotated upstream.
    target_compile_definitions(${t} PRIVATE ENABLE_CT_TESTING)
  endif()
  target_include_directories(${t} PRIVATE
    ${NC_ROOT_DIR}/include
    ${SQ_UP}/include
    ${SQ_SRC}/common/generic/include
    ${SQ_SRC}/mp/ref/include
    ${SQ_SRC}/gf/ref/include
    ${SQ_SRC}/precomp/ref/${v}/include
    ${SQ_SRC}/quaternion/ref/include
    ${SQ_SRC}/quaternion/ref/lvlx/internal_quaternion_headers
    ${SQ_SRC}/ec/ref/include
    ${SQ_SRC}/hd/ref/include
    ${SQ_SRC}/verification/ref/include
    ${SQ_SRC}/id2iso/ref/include
    ${SQ_SRC}/signature/ref/include)
  target_compile_options(${t} PRIVATE
    -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_sqisign_namespace.h
    -O2 -funroll-loops -fno-strict-aliasing -fvisibility=hidden)
  list(APPEND SQ_OBJS $<TARGET_OBJECTS:${t}>)
endforeach()
# The public nc_sqisign_* functions are defined in nc_sqisign_api.c and must stay visible: with
# -fvisibility=hidden on them too, an ELF or Mach-O shared library (NC_BUILD_SHARED) contains
# SQIsign but exports none of it, and so does a DLL linked by clang/lld (found with
# test_all_shared on Linux and with clang for Windows; MinGW GCC ignores visibility, so it
# never showed). A source option comes after the target options on the command line and wins.
# The upstream code of the scheme stays hidden.
# With the Arm DIT entry wrappers (NC_ARM_DIT_ACTIVE, top-level CMakeLists.txt) the public names
# are the wrappers, which are compiled elsewhere with default visibility; the functions of
# nc_sqisign_api.c then carry the suffix _nodit, are internal like the rest and stay hidden.
# (Left visible, a Mach-O shared library exported them: found by check_dist.py in release dry
# run 51044301715.)
if(NOT NC_ARM_DIT_ACTIVE)
  set_source_files_properties(${CMAKE_CURRENT_SOURCE_DIR}/nc_sqisign_api.c PROPERTIES
    COMPILE_OPTIONS -fvisibility=default)
endif()

add_library(nc_sqisign STATIC ${SQ_OBJS})
target_include_directories(nc_sqisign PUBLIC ${NC_ROOT_DIR}/include)
target_link_libraries(nc_sqisign PUBLIC nc_common)
if(NOT WIN32)
  target_link_libraries(nc_sqisign PUBLIC m)
endif()

if(NC_BUILD_TESTS)
  # Test-only NIST AES-256 CTR_DRBG from upstream (src/common/ref), renamed to nc_sqisign_kat_*
  add_executable(test_sqisign
    ${NC_ROOT_DIR}/tests/test_sqisign.c
    ${SQ_SRC}/common/ref/randombytes_ctrdrbg.c
    ${SQ_SRC}/common/ref/aes_c.c)
  target_include_directories(test_sqisign PRIVATE ${SQ_UP}/include ${SQ_SRC}/common/ref/include ${SQ_SRC}/common/generic/include)
  target_compile_definitions(test_sqisign PRIVATE
    RANDOMBYTES_C
    randombytes=nc_sqisign_kat_randombytes
    randombytes_init=nc_sqisign_kat_randombytes_init
    randombytes_select=nc_sqisign_kat_randombytes_select
    AES256_CTR_DRBG_Update=nc_sqisign_kat_AES256_CTR_DRBG_Update)
  target_link_libraries(test_sqisign PRIVATE nc_sqisign)
  # run inside the KAT dir: fopen() cannot take the UTF-8 (non-ASCII) absolute path on Windows
  add_test(NAME sqisign COMMAND test_sqisign WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/sqisign)
  set_tests_properties(sqisign PROPERTIES TIMEOUT 1500)
endif()
