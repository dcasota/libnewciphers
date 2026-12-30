# libnewciphers - FrodoKEM (official implementation PQCrypto-LWEKE v1.1, standard variant)
set(NC_FRODOKEM_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_FRODOKEM_NSOPT -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_frodokem_namespace.h)

# Upstream config.h needs an OS, an architecture, an implementation and a generator of A.
#  - OS: only the alignment macros depend on it; NIX gives __attribute__((aligned)), which every
#    GCC and Clang (MinGW and zig included) understands; WINDOWS gives __declspec(align).
#  - architecture: only used for the byte order when the compiler does not define
#    __BYTE_ORDER__ (GCC and Clang always do). _ARM_ selects upstream's endian-neutral
#    byte-by-byte conversion in that case, which is correct on every target.
#  - implementation: FAST_GENERIC, the portable optimised C code (frodo_macrify.c without AVX2;
#    the REFERENCE code keeps the whole N x N matrix A on the stack, 3.6 MB for FrodoKEM-1344).
#  - A generator: per object library below. Files without matrix code (util.c) take SHAKE128;
#    they do not depend on it.
if(MSVC)
  set(NC_FRODOKEM_OS WINDOWS)
else()
  set(NC_FRODOKEM_OS NIX)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|x64)$")
  set(NC_FRODOKEM_ARCH _AMD64_)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(i[3-6]86|x86|X86)$")
  set(NC_FRODOKEM_ARCH _X86_)
else()
  set(NC_FRODOKEM_ARCH _ARM_)
endif()
set(NC_FRODOKEM_DEFS ${NC_FRODOKEM_OS} ${NC_FRODOKEM_ARCH} _FAST_GENERIC_)

# Parameter-set dependent code: frodo<n>.c includes kem.c, noise.c and frodo_macrify.c. Compiled
# once per set (3 sizes x 2 generators of A) with distinct prefixes.
set(NC_FRODOKEM_OBJS "")
foreach(n 640 976 1344)
  foreach(gen AES SHAKE)
    string(TOLOWER ${gen} g)
    set(t nc_frodokem_obj_${n}_${g})
    add_library(${t} OBJECT
      ${NC_FRODOKEM_UP}/FrodoKEM/src/frodo${n}.c
      ${CMAKE_CURRENT_SOURCE_DIR}/nc_frodokem_api.c)
    target_compile_definitions(${t} PRIVATE ${NC_FRODOKEM_DEFS} _${gen}128_FOR_A_
      NC_FRODOKEM_SET=${n}_${g} NC_FRODOKEM_SETU=${n}_${gen} NC_FRODOKEM_N=${n})
    target_compile_options(${t} PRIVATE ${NC_FRODOKEM_NSOPT})
    target_include_directories(${t} PRIVATE ${NC_ROOT_DIR}/include ${NC_FRODOKEM_UP}/FrodoKEM/src)
    list(APPEND NC_FRODOKEM_OBJS $<TARGET_OBJECTS:${t}>)
  endforeach()
endforeach()

add_library(nc_frodokem STATIC
  ${NC_FRODOKEM_UP}/FrodoKEM/src/util.c
  ${NC_FRODOKEM_UP}/common/sha3/fips202.c
  ${NC_FRODOKEM_UP}/common/aes/aes_c.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_frodokem_rng.c
  ${NC_FRODOKEM_OBJS}
)
target_compile_definitions(nc_frodokem PRIVATE ${NC_FRODOKEM_DEFS} _SHAKE128_FOR_A_)
target_compile_options(nc_frodokem PRIVATE ${NC_FRODOKEM_NSOPT})
target_include_directories(nc_frodokem PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_frodokem PRIVATE ${NC_FRODOKEM_UP}/FrodoKEM/src)
target_link_libraries(nc_frodokem PUBLIC nc_common)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_frodokem ${NC_ROOT_DIR}/tests/test_frodokem.c)
  target_link_libraries(test_frodokem PRIVATE nc_frodokem)
  # KAT files are opened by relative name from this working directory
  add_test(NAME frodokem COMMAND test_frodokem WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/frodokem)
endif()
