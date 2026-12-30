# libnewciphers - Classic McEliece KEM (vec implementation of libmceliece-20260622)
set(NC_MC_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_MC_SHIM ${CMAKE_CURRENT_SOURCE_DIR}/shim)
set(NC_MC_SETS 348864 348864f 460896 460896f 6688128 6688128f 6960119 6960119f 8192128 8192128f)
# The sets whose pk_gen() also keeps the matrix of row operations (ops); the f sets from 460896
# on do not (src/mceliece/README.md, "Memory").
set(NC_MC_OPS_SETS 348864 348864f 460896 6688128 6960119 8192128)

# Every translation unit: the namespace header, and -fwrapv as cryptoint asks for
# (upstream/cryptoint/README, "Usage").
set(NC_MC_OPTS -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_mceliece_namespace.h)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND NC_MC_OPTS -fwrapv)
endif()
if(MINGW)
  # no compiler-generated global .refptr.<sym> stubs for the extern optblocker variables and
  # constant tables (they would show up un-prefixed in nm -g)
  list(APPEND NC_MC_OPTS -mcmodel=small)
endif()
set(NC_MC_COMMON_INC ${NC_ROOT_DIR}/include ${NC_MC_SHIM} ${NC_MC_UP}/cryptoint)

set(NC_MC_OBJS "")

# Parameter-independent code, compiled once: the cryptoint optimisation blockers, the three
# sorting networks, SHAKE256 and bitwrite16. Each implementation includes a generic
# crypto_sort.h / crypto_xof.h, so each gets its own shim directory.
add_library(nc_mceliece_obj_cryptoint OBJECT
  ${NC_MC_UP}/cryptoint/int8_optblocker.c ${NC_MC_UP}/cryptoint/int16_optblocker.c
  ${NC_MC_UP}/cryptoint/int32_optblocker.c ${NC_MC_UP}/cryptoint/int64_optblocker.c
  ${NC_MC_UP}/cryptoint/uint8_optblocker.c ${NC_MC_UP}/cryptoint/uint16_optblocker.c
  ${NC_MC_UP}/cryptoint/uint32_optblocker.c ${NC_MC_UP}/cryptoint/uint64_optblocker.c)
target_compile_options(nc_mceliece_obj_cryptoint PRIVATE ${NC_MC_OPTS})
target_include_directories(nc_mceliece_obj_cryptoint PRIVATE ${NC_MC_COMMON_INC})
list(APPEND NC_MC_OBJS $<TARGET_OBJECTS:nc_mceliece_obj_cryptoint>)

foreach(spec "sort_int16:crypto_sort/int16/portable4/sort.c"
             "sort_int32:crypto_sort/int32/portable4/sort.c"
             "sort_int64:crypto_sort/int64/portable4/sort.c"
             "xof_shake256:crypto_xof/shake256/tweet/shake256.c"
             "xof_bitwrite16:crypto_xof/bitwrite16/64/write.c")
  string(REPLACE ":" ";" spec "${spec}")
  list(GET spec 0 prim)
  list(GET spec 1 src)
  add_library(nc_mceliece_obj_${prim} OBJECT ${NC_MC_UP}/${src})
  target_compile_options(nc_mceliece_obj_${prim} PRIVATE ${NC_MC_OPTS})
  target_include_directories(nc_mceliece_obj_${prim} PRIVATE ${NC_MC_SHIM}/${prim} ${NC_MC_COMMON_INC})
  list(APPEND NC_MC_OBJS $<TARGET_OBJECTS:nc_mceliece_obj_${prim}>)
endforeach()

# The KEM code, once per parameter set, from its own upstream directory: every .c file of
# crypto_kem/<set>/vec except wrap_*.c (the SUPERCOP crypto_kem_* entry points, replaced by
# nc_mceliece_api.c), plus nc_mceliece_api.c.
foreach(ps ${NC_MC_SETS})
  set(dir ${NC_MC_UP}/crypto_kem/${ps}/vec)
  file(GLOB srcs ${dir}/*.c)
  list(FILTER srcs EXCLUDE REGEX "/wrap_[a-z]+\\.c$")
  string(TOUPPER ${ps} PS)
  set(t nc_mceliece_obj_${ps})
  add_library(${t} OBJECT ${srcs} ${CMAKE_CURRENT_SOURCE_DIR}/nc_mceliece_api.c)
  target_compile_definitions(${t} PRIVATE NC_MCELIECE_SET=${ps} NC_MCELIECE_SET_UPPER=${PS})
  if(ps IN_LIST NC_MC_OPS_SETS)
    target_compile_definitions(${t} PRIVATE NC_MCELIECE_PK_GEN_OPS=1)
  endif()
  target_compile_options(${t} PRIVATE ${NC_MC_OPTS})
  target_include_directories(${t} PRIVATE ${dir} ${NC_MC_COMMON_INC})
  list(APPEND NC_MC_OBJS $<TARGET_OBJECTS:${t}>)
endforeach()

add_library(nc_mceliece STATIC ${NC_MC_OBJS})
target_include_directories(nc_mceliece PUBLIC ${NC_ROOT_DIR}/include)
target_link_libraries(nc_mceliece PUBLIC nc_common)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_mceliece ${NC_ROOT_DIR}/tests/test_mceliece.c)
  target_link_libraries(test_mceliece PRIVATE nc_mceliece)
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND NOT APPLE)
    # Allocation-failure test: GNU ld redirects malloc of everything linked into the test to
    # the wrapper in test_mceliece.c. No hook exists in the library itself.
    target_link_options(test_mceliece PRIVATE -Wl,--wrap=malloc)
    target_compile_definitions(test_mceliece PRIVATE NC_MCELIECE_TEST_WRAP_MALLOC)
  endif()
  # One test per parameter set, so that ctest -j runs the key generations in parallel. The
  # digest files kat_<set>.txt are opened by relative name from this working directory.
  foreach(ps ${NC_MC_SETS})
    add_test(NAME mceliece_${ps} COMMAND test_mceliece ${ps} WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mceliece)
    set_tests_properties(mceliece_${ps} PROPERTIES TIMEOUT 1500)
  endforeach()
endif()
