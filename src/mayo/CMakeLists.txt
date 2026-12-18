# libnewciphers - MAYO (upstream MAYO-C, portable "opt" build, no AES-NI/AVX2)
set(NC_MAYO_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_MAYO_NS ${CMAKE_CURRENT_SOURCE_DIR}/nc_mayo_namespace.h)
set(NC_MAYO_PRIV_INC
    ${NC_MAYO_UP}/include ${NC_MAYO_UP}/src ${NC_MAYO_UP}/src/common ${NC_MAYO_UP}/src/generic)
set(NC_MAYO_PRIV_DEFS MAYO_BUILD_TYPE_OPT)
if(NC_CT_TESTING)
  # upstream's own Valgrind hooks: declassify the public seed_pk / salt and the sample_solution
  # restart flag (whether A has full rank; leaking it is covered by the MAYO security argument)
  list(APPEND NC_MAYO_PRIV_DEFS ENABLE_CT_TESTING)
endif()
set(NC_MAYO_PRIV_OPTS -include ${NC_MAYO_NS})
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND NC_MAYO_PRIV_OPTS -Wno-unused-parameter)
endif()
if(MINGW)
  # avoid global .refptr.<sym> stubs for the extern *_unsigned_char_blocker (nm prefix check)
  list(APPEND NC_MAYO_PRIV_OPTS -mcmodel=small)
endif()

# Shared (parameter-independent) code: AES-128/256, SHAKE, mem helpers, RNG shim
add_library(nc_mayo_common_obj OBJECT
    ${NC_MAYO_UP}/src/common/aes_c.c
    ${NC_MAYO_UP}/src/common/fips202.c
    ${NC_MAYO_UP}/src/common/mem.c
    ${CMAKE_CURRENT_SOURCE_DIR}/nc_mayo_randombytes.c)
target_include_directories(nc_mayo_common_obj PRIVATE ${NC_MAYO_PRIV_INC} ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(nc_mayo_common_obj PRIVATE ${NC_MAYO_PRIV_DEFS})
target_compile_options(nc_mayo_common_obj PRIVATE ${NC_MAYO_PRIV_OPTS})
set(NC_MAYO_OBJS $<TARGET_OBJECTS:nc_mayo_common_obj>)

# One object set per parameter set (compile-time parameters, distinct prefixes)
foreach(v 1 2 3 5)
  add_library(nc_mayo_${v}_obj OBJECT
      ${NC_MAYO_UP}/src/mayo.c
      ${NC_MAYO_UP}/src/params.c
      ${NC_MAYO_UP}/src/arithmetic.c
      ${CMAKE_CURRENT_SOURCE_DIR}/nc_mayo_api.c)
  target_include_directories(nc_mayo_${v}_obj PRIVATE ${NC_MAYO_PRIV_INC} ${CMAKE_SOURCE_DIR}/include)
  target_compile_definitions(nc_mayo_${v}_obj PRIVATE ${NC_MAYO_PRIV_DEFS}
      MAYO_VARIANT=MAYO_${v} NC_MAYO_PS=mayo_${v} NC_MAYO_PSU=MAYO_${v})
  target_compile_options(nc_mayo_${v}_obj PRIVATE ${NC_MAYO_PRIV_OPTS})
  list(APPEND NC_MAYO_OBJS $<TARGET_OBJECTS:nc_mayo_${v}_obj>)
endforeach()

add_library(nc_mayo STATIC ${NC_MAYO_OBJS})
target_link_libraries(nc_mayo PUBLIC nc_common)
target_include_directories(nc_mayo PUBLIC ${CMAKE_SOURCE_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  # Test-only: upstream NIST AES-256 CTR_DRBG (uses MAYO's portable AES_256_ECB; no OpenSSL)
  add_executable(test_mayo
      ${CMAKE_SOURCE_DIR}/tests/test_mayo.c
      ${NC_MAYO_UP}/src/common/randombytes_ctrdrbg.c)
  target_include_directories(test_mayo PRIVATE ${NC_MAYO_UP}/include ${NC_MAYO_UP}/src/common)
  set_source_files_properties(${NC_MAYO_UP}/src/common/randombytes_ctrdrbg.c PROPERTIES
      COMPILE_OPTIONS "-include;${CMAKE_CURRENT_SOURCE_DIR}/nc_mayo_kat_namespace.h")
  target_link_libraries(test_mayo PRIVATE nc_mayo)
  # KAT files are opened by fixed basename from this working directory (no path arguments)
  add_test(NAME mayo COMMAND test_mayo WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/mayo)
endif()
