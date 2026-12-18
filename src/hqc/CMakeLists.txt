# libnewciphers - HQC KEM (official reference implementation v5.1.1)
set(NC_HQC_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_HQC_NSOPT -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_hqc_namespace.h)
if(MINGW)
  # avoid compiler-generated global .refptr.<sym> stubs for the extern
  # memset_volatile pointer (they would show up un-prefixed in nm -g)
  list(APPEND NC_HQC_NSOPT -mcmodel=small)
endif()

# Parameter-set dependent sources, compiled once per level with distinct prefixes.
set(NC_HQC_PS_SRCS
  ${NC_HQC_UP}/common/code.c
  ${NC_HQC_UP}/common/hqc-kem.c
  ${NC_HQC_UP}/common/symmetric.c
  ${NC_HQC_UP}/ref/gf.c
  ${NC_HQC_UP}/ref/gf2x.c
  ${NC_HQC_UP}/ref/hqc.c
  ${NC_HQC_UP}/ref/parsing.c
  ${NC_HQC_UP}/ref/reed_muller.c
  ${NC_HQC_UP}/ref/reed_solomon.c
  ${NC_HQC_UP}/ref/vector.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_hqc_api.c
)

set(NC_HQC_OBJS "")
foreach(lvl 1 3 5)
  set(t nc_hqc_obj_${lvl})
  add_library(${t} OBJECT ${NC_HQC_PS_SRCS})
  target_compile_definitions(${t} PRIVATE NC_HQC_LEVEL=${lvl} HQC_ARCH_REF=1)
  target_compile_options(${t} PRIVATE ${NC_HQC_NSOPT})
  target_include_directories(${t} PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${NC_HQC_UP}/common
    ${NC_HQC_UP}/common/hqc-${lvl}
    ${NC_HQC_UP}/ref
    ${NC_HQC_UP}/ref/hqc-${lvl}
    ${NC_HQC_UP}/lib/fips202)
  list(APPEND NC_HQC_OBJS $<TARGET_OBJECTS:${t}>)
endforeach()

add_library(nc_hqc STATIC
  ${NC_HQC_UP}/lib/fips202/fips202.c
  ${NC_HQC_UP}/common/crypto_memset.c
  ${NC_HQC_OBJS}
)
target_compile_options(nc_hqc PRIVATE ${NC_HQC_NSOPT})
target_include_directories(nc_hqc PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_include_directories(nc_hqc PRIVATE ${NC_HQC_UP}/common ${NC_HQC_UP}/lib/fips202)
target_link_libraries(nc_hqc PUBLIC nc_common)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_hqc ${CMAKE_SOURCE_DIR}/tests/test_hqc.c)
  target_link_libraries(test_hqc PRIVATE nc_hqc)
  # KAT files are opened by relative name from this working directory
  add_test(NAME hqc COMMAND test_hqc WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/hqc)
endif()
