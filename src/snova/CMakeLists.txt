# SNOVA (round 3, v3.1) - portable optimized C implementation (upstream OPT=OPT, snova_opt.c).
set(NC_SNOVA_DIR ${CMAKE_CURRENT_SOURCE_DIR})
set(NC_SNOVA_UP ${NC_SNOVA_DIR}/upstream)

set(NC_SNOVA_OBJS "")

macro(nc_snova_paramset NAME V O R)
  string(TOLOWER ${NAME} _lc)
  set(_t nc_snova_obj_${_lc})
  add_library(${_t} OBJECT
    ${NC_SNOVA_UP}/snova_opt.c
    ${NC_SNOVA_UP}/symmetric.c
    ${NC_SNOVA_DIR}/nc_snova_api.c)
  target_include_directories(${_t} PRIVATE ${NC_SNOVA_UP} ${NC_SNOVA_UP}/abq ${CMAKE_SOURCE_DIR}/include)
  target_compile_definitions(${_t} PRIVATE
    SNOVA_OPT=10 SNOVA_q=16 SNOVA_l=4 SNOVA_m1=5
    SNOVA_v=${V} SNOVA_o=${O} SNOVA_r=${R}
    SNOVA_NAME=SNOVA_${NAME} NC_SNOVA_PS=${_lc} NC_SNOVA_PS_UPPER=${NAME})
  target_compile_options(${_t} PRIVATE -include ${NC_SNOVA_DIR}/nc_snova_namespace.h)
  list(APPEND NC_SNOVA_OBJS $<TARGET_OBJECTS:${_t}>)
endmacro()

# name  v  o  r   (q=16, l=4, m1=5 for all level-I sets)
nc_snova_paramset(I_K 29 3 8)
nc_snova_paramset(I_B 27 4 6)
nc_snova_paramset(I_S 27 5 4)

add_library(nc_snova STATIC ${NC_SNOVA_OBJS})
target_link_libraries(nc_snova PUBLIC nc_common)
target_include_directories(nc_snova PUBLIC ${CMAKE_SOURCE_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_snova ${CMAKE_SOURCE_DIR}/tests/test_snova.c)
  target_link_libraries(test_snova PRIVATE nc_snova)
  # Run from the KAT directory and open files by relative name: fopen() with an absolute
  # non-ASCII (UTF-8) path fails with the MinGW/msvcrt C runtime.
  add_test(NAME snova COMMAND test_snova WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/snova)
endif()
