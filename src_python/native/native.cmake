# The shared library "newciphers_native": every scheme library of libnewciphers plus the generated
# export table (gen_bindings.py). Included at the end of the top-level CMakeLists.txt, see inject.cmake.
if(NOT NC_NATIVE_EXPORTS_C OR NOT EXISTS "${NC_NATIVE_EXPORTS_C}")
  message(FATAL_ERROR "NC_NATIVE_EXPORTS_C must name the generated nc_native_exports.c (run gen_bindings.py)")
endif()
if(NOT NC_ALL_LIBS)
  message(FATAL_ERROR "newciphers native backend: the top-level CMakeLists.txt defined no scheme libraries")
endif()

add_library(newciphers_native SHARED "${NC_NATIVE_EXPORTS_C}")
set_target_properties(newciphers_native PROPERTIES
  PREFIX ""                       # same base name on every platform: newciphers_native.{dll,so,dylib}
  OUTPUT_NAME "newciphers_native"
  C_VISIBILITY_PRESET hidden
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
target_include_directories(newciphers_native PRIVATE "${CMAKE_SOURCE_DIR}/include")
target_link_libraries(newciphers_native PRIVATE ${NC_ALL_LIBS} nc_common)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  # a prototype misread by the generator must stop the build, not produce a warning
  target_compile_options(newciphers_native PRIVATE
    -Werror=incompatible-pointer-types -Werror=implicit-function-declaration)
endif()

if(WIN32)
  # Only the three nc_native_* functions carry __declspec(dllexport), which switches off the
  # export-everything default of MinGW. The compiler run time is linked statically: the DLL then
  # depends on Windows system DLLs only and can be loaded by absolute path from any directory.
  if(MINGW)
    target_link_options(newciphers_native PRIVATE -static -static-libgcc)
  endif()
elseif(APPLE)
  target_link_options(newciphers_native PRIVATE
    -Wl,-exported_symbol,_nc_native_functions
    -Wl,-exported_symbol,_nc_native_constants
    -Wl,-exported_symbol,_nc_native_api_hash)
else()
  # ELF: keep the symbols of the static libraries out of the dynamic symbol table, so nothing else
  # in the process can interpose them and they cannot clash with another copy of the same code.
  target_link_options(newciphers_native PRIVATE
    -Wl,--exclude-libs,ALL -Wl,-Bsymbolic -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()
message(STATUS "newciphers native backend: newciphers_native <- ${NC_ALL_LIBS}")
