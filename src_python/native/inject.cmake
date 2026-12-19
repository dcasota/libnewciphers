# Hook that adds the shared library of the Python package to the libnewciphers build without
# changing the repository's build files. CMake includes this file right after the top-level
# project() call when it is configured with
#
#   cmake -S <repo> -B <build> -G Ninja -DNC_BUILD_TESTS=OFF -DNC_INSTALL=OFF \
#         -DCMAKE_PROJECT_libnewciphers_INCLUDE=<repo>/src_python/native/inject.cmake \
#         -DNC_NATIVE_EXPORTS_C=<build>/gen/nc_native_exports.c
#   cmake --build <build> --target newciphers_native --parallel 2
#
# (src_python/native/build.py does exactly this.) The target itself is defined at the END of the
# top-level CMakeLists.txt (native.cmake), when all scheme libraries exist; they are compiled by
# the library's own build files with exactly the flags of the normal static build.
#
# Why not add_subdirectory(<repo>) from a CMakeLists.txt of our own: several
# src/<scheme>/CMakeLists.txt still use ${CMAKE_SOURCE_DIR}, which names the consuming project in
# that case (tried 2026-12-18: nc_accordion then cannot find rijndael_ct_impl.h).
if(CMAKE_VERSION VERSION_LESS 3.19)
  message(FATAL_ERROR "newciphers native backend: CMake 3.19 or newer is required (cmake_language(DEFER))")
endif()
# EVAL CODE expands ${CMAKE_CURRENT_LIST_DIR} now; a deferred call would expand it at the end of
# the top-level CMakeLists.txt, where it names the repository root.
cmake_language(EVAL CODE
  "cmake_language(DEFER DIRECTORY [[${CMAKE_SOURCE_DIR}]] CALL include [[${CMAKE_CURRENT_LIST_DIR}/native.cmake]])")
