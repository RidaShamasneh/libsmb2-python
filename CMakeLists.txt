cmake_minimum_required(VERSION 3.15)
project(libsmb2_python LANGUAGES C CXX)

# Two ways to get libsmb2:
#
#   default                 build the bundled third_party/libsmb2 as a static library and link it into the
#                           Python module (what `pip install .` does; nothing else is needed).
#   -DLIBSMB2_USE_SYSTEM=ON link against an installed shared libsmb2 (libsmb2.so). The release wheels use
#                           this: .github/scripts/build-libsmb2.sh installs the library, and auditwheel
#                           copies libsmb2.so into the wheel (libsmb2.libs/).
option(LIBSMB2_USE_SYSTEM "Link against an installed shared libsmb2 instead of the bundled sources" OFF)

if(LIBSMB2_USE_SYSTEM)
  find_library(SMB2_LIBRARY NAMES smb2 REQUIRED)
  find_path(SMB2_INCLUDE_DIR NAMES smb2/libsmb2.h REQUIRED)
  message(STATUS "Using system libsmb2: ${SMB2_LIBRARY} (${SMB2_INCLUDE_DIR})")
else()
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
  set(BUILD_SHARED_LIBS     OFF CACHE BOOL "" FORCE)
  set(ENABLE_EXAMPLES       OFF CACHE BOOL "" FORCE)
  set(ENABLE_UTILS          OFF CACHE BOOL "" FORCE)
  set(ENABLE_LIBDCERPC      OFF CACHE BOOL "" FORCE)
  set(ENABLE_LIBQUIC        OFF CACHE BOOL "" FORCE)
  set(ENABLE_RDMA           OFF CACHE BOOL "" FORCE)
  set(ENABLE_LIBKRB5        OFF CACHE BOOL "" FORCE)
  set(ENABLE_GSSAPI         OFF CACHE BOOL "" FORCE)
  add_subdirectory(third_party/libsmb2 EXCLUDE_FROM_ALL)
  set(SMB2_LIBRARY smb2)
  set(SMB2_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/libsmb2/include)
endif()

add_subdirectory(third_party/pybind11)
pybind11_add_module(_libsmb2 src/_libsmb2.cpp)
target_link_libraries(_libsmb2 PRIVATE ${SMB2_LIBRARY})
target_include_directories(_libsmb2 PRIVATE ${SMB2_INCLUDE_DIR})

install(TARGETS _libsmb2 DESTINATION libsmb2)

if(WIN32)
  target_link_libraries(_libsmb2 PRIVATE ws2_32)
endif()
