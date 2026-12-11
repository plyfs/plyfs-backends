cmake_minimum_required(VERSION 3.16)
project(plyfs_backends
    VERSION 0.3.5
    LANGUAGES C CXX
)

# FA15.11 独立工程：将 FA14/FA15 纯 MIT 容器链与文件系统引擎导出为跨平台静态库
# `plyfs_backends::plyfs_backends`，供 Linux `plyfs-fuse` 消费。
# 仅依赖 plyfs::plyfs + Threads + libdl；不引入 WinFsp / ProjFS / Dokan / Dwarfs / GPL 组件。
if(WIN32)
    message(FATAL_ERROR "plyfs-backends-only 面向 Linux/POSIX 独立分发")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        $<$<CONFIG:Release>:-ffunction-sections>
        $<$<CONFIG:Release>:-fdata-sections>
    )
    if(APPLE)
        add_link_options($<$<CONFIG:Release>:-Wl,-dead_strip>)
    else()
        add_link_options(
            $<$<CONFIG:Release>:-Wl,--gc-sections>
            $<$<CONFIG:Release>:-Wl,-s>
        )
    endif()
endif()

if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/src/backends/common/posix_image_factory.h")
    set(UNIONFS_ROOT "${CMAKE_CURRENT_LIST_DIR}")
else()
    get_filename_component(UNIONFS_ROOT
        "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

option(PLYFS_BACKENDS_BUILD_TESTS "Build plyfs_backends Linux verification tests" ON)
option(PLYFS_BACKENDS_INSTALL "Install plyfs_backends artifacts and CMake config" ON)
option(PLYFS_BACKENDS_BUILD_CLI "Build cross-platform zero-FUSE plyfs-inspect CLI" ON)
option(PLYFS_BACKENDS_STATIC "Link plyfs-inspect statically (for musl static bundles)" OFF)
option(PLYFS_BACKENDS_ENABLE_ZSTD "Enable libzstd support for Btrfs zstd extents" ON)
option(PLYFS_BACKENDS_ENABLE_SFTP "Enable optional libssh2 SFTP backend if installed" ON)

find_package(plyfs REQUIRED CONFIG)
find_package(Threads REQUIRED)
if(PLYFS_BACKENDS_STATIC AND NOT APPLE)
    set(ZLIB_USE_STATIC_LIBS ON)
endif()
find_package(ZLIB REQUIRED)
if(PLYFS_BACKENDS_ENABLE_ZSTD)
    if(PLYFS_BACKENDS_STATIC AND NOT APPLE)
        find_library(ZSTD_LIBRARY NAMES libzstd.a zstd)
    else()
        find_library(ZSTD_LIBRARY NAMES zstd libzstd)
    endif()
    find_path(ZSTD_INCLUDE_DIR NAMES zstd.h)
endif()
if(PLYFS_BACKENDS_ENABLE_SFTP)
    find_path(LIBSSH2_INCLUDE_DIR NAMES libssh2.h)
    find_library(LIBSSH2_LIBRARY NAMES ssh2 libssh2)
endif()
include(GNUInstallDirs)

set(PLYFS_BACKENDS_SOURCES
    "${UNIONFS_ROOT}/src/backends/common/io_diagnostics.cpp"
    "${UNIONFS_ROOT}/src/backends/common/block_image_port.cpp"
    "${UNIONFS_ROOT}/src/backends/common/http_range_port.cpp"
    "${UNIONFS_ROOT}/src/backends/common/network_url_auth.cpp"
    "${UNIONFS_ROOT}/src/backends/common/ftp_range_port.cpp"
    "${UNIONFS_ROOT}/src/backends/common/partition_container.cpp"
    "${UNIONFS_ROOT}/src/backends/common/virtual_disk_container.cpp"
    "${UNIONFS_ROOT}/src/backends/common/android_container.cpp"
    "${UNIONFS_ROOT}/src/backends/common/dmg_container.cpp"
    "${UNIONFS_ROOT}/src/backends/common/deflate_checkpoint.cpp"
    "${UNIONFS_ROOT}/src/backends/common/posix_image_factory.cpp"
    "${UNIONFS_ROOT}/src/backends/sftp/sftp_uri.cpp"
    "${UNIONFS_ROOT}/src/backends/iso/iso9660_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/udf/udf_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/asar/asar_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/zip/zip_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/webdav/webdav_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/erofs/erofs_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/f2fs/f2fs_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/wim/wim_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/ext2/ext2_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/exfat/exfat_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/apfs/apfs_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/btrfs/btrfs_fs.cpp"
    "${UNIONFS_ROOT}/src/backends/xfs/xfs_fs.cpp"
)
if(LIBSSH2_INCLUDE_DIR AND LIBSSH2_LIBRARY)
    list(APPEND PLYFS_BACKENDS_SOURCES
        "${UNIONFS_ROOT}/src/backends/sftp/sftp_fs.cpp"
    )
endif()

# 边界检查：确保不引入 GPL 组件、archive(Win32) 或 Win32 前端目录
foreach(_s IN LISTS PLYFS_BACKENDS_SOURCES)
    file(RELATIVE_PATH _rel "${UNIONFS_ROOT}" "${_s}")
    if(NOT _rel MATCHES "^src/backends/(common|sftp|iso|udf|asar|zip|webdav|erofs|f2fs|wim|ext2|exfat|apfs|btrfs|xfs)/")
        message(FATAL_ERROR "plyfs-backends-only 包含越界源文件: ${_s}")
    endif()
endforeach()

add_library(plyfs_backends STATIC ${PLYFS_BACKENDS_SOURCES})
add_library(plyfs_backends::plyfs_backends ALIAS plyfs_backends)
set_target_properties(plyfs_backends PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(plyfs_backends PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/backends>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/plyfs_backends>
)
target_compile_definitions(plyfs_backends PRIVATE _DEFAULT_SOURCE PLYFS_HAVE_ZLIB_HEADER=1)
target_compile_options(plyfs_backends PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(plyfs_backends PUBLIC
    plyfs::plyfs
    ZLIB::ZLIB
    Threads::Threads
    ${CMAKE_DL_LIBS}
)
if(ZSTD_INCLUDE_DIR AND ZSTD_LIBRARY)
    target_include_directories(plyfs_backends PRIVATE "${ZSTD_INCLUDE_DIR}")
    target_link_libraries(plyfs_backends PUBLIC "${ZSTD_LIBRARY}")
    target_compile_definitions(plyfs_backends PRIVATE PLYFS_HAVE_ZSTD_HEADER=1 FASTFS_HAVE_ZSTD_HEADER=1)
else()
    target_compile_definitions(plyfs_backends PRIVATE PLYFS_BTRFS_NO_ZSTD=1)
endif()
if(LIBSSH2_INCLUDE_DIR AND LIBSSH2_LIBRARY)
    target_include_directories(plyfs_backends PRIVATE "${LIBSSH2_INCLUDE_DIR}")
    target_link_libraries(plyfs_backends PUBLIC "${LIBSSH2_LIBRARY}")
    target_compile_definitions(plyfs_backends PUBLIC PLYFS_BACKENDS_HAS_SFTP=1)
endif()

set(_PLYFS_INSPECT_SRC "")
if(EXISTS "${UNIONFS_ROOT}/tools/plyfs_inspect_main.cpp")
    set(_PLYFS_INSPECT_SRC "${UNIONFS_ROOT}/tools/plyfs_inspect_main.cpp")
elseif(EXISTS "${CMAKE_CURRENT_LIST_DIR}/tools/plyfs_inspect_main.cpp")
    set(_PLYFS_INSPECT_SRC "${CMAKE_CURRENT_LIST_DIR}/tools/plyfs_inspect_main.cpp")
endif()

if(PLYFS_BACKENDS_BUILD_CLI AND _PLYFS_INSPECT_SRC)
    add_executable(plyfs-inspect "${_PLYFS_INSPECT_SRC}")
    target_compile_options(plyfs-inspect PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(plyfs-inspect PRIVATE plyfs_backends::plyfs_backends)
    if(PLYFS_BACKENDS_STATIC AND NOT APPLE)
        target_link_options(plyfs-inspect PRIVATE -static)
    elseif(APPLE)
        set_target_properties(plyfs-inspect PROPERTIES
            INSTALL_RPATH "@loader_path/../${CMAKE_INSTALL_LIBDIR}"
            BUILD_WITH_INSTALL_RPATH OFF
        )
    else()
        set_target_properties(plyfs-inspect PROPERTIES
            INSTALL_RPATH "\$ORIGIN/../${CMAKE_INSTALL_LIBDIR}"
            BUILD_WITH_INSTALL_RPATH OFF
        )
    endif()
    if(PLYFS_BACKENDS_INSTALL)
        install(TARGETS plyfs-inspect
            RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        )
    endif()
endif()

if(PLYFS_BACKENDS_INSTALL)
    include(CMakePackageConfigHelpers)
    install(FILES "${UNIONFS_ROOT}/src/backends/common/posix_image_factory.h"
                  "${UNIONFS_ROOT}/src/backends/common/block_image_port.h"
                  "${UNIONFS_ROOT}/src/backends/common/http_range_port.h"
                  "${UNIONFS_ROOT}/src/backends/common/network_url_auth.h"
                  "${UNIONFS_ROOT}/src/backends/common/ftp_range_port.h"
                  "${UNIONFS_ROOT}/src/backends/common/partition_container.h"
                  "${UNIONFS_ROOT}/src/backends/common/virtual_disk_container.h"
                  "${UNIONFS_ROOT}/src/backends/common/android_container.h"
                  "${UNIONFS_ROOT}/src/backends/common/dmg_container.h"
                  "${UNIONFS_ROOT}/src/backends/common/io_diagnostics.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs_backends/common"
    )
    install(FILES "${UNIONFS_ROOT}/src/backends/sftp/sftp_uri.h"
                  "${UNIONFS_ROOT}/src/backends/sftp/sftp_fs.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs_backends/sftp"
    )
    install(FILES "${UNIONFS_ROOT}/src/backends/webdav/webdav_fs.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs_backends/webdav"
    )
    install(TARGETS plyfs_backends
        EXPORT plyfs_backendsTargets
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    install(EXPORT plyfs_backendsTargets
        FILE plyfs_backendsTargets.cmake
        NAMESPACE plyfs_backends::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs_backends"
    )
    configure_package_config_file(
        "${CMAKE_CURRENT_LIST_DIR}/plyfs_backendsConfig.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs_backendsConfig.cmake"
        INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs_backends"
    )
    write_basic_package_version_file(
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs_backendsConfigVersion.cmake"
        VERSION "${PROJECT_VERSION}"
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs_backendsConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs_backendsConfigVersion.cmake"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs_backends"
    )
endif()

if(PLYFS_BACKENDS_BUILD_TESTS)
    enable_testing()
    add_executable(test_fa15_11_linux_backends
        "${UNIONFS_ROOT}/tests/test_fa15_11_linux_backends.cpp"
    )
    target_compile_options(test_fa15_11_linux_backends PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_fa15_11_linux_backends PRIVATE plyfs_backends::plyfs_backends)
    if(ZLIB_FOUND)
        target_link_libraries(test_fa15_11_linux_backends PRIVATE ZLIB::ZLIB)
        target_compile_definitions(test_fa15_11_linux_backends PRIVATE FASTFS_HAS_ZLIB=1)
    endif()
    add_test(NAME test_fa15_11_linux_backends COMMAND test_fa15_11_linux_backends)

    add_executable(test_zip_deflate_checkpoint
        "${UNIONFS_ROOT}/tests/test_zip_deflate_checkpoint.cpp"
    )
    target_compile_options(test_zip_deflate_checkpoint PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(test_zip_deflate_checkpoint PRIVATE plyfs_backends::plyfs_backends ZLIB::ZLIB)
    if(ZSTD_INCLUDE_DIR AND ZSTD_LIBRARY)
        target_include_directories(test_zip_deflate_checkpoint PRIVATE "${ZSTD_INCLUDE_DIR}")
        target_link_libraries(test_zip_deflate_checkpoint PRIVATE "${ZSTD_LIBRARY}")
        target_compile_definitions(test_zip_deflate_checkpoint PRIVATE PLYFS_HAVE_ZSTD_HEADER=1)
    endif()
    add_test(NAME test_zip_deflate_checkpoint COMMAND test_zip_deflate_checkpoint)
    set_tests_properties(test_zip_deflate_checkpoint PROPERTIES TIMEOUT 60)
endif()
