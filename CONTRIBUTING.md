# Contributing to PlyFS

Thank you for your interest in contributing! / 感谢关注并参与贡献！

## License Separation Rules / 许可证边界铁律（必读）

This project maintains strict physical and CMake boundary isolation between permissive (MIT/BSD) components and copyleft (`GPL`/`LGPL`) plugins:

1. **MIT Core & Pure-MIT Backends**：Code under `src/vfsbridge/`, `src/unionfs/`, `src/gitfs/`, `src/runtime/`, `src/frontends/projfs/`, `src/frontends/fuse3/`, `src/backends/common/`, and pure-MIT filesystem parsers (`apfs`, `archive_basic`, `asar`, `btrfs`, `erofs`, `exfat`, `ext2`, `f2fs`, `fat`, `iso`, `squashfs`, `udf`, `wim`, `xfs`) **MUST NEVER** `#include` headers from `winfsp`, `dokany`, `dwarfs`, `ntfs-3g`, or `e2fsprogs`.
2. **Enforce Boundaries Before Opening a PR**：
   ```bash
   cmake -DSRC_ROOT="$PWD" -P cmake/check_layer_boundaries.cmake
   ```
3. **Writing a New Read-Only Backend**：Implement `plyfs::PosixFsOps` (UTF-8 `/` paths, zero Win32 types) and wrap it with `plyfs::PosixBackendAdapter`. See [`examples/custom-fs-plugin/minimal_fs_plugin.cpp`](examples/custom-fs-plugin/minimal_fs_plugin.cpp) for a ~50-line starting template.

## Development & Verification / 本地开发与提交流程

- **Windows (MSYS2 MINGW64)**：
  ```bash
  cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DUNIONFS_PACKAGE_MODE=mit-only -DUNIONFS_ENABLE_ARCFMT=OFF
  cmake --build build --target ci-gate fastfs-control-sdk -j
  ctest --test-dir build -L "layer-boundary|backends|shell" -E "^(test_fat_mount_matrix|test_fastfs_shell_service_owned)$" --output-on-failure
  ```
- **Linux (Ubuntu / Alpine)**：
  ```bash
  sh tools/posix/verify_standalone_cmake.sh "$PWD"
  sh tools/posix/verify_fa15_11_linux.sh "$PWD"
  ```

## Pull Request Checklist / PR 检查清单

- New parser or overlay semantics changes must add deterministic regression tests under `tests/`.
- Container/FS parsers must validate offset arithmetic with overflow guards and avoid unbounded allocations from untrusted metadata.
- Keep commits focused and free of machine-local paths or multi-megabyte binary fixtures (use `tests/gen_archive_fixtures.py` when fixtures are needed).
