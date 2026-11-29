# Changelog

All notable changes for the Wave-1 open-source release and core VFS runtime are documented here.

## [0.1.1] - 2026-11-29 (`M2.3` Standard Installers & Multi-Distro Release)

### Added
- **RC / Draft Release Gate**: Pre-release tags (`v*-rc.*` / `v*-beta.*`) automatically publish GitHub Pre-releases, while stable tags (`vX.Y.Z`) stage Draft Releases for post-verification promotion (verified live via `v0.1.1-rc.1`).
- **Linux Multi-Distro & Alpine `musl` Packaging**: Added `packaging/linux/nfpm.yaml.in` and `tools/posix/build_linux_packages.sh` to emit `.deb`, `.rpm`, and `.apk` alongside `glibc` and `musl` `.tar.gz` archives.
- **Windows Inno Setup `.exe` Installer**: Added `packaging/windows/plyfs-setup.iss` and `packaging/windows/download-gpl-plugins.ps1` for wizard-guided `PATH`, Explorer context menu registration, optional `PlyFS` Windows Service, and SHA-256-verified optional GPL plugin downloads.
- **Automated `windows-full-gpl` Release CI**: Connected `windows-full-gpl` (`UNIONFS_ENABLE_ARCFMT=OFF`) in `.github/workflows/release.yml`, plus vertical SEO pages on `plyfs.github.io`.

## [0.1.0] - 2026-11-29 (Open-Source Wave-1 Release)

### Added
- **Unified `PlyFS` / `plyfs` Naming & Three-Repo Export (`tools/export_public_repos.py`)**：History-free whitelist export and automated leak/license-boundary verification for the three public repositories: `plyfs`, `plyfs-backends`, and `plyfs-plugins-gpl`.
- **Unified Windows & Linux Product Binaries**：Consolidated user-facing Windows CLI/Service/Runtime binaries onto `plyfs.exe` (with in-process `mount --direct`), `plyfs-service.exe`, `plyfs-manager.exe`, `plyfs-worker.exe`, `plyfs-shell-*.exe/dll`, `plyfs-control-sdk.dll`, `plyfs.dll`, and `plyfs-overlay.dll`, plus `PlyFS` service/directory/Shell registrations and `plyfs doctor` / `cleanup-shadow` / `inspect` / `probe`.
- **Wave-1 Distribution & Package Managers**：
  - Linux `.tar.gz` + standard `.deb` (`dpkg-deb`) packaging via `tools/posix/package_linux_release.sh --mit-only --deb` and `tools/posix/build_linux_deb.sh`.
  - Windows split packaging (`plyfs-windows-x64-mit-<ver>.zip` + `plyfs-plugins-gpl-windows-x64-<ver>.zip` + `plyfs-windows-x64-full-gpl-<ver>.zip` + SHA-256) via `tools/release/package-windows-wave1.ps1`.
  - WinGet (`packaging/winget/` `PlyFS.PlyFS`) and Scoop (`packaging/scoop/plyfs.json`) package manifests.
- **50-Line Custom FS Plugin Template**：Added `examples/custom-fs-plugin/minimal_fs_plugin.cpp` consuming `plyfs::plyfs` via `find_package(plyfs REQUIRED)`.
- **Community Docs & Format Matrix**：Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and bilingual public repo templates with the 28-item format/license/maturity matrix.

### Security & Hardening
- **5 Defense Locks & 20M LibFuzzer Verification**：Hardened `CachedPosixFsOps::readdir()` path sanitization, enforced `RejectEscape` symlink policy in `DirLowerSource`, added HTTP Range / L2 `.bmp` size caps and CRLF checks, fixed EROFS `mtime` signed overflow and 4 GiB `readlink()` OOM (`f2fs`/`btrfs`/`udf` companion `mtime` fixes included), and passed 20 targets × 1,000,000 Clang 19 libFuzzer runs with zero crashes/UB.
- **Clean Pure-MIT Decoupling**：Introduced `-DUNIONFS_ENABLE_ARCFMT=OFF`, `-DUNIONFS_BUILD_INJECT`, and normalized cross-repo `vfsbridge/...` includes across `src/backends/`.

### Removed / Cleaned
- Removed hardcoded local paths across scripts and CMake helpers, deleted dev elevation helpers, and moved 12 large deterministic test fixtures out of git tracking into on-demand generation (`tests/gen_archive_fixtures.py --ensure-synthesizable`).
