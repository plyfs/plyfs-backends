# plyfs-backends（中文文档）

> 面向 `plyfs` 的全平台多文件系统 VFS 与压缩包 / 磁盘镜像免解压解析引擎合集（纯 MIT）

[English](README.md) | [中文](README.zh-CN.md)

[官网](https://plyfs.github.io) | [核心 CLI 仓库](https://github.com/plyfs/plyfs) | [命令行指南](https://github.com/plyfs/plyfs/blob/main/docs/CLI.zh-CN.md) | [安全策略](SECURITY.md) | [贡献指南](CONTRIBUTING.md) | [更新日志](CHANGELOG.md)

> **只想直接使用现成命令行工具（`plyfs` / `plyfs.exe`）与 MIT / Full-GPL 发行包？** 请直达 [**plyfs Releases**](https://github.com/plyfs/plyfs/releases)。本仓（`plyfs-backends`）提供基于 `plyfs::plyfs` 的纯 MIT 解析器库。

![plyfs 实机演示（Animated WebP）](assets/demo-wave1.webp)

`plyfs-backends` 提供零 GPL 污染（MIT / BSD / 0BSD / Unlicense）的跨平台文件系统与容器层解析库，基于 `plyfs::plyfs` 构建，不含 WinFsp、Dokan、DwarFS、`ntfs-3g` 或 `fuse2fs`。

## 25+ 格式、许可证与成熟度总表

| 类别 | 格式 / 协议 | 引擎组件 | 许可证 | 平台 | 成熟度 |
|---|---|---|---|---|---|
| **基础层** | VFS 路径净化与边界校验 | `plyfs` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | GPT / MBR 分区表 | `common/partition_container` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | QEMU QCOW2 | `common/virtual_disk_container` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | VHD Fixed & Dynamic | `common/virtual_disk_container` | MIT | Win / Linux / macOS | **Fuzzed**（2×1M） |
| **容器** | VHDX（支持 1.0 可写） | `common/virtual_disk_container` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | Seekable Zstd（`.zst`） | `common/virtual_disk_container` | MIT | Win / Linux / macOS | Beta |
| **容器** | Apple UDIF DMG | `common/dmg_container` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | Android Sparse 镜像 | `common/android_container` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | Android `super` 动态分区 | `common/android_container` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **容器** | HTTP/HTTPS Range 远程镜像 | `common/http_range_port` | MIT | Win / Linux / macOS | Beta |
| **加密容器** | LUKS2 / BitLocker / VeraCrypt | `common/encrypted_container` | MIT（可选 OpenSSL） | Win / Linux / macOS | Experimental |
| **文件系统** | Apple APFS | `apfs` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Linux EROFS | `erofs` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Linux F2FS | `f2fs` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Linux Btrfs | `btrfs` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Linux XFS | `xfs` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Linux Ext2 / Ext3 / Ext4 只读 | `ext2` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | exFAT | `exfat` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | ISO 9660 / Joliet / Rock Ridge | `iso` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | UDF 1.02–2.60 | `udf` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Windows WIM | `wim` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | Electron ASAR | `asar` | MIT | Win / Linux / macOS | **Fuzzed**（1M） |
| **文件系统** | FAT32 / FAT16（可写） | `fat` | MIT | Win / Linux / macOS | Beta |
| **文件系统** | SquashFS | `squashfs` + `libsquash` | MIT + BSD-2-Clause / Unlicense | Win / Linux / macOS | Beta |
| **归档** | 可写 ZIP / TAR（可选 `libarchive`） | `zip` / `archive_basic` | MIT | Win / Linux / macOS | Beta |
| **扩展后端** | Git 对象/Pack（分离头时钟与 stat 预填） | `git-backend` | MIT | Win / Linux | Beta |
| **扩展合集** | DwarFS / NTFS / Ext4 读写 | `plyfs-plugins-gpl` 仓 | GPLv2+ / GPLv3 / LGPLv3 | Windows | Beta |

> 支持任意多层容器链自动级联解析，例如 `HTTPS Range -> QCOW2 -> GPT -> Ext2` 或 `Compressed DMG -> GPT -> APFS`。

## 依赖已安装 `plyfs` 构建

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/usr/local
cmake --build build && ctest --test-dir build --output-on-failure
```

## 两行命令体验复合镜像（仅 14 KB 示例包）

仓库自带 [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2)（`QCOW2 v3 -> GPT -> ISO9660` 复合镜像），安装 [`plyfs`](https://github.com/plyfs/plyfs/releases) 运行时（Windows：`irm https://plyfs.github.io/install.ps1 | iex`；Linux：`curl -fsSL https://plyfs.github.io/install.sh | sh`）后即可零门槛试玩：

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2
plyfs mount assets/demo-qcow2-iso.qcow2#part=1 /tmp/plyfs-mnt   # Linux FUSE3
```

## 投票决定 Wave-2 优先方向

随着 **CowGit + WinFsp FSMonitor v2 + `.plyenv` DwarFS 依赖快照**、**Seekable Zstd**、**可写 ZIP/VHDX/FAT32** 与 **现代 SFTP/SSHFS** 已在 `v0.4.0` 落地，欢迎在 GitHub Discussions 置顶投票中选择下一波优先特性（**PlyFS 桌面端 GUI**、**macOS `FSKit` 原生挂载**、**固实压缩包高速随机读** 或更多文件系统支持）！
