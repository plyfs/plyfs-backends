# Security Policy / 安全策略

## Supported Versions / 支持版本

| Distribution | License Scope | Security Support |
|---|---|---|
| `plyfs` (`v0.1.x+`) | MIT | Supported |
| `plyfs-backends` (`v0.1.x+`) | MIT / Permissive | Supported |
| `plyfs-plugins-gpl` (`v0.1.x+`) | GPLv2+ / GPLv3 / LGPLv3 | Best-effort / upstream tracking |

## Security Architecture & Boundaries / 安全边界与隔离机制

1. **Path Sanitization & Traversal Prevention**：All VFS entry names and relative paths pass `is_safe_vfs_entry_name()` / `sanitize_relative_vfs_path()`, rejecting `..` traversal, control characters, and Windows reserved device names.
2. **Symlink Isolation (`RejectEscape` by default)**：Read-only container and directory lowers default to `RejectEscape` so untrusted symlinks cannot resolve outside the mounted root.
3. **Parser Fuzzing (`libFuzzer + ASan/UBSan`)**：Core MIT container and filesystem parsers (19 container/FS formats plus VFS path sanitizer) have passed `20 × 1,000,000` (`20,000,000` total) Clang libFuzzer iterations under ASan/UBSan.
4. **Privilege Separation (Windows Service / Worker)**：Mounted filesystem workers run unprivileged in isolated Worker/Job environments with hardened named-pipe ACLs and reparse-point guards.

## Reporting a Vulnerability / 漏洞报告方式

- **Please DO NOT open a public GitHub issue** for unpatched security vulnerabilities, parser crashes on crafted images, or privilege boundary bypasses.
- Report privately via GitHub **Security Advisories (Private Vulnerability Reporting)** on the target repository, including:
  - Target repository / component and version (`plyfs --version` / git tag);
  - Minimal Proof-of-Concept image or steps to reproduce;
  - Expected vs. actual behavior and crash/sanitizer trace if available.
- We aim to acknowledge reports within **3 business days** and provide remediation or mitigation guidance before coordinated disclosure.

## Code signing & Release verification policy

Current Windows release binaries and installers are built publicly via GitHub Actions (`.github/workflows/release.yml`) from tagged commits and published with `.sha256` checksum sidecars. **Windows binaries are currently unsigned** (so Windows SmartScreen may display an "Unknown publisher" prompt on first run); you can verify the `.sha256` sidecars against the public workflow logs or build directly from source. Once the project gains broader community visibility, we plan to reapply for free OSS code signing.

- **Team roles**:
  - **Committers and reviewers**: [PlyFS Owners / Members](https://github.com/orgs/plyfs/people) (`@nieyuanhong`)
  - **Approvers**: [PlyFS Owners](https://github.com/orgs/plyfs/people?query=role%3Aowner) (`@nieyuanhong`)
- **Future signing scope**: Only pure-MIT builds produced automatically from tagged commits in [`plyfs/plyfs`](https://github.com/plyfs/plyfs) via `.github/workflows/release.yml` with explicit approver confirmation will be eligible. Optional copyleft plugins (`plyfs-plugins-gpl`) and upstream third-party binaries are excluded.
- **Privacy policy**: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it (for example, explicit `http(s)://` remote image URLs passed to `plyfs`, or opting into `download-gpl-plugins.ps1` / `install-driver-prereq.ps1` during installation).
