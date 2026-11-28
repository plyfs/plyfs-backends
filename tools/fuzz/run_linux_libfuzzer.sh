#!/bin/sh
# M1.2 Linux Clang libFuzzer + ASan/UBSan 统一安全扫雷脚本
#
# 用法：
#   sh tools/fuzz/run_linux_libfuzzer.sh [repo_root] [runs_per_target] [jobs]
#
# 说明：
#   - 优先使用本机 clang++；若环境中不存在 clang++，可通过 Docker 容器
#     (plyfs-fuzz-env:tmp 等) 内调用本脚本执行。
#   - 默认以 -std=c++20 -O1 -g -Wall -Wextra -Wno-unused-parameter 编译，
#     开启 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all。

set -eu

if [ "${1:-}" = "--worker" ]; then
    spec="$2"
    idx="${spec%%:*}"
    rest="${spec#*:}"
    name="${rest%%:*}"
    maxlen="${rest#*:}"
    cdir="$PLYFS_FUZZ_WORK/corpus/${idx}_${name}"
    adir="$PLYFS_FUZZ_WORK/artifacts/${idx}_${name}"
    log="$PLYFS_FUZZ_WORK/logs/${idx}_${name}.log"
    mkdir -p "$adir"
    if PLYFS_FUZZ_TARGET="$name" ASAN_OPTIONS="detect_leaks=1:allocator_may_return_null=1" \
       UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
       "$PLYFS_FUZZ_WORK/bin/plyfs_parsers_fuzzer" "$cdir" \
           -artifact_prefix="$adir/" \
           -runs="$PLYFS_FUZZ_RUNS" \
           -max_len="$maxlen" \
           -timeout=5 \
           -rss_limit_mb=2048 \
           -print_final_stats=1 \
           >"$log" 2>&1; then
        exit 0
    else
        echo "[FAIL] Fuzz target ${idx}:${name} crashed or timed out (see $log)" >&2
        exit 1
    fi
fi

SELF_PATH="$0"
SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO="${1:-$(CDPATH= cd -- "$SELF_DIR/../.." && pwd)}"
RUNS="${2:-1000000}"
JOBS="${3:-$(nproc 2>/dev/null || echo 4)}"
WORK="${PLYFS_FUZZ_WORK:-/tmp/plyfs-fuzz}"
CXX_BIN="${CXX:-clang++}"

if ! command -v "$CXX_BIN" >/dev/null 2>&1; then
    echo "Error: clang++ not found ($CXX_BIN)." >&2
    exit 1
fi

mkdir -p "$WORK"
rm -rf "$WORK/bin" "$WORK/corpus" "$WORK/logs" "$WORK/artifacts"
mkdir -p "$WORK/bin" "$WORK/corpus" "$WORK/logs" "$WORK/artifacts"

SRCS="
$REPO/tools/fuzz/plyfs_parsers_fuzzer.cpp
$REPO/src/vfsbridge/plyfs_path.cpp
$REPO/src/backends/common/block_image_port.cpp
$REPO/src/backends/common/io_diagnostics.cpp
$REPO/src/backends/common/http_range_port.cpp
$REPO/src/backends/common/partition_container.cpp
$REPO/src/backends/common/virtual_disk_container.cpp
$REPO/src/backends/common/android_container.cpp
$REPO/src/backends/common/dmg_container.cpp
$REPO/src/backends/iso/iso9660_fs.cpp
$REPO/src/backends/udf/udf_fs.cpp
$REPO/src/backends/asar/asar_fs.cpp
$REPO/src/backends/wim/wim_fs.cpp
$REPO/src/backends/erofs/erofs_fs.cpp
$REPO/src/backends/f2fs/f2fs_fs.cpp
$REPO/src/backends/btrfs/btrfs_fs.cpp
$REPO/src/backends/xfs/xfs_fs.cpp
$REPO/src/backends/ext2/ext2_fs.cpp
$REPO/src/backends/exfat/exfat_fs.cpp
$REPO/src/backends/apfs/apfs_fs.cpp
"

COMMON_FLAGS="-std=c++20 -g -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -I$REPO/src -I$REPO/src/backends -DPLYFS_STATIC -DFASTFS_HAVE_LZ4_HEADER -DFASTFS_HAVE_LZMA_HEADER -DFASTFS_HAVE_ZSTD_HEADER"
LINK_LIBS="-lz -lzstd -llz4 -llzma -lbz2 -ldl -lpthread"

echo "=== [1/4] Building seed generator (ASan/UBSan) ==="
"$CXX_BIN" -O1 $COMMON_FLAGS -DPLYFS_FUZZ_GEN_SEEDS -fsanitize=address,undefined -fno-sanitize-recover=all \
    $SRCS $LINK_LIBS -o "$WORK/bin/gen_seeds"

echo "=== [2/4] Building Clang libFuzzer + ASan + UBSan harness ==="
"$CXX_BIN" -O1 $COMMON_FLAGS -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
    $SRCS $LINK_LIBS -o "$WORK/bin/plyfs_parsers_fuzzer"

echo "=== [3/4] Generating initial corpus seeds for all 20 targets ==="
"$WORK/bin/gen_seeds" "$WORK/corpus"

TARGETS="
06:vhdx:524288
17:ext2:2097152
19:apfs:131072
15:btrfs:262144
16:xfs:262144
14:f2fs:131072
13:erofs:131072
10:udf:131072
09:iso9660:131072
08:dmg:131072
07:qcow2:131072
05:vhd_dynamic:131072
04:vhd_fixed:131072
03:partition:131072
02:super:131072
01:sparse:131072
12:wim:131072
11:asar:65536
00:vfs_path:65536
"

echo "=== [4/4] Running libFuzzer (runs=$RUNS per target, jobs=$JOBS) ==="
export PLYFS_FUZZ_WORK="$WORK"
export PLYFS_FUZZ_RUNS="$RUNS"
FAIL=0
if ! printf "%s\n" $TARGETS | grep -v '^$' | xargs -P "$JOBS" -I {} sh "$SELF_PATH" --worker "{}"; then
    FAIL=1
fi

# 18:exfat 使用 4 MiB 真实格式化镜像，改为独占全部 CPU 核心并发跑满总 RUNS 次
echo "=== [4b/4] Running 18:exfat multi-worker ($JOBS workers) ==="
EXFAT_CDIR="$WORK/corpus/18_exfat"
EXFAT_ADIR="$WORK/artifacts/18_exfat"
EXFAT_WDIR="$WORK/logs/18_exfat_workers"
EXFAT_LOG="$WORK/logs/18_exfat.log"
mkdir -p "$EXFAT_ADIR" "$EXFAT_WDIR"
PER_WORKER=$(( (RUNS + JOBS - 1) / JOBS ))
if (cd "$EXFAT_WDIR" && PLYFS_FUZZ_TARGET="exfat" \
    ASAN_OPTIONS="detect_leaks=1:allocator_may_return_null=1" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
    "$WORK/bin/plyfs_parsers_fuzzer" "$EXFAT_CDIR" \
        -artifact_prefix="$EXFAT_ADIR/" \
        -runs="$PER_WORKER" \
        -max_len=4194304 \
        -workers="$JOBS" \
        -jobs="$JOBS" \
        -timeout=5 \
        -rss_limit_mb=2048 \
        -print_final_stats=1 \
        >"$EXFAT_LOG" 2>&1); then
    true
else
    FAIL=1
    echo "[FAIL] Fuzz target 18:exfat crashed or timed out (see $EXFAT_LOG / $EXFAT_WDIR)" >&2
fi

echo
echo "=== Fuzz Campaign Summary ==="
ALL_SUMMARY_TARGETS=$(printf "%s\n18:exfat:4194304\n" "$TARGETS" | grep -v '^$' | sort)
for spec in $ALL_SUMMARY_TARGETS; do
    idx="${spec%%:*}"
    rest="${spec#*:}"
    name="${rest%%:*}"
    if [ "$idx" = "18" ] && [ -d "$EXFAT_WDIR" ]; then
        total_exec=$(grep -h "stat::number_of_executed_units:" "$EXFAT_WDIR"/fuzz-*.log 2>/dev/null | awk '{s+=$2} END{print s+0}')
        last_line=$(grep -h "DONE" "$EXFAT_WDIR"/fuzz-*.log 2>/dev/null | tail -n 1 || true)
        echo "[$idx:$name] workers=$JOBS total_executed_units=$total_exec sample_done: $last_line"
        continue
    fi
    log="$WORK/logs/${idx}_${name}.log"
    done_line=$(grep -E "DONE|stat::number_of_executed_units" "$log" | tr '\n' ' ' || true)
    echo "[$idx:$name] $done_line"
done

if [ "$FAIL" -ne 0 ]; then
    echo "Artifacts present in $WORK/artifacts" >&2
    exit 1
fi
echo "ALL_20_FUZZ_TARGETS_PASSED"
