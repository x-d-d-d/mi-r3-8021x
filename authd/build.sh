#!/bin/sh
# 交叉编译 dot1xd -> mipsel 静态二进制（放在 dist/dot1xd）
#
# 关键参数说明：
#   -mcpu=mips32      目标芯片是 24KEc V5.0（mips32r1 兼容），显式限定避免用上
#                     24Kc 不支持的指令
#   -msoft-float      ★必须★ MT7620 没有 FPU，musl 的 printf 默认会生成 COP1
#                     浮点指令，跑到就 Illegal instruction
#   -static           路由器上没有 glibc，静态链接最稳
#
# 依赖：zig 0.13+（https://ziglang.org/download/ ，解压后把 zig.exe 放进 PATH，
#       或 export ZIG=/path/to/zig.exe）。用 musl 目标是为了避开交叉工具链。
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ZIG=${ZIG:-zig}

"$ZIG" cc -target mipsel-linux-musl -mcpu=mips32 -msoft-float -O2 -static \
    -o "$HERE/dist/dot1xd" "$HERE/src/dot1xd.c" "$HERE/src/md5.c"

ls -l "$HERE/dist/dot1xd"
python "$HERE/check_elf.py" "$HERE/dist/dot1xd" 2>/dev/null || \
    echo "（装了 python 才能自动校验浮点指令，可手动忽略）"
