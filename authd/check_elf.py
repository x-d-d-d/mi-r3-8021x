# -*- coding: utf-8 -*-
"""检查交叉编译产物的架构与浮点指令，防止「刷进去就 Illegal instruction」。

MT7620A(24KEc) 没有 FPU：只要 .text 里出现 COP1 指令就必须加 -msoft-float 重编。

用法：python check_elf.py dist/dot1xd
"""
import struct
import sys


def check(path):
    d = open(path, "rb").read()
    if d[:4] != b"\x7fELF":
        print("[x] 不是 ELF 文件")
        return False

    cls, data = d[4], d[5]
    e_type, e_machine = struct.unpack("<HH", d[16:20])
    arch = {8: "MIPS", 3: "x86", 40: "ARM", 183: "AArch64", 62: "x86-64"}.get(e_machine, e_machine)
    print("架构      : %s  %s  类型=%s" % (
        arch, "32bit" if cls == 1 else "64bit",
        {1: "REL(动态)", 2: "EXEC(静态)", 3: "DYN(PIE)"}.get(e_type, e_type)))

    ok = (e_machine == 8 and cls == 1 and e_type == 2)
    if not ok:
        print("[!] 期望 MIPS32 / EXEC(静态)")

    # 遍历 section，统计 .text 里的 COP1（opcode 0x11）指令
    shoff = struct.unpack("<I", d[32:36])[0]
    shentsize = struct.unpack("<H", d[46:48])[0]
    shnum = struct.unpack("<H", d[48:50])[0]
    shstrndx = struct.unpack("<H", d[50:52])[0]
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size = struct.unpack("<IIIIII", d[o:o + 24])
        secs.append((name, off, size))
    stroff = secs[shstrndx][1]

    total_cop1 = 0
    for name, off, size in secs:
        nm = d[stroff + name:d.index(b"\0", stroff + name)].decode()
        if nm != ".text":
            continue
        n = size // 4
        cop1 = sum(1 for k in range(n)
                   if (struct.unpack("<I", d[off + k * 4:off + k * 4 + 4])[0] >> 26) == 0x11)
        total_cop1 = cop1
        print("指令数    : %d  COP1(浮点)=%d" % (n, cop1))

    if total_cop1:
        print("[x] 含浮点指令，路由器没有 FPU —— 必须加 -msoft-float 重编！")
        return False

    print("[ok] 可在 MT7620A 上运行")
    return ok


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(0 if check(sys.argv[1]) else 1)
