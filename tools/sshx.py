# -*- coding: utf-8 -*-
"""路由器命令行工具：远程执行命令 / 上传文件。

用法：
    python sshx.py "uci show dot1x"
    python sshx.py "cat /var/run/dot1x.state" "ip -4 addr show eth0.2"
    python sshx.py --put ..\\authd\\dist\\dot1xd /usr/sbin/dot1xd
    python sshx.py --put local.txt /root/remote.txt 644

连接参数见 tools/router.env。
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 1

    c = C.connect()
    try:
        if args[0] == "--put":
            local, remote = args[1], args[2]
            mode = args[3] if len(args) > 3 else "755"
            return 0 if C.upload(c, local, remote, mode) else 1

        for cmd in args:
            print("=== $ " + cmd)
            print(C.sh(c, cmd))
            print()
        return 0
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())
