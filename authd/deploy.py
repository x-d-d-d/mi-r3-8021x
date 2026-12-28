# -*- coding: utf-8 -*-
"""把 dot1xd 认证客户端部署到 R3 并启动，最后做一次连通性验收。

用法（在本目录下）：
    python deploy.py                       # 用 local.env 里的账号密码
    python deploy.py -u your_netid -p 你的密码
    python deploy.py --ifname eth0.2 --no-restart

做的事：
    1. 上传 dist/dot1xd  -> /usr/sbin/dot1xd
    2. 上传 src/dot1xd.init -> /etc/init.d/dot1xd
    3. 写 /etc/config/dot1x（identity / password / ifname / enabled）
    4. 建开机自启并重启服务
    5. 等认证成功，检查 WAN 地址与出网
"""
import os
import sys
import argparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import common as C

BIN = os.path.join(HERE, "dist", "dot1xd")
INIT = os.path.join(HERE, "src", "dot1xd.init")


def load_local_env():
    p = os.path.join(HERE, "local.env")
    if not os.path.exists(p):
        return {}
    d = {}
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        d[k.strip()] = v.strip().strip("'\"")
    return d


def main():
    env = load_local_env()
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--identity", default=env.get("DOT1X_IDENTITY", ""))
    ap.add_argument("-p", "--password", default=env.get("DOT1X_PASSWORD", ""))
    ap.add_argument("-i", "--ifname", default=env.get("DOT1X_IFNAME", "eth0.2"))
    ap.add_argument("--no-restart", action="store_true")
    a = ap.parse_args()

    if not a.identity or not a.password:
        print("[x] 缺账号或密码：用 -u/-p 传入，或在 authd/local.env 里配置")
        return 2
    for f in (BIN, INIT):
        if not os.path.exists(f):
            print("[x] 缺文件：%s（先跑 build.sh 编译）" % f)
            return 2

    print("[1/5] 上传认证程序")
    c = C.connect()
    try:
        if not C.upload(c, BIN, "/usr/sbin/dot1xd", "755"):
            print("[x] 二进制上传失败，中止（现网文件未被破坏）")
            return 1

        print("[2/5] 上传 init 脚本")
        if not C.upload(c, INIT, "/etc/init.d/dot1xd", "755"):
            print("[x] 脚本上传失败，中止")
            return 1

        print("[3/5] 写入 /etc/config/dot1x")
        print(C.sh(c,
            "uci -q delete dot1x.settings; "
            "uci set dot1x.settings=settings; "
            "uci set dot1x.settings.enabled='1'; "
            "uci set dot1x.settings.ifname='%s'; "
            "uci set dot1x.settings.identity='%s'; "
            "uci set dot1x.settings.password='%s'; "
            "uci commit dot1x; uci show dot1x | sed 's/password=.*/password=***/'"
            % (a.ifname, a.identity, a.password)))

        print("[4/5] 建立开机自启")
        print(C.sh(c, "/etc/init.d/dot1xd enable; ls /etc/rc.d/ | grep dot1xd"))

        if a.no_restart:
            print("(跳过重启，配置下次生效)")
            return 0

        print("[5/5] 重启服务并等待认证")
        print(C.sh(c, "rm -f /var/run/dot1x.state; /etc/init.d/dot1xd restart"))
        for _ in range(6):
            import time
            time.sleep(10)
            st = C.sh(c, "cat /var/run/dot1x.state 2>/dev/null")
            ip = C.sh(c, "ip -4 addr show %s | grep 'inet '" % a.ifname)
            print("  state=%-14s ip=%s" % (st or "-", ip or "-"))
            if "authenticated" in st and "inet " in ip:
                # 服务刚重启时可能先吃一次 FAILURE（旧会话未超时），属正常
                print("\n--- 日志 ---")
                print(C.sh(c, "logread -e dot1xd | tail -12"))
                print("\n--- 出网 ---")
                print(C.sh(c, "ip route | head -3; ping -c 2 -W 3 223.5.5.5 2>&1 | tail -3"))
                print("\n=== 部署完成 ===")
                return 0
        print("\n[x] 10 分钟内未认证成功，看日志：sshx.py \"logread -e dot1xd | tail -30\"")
        return 1
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())
