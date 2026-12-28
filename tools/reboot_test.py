# -*- coding: utf-8 -*-
"""重启路由器，验证「开机自动认证」是否真的生效。

这是部署后唯一有意义的验收项：断电/重启后不再需要人工干预。
    python reboot_test.py
"""
import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C

IFACE = os.environ.get("DOT1X_IFNAME", "eth0.2")


def main():
    print("=== 发送 reboot ===")
    try:
        c = C.connect()
        try:
            c.exec_command("(sleep 1; sync; reboot) >/dev/null 2>&1 &")
        except Exception:
            pass
        c.close()
    except Exception as e:
        print("  reboot 命令异常:", e)

    # 先等它真的断掉，否则 1 秒延迟内 ping 到的还是重启前的系统（假阳性）
    print("=== 等待路由器离线 ===")
    import subprocess
    went_down = False
    for _ in range(30):
        time.sleep(1)
        r = subprocess.run(["ping", "-n", "1", "-w", "800", C.HOST], capture_output=True)
        if r.returncode != 0:
            went_down = True
            break
    print("  " + ("已断开" if went_down else "未检测到断线（可能重启太快）"))

    print("=== 等待路由器回来 ===")
    took = C.wait_ping(C.HOST, tries=60, interval=3)
    if took is None:
        print("  [x] 180s 内未恢复")
        return 1
    print("  已上线，用时 %ds" % took)

    print("=== 等待认证恢复 ===")
    for attempt in range(12):
        time.sleep(10)
        try:
            c = C.connect()
        except Exception:
            print("  ssh 未就绪 (%ds)" % ((attempt + 1) * 10))
            continue
        try:
            st = C.sh(c, "cat /var/run/dot1x.state 2>/dev/null; echo '|'; "
                         "ps w | grep '[d]ot1xd' | head -1")
            ip = C.sh(c, "ip -4 addr show %s | grep 'inet '" % IFACE)
            print("  state=%s  ip=%s" % (st.split("|")[0].strip() or "-", ip or "-"))
            if "authenticated" in st and "inet " in ip:
                print("\n=== 开机自恢复成功（%ds）===" % ((attempt + 1) * 10))
                print(C.sh(c, "logread -e dot1xd | head -12"))
                print("\n--- 出网 ---")
                print(C.sh(c, "ping -c 2 -W 3 223.5.5.5 2>&1 | tail -3"))
                print("\nRESULT: PASS")
                return 0
        finally:
            c.close()

    print("\nRESULT: FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())
