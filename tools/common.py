# -*- coding: utf-8 -*-
"""小米路由器3 (R3) 运维公共库：SSH 连接、远程执行、可靠上传。

设计要点：
  * 路径全部相对本文件，整个目录可以直接拷到别的机器用
  * 上传走 gzip + base64 分块（dropbear 对单条命令长度敏感，SFTP 又没开）
  * 落盘用 /tmp 暂存 + mv 原子替换，避开 ETXTBSY（覆盖运行中的可执行文件会失败）

连接参数优先级：环境变量 > tools/router.env > 默认值
    R3_HOST / R3_USER / R3_PASS / R3_PORT
"""
import os
import sys
import time
import gzip
import base64
import hashlib
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
# 本地打包的 pylibs 若存在就优先用；没有则用系统里 pip install paramiko 的版本
_PL = os.path.join(HERE, "pylibs")
if os.path.isdir(_PL):
    sys.path.insert(0, _PL)
import warnings
warnings.filterwarnings("ignore")

import paramiko


def _load_env():
    p = os.path.join(HERE, "router.env")
    if not os.path.exists(p):
        return
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip("'\""))


_load_env()

HOST = os.environ.get("R3_HOST", "192.168.15.1")
USER = os.environ.get("R3_USER", "root")
PASS = os.environ.get("R3_PASS", "")
PORT = int(os.environ.get("R3_PORT", "22"))


def connect(timeout=12):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, PORT, USER, PASS, timeout=timeout,
              allow_agent=False, look_for_keys=False)
    return c


def sh(c, cmd, t=60):
    """执行命令，返回 stdout+stderr（已 strip）"""
    _, so, se = c.exec_command(cmd, timeout=t)
    out = so.read().decode("utf-8", "replace")
    err = se.read().decode("utf-8", "replace")
    return (out + err).strip()


def upload(c, local, remote, mode="755", chunk=3000):
    """把本地文件可靠地装到 remote。

    返回 True/False（按 sha256 校验）。整条链路三步都有校验，
    任何一步不符立刻返回，不会留下半个文件。
    """
    raw = open(local, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    gz = gzip.compress(raw, 9)
    gzsha = hashlib.sha256(gz).hexdigest()
    b64 = base64.b64encode(gz).decode()
    nblk = (len(b64) + chunk - 1) // chunk
    print("  传输 raw=%dB gz=%dB blocks=%d" % (len(raw), len(gz), nblk))

    sh(c, "rm -f /tmp/u.b64 /tmp/u.gz /tmp/u.bin")
    for i in range(0, len(b64), chunk):
        r = sh(c, "printf '%%s' '%s' >> /tmp/u.b64" % b64[i:i + chunk])
        if r.strip():
            print("  分块 %d 有异常输出: %s" % (i, r[:100]))

    out = sh(c, "base64 -d /tmp/u.b64 > /tmp/u.gz && sha256sum /tmp/u.gz")
    if gzsha not in out:
        print("  [x] gz 校验失败: %s" % out)
        return False

    out = sh(c, "gzip -dc /tmp/u.gz > /tmp/u.bin && sha256sum /tmp/u.bin")
    if sha not in out:
        print("  [x] 解压后校验失败: %s" % out)
        return False

    # 先放 /tmp 再 mv：直接重定向覆盖运行中的程序会被内核拒绝（ETXTBSY）
    out = sh(c, "chmod %s /tmp/u.bin && mv /tmp/u.bin %s && sha256sum %s && rm -f /tmp/u.b64 /tmp/u.gz"
             % (mode, remote, remote))
    if sha not in out:
        print("  [x] 安装后校验失败: %s" % out)
        return False
    print("  [ok] %s (%d B)" % (remote, len(raw)))
    return True


def wait_ping(host, tries=60, interval=3):
    """等主机 ping 通，返回耗时秒数，超时返回 None"""
    for i in range(tries):
        time.sleep(interval)
        r = subprocess.run(["ping", "-n", "1", "-w", "800", host],
                           capture_output=True)
        if r.returncode == 0:
            return (i + 1) * interval
    return None
