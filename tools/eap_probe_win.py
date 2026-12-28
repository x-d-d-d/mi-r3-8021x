# -*- coding: utf-8 -*-
"""
标准 802.1X / EAP-MD5 认证测试
零硬件依赖，只需 Python + Npcap（已装好）

用途：验证"只发标准格式的 EAP-MD5 响应"能不能被锐捷服务器接受。
      拿到 EAP-Success -> sysu-authd 的标准后端可直接用
      拿到 EAP-Failure -> 服务器校验了锐捷私有字段
"""
import ctypes
import getpass
import hashlib
import struct
import subprocess
import sys
import time

PAE_GROUP = bytes.fromhex("0180c2000003")
REQ, RESP, SUCCESS, FAILURE = 1, 2, 3, 4
T_IDENTITY, T_MD5 = 1, 4


def eap_pkt(code, eid, etype, data=b""):
    return struct.pack("!BBH", code, eid, 5 + len(data)) + bytes([etype]) + data


def eapol_frame(src, etype, payload=b"", dst=PAE_GROUP):
    frame = dst + src + b"\x88\x8e" + bytes([1, etype]) + struct.pack("!H", len(payload)) + payload
    return frame + b"\x00" * max(0, 60 - len(frame))


class Pkthdr(ctypes.Structure):
    _fields_ = [
        ("ts_sec", ctypes.c_long),
        ("ts_usec", ctypes.c_long),
        ("caplen", ctypes.c_uint),
        ("len", ctypes.c_uint),
    ]


class PcapIf(ctypes.Structure):
    pass


PcapIf._fields_ = [
    ("next", ctypes.POINTER(PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]

wpcap = ctypes.WinDLL("wpcap.dll", use_last_error=True)
wpcap.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(PcapIf)), ctypes.c_char_p]
wpcap.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
wpcap.pcap_open_live.restype = ctypes.c_void_p
wpcap.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
                               ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
wpcap.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
wpcap.pcap_close.argtypes = [ctypes.c_void_p]


def find_device(keyword):
    errbuf = ctypes.create_string_buffer(256)
    devs = ctypes.POINTER(PcapIf)()
    if wpcap.pcap_findalldevs(ctypes.byref(devs), errbuf) != 0:
        sys.exit("枚举网卡失败: " + errbuf.value.decode("gbk", "replace"))
    node = devs
    while node:
        d = node.contents
        desc = (d.description or b"").decode("gbk", "replace")
        name = (d.name or b"").decode("ascii", "replace")
        if keyword.lower() in desc.lower() and "npf_loopback" not in name.lower():
            return name, desc
        node = d.next
    return None


def mac_from_adapter(desc_keyword):
    """直接从网卡属性读 MAC，避免抓包时抓到别人的帧"""
    ps = ("(Get-NetAdapter | Where-Object {$_.InterfaceDescription -like '*%s*'} "
          "| Select-Object -First 1).MacAddress" % desc_keyword)
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, timeout=25)
        txt = out.stdout.decode("utf-8", "ignore").strip()
        hexs = txt.replace("-", "").replace(":", "").strip()
        if len(hexs) == 12 and all(c in "0123456789abcdefABCDEF" for c in hexs):
            return bytes.fromhex(hexs)
    except Exception as e:
        print("[!] 读取网卡 MAC 失败: %s" % e)
    return None


def main():
    keyword = sys.argv[1] if len(sys.argv) > 1 else "Realtek"
    dev = find_device(keyword)
    if not dev:
        sys.exit("没找到匹配 '%s' 的网卡" % keyword)
    name, desc = dev
    print("[*] 网卡: %s" % desc)

    src = mac_from_adapter(keyword)
    if not src:
        raw = input("[?] 读取 MAC 失败，请手动输入本机 MAC（如 aa:bb:cc:dd:ee:ff）: ").strip()
        src = bytes.fromhex(raw.replace(":", "").replace("-", ""))
    print("[*] 本机 MAC: %s" % ":".join("%02x" % b for b in src))

    username = input("[?] 校园网 NetID: ").strip()
    password = getpass.getpass("[?] 校园网密码（不回显）: ")
    if not username or not password:
        sys.exit("账号或密码为空")

    errbuf = ctypes.create_string_buffer(256)
    handle = wpcap.pcap_open_live(name.encode(), 65535, 0, 200, errbuf)
    if not handle:
        sys.exit("打开网卡失败: " + errbuf.value.decode("gbk", "replace"))

    def send(frame):
        if wpcap.pcap_sendpacket(handle, frame, len(frame)) != 0:
            print("  !! 发送失败（可能需要管理员权限）")
            return False
        return True

    print("\n[*] 发送 EAPOL-Start，等待服务器...(最多 30 秒)")
    send(eapol_frame(src, 1))

    start = time.time()
    next_start = start + 6
    got_any = False
    result = "超时：服务器没有回应（端口可能仍处于已授权状态，试试拔网线再插）"

    while time.time() - start < 30:
        if not got_any and time.time() >= next_start:
            print("  -> 重发 EAPOL-Start")
            send(eapol_frame(src, 1))
            next_start = time.time() + 6

        hdr_p = ctypes.POINTER(ctypes.c_ubyte)()
        data_p = ctypes.POINTER(ctypes.c_ubyte)()
        if wpcap.pcap_next_ex(handle, ctypes.byref(hdr_p), ctypes.byref(data_p)) != 1:
            continue
        hdr = ctypes.cast(hdr_p, ctypes.POINTER(Pkthdr)).contents
        frame = ctypes.string_at(data_p, hdr.caplen)
        if len(frame) < 18 or frame[12:14] != b"\x88\x8e":
            continue
        if frame[6:12] == src:
            continue  # 自己发的回环
        if frame[0:6] != src and frame[0:3] != b"\x01\x80\xc2" and frame[0:6] != b"\xff" * 6:
            continue  # 不是发给我们的

        got_any = True
        eapol_type = frame[15]
        eap = frame[18:]
        if eapol_type != 0 or len(eap) < 4:
            print("  <- EAPOL type=%d (来自 %s)" % (eapol_type, ":".join("%02x" % b for b in frame[6:12])))
            continue

        code, eid, elen = eap[0], eap[1], struct.unpack("!H", eap[2:4])[0]
        etype = eap[4] if len(eap) > 4 else 0
        label = {REQ: "Request", RESP: "Response", SUCCESS: "Success", FAILURE: "Failure"}.get(code, str(code))
        print("  <- EAP %s id=%d type=%d len=%d" % (label, eid, etype, elen))

        if code == REQ and etype == T_IDENTITY:
            body = eap_pkt(RESP, eid, T_IDENTITY, username.encode())
            send(eapol_frame(src, 0, body))
            print("  -> 回复 Identity: %s" % username)

        elif code == REQ and etype == T_MD5:
            if len(eap) < 6:
                continue
            size = eap[5]
            challenge = eap[6:6 + size]
            digest = hashlib.md5(bytes([eid]) + password.encode() + challenge).digest()
            body = eap_pkt(RESP, eid, T_MD5, bytes([16]) + digest + username.encode())
            send(eapol_frame(src, 0, body))
            print("  -> 回复 MD5 摘要（标准格式，EAP 长度 %d 字节）" % (len(body) + 4))

        elif code == SUCCESS:
            result = "[OK] EAP-Success —— 服务器接受了标准格式！"
            break
        elif code == FAILURE:
            result = "[FAIL] EAP-Failure —— 服务器拒绝了标准格式，需要补锐捷私有字段"
            break

    wpcap.pcap_close(handle)
    print("\n" + "=" * 52)
    print(result)
    print("=" * 52)


if __name__ == "__main__":
    main()
