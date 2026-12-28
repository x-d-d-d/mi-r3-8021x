# 小米路由器3 → 802.1X 自动认证网关

把小米路由器3（R3）刷成 x-wrt，让它代替锐捷客户端完成宿舍网口的 802.1X 认证，整间宿舍插电即上网。
**已在本机实测通过，包括断电重启后自动恢复。**

- 认证状态：`authenticated`
- WAN 地址：`172.18.x.y/23`（C 类私有段，由学校 DHCP 分配），网关 `172.18.x.254`
- 出网延迟：15~20ms，0 丢包
- 重启恢复：1~2 分钟内自动完成，无需人工干预（实测 70s / 110s）

---

## 1. 适用范围

| 项目 | 值 |
|---|---|
| 路由器 | 小米路由器3（R3，型号 R3） |
| SoC | MT7620A，MIPS 24KEc V5.0，**无 FPU** |
| 无线 | 双频：2.4G 走 MT7620A 内置（`platform/10180000.wmac`），5G 走独立 MT76x2E 网卡（PCI `01:00.0`，802.11ac） |
| 目标架构 | `mipsel_24kc` / `mipsel-linux-musl` |
| 存储结构 | NAND 双系统：kernel0/1 + rootfs0/1 + overlay |
| 系统 | x-wrt 26.10（OpenWrt 系） |
| 管理地址 | `192.168.15.1`，root 密码刷机时自设（见 A5；本地填在 `tools/router.env`） |
| 认证网口 | `eth0.2`（交换机 port 0，即蓝色 WAN 口） |

认证协议前提：**纯标准 802.1X + EAP-MD5**，服务器约每 30 秒发一次 `EAP-Request/Identity`，客户端无需锐捷私有保活。

> 如果换到 PEAP/MSCHAPv2 的网络，`authd/src/dot1xd.c` 里的 `etype == 4`（MD5）分支要重写；协议框架（EAPOL 封装、状态机）可以直接复用。

---

## 2. 目录说明

```
mi-r3-8021x/
├── README.md
├── firmware/                            ⬇ 不进仓库（见 2.1）
│   ├── dev/miwifi_r3_dev_2.27.120.bin   小米开发版固件（开 SSH 的前置条件）
│   └── xwrt/                            x-wrt 三件套 + 官方 sha256sums
├── flash/                               开 SSH 用的漏洞链脚本（一次性）
│   ├── hack_r3.py                       c_upload 分块上传 + netspeed 命令注入
│   ├── probe_rce.py                     带回调验证的版本，用于排查
│   ├── invade.py                        OpenWRTInvasion 无依赖重写版（另一条路）
│   ├── open_ssh.py                      set_wifi_ap 注入（本机型被固件校验拦，留作参考）
│   ├── payload_r3/                      dropbearmulti + 启动脚本
│   └── build/                           netspeed 注入用的 payload
├── authd/                               ★ 认证客户端（核心）
│   ├── src/dot1xd.c                     802.1X 客户端源码
│   ├── src/md5.c  md5.h                 MD5（RFC 1321，零依赖自实现）
│   ├── src/md5test.c                    MD5 单元测试（7 个标准向量）
│   ├── src/dot1xd.init                  procd 守护脚本
│   ├── src/dot1x.config                 uci 配置模板
│   ├── dist/dot1xd                     已编译好的 mipsel 静态二进制（1.1MB）
│   ├── build.sh                         交叉编译脚本
│   ├── check_elf.py                     检查架构 + 浮点指令（防 Illegal instruction）
│   ├── deploy.py                        一键部署 + 验收
│   ├── local.env.example                账号密码模板（复制成 local.env 再填）
│   └── local.env                        ⬇ 实际账号密码，不进仓库
├── tools/
│   ├── common.py                        SSH/上传公共库
│   ├── sshx.py                          远程执行 / 上传文件
│   ├── reboot_test.py                   重启后自动恢复验收
│   ├── eap_probe_win.py                 主机侧抓发 EAPOL，诊断新网络用
│   ├── router.env.example               路由器连接参数模板
│   ├── router.env                       ⬇ 实际连接参数，不进仓库
│   └── pylibs/                          ⬇ 不进仓库；缺了就 pip install paramiko
└── backup/                              ⬇ 不进仓库（每台设备自己的分区备份）
    ├── mtd1_Bootloader.bin  mtd4_Factory.bin  mtd8_kernel0.bin ...
    └── SHA256SUMS.txt
```

### 2.1 仓库里没有、需要自己准备的东西

| 缺的东西 | 为什么不在仓库 | 怎么补 |
|---|---|---|
| `firmware/`（58MB） | 体积大，且小米固件/第三方固件不宜二次分发 | 开发版从小米官方下；x-wrt 从 [x-wrt 下载页](https://downloads.x-wrt.com/) 取 `xiaomi_miwifi-r3` 对应镜像（文件名含 `ramips-mt7620`） |
| `backup/`（74MB） | 含本机 MAC、Factory 校准数据等设备私有信息，且是刷机前的唯一备份 | 按 A2 在自己机器上 dump 一份 |
| `tools/pylibs/`（17MB） | 一堆 `.pyd/.pyc` 二进制，跨平台无意义 | `pip install paramiko`，或保留本地那份 |
| `authd/local.env` | 明文账号密码 | `cp authd/local.env.example authd/local.env` 后填写 |
| `tools/router.env` | 明文 SSH 密码 | `cp tools/router.env.example tools/router.env` 后填写 |

> README 里的 `X-WRT_xxxx`、`172.18.x.y`、`28:6c:07:xx:xx:xx` 都是脱敏后的占位符，实际值以你设备为准。

---

## 3. 为什么不能用 wpa_supplicant（关键结论）

这是整个项目最重要的一条，直接决定了要不要自己写客户端。

抓包还原的真实时序：

```
客户端 → EAPOL-Start
服务器 → EAP-Request/Identity
客户端 → EAP-Response/Identity "<NETID>"
服务器 → EAP-Request/MD5-Challenge (16 字节 challenge)
客户端 → EAP-Response/MD5  04 10 <16 字节摘要>        ← 标准格式：不带 Name
服务器 → EAP-Request/MD5  id=3 + 197 字节锐捷私有属性  ← 还没结束！
客户端 → （wpa_supplicant 在这里判定失败并断开，什么都不发）
```

服务器走的是**锐捷私有二次握手**：第一轮 MD5 之后还会再发一轮带私有属性的挑战，客户端必须**再回一次**才给 `EAP-Success`。那 197 字节解出来是「020-84036866（广州）、0756-3668500（珠海）；helpdesk@mail.sysu.edu.cn」和计费组 `internet`。

两个差异决定成败：

| 差异点 | wpa_supplicant | 本项目的 dot1xd |
|---|---|---|
| MD5 Response 是否带 identity | 不带 | **带**（`sizeof(digest) + digest + identity`） |
| 第二轮 challenge 是否回复 | 判重后放弃 | **无条件再回一轮** |

所以任何 `wpa_supplicant` 配置都改不出这个行为，必须自己发原始 EAPOL 帧。

顺带确认的两个事实：
- **服务器不绑定 MAC**：主机网卡（`10:7c:61:xx:xx:xx`）和路由器（`28:6c:07:xx:xx:xx`）都能认证成功。
- **该网口没做端口隔离**：抓包能看到同楼层其他人（`xxxxx`、`yyyyy`）的认证帧。密码是 MD5 摘要，不可逆，但要知道链路上是共享的。

---

## 4. 工作流 A：从原厂固件到可用网关（一次性）

> ⚠️ 会清空原系统。**先做 A2 备份**，否则 Bootloader/Factory 分区丢了就变砖。

### A1. 接线

```
宿舍墙面网口 ──网线──► R3 的【WAN 口】（蓝色）
电脑 ──WiFi──► R3 的无线信号
```

- 必须插 **WAN 口**（对应 `eth0.2`），插 LAN 口会把认证帧桥接进 `br-lan`，直接不生效。
- 开 SSH 和刷机阶段路由器地址是 `192.168.31.1`，刷完 x-wrt 后变成 `192.168.15.1`。

### A2. 备份原始分区（**必做**）

开 SSH 之后立刻做，9 个分区约 74MB：

```sh
mkdir -p /tmp/bk
for n in 1 2 3 4 5 8 9 10 11; do
    dd if=/dev/mtd$n of=/tmp/bk/mtd$n.bin 2>/dev/null
done
cd /tmp/bk && md5sum *.bin > MD5SUMS.txt && ls -l
```

把整个 `/tmp/bk` 拉回本地存好（本仓库的 `backup/` 就是这一份）。
**只要 `mtd1_Bootloader.bin` 和 `mtd4_Factory.bin` 在，任何情况都能救回来。**

### A3. 开 SSH

原厂固件（2.26.x）会校验注入的 SSID 字符串，`set_wifi_ap` 这条路直接返回 1617 而无效。所以必须**先升开发版**：

1. 后台（`192.168.31.1`）→ 常用设置 → 系统状态 → 手动升级 → 选 `firmware/dev/miwifi_r3_dev_2.27.120.bin`，等重启。
2. 在 `flash/` 目录下跑漏洞链：

```sh
python hack_r3.py
```

它做的事：
- 把 `dropbearmulti_mips` gzip 后拆成 ≤90KB 分块（`c_upload` 的上限约 100KB）
- 逐块 POST 到 `api/misystem/c_upload`，**返回 1629 是正常的**（接口无条件报错，但文件已经落盘）
- 通过 `api/xqnetdetect/netspeed` 的命令注入执行 `exp10it2.sh`
- 起 dropbear，端口 22，账号 `root/root`

验证：`ssh root@192.168.31.1`，密码 `root`。连上就说明拿到了 shell。

> 排查用 `probe_rce.py`（带本地回调服务器，能证明 RCE 真的执行了）。
> `invade.py` 是 OpenWRTInvasion 的去依赖重写版，`c_upload` 单个压缩包超过 100KB 时会失败，所以这条路最后没走通。

### A4. 刷 x-wrt

把 `firmware/xwrt/` 里的 `kernel1.bin` / `rootfs0.bin` 传到路由器 `/tmp/miroms/`，然后：

```sh
cd /tmp/miroms
# 主系统 = kernel1 + rootfs0
mtd write x-wrt-...-kernel1.bin  kernel1
mtd write x-wrt-...-rootfs0.bin  rootfs0

# ★ 双写 kernel0：U-Boot 用 flag_boot_rootfs 决定从哪套启动，
#   只写一套会有 50% 概率启动到旧内核（表现为刷完仍进原厂）
mtd write x-wrt-...-kernel1.bin  kernel0

nvram set flag_last_success=1
nvram set flag_boot_rootfs=0
nvram set boot_wait=on
nvram commit
reboot
```

重启后地址变为 `192.168.15.1`。

### A5. 首次登录配置

1. 浏览器开 `192.168.15.1`，账号 **`admin` / `admin`**（不是 root）。
   > 顺手记一下：原厂固件后台账号也是 `admin/admin`，从固件 shadow 反算出来的。
2. 系统 → 管理权：
   - 设置 root 密码（自己定一个，稍后填进 `tools/router.env` 的 `R3_PASS`）
   - 接口 → 勾选「允许密码认证」（ **必须**，否则 SSH 只接受公钥，`dropbear` 会拒掉一切）
3. 系统 → 管理权 → SSH，确认 22 端口可达。

### A6. 确认 WAN 口

```sh
ip link | grep -A1 eth0.2
cat /sys/class/net/eth0.2/carrier     # 期望 1
uci show network.wan                  # ifname 应为 eth0.2，proto=dhcp
```

---

## 5. 工作流 B：部署认证客户端（可重复）

已部署过，只有换设备/改密码/改代码时才需要重跑。

### B1. 编译（可选）

`authd/dist/dot1xd` 已经是编译好的成品（sha256 `bbfe330f...`），一般不用动。要改代码才编：

```sh
# 需要 zig 0.13+，解压后加进 PATH
cd authd
sh build.sh          # 自动带 -mcpu=mips32 -msoft-float 并校验浮点指令
```

`build.sh` 里那两个参数不能省，原因见第 9 节。

### B2. 填账号密码

```sh
cp authd/local.env.example authd/local.env     # 首次：从模板复制
cp tools/router.env.example  tools/router.env  # 首次：填路由器 SSH 密码
```

然后编辑 `authd/local.env`：

```
DOT1X_IDENTITY=你的NetID
DOT1X_PASSWORD=你的NetID密码
DOT1X_IFNAME=eth0.2
```

### B3. 部署

```sh
cd authd
python deploy.py
```

它按顺序做：上传二进制 → 上传 init 脚本 → 写 `/etc/config/dot1x` → 建开机自启 → 重启服务 → 等认证 → 验出网，每一步都有 sha256 校验。

也可以手动分步：

```sh
python ../tools/sshx.py --put dist/dot1xd /usr/sbin/dot1xd
python ../tools/sshx.py --put src/dot1xd.init /etc/init.d/dot1xd
python ../tools/sshx.py \
  "uci set dot1x.settings.enabled=1" \
  "uci set dot1x.settings.ifname=eth0.2" \
  "uci set dot1x.settings.identity=<NETID>" \
  "uci set dot1x.settings.password='密码'" \
  "uci commit dot1x" \
  "/etc/init.d/dot1xd enable" \
  "/etc/init.d/dot1xd restart"
```

### B4. 验收

```sh
python ../tools/sshx.py \
  "cat /var/run/dot1x.state" \
  "ip -4 addr show eth0.2 | grep 'inet '" \
  "ping -c 2 -W 3 223.5.5.5 | tail -3" \
  "logread -e dot1xd | tail -12"
```

期望看到：

```
authenticated
inet 172.18.x.y/23 brd 172.18.x.255 scope global eth0.2
[SUCCESS] authenticated (id=3)
```

### B5. 重启验收（唯一有意义的终验）

```sh
cd tools && python reboot_test.py
```

期望日志干净：

```
iface=eth0.2 mac=28:6c:07:xx:xx:xx
<- Request/MD5 id=2 vsa=0B      -> Response/MD5 (round 1)
<- Request/MD5 id=3 vsa=197B    -> Response/MD5 (round 2)
[SUCCESS] authenticated (id=3)
RESULT: PASS
```

---

## 6. 日常运维

```sh
cd tools

python sshx.py "cat /var/run/dot1x.state"          # 当前状态
python sshx.py "logread -e dot1xd | tail -20"      # 认证日志
python sshx.py "/etc/init.d/dot1xd restart"        # 重启认证
python sshx.py "uci show dot1x"                    # 看配置

# 改密码
python sshx.py "uci set dot1x.settings.password='新密码'" \
               "uci commit dot1x" \
               "/etc/init.d/dot1xd restart"

# 临时关闭认证（比如要换回电脑直连）
python sshx.py "uci set dot1x.settings.enabled=0" "uci commit dot1x" \
               "/etc/init.d/dot1xd stop"
```

`/var/run/dot1x.state` 的取值：`starting` / `restart` / `authenticated` / `failed`。

---

## 7. 无线网络（改密码 / 改 SSID / 连接注意）

### 7.1 当前配置实况

**本机已清理过**，现在只有 2 个 BSS，密码统一：

| uci 名 | 频段 | SSID | 密码 |
|---|---|---|---|
| `wifinet1` | 5G（ch153 / VHT80 / country AU） | `X-WRT_xxxx_5G` | 自己设（见 7.3） |
| `wifinet2` | 2.4G（auto → ch4 / HT20 / country CN） | `X-WRT_xxxx` | 自己设（见 7.3） |

> **重新刷机后** x-wrt 会生成 **3 个 BSS**，其中 5G 上多一个和 2.4G 同名的 `X-WRT_xxxx`
> （密码 `88888888`）。这时必须先按 7.2 清理，否则手机在两个同名 AP 之间漫游会
> 「能连上但上不了网」或反复掉线。

### 7.2 清理重复 BSS（刷机后首件事，本机已完成）

删掉 5G 上那个多余的、和 2.4G 同名的 BSS：

```sh
uci delete wireless.wifinet0
uci commit wireless
wifi reload
```

清理后：2.4G = `X-WRT_xxxx`，5G = `X-WRT_xxxx_5G`，各一个，不会再连错。

如果更希望「一个名字走天下」（手机自动选频段，家里用更省事）：

```sh
uci set wireless.wifinet1.ssid='X-WRT_xxxx'
uci commit wireless && wifi reload
```

> 前提是两个 BSS **密码必须完全一致**，否则又回到上面的坑。

### 7.3 改密码

**图形界面**：网络 → 无线 → 对应 SSID 点「修改」→ 无线安全 → 密码 → 保存并应用。

**命令行**（推荐，4 条命令把两个频段一起改掉）：

```sh
NEW='换成你的新密码'
uci set wireless.wifinet2.key="$NEW"      # 2.4G
uci set wireless.wifinet1.key="$NEW"      # 5G
uci commit wireless
wifi reload
```

验证：

```sh
uci show wireless | grep -E 'ssid|key|encryption'
iw dev | grep -E 'Interface|ssid|channel'
```

密码规则：

| 项 | 要求 |
|---|---|
| 长度 | **至少 8 位**（WPA2-PSK 硬下限，短了 uci 不报错但客户端必然连不上） |
| 加密方式 | 保持 `psk2`（WPA2-PSK / AES）。不要改成 `psk`（WPA1）、`psk-mixed+tkip` 或 `wep` |
| 强度 | 别用 `88888888` 这类纯数字弱密码，建议 12 位以上字母+数字 |
| 别用 | 纯中文/emoji 密码，部分老设备输入不了 |

> 改完这一步所有无线客户端会立刻断开，必须用新密码重连（见 7.5 第 2、3 条）。

### 7.4 其他常用调整

```sh
# 2.4G 固定信道：现在跑在 ch3，和邻居严重重叠，1/6/11 里挑一个
uci set wireless.radio1.channel='6'
uci set wireless.radio1.htmode='HT20'      # 宿舍拥挤，20MHz 比 40MHz 稳

# 5G 干扰大就把 80MHz 降到 40MHz
uci set wireless.radio0.channel='149'
uci set wireless.radio0.htmode='VHT40'

# 国家码对齐到 CN（现在 5G 是 AU，信道范围比国内宽松）
uci set wireless.radio0.country='CN'
uci set wireless.radio1.country='CN'

uci commit wireless && wifi reload
```

**不建议隐藏 SSID**（`hide_ssid=1`）：部分安卓机连不上、待机更耗电，安全性也没实质提升。

### 7.5 连接注意事项 ★

1. **终端不用再认证**。认证是在路由器上做的，手机/笔记本连上 WiFi 就能上网——前提是路由器 WAN 已 `authenticated`。
2. **电脑上如果还开着锐捷客户端，要退出**。它会用自己的 MAC 去认证，和路由器抢同一个账号，出现互相把对方挤下线的情况。
3. **改无线配置前，先确认有第二条管理通道**。`192.168.15.1` 只从 LAN/WiFi 侧可访问，如果你正靠 WiFi 管理，改完密码会立刻失联。
   办法：插一根网线到 **LAN 口（黄色）** 再改，或者改完马上用新密码重连。
   > 现在这台电脑是网线接 LAN 口，所以改无线是安全的。
4. **Windows 会缓存旧密码**。改完密码后表现为「无法连接到此网络」，要在「管理已知网络」里**忘记该网络**再重连；手机同理。
5. **无线密码和管理密码是两套配置**，可以设成同一个值，也可以分开（分开更安全）。`/etc/config/wireless` 里的 `key` 管连 WiFi，`/etc/shadow` 里的 root 密码管登录后台和 SSH。改一个不会改另一个。
6. **`wifi reload` 不影响 802.1X 认证**。认证走有线 `eth0.2`，无线重载不会掉认证，只会断你手上正在用的几秒钟 WiFi。
7. **出口是百兆**。R3 的 WAN/LAN 都是 100M，无线再快也受这个和校园网带宽限制；5G 的价值在内网传输和抗干扰，不是提高外网速度。
8. **2.4G 穿墙好、5G 速度快但穿墙差**。隔两堵墙就老老实实连 2.4G。
9. **无线连上了却上不了网，先查认证，别怀疑无线**：`cat /var/run/dot1x.state` 是不是 `authenticated`。

### 7.6 改错了怎么救

1. 网线插 **LAN 口** → 浏览器开 `192.168.15.1` → 改回来。
2. 还进不去 → 长按 reset 10 秒恢复出厂。
   > ⚠ 恢复出厂会清掉 `/etc/config/dot1x` 和 `/usr/sbin/dot1xd`，需要重跑 `authd/deploy.py`。`backup/` 里的分区备份不受影响（那是刷机前 dump 的镜像文件，不是运行配置）。

---

## 8. 排障表

| 现象 | 原因 | 处理 |
|---|---|---|
| `state` 一直是 `restart`，日志只有 `-> EAPOL-Start` | 收不到服务器的 Request | 确认网线在**蓝色 WAN 口**；`cat /sys/class/net/eth0.2/carrier` 应为 1；用 `tcpdump -i eth0.2 -e -n ether proto 0x888e` 看有没有帧 |
| 日志出现 `[FAILURE] rejected` | 密码错 / 账号被并发登录挤掉 | 核对 `uci get dot1x.settings.password`；等服务重启后自动重试（见下方说明） |
| 认证成功但没 IP | netifd 没在 `eth0.2` 上跑 DHCP | `uci show network.wan` 确认 `proto=dhcp`、`ifname=eth0.2`；`ifup wan` |
| 有 IP 但上不了网 | 掩码/路由没配好 | `ip route` 看默认网关；`ping 172.18.x.254` 通不通 |
| 刷完 x-wrt 后仍进原厂系统 | 只写了一组 kernel/rootfs，`flag_boot_rootfs` 指错 | 按 A4 双写 `kernel0` 再 `nvram commit` |
| SSH 提示 `no auth methods` | LuCI 没勾「允许密码认证」 | 后台打勾，或 `uci set dropbear.@dropbear[0].PasswordAuth=on` |
| 程序 `Illegal instruction` | 编译带了浮点指令 | 见第 9 节，加 `-msoft-float` 重编 |
| 覆盖 `/usr/sbin/dot1xd` 后文件没变 | `ETXTBSY`：不能覆盖正在运行的可执行文件 | 先写 `/tmp` 再 `mv`（`deploy.py` 已内置） |
| 无线连上但上不了网 | 路由器未认证 / 连到了同名错 SSID | 先 `cat /var/run/dot1x.state`；连错 SSID 见 7.2 |
| 手机在两个同名 WiFi 之间反复掉线 | 5G 上有个和 2.4G 同名的新 BSS，密码不同 | 按 7.2 删掉 `wifinet0` |
| 改 WiFi 密码后「无法连接到此网络」 | 客户端缓存了旧密码 | 忘记该网络再用新密码连（7.5 第 4 条） |
| 改完无线配置进不去后台 | 唯一管理通道是 WiFi，且密码已变 | 网线插 LAN 口访问 `192.168.15.1`（7.6） |

> **服务刚重启时先报一次 `FAILURE` 再成功，是正常现象**：服务器的上一个会话还没超时，同账号并发被拒。程序 5 秒后自动重试，第二次就过。

---

## 9. 踩坑记录（换设备时会再遇到）

1. **Go 编译的程序在 MT7620 上跑不起来**
   `panic before malloc heap initialized` + `atomicor8`。Go runtime 对这颗老 MIPS 的原子指令支持有坑。结论：用 C。

2. **Zig 默认硬浮点 ABI → `Illegal instruction`**
   MT7620 的 24KEc **没有 FPU**，但 musl 的 `printf` 家族默认生成 COP1 浮点指令。程序连第一行日志都打不出来就死了。
   用 `check_elf.py` 统计 `.text` 里的 COP1 指令数：默认编译 55 条，加 `-msoft-float` 后 0 条。
   **最小复现**：纯 `write()` 能跑，换成 `printf()` 立刻崩。

3. **`-mcpu` 要显式指定 `mips32`**
   Zig 默认目标会用上 24Kc 不支持的扩展指令。

4. **`c_upload` 返回 1629 不代表失败**
   这个接口无条件报错，但文件其实已经落盘。真正的限制是**单个压缩包 ≤100KB**，所以要分块。

5. **不能直接覆盖运行中的可执行文件（ETXTBSY）**
   `gzip -dc > /usr/sbin/dot1xd` 在服务运行时会被内核静默拒绝，文件保持原样，看起来像"上传成功了但没生效"。
   正确做法：写 `/tmp` → `chmod` → `mv`（原子替换 inode）。

6. **dropbear 对单条 exec 命令长度敏感**
   一次性 `cat > file` 塞 1.1MB 会断连。用 gzip + base64 分块（每块 3000 字节）追加写入，最后统一解码。

7. **LuCI 里 ubus 的 `file.exec` 被 ACL 拦、cron 也不生效**
   想用后台任务自动拉起服务行不通，最终用 procd + `/etc/init.d` 才是正路。

8. **MD5 输出字节序**
   四个状态字要按 `a` 的 4 字节、`b` 的 4 字节依次排列，写成交错（a0 b0 c0 d0 a1 ...）会得到一个"看起来对但全错"的摘要。`src/md5test.c` 里有 7 个 RFC 1321 标准向量，改完代码先跑它。

---

## 10. 已知限制与提醒

- **`/usr/sbin/dot1xd` 别删**，删了就不会自动认证。源码在 `authd/src/`，`build.sh` 可重新编译。
- **每换一个 NetID 密码就要重跑一次 `deploy.py`**，密码通过环境变量传给进程，`ps` 里看不到。
- **`backup/` 里的分区备份不要删**，这是变砖后唯一的恢复手段。
- 该网口**没有端口隔离**，同楼层其他人能看到你的 EAPOL 帧（只是 MD5 摘要，不含明文密码）。
- `authd/local.env` 和 `tools/router.env` 是明文密码，别提交到任何仓库。
- **无线密码和管理密码建议分开设**。两者共用意味着拿到 WiFi 密码的人也能进后台；宿舍人多时最好改成不同的值。

---

## 11. 诊断新网络时先做什么

不确定对方服务器要什么协议时，**先在 Windows 主机上抓包，别急着动路由器**：

```sh
# 需要 Npcap；用主机网卡直接发标准 EAP-MD5
python tools/eap_probe_win.py "Realtek"
```

- 拿到 `EAP-Success` → 标准 802.1X，本方案直接可用（当年就是这样确认的）
- 拿到 `EAP-Failure` → 服务器校验了私有字段，要按抓包内容改 `dot1xd.c`
- 连 `EAP-Request/Identity` 都收不到 → 链路/VLAN 有问题，先查物理层
