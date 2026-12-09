# NodeLite

NodeLite 是一个运行在 Linux 终端下的代理节点部署与订阅管理工具。安装后在 SSH 终端输入 `nl`（或 `NL`）即可通过交互式菜单完成节点创建、单节点链接复制、配置文件导出、在线订阅开启、Cloudflare 隧道中转、多机链式代理、端口修改、核心升级、历史配置回滚及连通性排查。

本项目针对小内存 VPS（128 MB 及以上）与共享 IP 的 NAT 服务器进行了轻量化设计：管理界面仅在执行命令时运行，退出后不驻留后台；代理服务由单个 `sing-box` 进程承载，在线订阅由基于 Python 3 标准库的轻量 HTTP/HTTPS 服务提供，无需安装 Docker、Node.js、数据库或 Web 面板。

---

## 主要功能

- **六协议支持与真实出站校验**：支持 VLESS Reality、VMess WebSocket、Trojan TLS、Shadowsocks 2022、Hysteria2、TUIC v5。每次创建节点或修改配置时，先执行 `sing-box check` 语法检查，再由本机临时客户端发起真实协议握手并访问 HTTPS 204 测试页，验证通过后才正式生效；若任一步骤失败则自动回滚至上一版配置。
- **低内存占用**：管理程序仅使用 Python 3 标准库，无第三方依赖。`sing-box` 默认设置内存软上限（`GOMEMLIMIT=32MiB`），在线订阅服务采用小栈线程与只读快照设计，无节点时自动停止。
- **自适应订阅与用量展示**：开启在线订阅后，服务端可根据客户端请求的 `User-Agent` 自动返回对应格式的配置，同一条订阅地址可直接在主流代理软件中使用；支持在开启订阅时按引导配置或通过 `nl billing`（菜单 `4 → 7`）设置套餐总流量与到期时间并自动累加网卡增量，在 FlClash 等客户端直接显示到期日期与流量进度条；节点增删、改名或换端口后订阅内容自动同步。
- **内置国内直连与防污染分流规则**：导出的 Clash / Mihomo 与 Sing-box 客户端配置均内置完整的国内常见网站、主流 CDN、国内 AI 服务、操作系统连通性检测（Windows NCSI / Apple Captive）及局域网直连规则（避免 `198.18.0.0/16` Fake-IP 与局部端口误拦截导致的 TUN 模式及热点共享断网）。针对 FlClash / Mihomo 系列客户端，订阅服务会自动从 `MetaCubeX/meta-rules-dat` 同步 19 组 `.mrs` 二进制规则集并在 VPS 本地缓存分发（规避国内客户端直连拉取超时，覆盖 `cn`、`geolocation-!cn`、`apple-cn`、`microsoft@cn`、`steam@cn`、`openai`、`anthropic`、`google-gemini` 等数万条规则），同时保留内置规则离线兜底、`https://www.gstatic.com/generate_204` 健康检查、`fallback-lazy-query` 与 `sniffer` 嗅探；对于不支持 `.mrs` 的旧版客户端或第三方中转面板，也可通过 `?flag=classic` 获取无外部规则集依赖的传统内联规则配置；当配置中存在多节点或链式/中转代理时，还会自动提供「AI与干净出口」与日常「节点选择」策略组。
- **Reality 握手域名测速优选**：创建 VLESS Reality 节点时，自动并发测试当前服务器到各候选 TLS 1.3 域名的握手延迟，默认选用延迟最低的域名。
- **三模式中转与被墙救援支持**：
  - **第三方机场订阅中转**：直接填入自备的机场订阅链接作为前置入口，串联连接本机任意协议节点（`VLESS Reality`、`Trojan`、`SS2022` 等），速度不受 Cloudflare 免费节点限速影响，并保留 VPS 原生 IP（同时支持 `VPS 解析写入` 与 `Clash proxy-providers` 客户端实时同步）；
  - **Cloudflare 隧道中转**：免费兜底方案，无需自备机场，支持临时隧道、固定命名隧道与 CDN 回源，且完全不影响原生直连节点质量；
  - **多机单节点汇总与链式落地**：支持将其他 VPS 单节点链接（含 `socks5` 住宅/静态出口）汇总到同一订阅并建立 `dialer-proxy` / `detour` 链式代理，支持 `--relay-only` 隐藏未中转裸节点，实现单界面内直接切换直连节点与内置中转后的落地节点。
- **在线更新**：支持通过 `nl update` 或菜单选项从 GitHub 拉取最新安装包并校验 SHA-256，更新管理脚本时不中断正在运行的节点服务。

---

## 客户端兼容说明

NodeLite 提供单节点分享链接、本地导出文件以及在线自动更新订阅三种导入方式。在线订阅服务会根据客户端请求头自动匹配返回格式，也支持通过不同后缀路径或 `?flag=` 参数指定格式：

| 客户端类别 | 适配软件 | 订阅返回内容 |
| :--- | :--- | :--- |
| **Clash / Mihomo 系列** | FlClash、Clash Verge Rev、Clash Party、Mihomo Party、Clash for Windows、Stash、Karing、Surfboard、OpenClash | 标准 Clash YAML 配置（含节点组、自动测速、故障转移、链式代理 `dialer-proxy`、DNS 及完整国内直连分流规则） |
| **通用节点订阅客户端** | v2rayN、v2rayNG、Shadowrocket、NekoBox、Quantumult X、Loon、Streisand、V2Box、Hiddify、PassWall | 标准 Base64 编码节点列表（支持六种协议及外部分享链接汇总；分流方式由客户端自身路由规则决定） |
| **Sing-box 官方客户端** | Sing-box（SFA / SFI / SFM / Windows） | 标准 Sing-box 客户端 JSON 配置（含入站、出站、链式代理 `detour` 及同步的国内直连分流规则） |

启用在线订阅后，菜单会同时列出适配不同软件的订阅地址；若在 v2rayN、Shadowrocket 等软件中直接填入 `.yaml` 结尾的订阅链接，服务端也会根据客户端标识自动返回 Base64 节点列表。若需向不支持 `.mrs` 外部规则集的旧客户端或第三方聚合面板提供配置，可在订阅地址末尾追加 `?flag=classic` 以输出纯内联规则版本。

---

## 安装与启动

支持 Debian、Ubuntu、Alpine、Rocky、AlmaLinux、CentOS 等主流 Linux 发行版（需具备 `systemd` 或 `OpenRC`），支持 `amd64`、`arm64`、`armv7`、`386` 架构，需以 `root` 权限运行。

### 方式一：命令行在线安装

```sh
curl -fsSL https://raw.githubusercontent.com/qingyechan/NodeLite/main/dist/nodelite.run -o /root/nodelite.run && sh /root/nodelite.run
```

### 方式二：离线安装包安装

下载本仓库的 `dist/nodelite.run` 并上传至服务器 `/root/` 目录，随后执行：

```sh
sh /root/nodelite.run
```

安装完成后，在终端输入 `nl` 或 `NL` 即可打开管理菜单。

---

## 快速上手与操作指引

### 第一步：创建节点（菜单 `1`）

1. 在终端输入 `nl`，输入 `1` 进入创建向导。
2. 确认服务器公网 IP 与服务器类型（`1` 为独立 IP 普通 VPS，`2` 为共享 IP 的 NAT 服务器）。
3. 选择协议编号（常规推荐选 `1. VLESS Reality`，无需域名；若需要通过 Cloudflare 隧道中转救援，则选 `4. VMess WebSocket`）。
4. 按提示填写端口（NAT 服务器请对照下文“端口填写说明”填入同一条映射的公网端口与内部端口），确认后程序会自动完成配置检查、本机协议握手实测并输出分享链接。

### 第二步：导入客户端（菜单 `2`、`3` 或 `4`）

- **单条节点导入（菜单 `2`）**：复制终端输出的单节点分享链接，直接在客户端“从剪贴板导入”。
- **本地导出文件（菜单 `3`）**：在 `/etc/nodelite/exports/` 生成 `flclash.yaml`、`singbox.json`、`links.txt` 和 `subscription.txt`，可通过 SSH 文件面板下载后直接导入对应客户端。
- **开启在线自动更新订阅（菜单 `4`）**：
  1. 选择 `4` → `1`，确认订阅访问地址（IP 或域名）及端口（需与 SSH 和节点端口区分），选择传输方式（`HTTP` 或 `HTTPS`）。
  2. 开启后获得订阅 URL，将其粘贴至客户端“添加订阅 / 配置”中即可自动更新，后续增删、改名或修改端口均会自动同步。

---

## 中转功能使用说明（三种中转与救援方式）

NodeLite 提供三种不同定位的中转方式，可根据实际情况单独或组合使用：

### 方式 A：第三方机场订阅中转（推荐用于被墙 IP 救援与提速）

**适用场景**：VPS 公网 IP 的国内直连被阻断或严重丢包，但不想受限于 Cloudflare 免费节点的带宽限速，希望通过自备的高速低价机场作为前置跳板，经由自己的 VPS 落地出口（保留 VPS 原生 IP 与解锁能力，且无需安装 `cloudflared`，不额外占用 VPS 内存）。

**操作步骤**：
1. 在菜单 `4` 选择 `6`（或在菜单 `15` 选择 `1`），粘贴你的第三方机场订阅链接（支持 Base64 节点列表、纯文本链接或 Clash YAML 格式，也支持 `nl external --airport-url "https://..."` 命令行操作）。
2. 输入简称（如 `机场`）及可选的节点过滤关键词（如 `香港|日本|新加坡`），并选择要中转连接的本机 VPS 节点（默认包含全部本机节点，如 `VLESS Reality`）。
3. 选择同步方式：
   - **VPS 解析写入订阅**（默认推荐）：由服务器解析机场节点写入 `flclash.yaml` 与 `singbox.json`，同时兼容 FlClash / Mihomo 与 Sing-box，且即使机场订阅域名在国内被屏蔽也能正常获取；后续可通过菜单 `15` → `2` 一键刷新机场节点。
   - **Clash `proxy-providers` 实时拉取**：当机场拦截海外机房 IP 导致 VPS 无法直接拉取时自动回退至此模式（也可手动选择），由本地 FlClash / Clash Verge / Mihomo 客户端直接定时更新机场节点列表，并自动通过 `dialer-proxy` 转发连接本机 VPS。
4. 客户端刷新订阅（或导出配置）后，在「节点选择」中选中 `🔗 机场中转 → 你的节点` 即可高速连接，还可在「🛫 机场前置」策略组自由切换机场地区或保持自动测速。

**使用前提与机场端口说明**：
- **前置机场需允许出站连接你的 VPS 节点端口**：部分低价机场在服务器端限制了出站端口，仅放行 `80`、`443`、`8080` 等常见网页端口而屏蔽高位随机端口。
- 如果是**普通独立 IP 的 VPS**，建议直接将节点建在 **`443`** 端口，可兼容几乎所有机场；如果是**共享 IP 的 NAT VPS**（公网端口通常为高位随机端口），需使用未限制出站高位端口的机场（若当前机场屏蔽了该高位端口，可换用另一家不限端口的机场，或改用下文“方式 B：Cloudflare 隧道中转”）。
- 建议过滤仅保留 `香港|日本|新加坡` 等低延迟近海节点作为前置，避免绕行欧美节点增加延迟。

### 方式 B：Cloudflare 隧道中转（免自备机场的免费兜底方案）

**适用场景**：手头没有其他代理或机场订阅，但 VPS 公网 IP 的国内直连 TCP 端口被阻断、直连丢包严重，或机房限制普通端口 HTTP 订阅访问（只要 VPS 本身仍能访问外网，即使国内直连完全不通也可通过此方式恢复连接）。

**是否影响原生节点**：**完全不影响**。隧道服务仅对接在线订阅和 `VMess WebSocket` 备用节点；本机原有的 `VLESS Reality`、`Trojan`、`SS2022` 等原生节点依然走服务器自身公网端口直连，互不干扰。

**操作步骤**：
1. 在菜单 `1` 创建一个 `4. VMess WebSocket` 节点（仅需一条普通 TCP 端口，可作为备用通道与已有 `VLESS Reality` 共存）。
2. 打开菜单 `4` → `1` 开启本地订阅服务，随后根据需求二选一：
   - **推荐（永久固定地址）**：选择菜单 `4` → `2`，绑定自己在 Cloudflare 托管的域名（支持 Zero Trust Named Tunnel，无需开放公网入站端口；或使用 Cloudflare CDN Origin Rules 回源，零额外内存占用）。绑定后订阅与备用节点域名永久固定，重启服务器不会改变。
   - **临时使用（免域名）**：选择菜单 `4` → `3`，启动免域名临时隧道（`*.trycloudflare.com`）。程序会自动生成 `CF备用-香港极速1~5` 优选节点与对应的 HTTPS 订阅地址。**注意**：免费临时隧道在服务器或订阅服务重启后会重新分配域名，重启后需通过 `nl links` 查看并更新客户端里的订阅地址。
3. 在客户端中切换选中 `CF备用-香港极速1` 或 `香港极速2` 即可稳定连通（通常不建议选用最后一个`默认域名`节点）。

### 方式 C：多机单节点汇总与链式落地代理（前置入口 → 落地出口）

**适用场景**：手头有两台或以上 VPS，希望用国内直连速度快、延迟低的机器 A 作为“前置入口”，转发连接另一台直连较慢但解锁或 IP 质量更好的机器 B（“落地出口”），同时把多台机器汇总进同一个订阅地址管理。

**操作步骤**：
1. 在作为主管理机的 VPS 上打开菜单 `15`（或使用 `nl external` 命令）：
   - 选 `4`：粘贴另一台 VPS（机器 B）的单节点分享链接（支持 `vless`、`vmess`、`hysteria2`、`hy2`、`tuic`、`trojan`、`ss` 及 `socks5`/`socks` 各类参数；若上游 SOCKS5 不支持 UDP 转发，可在链接查询参数中附加 `?udp=0`），即可将其合并到当前在线订阅中；若仅希望该节点作为链式代理的最终落地出口而不单独暴露裸连接节点，可开启“仅作链式落地”选项（命令行加 `--relay-only`）。
   - 选 `5`：创建链式落地代理。按列表编号依次选择**前置入口节点**（机器 A，如中转速度稳定的 `HK-Hy2` 或 `HK-Reality`）和**落地目标节点**（机器 B），确认名称后自动生成内置中转链路的独立节点，无需手动区分“入口组/出口组”即可在同一列表内自由切换直连与链式落地。
2. 客户端刷新订阅即可使用：
   - Clash / Mihomo 系列客户端会自动生成带 `dialer-proxy` 字段的链式节点；
   - Sing-box 客户端会自动生成带 `detour` 字段的链式出站。

---

## 端口填写说明（独立 IP 与 NAT 服务器）

### 1. 独立 IP 服务器（普通 VPS）

拥有独立公网 IP 的服务器无需配置端口映射，节点的公网端口与内部监听端口相同。创建节点时程序会自动推荐未被占用的空闲端口，也可手动指定 `443` 或 `1024–65535` 范围内的端口。

### 2. 共享 IP 服务器（NAT VPS）

NAT 服务器通过服务商后台的“端口映射 / 端口转发”规则将公网端口转发至内部端口。配置前请先核对服务商后台映射表中的**协议类型（TCP / UDP）**、**外部（公网）端口**与**内部（内网）端口**：

| 端口用途 | 要求协议类型 | 服务商后台外部端口（示例） | 服务商后台内部端口（示例） | 填写说明 |
| :--- | :--- | :--- | :--- | :--- |
| **SSH 远程登录** | TCP | `23932` | `22` | 仅用于 SSH 登录服务器，切勿填入节点或订阅配置（程序会自动检测并拦截） |
| **代理节点（TCP 类）** | TCP | `53440` | `10086` | 适用于 VLESS Reality、VMess、Trojan、Shadowsocks 2022；节点公网端口填 `53440`，内部端口填 `10086` |
| **在线订阅服务** | TCP | `40187` | `20000` | 需单独占用一条不同于节点和 SSH 的 TCP 映射；订阅公网端口填 `40187`，内部端口填 `20000` |
| **代理节点（UDP 类）** | UDP | `20381` | `28443` | 仅在服务商后台明确提供 UDP 映射时使用，适用于 Hysteria2、TUIC |

**配置注意事项：**

1. **协议与映射类型对应**：VLESS Reality、VMess、Trojan、Shadowsocks 2022 使用 TCP 传输；Hysteria2、TUIC 使用 UDP 传输。部分 NAT 服务器默认仅提供 TCP 转发，若后台未标明支持 UDP 映射，请优先选择 `VLESS Reality` 等基于 TCP 的协议。
2. **公网端口与内部端口成对填写**：同一条转发规则中的外部端口与内部端口需一一对应填写，不可将不同规则行的端口混用。
3. **节点与订阅端口分离**：代理节点与在线订阅属于两个独立服务，需分别使用不同的端口映射规则。

---

## 菜单功能与常用命令对照

输入 `nl` 或 `NL` 打开主菜单后，共有 16 项功能：

| 菜单编号 | 功能说明 | 对应命令行快捷指令 |
| :--- | :--- | :--- |
| `1` | 创建节点（支持环境检测、端口映射引导、Reality SNI 测速优选与出站实测） | `nl add --host ... --port ...` |
| `2` | 查看与复制所有单节点链接、外部汇总节点、链式代理及在线订阅 URL | `nl links` |
| `3` | 导出 `flclash.yaml`、`singbox.json`、`links.txt`、`subscription.txt` 至本地目录 | `nl export` |
| `4` | 开启或管理在线订阅服务与中转救援（HTTP/HTTPS、流量与到期显示 `nl billing`、令牌重置、Cloudflare 隧道、机场订阅中转） | `nl sub ...` / `nl billing ...` |
| `5` | 对所有已配置节点执行服务器端真实协议连通性自测 | `nl test` |
| `6` | 查看各进程内存占用明细、证书剩余天数、端口监听状态及四步断连排查 | `nl doctor` |
| `7` | 修改节点名称（保留原有 UUID、密码、密钥与端口） | — |
| `8` | 修改节点内部监听端口或 NAT 公网端口（自动更新防火墙规则） | `nl port --node 名称 --port 新端口` |
| `9` | 删除指定节点（删除最后一个节点后自动停止对应服务） | — |
| `10` | 检测、备份并清理旧版残留服务（自动区分归属，避免误停第三方服务） | `nl legacy` |
| `11` | 校验或升级 `sing-box` 核心（SHA-256 校验、配置预检、失败自动回滚） | `nl upgrade-core` |
| `12` | 恢复至上一版保存的节点配置 | `nl rollback` |
| `13` | 重启 NodeLite 核心与订阅服务 | `nl restart` |
| `14` | 卸载 NodeLite 服务（配置目录自动重命名备份，不删除其他无关程序） | — |
| `15` | 机场订阅中转连接本机 VPS、汇总其他 VPS 外部节点（含 `socks5` 与 `--relay-only`）及 `dialer-proxy` / `detour` 链式代理 | `nl external ...` |
| `16` | 从 GitHub 拉取最新版本并校验 SHA-256 在线更新（不中断正在运行的节点） | `nl update` |

---

## 连接异常排查说明（`nl doctor`）

当客户端无法连接节点时，在终端运行 `nl doctor` 可按以下四步快速定位原因：

1. **内部协议自测失败**：检查服务器出站网络、DNS 设置或更换 Reality 伪装域名。
2. **SSH 可以直连，但节点端口不通**：核对服务商后台的 NAT 映射表（确认公网端口与内部端口未填反、协议类型 TCP/UDP 一致）以及云安全组 / 系统防火墙放行状态。
3. **内部自测通过，经海外代理测试节点端口也通，但本地直连 SSH 与节点端口全部超时（即使 Ping 仍通）**：说明服务器公网 IP 的跨境 TCP 直连已被阻断，节点配置本身正常；可在服务商后台更换 IP，或按上文“方式 A（机场订阅中转）”或“方式 B（Cloudflare 隧道）”恢复使用。
4. **Hysteria2 / TUIC 节点不通**：确认服务商 NAT 转发规则与系统防火墙均已放行 UDP 协议，而非仅放行 TCP。

---

## 个人自定义与二次配置说明

NodeLite 支持按个人网络环境与使用习惯进行多层级定制，互不冲突：

1. **命令行与菜单参数定制（无需修改源码）**：
   - 自由组合六种服务端入站协议、监听端口、Reality SNI 伪装域名与订阅端口。
   - 通过 `nl external --uri "..." --relay-only` 与 `nl external --front ... --exit ... --name "..."` 自定义链式入口与隐藏裸节点，使客户端订阅列表仅呈现精简的直连与内置中转节点。
   - 通过 `nl billing --total-gb ... --expire ...` 自定义订阅流量配额、到期日期及网卡实时增量累计方式。
   - 通过订阅 URL 参数 `?flag=classic`、`?flag=singbox`、`?flag=links` 按客户端需要切换返回格式。
2. **源码级规则与模板定制（个人 Fork / 二次开发）**：
   - 分流规则与客户端策略组定义位于 [terminal/protocols.py](terminal/protocols.py)（内联直连规则 `CHINA_DIRECT_RULES`、`.mrs` 规则集清单 `RULESET_SPECS`、Clash 策略组结构 `clash_config` 与 Sing-box 配置生成 `singbox_client_config`）。
   - 服务管理、订阅 HTTP/HTTPS 服务端点与在线更新源地址（`GITHUB_RAW_BASE`）位于 [terminal/runtime.py](terminal/runtime.py)。
   - 修改完成后，运行 `python -B terminal/build.py` 即可重新生成单文件安装包 `dist/nodelite.run` 及 `dist/nodelite.run.sha256`；若需从个人 Fork 仓库执行 `nl update` 热更新，只需同步调整 `terminal/runtime.py` 中的 `GITHUB_RAW_BASE` 后提交构建产物即可。

---

## 版本更新记录（v0.3.1 – v0.3.7）

- **v0.3.7**：将 Clash 配置内 `url-test`、`fallback` 与 `proxy-providers` 健康检查地址统一由 `http://www.gstatic.com/generate_204` 改为 `https://www.gstatic.com/generate_204`，解决 Mihomo 二次响应超时及明文 HTTP 测速失败问题；新增 `socks5://...?udp=0` 参数解析以兼容不支持 `UDP ASSOCIATE` 的上游代理。
- **v0.3.6**：新增外部节点 `relay_only`（命令行 `--relay-only` 与菜单 `15 → 4` 交互开关），支持仅作为链式落地使用而不单独暴露裸节点，优化客户端单列表切换体验。
- **v0.3.5**：新增 `socks5://` / `socks://` 及 Clash YAML `type: socks5` / `type: socks` 外部节点与 `dialer-proxy` / `detour` 链式落地支持；新增 Clash `.mrs` 规则集与 DNS 策略组引用一致性单元测试。
- **v0.3.4**：首次交互开启在线订阅时增加可选的流量配额与到期时间配置引导。
- **v0.3.3**：新增 `nl billing` 命令、菜单 `4 → 7` 管理界面及网卡流量实时增量统计，在订阅响应头输出 `Subscription-Userinfo`。
- **v0.3.2**：支持自动同步 19 组 MetaCubeX `.mrs` 二进制规则集并在本地订阅端分发缓存，支持按 `User-Agent` 自适应或 `?flag=classic` 回退传统规则。
- **v0.3.1**：修复 `198.18.0.0/16` Fake-IP 直连规则陷阱、系统联网检测（NCSI / Captive）DNS 分流及 TUN 热点断网问题；新增「AI与干净出口」分流策略组。

---

## 目录结构

```text
NodeLite/
├── .github/workflows/ci.yml     # GitHub Actions 自动化测试与 Release 构建流程
├── dist/
│   ├── nodelite.run             # 自包含 Linux 安装包（由 terminal/build.py 生成）
│   └── nodelite.run.sha256      # 安装包 SHA-256 校验文件
└── terminal/
    ├── nodelite.py              # 终端交互菜单与命令行入口
    ├── protocols.py             # 六协议配置生成、URI 解析、分流规则与多格式订阅构建
    ├── runtime.py               # 事务提交与回滚、协议自测、订阅服务、核心升级与系统诊断
    ├── install.sh               # Linux 环境检测与安装脚本模板
    ├── build.py                 # 确定性打包脚本
    ├── README.md                # 终端工具补充说明与设计取舍
    └── tests/
        ├── test_terminal.py     # 单元与事务集成测试套件
        └── live_protocols.py    # Linux 本地回环六协议隔离实测脚本
```

---

## 构建与测试

在项目根目录下执行以下命令可重新构建安装包并运行测试套件：

```sh
python -B terminal/build.py
python -B -m unittest discover -s terminal/tests -v
```

更多关于服务目录、旧版本迁移与架构设计的说明，请参阅 [terminal/README.md](terminal/README.md)。
