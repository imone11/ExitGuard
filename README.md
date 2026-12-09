# ExitGuard（出口卫士）

> **Windows 本地 AI 运行环境检测、三层极速防漏流与可回滚防护工作台**  
> 面向 **Claude / Claude Code / Claude Desktop、OpenAI / Codex、Gemini** 的桌面端、终端 CLI 与浏览器综合出口守护工具。

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-blue.svg)](#快速开始)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-green.svg)](#方式二从源码运行或自行打包)
[![Version](https://img.shields.io/badge/Version-v2.2.9-cyan.svg)](#版本演进记录)

---

## 为什么需要 ExitGuard？

使用 **Claude Code / Claude Desktop / Codex / Gemini** 时，即使已经开了代理软件（如 `v2rayN`、`Clash Verge Rev`、`FlClash` 的 TUN 模式），仍然常遇到几个隐蔽问题：

1. **UDP / STUN 与 HTTP/3 QUIC 绕行漏流**：桌面端 Electron 应用或未装防 WebRTC 插件的浏览器，可能绕过代理通过物理网卡发出 UDP STUN 或 QUIC 探测包，暴露真实本地公网 IP。
2. **TUN 虚拟网卡瞬间崩溃导致裸连**：代理软件崩溃或 TUN 网卡意外关闭的几秒到十几秒内，正在执行的终端命令或长连接可能瞬间回退到物理 Wi-Fi/以太网直连目标 AI 域名。
3. **节点暗中切换导致出口漂移**：代理节点自动故障转移或切换国家/地区时，长时间没有察觉，导致同一账号短时间内跨国/跨区频繁跳变。
4. **终端与系统环境隐性冲突**：残留的失效 `HTTP_PROXY` / `git` 代理死端口、系统时区与出口时区不符、截图/PDF 附件里携带中文路径与本机软件 EXIF 元数据。

**ExitGuard 的定位**：不做会与专业代理客户端打架的“第二套代理内核”，而是与你正在使用的专业代理软件（如 `v2rayN` / `Clash Verge Rev` TUN 模式）**各司其职、零冲突协同**——代理软件负责稳定的 TUN 与链式转发，ExitGuard 专注做**实测诊断、事前 0ms 防直连/防漏流、2 秒 TUN 看门狗与漂移秒断熔断**。

---

## 核心防护架构：三层极速防护

ExitGuard 所有网络防护规则均支持**随软件运行自动生效、退出软件强制清理不留残留**，且全程零限流、不破坏浏览器任何数据：

| 防护层 | 响应速度 | 工作机制 | 解决的核心风险 |
| :--- | :--- | :--- | :--- |
| **第 1 层：运行期事前防火墙** | **0 毫秒** | 以管理员启动 ExitGuard 时自动下发，**退出软件前同步等待全部清除**：<br>1. `ExitGuard_Block_QUIC_UDP443`：阻断出站 UDP 443，强制回落 TCP 443 走代理<br>2. `ExitGuard_Block_STUN_UDP`：阻断常见 STUN 端口（UDP `3478, 3479, 5349, 19302-19309`），**绝不误伤系统 DNS 53**<br>3. `ExitGuard_Block_Physical_Direct_AI_V4`：禁止物理网卡 IPv4 直接连接目标 AI 域名 IP，**不影响国内网站与正常 TUN 流量** | 1. 桌面端/无扩展浏览器通过物理网卡 UDP STUN 泄露真实 IP<br>2. TUN 虚拟网卡崩溃瞬间，**0 毫秒**拦截流量回退物理网卡裸连 AI |
| **第 2 层：本地 TUN 看门狗** | **2 秒内** | 纯本地内存轮询 `os.networkInterfaces()`（**0 网络流量、不联网、永不触发限流**），每 2 秒监测 TUN 虚拟网卡状态 | 代理客户端崩溃或误关 TUN 后，2 秒内立即告警并在开启硬熔断时自动合闸 |
| **第 3 层：轻量出口 IP 心跳** | **5～10 秒** | 默认每 **10 秒**（可选 **5 秒极速心跳**）仅请求 `cloudflare.com/cdn-cgi/trace`（约 150 字节，不消耗地理 API 额度、不高频刷 `claude.ai`）；**仅当出口 IP 真发生变化时**才触发完整地理归属核验与漂移判定 | 节点自动切换或服务商更换出口 IP 时，5～10 秒内发现并执行锚定熔断 |

### 漂移硬熔断、防抖与自动恢复（零浏览器数据破坏）
1. **防抖与未验证容错**：单次探测超时记为 `unverified` 仅记录不误杀；常规国家/地区/IP 漂移默认连续确认 **2 次**才合闸；**受限地区（CN/HK/RU 等，Fail-Closed 兜底，即使未设锚点）与 TUN 掉线保持即时秒断**。
2. **多维度秒断隔离**：实时解析目标 AI 域名真实公网 IP（支持 FakeIP 环境下自动过滤 `198.18.0.0/15` 并走 DoH 兜底解析），下发 `ExitGuard_Drift_KillSwitch_V4/V6` 与 **Per-App 桌面应用出站阻断（Claude / ChatGPT / Antigravity，绝不误伤浏览器与终端）**，同步写入 Windows `hosts` 阻断块并刷新系统 DNS。
3. **回归合规自动解锁 & WAL 零残留自愈**：所有系统变更前均先写入 `.data/journal.json`（WAL 事务账本）；切回合规节点连续稳定 2 次后支持**自动解除熔断**并弹出 **Windows 原生桌面 Toast 通知**；异常断电/强杀进程后下次启动自动清算残留，也可随时通过托盘菜单、运行 `npm run cli:restore` 或双击 `emergency-restore.bat` 一键零残留恢复网络。
4. **绝对不强制重启浏览器，1 字节不删历史记录、书签、Cookie 或登录态**。

---

## 功能模块一览（7 大专业页面）

1. **概览总控**：全局环境状态、公网出口与多视角一致性、主动漏流探测、近 `6h / 24h` 滚动漂移/掉线窗口、真实外部浏览器复检同步。
2. **检测与负向探测**：TUN 分段路由识别、UDP/53 探测（兼容 FakeIP）、默认与物理网卡双路径 STUN（支持 IPv4/IPv6 解码）、IPv6 暴露与终端代理/TLS 体检。
3. **防线与进程实况**：自动识别本机 AI 桌面端（含 Microsoft Store MSIX 与 `language_server.exe`、`resources\codex.exe`、`cowork-svc.exe` 等伴生联网引擎）与终端 CLI（穿透 npm 垫片直达原生 `claude.exe` / `codex.exe` / `agy.exe`），支持单应用一键隔离、孤儿进程清理与 MSIX 路径更新自动刷新。
4. **出口锚定与规则**：国家/州省/城市/精确 IPv4 锚定、分平台独立白名单（Per-Target 精准隔离）、防护前后基线对比、Clash / FlClash / Mihomo 规则与安全 JS 覆写脚本生成（自动补建缺失策略组与 DNS 兜底）。
5. **本机防护与防火墙**：运行期双栈（物理网卡 IPv4 + 公网 IPv6）防直连、QUIC / STUN 阻断、Per-App 独立程序（桌面端 + 伴生引擎 + 原生 CLI）防直连、防误连 hosts 锁定与受管隔离浏览器。
6. **系统环境与告警**：Windows 时区与地区 (GeoID) / 定位隐私可逆对齐、免 UAC 计划任务开机自启（新版便携包自动同步路径）、Windows DPAPI 加密 Webhook 远程告警（飞书/钉钉/Telegram/通用）与 WAL 账本零残留回滚。
7. **复盘报告与清洗**：4 大类脱敏健康复盘报告（导出 Markdown）与本地二进制元数据清洗（PNG / JPEG / PDF）。

---

## 快速开始

### 方式一：直接运行 Windows 便携版（普通用户推荐）
1. 前往 [Releases 页面](https://github.com/imone11/ExitGuard/releases/latest) 下载单文件便携版 **`ExitGuard-Portable-2.2.5.exe`**。
2. **右键 → 以管理员身份运行**（防火墙防漏流、hosts 熔断与时区对齐需要 Windows 管理员权限；非管理员模式仍可使用全部只读探测、报告导出、元数据清洗与隔离浏览器功能）。
3. 正常启动你自己的代理软件（如 `v2rayN` 或 `Clash Verge Rev` 的 TUN 模式），ExitGuard 会自动进入守护状态。
4. 点击右上角关闭按钮会**最小化到系统托盘**继续后台守护（托盘图标右下角带 **绿 / 黄 / 红** 实时状态点）；右键托盘图标可快速复检、一键零残留恢复或彻底退出（退出时自动清除所有运行期防火墙规则）。

### 方式二：从源码运行或自行打包（开发者推荐）

**环境要求**：Windows 10 / 11 (x64)、Node.js `>= 20`

```powershell
# 1. 克隆仓库并安装依赖
git clone https://github.com/imone11/ExitGuard.git
cd ExitGuard
npm install

# 2. 方式 A：直接启动本地网页版（自动打开 http://127.0.0.1:3880）
npm start
# 或直接双击根目录的 start-admin.bat（自动申请管理员权限启动）

# 3. 方式 B：开发模式（前端热更新 + 本机后端）
npm run dev

# 4. 方式 C：本地启动 Electron 桌面端
npm run desktop:dev
```

### 校验测试与打包便携 EXE

```powershell
npm run typecheck       # TypeScript 静态类型检查
npm test                # 运行 Node.js 单元测试
npm run cli:check       # 独立只读合规巡检 CLI (退出码 0=通过 / 2=异常 / 1=未验证)
npm run cli:restore     # 独立一键零残留应急恢复 CLI（亦支持双击 emergency-restore.bat）
npm run build           # 构建生产前端至 dist/
npm run desktop:build   # 打包 Windows x64 便携 EXE（输出至 release/）
```

---

## 隐私、安全与可回滚承诺

- **纯本地回环运行与外部请求透明**：后端仅监听 `127.0.0.1:3880`，强制校验 `Host`、`Origin` 端口、`Sec-Fetch-Site` 与随机生成的会话令牌 (`X-EnvGuard-Token`)，绝不暴露到局域网，**无作者云端遥测**（仅在出口检测时访问公共地理 IP 与 Cloudflare Trace 接口，且对同一 IP 启用 15 分钟本地缓存）。
- **绝不触碰敏感凭据**：不读取浏览器 Cookie、密码库、Token 或代理软件的订阅/节点密码库，不修改代理客户端自身配置。
- **100% 可逆与兜底恢复**：
  - 所有防火墙规则均带 `ExitGuard_` 前缀，退出应用自动清除；
  - 若遇到极端断电/强制杀进程残留，可随时在管理员 PowerShell 手动一键清理：
    ```powershell
    Get-NetFirewallRule -DisplayName "ExitGuard_*" | Remove-NetFirewallRule
    ```
  - 所有 `hosts` 写入均包裹在 `# >>> ExitGuard LOCK START` 与 `# <<< ExitGuard LOCK END` 之间，并在 `.data/backups/` 保留修改前完整快照。

---

## 项目目录结构

```text
ExitGuard/
├── electron/               # Electron 桌面主进程、preload、系统托盘与退出同步清理
├── server/                 # Node.js 本机回环服务与核心引擎
│   ├── index.mjs           # HTTP API、2s TUN/网卡看门狗、5/10s 轻量心跳与启停生命周期
│   ├── probes.mjs          # TUN/分段路由、IPv6、SOCKS5/HTTP 代理与终端环境探测
│   ├── dnsStunProbes.mjs   # UDP/53 DNS 与双路径 STUN (IPv4/IPv6 + FakeIP DoH) 探测
│   ├── ipUtils.mjs         # 公网路由 IP、FakeIP 与离线前缀纯函数工具
│   ├── exitMonitor.mjs     # 多视角出口核验、并发地理竞速+缓存、漂移判定与脱敏
│   ├── protection.mjs      # 双栈物理防直连、Per-App 隔离、漂移熔断、hosts 锁与应急恢复
│   ├── osAlignment.mjs     # 系统时区、地区 (GeoID)、免 UAC 开机自启与受管隔离浏览器
│   ├── managedApps.mjs     # 桌面端（MSIX + 伴生子引擎）与原生 CLI 穿透探测、进程与孤儿治理
│   ├── guardEngine.mjs     # 防抖、unverified 容错、Fail-Closed 与自动恢复状态机
│   ├── journal.mjs         # WAL 崩溃恢复事务账本
│   ├── webhookNotifier.mjs # DPAPI 加密远程告警（飞书/钉钉/Telegram）与重试队列
│   ├── healthAudit.mjs     # 4 大类复盘健康报告与脱敏 Markdown 生成
│   ├── clashRules.mjs      # Claude / OpenAI / Gemini 专用 Clash YAML & 安全 JS 覆写生成
│   ├── metadataSanitizer.mjs # PNG / JPEG / PDF 本地二进制元数据清洗
│   ├── cli.mjs             # 独立只读巡检 (--check) 与零残留应急恢复 (--restore) CLI
│   └── state.mjs           # 本地状态持久化、24h 滚动窗口统计与快照备份
├── web/                    # React 19 + TypeScript + Vite 前端工作台
│   └── src/
│       ├── components/     # Overview / Checks / ManagedApps / ExitRules / Protection / SystemAlerts / AuditSanitizer
│       └── detection/      # 浏览器侧真实信号采集（WebRTC IPv4+IPv6 / 时区 / 语言 / UA）
├── scripts/                # 开发启动与桌面图标生成脚本
├── tests/                  # Node.js 单元测试
├── start.bat               # 一键本地启动脚本
├── start-admin.bat         # 一键以管理员身份启动脚本
├── LICENSE                 # MIT 开源协议
└── README.md
```

---

## 版本演进记录

- **v2.2.9**：启动即护与开机 0 秒防裸连升级：
  - **打开软件自动开启环境防护**：统一启动期与手动激活逻辑，升级配置自动迁移启用 `autoSessionGuard`，解决首屏竞态与管理员检测在关闭 Server 服务时的误判，打开即进入已防护状态。
  - **退出/重启保持物理防直连常驻（开机 0 秒防裸连）**：默认启用 `persistAntiDirectOnExit`，退出软件或重启电脑时仅清理会话期规则（QUIC/STUN/IPv6），保留物理网卡及 Per-App 防直连规则，彻底堵死开机代理未就绪前桌面客户端与伴生服务抢跑裸连；手动点击「关闭防护并回滚」「清理全部托管规则」或运行 `emergency-restore.bat` 仍一键全量清空。
  - **受管应用防火墙标签可读性优化**：在「防线与进程实况」中直接标注每条 Per-App 规则对应的具体 `.exe` 程序名（如主程序与各伴生联网引擎），悬停可查看完整规则名与路径。
- **v2.2.5**：全面安全、双栈防护与工程化升级：
  - **桌面端伴生联网引擎 + 原生 CLI 穿透纳管**：自动识别并成组锁定 `language_server.exe`（反重力）、`resources\codex.exe` / `app\ChatGPT.exe` / `cua_node`（Codex 商店版）、`cowork-svc.exe`（Claude 桌面版），以及 npm 垫片下的原生 `claude.exe` / `codex.exe` / `agy.exe`，并支持 MSIX 商店版静默更新后自动刷新规则。
  - **双栈物理网卡防直连（IPv4 + 公网 IPv6）**：同步阻断物理网卡公网 IPv6 直连 AI 与 Per-App IPv6 绕过，并在物理网卡 IP 变更时自动刷新。
  - **探测准确度与本地安全加固**：修复本地回环 CORS 端口限制与 Host DNS Rebinding 校验；修复 FakeIP 下的 DNS/STUN 假阳性与离线 CN 前缀跨区误杀；引入 `untested` 未完成状态；WebRTC 与 STUN 均支持 IPv6 解析；地理查询改并发竞速 + 15 分钟 IP 缓存。
  - **体验细节**：全界面统一支持「隐藏 IP」、托盘图标动态绿/黄/红状态点、开机自启自动检测并同步新版便携包路径、Clash JS 覆写自动补建缺失策略组、后端拆分为 `ipUtils` / `dnsStunProbes` / `osAlignment` 模块。
- **v2.1.0**：进阶门禁与运维体验全面补齐：
  - **分平台独立白名单策略（Per-Target）**：支持为 Claude / OpenAI / Gemini 分别配置允许的 ISO 国家码与可选 IPv4 白名单；单平台越界时硬熔断仅精准隔离该平台域名与桌面应用，互不连坐。
  - **受管 GUI 进程可选终止（区分 GUI 与 CLI）**：严格白名单仅限 `claude.exe / ChatGPT.exe / Codex.exe / Antigravity.exe`，绝不误杀浏览器、终端、Node 或 IDE。
  - **Webhook 远程告警（DPAPI 加密 + 持久化重试队列）**：支持飞书（含 HMAC-SHA256 加签）、钉钉、Telegram 与通用 JSON Webhook，自动脱敏 IP 与主机名，失败自动指数退避重试。
  - **Windows 系统地区 (GeoID) 与定位隐私可逆对齐**：同步系统区域并可选关闭 Windows 定位服务访问权限（`ConsentStore\location=Deny`），写入备份与 WAL 账本随时一键回滚。
  - **免 UAC 计划任务开机自启**：注册 `ExitGuard_AutoStart` 最高权限登录任务，开机静默最小化到托盘守护。
- **v2.0.0**：核心安全与可靠性全面加固（借鉴业界门禁最佳实践）：
  - **P0 漏洞修复**：新增纯 Node.js **SOCKS5 代理探针**并**严禁代理失效时静默回退裸连**；修复 FakeIP (`198.18.0.0/15`) 导致物理网卡防直连与熔断 IP 失效问题（叠加 DoH 真实公网 IP 解析 + **Per-App AI 桌面应用出站隔离**）；新增 **Windows Defender 防火墙配置开关状态检测**与一键开启；升级 **Fail-Closed 受限区兜底**（未设锚点落入受限区也告警/熔断）与 **Claude/ChatGPT 多视角漂移联合判定**。
  - **P1 工程闭环**：引入 **WAL 崩溃恢复账本（`journal.json`）** 与启动自愈；新增独立应急 CLI（`server/cli.mjs --check / --restore`）与 `emergency-restore.bat`；上线 **熔断防抖 + `unverified` 容错 + 回归合规自动解锁** 状态机；接入 **Windows 原生桌面 Toast 通知（注册 AUMID、IP 自动脱敏）** 与动态托盘快捷复检/一键恢复。
- **v1.9.1**：概览卡片「漂移 / 掉线」计数从永久历史累计升级为 **近 6 小时 / 近 24 小时滚动时间窗口**，支持卡片内一键切换 `6h / 24h` 与手动 `清零`；复盘报告同步按近 24 小时评估。
- **v1.9.0**：回归极简零冲突架构——移除易与专业代理软件冲突的内置代理/第三方启停实验模块，专注做好与专业代理软件协同的实测诊断与三层防护。
- **v1.6.0**：上线三层极速防护（**0ms** 物理网卡防直连 AI + **2s** 零流量 TUN 看门狗 + **5s/10s** 轻量 Cloudflare Trace 心跳）。
- **v1.5.0**：正式定名 **ExitGuard（出口卫士）**，实现运行期自动下发 QUIC + STUN 防火墙阻断、退出前强制同步清理（移除误伤 DNS 的 UDP 53 阻断）。
- **v1.4.0**：漂移硬熔断升级为“实时解析 IP + 防火墙秒断已有长连接 + hosts 锁定 + `ipconfig /flushdns`”，零浏览器数据破坏。
- **v1.3.0**：聚焦电脑终端与系统全局环境，补齐终端代理/Git 死端口/TLS/CA/UTF-8 区域探测，消除 Electron 内置窗口误报，支持外部真实浏览器复检自动同步。
- **v1.2.0**：修复 `sing-box` 分段路由 (`0.0.0.0/1`) TUN 误报、UDP/53 代理劫持误报与物理网卡 STUN 漏报，彻底删除所有虚构分数与噪音项。

---

## 开源协议

本项目全部核心代码均为独立原创编写，遵循 [MIT License](./LICENSE) 协议开源。
