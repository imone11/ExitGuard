# ExitGuard（出口卫士）

> **Windows 本地 AI 运行环境检测、三层极速防漏流与可回滚防护工作台**  
> 面向 **Claude / Claude Code / Claude Desktop、OpenAI / Codex、Gemini** 的桌面端、终端 CLI 与浏览器综合出口守护工具。

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-blue.svg)](#快速开始)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-green.svg)](#方式二从源码运行或自行打包)
[![Version](https://img.shields.io/badge/Version-v1.9.1-cyan.svg)](#版本演进记录)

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

### 漂移硬熔断（秒断旧连接，零浏览器数据破坏）
当检测到出口偏离你锁定的锚点（国家 / 州省 / 城市 / 精确 IPv4）或 TUN 掉线时，硬熔断按顺序执行：
1. 实时解析目标 AI 域名 IPv4 / IPv6，下发 `ExitGuard_Drift_KillSwitch_V4/V6` 出站阻断规则，**瞬间掐断 Chrome / 桌面端已经建立的 TCP 与 HTTP/3 QUIC 长连接**；
2. 写入 Windows `hosts` 阻断区块（`0.0.0.0` / `::`），并执行 **`ipconfig /flushdns`** 清空系统 DNS 缓存；
3. **绝对不强制重启浏览器，1 字节不删历史记录、书签、Cookie 或登录态**；
4. 点击 **「解除锁定」** 时，一键同步移除熔断防火墙规则、恢复 `hosts` 并刷新系统 DNS（兼容清理旧版 `EnvGuardWB` 遗留区块与规则）。

---

## 功能模块一览（5 大简洁页面）

### 1. 概览总控
- **电脑与终端全局体检**：第一时间展示终端/系统环境风险、多视角公网出口 IP、代理链路与负向探测结果，**不编造任何虚构的“IP 纯净度评分”或拍脑袋的 0-100 浏览器风险分**。
- **滚动时间窗口漂移 / 掉线统计**：按 **近 6 小时 / 近 24 小时** 滚动统计出口漂移与 TUN 掉线次数（自动淘汰 24 小时前的过期记录），支持卡片内一键切换 `6h / 24h` 与随时 **`清零`**。
- **真实外部浏览器同步**：桌面端不拿 Electron 自身内置窗口的语言/WebRTC 当作误报；点「在日常浏览器复检」在 Chrome/Edge 打开本地面板一次，真实浏览器的 WebRTC/时区/语言检测结果会自动同步回桌面端与导出报告。

### 2. 检测与负向探测
- **TUN 虚拟网卡识别**：完整支持 `sing-box` / WireGuard 分段默认路由（`0.0.0.0/1`、`128.0.0.0/*`）与 Clash/Mihomo 路由，并带 `route print -4` 兜底解析。
- **DNS 漏流与出口溯源 (UDP/53)**：区分「物理网卡直连 `223.5.5.5` 明文漏流」、「AI 域名代理校验 (`claude.ai`)」与「`whoami.akamai.net` 真实 DNS 出口溯源」，准确区分代理分流与真实漏流。
- **STUN UDP 双路径探测**：同时测试系统默认路由与**显式绑定物理网卡**（模拟真实 WebRTC 绕行行为）。
- **终端与本地 AI 环境体检**：
  - 检查 User / Process 级 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` 与 `git config --global` 代理目标端口是否真实可达；
  - 检查 `NODE_TLS_REJECT_UNAUTHORIZED`、自定义 CA、`TZ`、`LANG` 环境变量；
  - 准确以 UTF-8 读取 Windows 时区、系统区域与显示语言；
  - 识别代理内核并发状态（正确区分 `v2rayN` 标准 TUN 的 `xray.exe + sing-box.exe` 双核协同与多套代理客户端冲突）。

### 3. 出口锚定与规则
- **多视角出口一致性核验**：并行检测主出口、Cloudflare、Claude AI、ChatGPT 四个视角的真实出口 IP 与节点，一眼识别是否发生分流分裂。
- **出口锚定策略**：支持锁定 **国家 / 州省 / 城市 / 精确 IPv4**，配合后台 5s/10s 心跳与漂移硬熔断。
- **防护前 / 后基线对比**：一键记录防护前基线快照，直观对比防护前后风险变化。
- **AI 专用分流规则生成器**：一键生成覆盖 Claude / OpenAI / Gemini 与 QUIC 拦截的 Clash / FlClash / Mihomo **YAML 规则**与 **JS 覆写脚本**。

### 4. 本机防护与修复
- **运行期自动防漏流开关**：自由勾选 QUIC (`UDP 443`)、STUN UDP、物理网卡防直连 AI 与 IPv6 阻断策略；软件关闭时自动撤销。
- **可回滚系统时区对齐**：根据当前出口 IP 所在时区一键对齐 Windows 系统时区，修改前自动保存原始时区快照。
- **受管隔离浏览器（免管理员）**：使用独立临时资料目录拉起本机 Chrome/Edge，自动附加 `--lang=en-US`、`--disable-quic`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`，不污染日常浏览器。
- **防误连锁定与快照回滚台账**：每次修改 `hosts` 或系统时区前均在 `.data/backups/` 自动留档，随时可一键还原。

### 5. 复盘报告与清洗
- **4 大类脱敏健康复盘报告**：汇总网络链路、终端/浏览器、本机 AI 客户端（含近 14 天 Claude 日志只读线索扫描）与近 24 小时稳定性溯源，一键导出自动脱敏 IP 与主机名的 Markdown 报告（`exitguard-report-YYYY-MM-DD.md`）。
- **本地二进制元数据清洗**：纯 Node.js 本地剥离 **PNG / JPEG / PDF** 中的 EXIF、XMP、软件名与中文路径指纹（PDF 采用原地字节抹除，保持 `xref` 偏移完整不损坏文件）。

---

## 快速开始

### 方式一：直接运行 Windows 便携版（普通用户推荐）
1. 前往 [Releases 页面](https://github.com/1259133173one11-sudo/ExitGuard/releases/latest) 下载单文件便携版 **`ExitGuard-Portable-1.9.1.exe`**，或下载绿色压缩包 **`ExitGuard-v1.9.1-win-x64.zip`** 解压后运行根目录的 `ExitGuard.exe`。
2. **右键 → 以管理员身份运行**（防火墙防漏流、hosts 熔断与时区对齐需要 Windows 管理员权限；非管理员模式仍可使用全部只读探测、报告导出、元数据清洗与隔离浏览器功能）。
3. 正常启动你自己的代理软件（如 `v2rayN` 或 `Clash Verge Rev` 的 TUN 模式），ExitGuard 会自动进入守护状态。
4. 点击右上角关闭按钮会**最小化到系统托盘**继续后台守护；右键托盘图标可「在浏览器中打开本地面板」、「以管理员身份重启」或彻底退出（退出时自动清除所有运行期防火墙规则）。

### 方式二：从源码运行或自行打包（开发者推荐）

**环境要求**：Windows 10 / 11 (x64)、Node.js `>= 20`

```powershell
# 1. 克隆仓库并安装依赖
git clone https://github.com/1259133173one11-sudo/ExitGuard.git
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
npm run build           # 构建生产前端至 dist/
npm run desktop:build   # 打包 Windows x64 便携 EXE（输出至 release/）
```

---

## 隐私、安全与可回滚承诺

- **纯本地回环运行**：后端仅监听 `127.0.0.1:3880`，校验 `Origin` 与随机生成的会话令牌 (`X-EnvGuard-Token`)，绝不暴露到局域网，无任何云端遥测或数据上传。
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
│   ├── index.mjs           # HTTP API、2s TUN 看门狗、5/10s 轻量心跳与启停生命周期
│   ├── probes.mjs          # TUN/分段路由、UDP 53 DNS、双路径 STUN、IPv6 与终端环境探测
│   ├── exitMonitor.mjs     # 多视角出口核验、漂移判定、IP 脱敏与时区映射
│   ├── protection.mjs      # 防火墙阻断、漂移秒断 Kill Switch、hosts 锁、时区与隔离浏览器
│   ├── healthAudit.mjs     # 4 大类复盘健康报告与脱敏 Markdown 生成
│   ├── clashRules.mjs      # Claude / OpenAI / Gemini 专用 Clash YAML & JS 规则生成
│   ├── metadataSanitizer.mjs # PNG / JPEG / PDF 本地二进制元数据清洗
│   └── state.mjs           # 本地状态持久化、24h 滚动窗口统计与快照备份
├── web/                    # React 19 + TypeScript + Vite 前端工作台
│   └── src/
│       ├── components/     # OverviewTab / ChecksTab / ExitRulesTab / ProtectionTab / AuditSanitizerTab
│       └── detection/      # 浏览器侧真实信号采集（WebRTC / 时区 / 语言 / UA）
├── scripts/                # 开发启动与桌面图标生成脚本
├── tests/                  # Node.js 单元测试
├── start.bat               # 一键本地启动脚本
├── start-admin.bat         # 一键以管理员身份启动脚本
├── LICENSE                 # MIT 开源协议
└── README.md
```

---

## 版本演进记录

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
