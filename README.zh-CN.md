# AI Switcher Lite（Claude 桌面端 + FlClash + WFP 固定出口门控）

[English](README.md) | **简体中文**

一个极简、**失效即锁网（Fail-Closed）**的 Windows 原生 C++ 网络门控工具，用于让 **Microsoft Store 版 Claude Desktop** 只能通过 **FlClash** 的单一固定出口 IP 联网。

全程无常驻 Python / PowerShell 进程，内置 4 KB 独立看门狗，并支持 Store 版 Claude 自动升级后的无感清单刷新。

> **AI Agent 部署入口：** 如果你是通过 AI 编程助手（Antigravity / Claude Code / Codex / Cursor 等）来部署或维护本项目，请直接让 Agent 阅读 [`AGENTS.md`](AGENTS.md)。

---

## 工作原理

```text
Open-Claude.cmd / 开始菜单快捷方式
  └─ Windows 计划任务（\AISLite-Protected-Claude，最高权限，支持电池运行）
       └─ %ProgramFiles%\AISLite\windows\Lite-Hidden-TaskHost.vbs（无窗口调度）
            └─ %ProgramFiles%\AISLite\windows\Auto-Reconcile.ps1（一次性预检：自动发现新版 Store Claude、刷新清单、校验 WFP 锁）
                 └─ %ProgramFiles%\AISLite\bin\AISLiteNative.exe（原生 C++ 会话管理器与本地回环网关）
                      ├─ 127.0.0.1:17891 ──► FlClash 专用监听 127.0.0.1:17892 ──► 指定固定出站节点
                      ├─ 独立看门狗 bin/AISLiteWatchdog.exe（管理器卡死/挂起 8 秒内先锁 WFP 再强杀）
                      └─ Job Object（KILL_ON_JOB_CLOSE）托管 Claude Desktop（--proxy-server=http://127.0.0.1:17891）
```

### 核心安全机制
- **WFP 内核级锁网**：空闲或任何校验失败时，WFP 阻断 Claude 全部可执行文件及其 AppContainer SID 的所有 IPv4/IPv6 出站；放行期间也**仅允许** TCP 访问 `127.0.0.1:17891`。
- **解锁前四重硬校验**：`AISLiteNative.exe` 在解除 WFP 紧急锁之前，会依次校验：（1）无冲突遗留任务；（2）FlClash 当前生效的 `config.yaml` 中存在唯一监听 `ai-switcher-lite-in`（`127.0.0.1:17892`、`udp: false`）；（3）FlClash Controller API 处于 `rule` 模式、`ipv6=false`、TUN 与 `auto-route` 开启、`dns-hijack` 包含 `any:53`，且目标节点是具体出站节点（拒绝 `DIRECT` / 策略组）；（4）经 `17892` 访问 `api.ipify.org` 与 `ipinfo.io/ip` 两次出口 IP 都严格等于 `approved_ip`。
- **运行期巡检 + 8 秒看门狗兜底**：每 1 秒巡检 Controller（7 秒租约）、每 15 秒巡检出口 IP（35 秒租约）；若管理器异常卡死，独立看门狗会在 8 秒内**先重新上 WFP 锁，再终止管理器和 Claude 进程组**。
- **管理员所有的提权运行目录**：安装脚本只把任务宿主、协调脚本、管理器、看门狗、WFP helper 与可变状态部署到 `%ProgramFiles%\AISLite`，移除继承写权限、限制所有者权限、拒绝重解析点，并仅向任务用户授予读取/执行任务的权限；计划任务不会再访问可写源码目录。

---

## 目录结构（扁平单目录，零外层嵌套）

项目根目录是源码与编译目录；管理员安装脚本会把计划任务可达的完整运行时单独部署到 `%ProgramFiles%\AISLite`。源码目录中的个人配置与编译产物仍由 `.gitignore` 隔离。

```text
.
├── Open-Claude.cmd                  # 双击受保护启动 Claude
├── config.example.json              # 配置模板（不含任何隐私，供参考）
├── AGENTS.md                        # 给 AI Agent 看的自动化部署与安全红线规范
├── native/                          # 完整 C++20 / C 源码（session / policy / guard / watchdog / wfp_guard）
├── windows/
│   ├── Setup-ClaudeGuard.ps1        # 受保护运行时部署与计划任务初始化（需管理员权限）
│   ├── Build-Native.ps1             # MinGW-w64 原生编译脚本
│   ├── Auto-Reconcile.ps1           # 启动前自动发现新版 Store Claude 并校验 WFP 锁
│   ├── Lite-Hidden-TaskHost.vbs     # 计划任务无窗宿主
│   ├── Launch-Protected-Claude.vbs  # 静默启动脚本
│   ├── Wfp-Control.ps1              # 手动查看/上锁/解锁 WFP 规则工具
│   └── Verify-NativeTasks.ps1       # 校验运行时/任务 ACL、绑定及无常驻脚本进程
├── tests/                           # 源码契约测试、PowerShell 函数测试、看门狗集成测试
├── bin/                             # [不上传] 编译产物：AISLiteNative.exe / AISLiteWatchdog.exe / wfp_guard.exe
├── private/                         # [不上传] 本机配置 config.json 与进程清单 claude-manifest.txt
└── logs/                            # [不上传] 运行日志（native-lite.log）
```

---

## 快速上手（Windows 一键部署）

### 环境要求
- Windows 10/11，已安装 **Microsoft Store 版 Claude Desktop**（包家族名 `Claude_pzs8sxrjxfjjc`）。
- **FlClash** 正在运行，处于 **规则模式（Rule）**、已开启 **TUN**、已关闭 **IPv6**，且 `external-controller` 监听 `127.0.0.1:9090`。
- 已安装 **MinGW-w64**（`g++.exe` / `gcc.exe` 在 `PATH` 中）用于编译原生二进制。

### 1. 克隆仓库并编译原生二进制
```powershell
git clone https://github.com/XDE10/claude-swithcer.git AI-Switcher
cd AI-Switcher

# 首次编译（同时编译 wfp_guard.exe）：
.\windows\Build-Native.ps1 -Install -BuildWfpGuard
```
> **注意：** `native/guard.hpp`、`windows/Auto-Reconcile.ps1` 与 `windows/Wfp-Control.ps1` 会校验 `bin/wfp_guard.exe` 的 SHA-256 哈希。如果你是自行编译的 `wfp_guard.exe`，请把输出的新 SHA-256 同步填入上述三个文件，再执行一次 `.\windows\Build-Native.ps1 -Install` 重新生成 `AISLiteNative.exe`。

### 2. 在 FlClash 中添加专用监听端口（`127.0.0.1:17892`）
在 FlClash 中为当前激活的订阅配置一个 **脚本覆写（Script Overwrite）**，绑定到你的固定具体出站节点（不能是 `select` / `url-test` / `fallback` 等策略组）：

```javascript
function main(config) {
  // 把下面的 "AIS-Approved-IP" 替换为你订阅里的具体固定节点名，
  // 或在此处先向 config.proxies 注入一个名为 "AIS-Approved-IP" 的固定节点。
  config.listeners = (Array.isArray(config.listeners) ? config.listeners : [])
    .filter(x => x && x.name !== "ai-switcher-lite-in");
  config.listeners.push({
    name: "ai-switcher-lite-in",
    type: "mixed",
    listen: "127.0.0.1",
    port: 17892,
    udp: false,
    proxy: "AIS-Approved-IP"
  });
  return config;
}
```
> **提示：** FlClash 的脚本覆写是**按单个订阅配置绑定**的。以后你在 FlClash 中新增或切换到新订阅时，记得给新订阅也选上这个覆写脚本（界面内保存会自动热重载，无需关闭 FlClash）。

### 3. 一键初始化（管理员 PowerShell）
以**管理员身份**打开 PowerShell，在项目根目录执行：
```powershell
.\windows\Setup-ClaudeGuard.ps1 `
  -ApprovedIp "你的固定出口IPv4" `
  -ApprovedNode "AIS-Approved-IP" `
  -ControllerSecret "你的Controller密钥"
```
脚本会自动完成：
1. 自动识别本机 Store 版 Claude Desktop，生成 `private/config.json` 与 `private/claude-manifest.txt`；
2. 把完整运行时与状态复制到管理员所有的 `%ProgramFiles%\AISLite`，并验证所有 ACL；
3. 安装 fail-closed WFP 持久锁与基础规则；
4. 以受保护运行目录注册 `\AISLite-Protected-Claude`，任务用户仅有读取/执行权限（最高权限，且**默认允许使用电池启动、拔电不中断**）；
5. 自动运行受保护的 `AISLiteNative.exe --audit` 验证 FlClash、TUN、监听端口与固定出口 IP 全绿通过。

### 4. 启动 Claude
直接双击根目录的 `Open-Claude.cmd`（或用指向 `\AISLite-Protected-Claude` 的开始菜单快捷方式）即可受保护启动。

---

## 常用运维与排障命令

```powershell
# 仅跑启动前校验（不解锁 WFP、不打开 Claude）
& "$env:ProgramFiles\AISLite\bin\AISLiteNative.exe" --audit

# 只读查看当前 WFP 锁与基础过滤规则数
.\windows\Wfp-Control.ps1 -Mode Inspect -Root "$env:ProgramFiles\AISLite"

# 重新部署已编译产物并刷新受保护计划任务（需管理员）
.\windows\Setup-ClaudeGuard.ps1 -UpdateTaskOnly

# 运行自动化契约与函数测试
python -m pytest -q
.\tests\Test-AutoReconcile-Functions.ps1
```

---

## 安全与隐私说明
- 严禁提交 `private/`、`logs/`、`reports/`、`backups/` 或 `bin/*.exe`（`.gitignore` 已默认拦截）。
- 应用级 WFP 规则可彻底阻断 Claude 进程直连，但系统级 DNS Client 代理转发依赖 FlClash 的 TUN（`auto-route` + `dns-hijack: any:53`）。请始终保持 FlClash TUN 开启。
