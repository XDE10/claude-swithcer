[简体中文](#ai-switcher-lite中文) · [English](#ai-switcher-lite)

# AI Switcher Lite（中文）

AI Switcher Lite 是面向 Microsoft Store 版 Claude Desktop 的 Windows 失效锁网工具。它通过 Windows 筛选平台（WFP）和 FlClash 专用监听，将 Claude 的联网出口限定为指定的固定 IPv4。

- 启动前，WFP 锁定清单中的 Claude 身份。受保护会话只允许通过 TCP 访问本地网关 `127.0.0.1:17891`，再转发到 FlClash 的 `127.0.0.1:17892`。
- 原生管理器在放行前校验专用监听、Controller 策略，并通过两个独立端点确认出口 IP。管理器失去响应时，独立看门狗先尝试恢复 WFP 锁，再终止管理器。
- 计划任务会在 Microsoft Store 更新后核对并刷新身份清单。提权运行的会话管理器和看门狗均为原生程序。Claude 使用同一账户经 UAC 过滤的中完整性桌面令牌。

在 [`b8c4e1e`][acceptance commit] 上执行的 [Windows 客体验收][Windows acceptance]确认了计划任务注册、官方 Claude MSIX 中完整性启动，以及管理进程挂起后看门狗恢复全部 18 条 WFP 锁网规则。

## 安装与启动

需要 x64 Windows 10 或 11、Microsoft Store 版 Claude Desktop（包家族名 `Claude_pzs8sxrjxfjjc`）、64 位 Windows PowerShell 5.1 或更高版本、启用 UAC 的交互式管理员账户，以及支持 C++20 的 x64 MinGW-w64。将同套工具链的 `g++.exe` 和 `gcc.exe` 加入 PATH。

1. 克隆仓库并编译原生程序。

   ```powershell
   git clone https://github.com/XDE10/claude-swithcer.git AI-Switcher
   Set-Location AI-Switcher
   .\windows\Build-Native.ps1 -Install -BuildWfpGuard
   ```

   构建会自动固定刚编译的 WFP 助手的 SHA-256。初始化会一并安装助手和哈希文件，无需编辑源码。

2. 在 [FlClash] 中选择规则模式，关闭 IPv6，开启 TUN、`auto-route` 与 `dns-hijack: any:53`，并在 `127.0.0.1:9090` 配置带令牌的 Controller。将[覆写脚本][override script]复制到 FlClash 并绑定当前订阅。把 `approvedNode` 改成具有预期固定出口 IP 的具体出站节点全名。每次切换订阅，都要给新订阅绑定覆写。

3. 用运行 Claude 的 Windows 账户打开**管理员 PowerShell**，从仓库根目录执行初始化。脚本会提示输入固定出口 IPv4 和 Controller 令牌。若生效的 YAML 位于 FlClash 默认路径以外，用 `-FlClashConfig` 指定路径。

   ```powershell
   .\windows\Setup-ClaudeGuard.ps1 -ApprovedNode 'AIS-Approved-IP'
   ```

   节点名须与覆写脚本一致。初始化会锁定 FlClash 核心的文件哈希。交互模式下通过 `-FlClashCorePath` 指定可信核心路径。服务模式下脚本核对已注册的 LocalSystem 助手。可信核心升级后重新执行完整初始化，未指定的参数沿用已有受保护配置。

   初始化将可信构建、本地配置和身份清单安装到仅管理员可写的 `Program Files\AI Switcher Lite`，再应用 WFP 锁和基础规则、注册 `\AISLite-Protected-Claude`，并运行原生预检。确认输出 `NATIVE_PREFLIGHT_OK` 后再启动。从旧的工作区部署迁移时，先关闭 Claude 并等待管理器和看门狗退出，再用原 FlClash 设置执行完整初始化。

4. 双击 [Open-Claude.cmd](Open-Claude.cmd) 触发受保护计划任务。可选的[静默启动器](windows/Launch-Protected-Claude.vbs)调用同一个任务。

## 维护与测试

```powershell
# 在管理员 PowerShell 中检查已安装运行环境和空闲时的 WFP 锁
$runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AI Switcher Lite'
& (Join-Path $runtime 'bin\AISLiteNative.exe') --audit
& (Join-Path $runtime 'windows\Wfp-Control.ps1') -Mode Inspect

# 为已有的 Program Files 受保护安装重新注册任务
.\windows\Setup-ClaudeGuard.ps1 -UpdateTaskOnly
.\windows\Verify-NativeTasks.ps1

# 先完成构建，pytest 才能运行原生看门狗测试
python -m pip install pytest
python -m pytest -q
.\tests\Test-AutoReconcile-Functions.ps1
.\tests\Test-ProtectedRuntime.ps1
```

预检验证过滤后的桌面令牌可用，并检查 Controller 策略和出口 IP。空闲时可单独检查 WFP，确认 `locked: True`。系统 DNS 转发依赖 FlClash TUN。请将 `private/`、`logs/`、`reports/` 和编译后的程序保留在本地。

部署细节见 [AGENTS.md](AGENTS.md)，自动化检查见 [Actions]，漏洞报告见[安全政策][security policy]，内置依赖的许可见[第三方声明][third-party notices]。项目代码采用 [MIT 许可证](LICENSE)。

# AI Switcher Lite

AI Switcher Lite is a fail-closed Windows network gate for Microsoft Store Claude Desktop. It uses Windows Filtering Platform (WFP) and a dedicated FlClash listener to restrict Claude to an approved fixed IPv4 exit.

- WFP locks the tracked Claude identities before startup. A protected session permits TCP to the local gateway at `127.0.0.1:17891`, which forwards to FlClash at `127.0.0.1:17892`.
- The native manager checks the dedicated listener, controller policy and exit IP through two independent endpoints before opening the session. A separate watchdog attempts to restore the WFP lock before terminating a stalled manager.
- The scheduled task reconciles the manifest after Microsoft Store updates. The elevated manager and watchdog are native executables. Claude uses the same account’s filtered, medium-integrity desktop token.

The [Windows guest acceptance][Windows acceptance] on [`b8c4e1e`][acceptance commit] confirmed task registration, medium-integrity launch of the official Claude MSIX, and watchdog restoration of all 18 WFP lock filters after suspending the manager.

## Install and launch

Use x64 Windows 10 or 11 with Microsoft Store Claude Desktop (package family `Claude_pzs8sxrjxfjjc`), 64-bit Windows PowerShell 5.1 or later, an interactive administrator account with UAC enabled, and an x64 MinGW-w64 toolchain with C++20 support. Put `g++.exe` and its companion `gcc.exe` on PATH.

1. Clone and build the native executables.

   ```powershell
   git clone https://github.com/XDE10/claude-swithcer.git AI-Switcher
   Set-Location AI-Switcher
   .\windows\Build-Native.ps1 -Install -BuildWfpGuard
   ```

   The build pins the SHA-256 of the helper it compiles. Setup installs the helper and its pin together, so you can continue without editing source files.

2. In [FlClash], set Rule mode, disable IPv6, enable TUN with `auto-route` and `dns-hijack: any:53`, and configure a token-protected controller on `127.0.0.1:9090`. Copy the [override script] into FlClash and bind it to the active subscription profile. Set `approvedNode` to the exact name of a concrete outbound node with the expected fixed exit IP. Bind the override to each profile you switch to.

3. Run setup from the repository root in an **Administrator PowerShell** window under the Windows account that uses Claude. Setup prompts for the approved exit IPv4 and controller token. If the active YAML is outside the default FlClash path, pass `-FlClashConfig` with that path.

   ```powershell
   .\windows\Setup-ClaudeGuard.ps1 -ApprovedNode 'AIS-Approved-IP'
   ```

   Use the same node name as in the override. Setup pins the running FlClash core by file hash. For interactive mode, pass the trusted executable path with `-FlClashCorePath`. For service mode, setup verifies the registered LocalSystem helper. Rerun full setup after a trusted core upgrade. Existing protected configuration supplies omitted settings.

   Setup installs the trusted build, local config and identity manifest under `Program Files\AI Switcher Lite` with administrator-only write access. It applies the WFP lock and baseline rules, registers `\AISLite-Protected-Claude`, and runs the native preflight audit. Confirm `NATIVE_PREFLIGHT_OK` before launching. To migrate a previous checkout-based installation, close Claude, wait for the manager and watchdog to exit, and run this full setup with your existing FlClash settings.

4. Double-click [Open-Claude.cmd](Open-Claude.cmd). It starts the protected scheduled task. The optional [silent launcher](windows/Launch-Protected-Claude.vbs) starts the same task.

## Maintenance and tests

```powershell
# In Administrator PowerShell, check the installed runtime and idle WFP lock
$runtime = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AI Switcher Lite'
& (Join-Path $runtime 'bin\AISLiteNative.exe') --audit
& (Join-Path $runtime 'windows\Wfp-Control.ps1') -Mode Inspect

# Re-register a task for an existing protected Program Files installation
.\windows\Setup-ClaudeGuard.ps1 -UpdateTaskOnly
.\windows\Verify-NativeTasks.ps1

# Build first to include the native watchdog test
python -m pip install pytest
python -m pytest -q
.\tests\Test-AutoReconcile-Functions.ps1
.\tests\Test-ProtectedRuntime.ps1
```

The audit verifies that a filtered desktop token is available and checks controller policy and exit IP. Use the WFP inspection separately to confirm `locked: True` while idle. System DNS delegation relies on FlClash TUN. Keep `private/`, `logs/`, `reports/`, and built executables local.

See [AGENTS.md](AGENTS.md) for deployment details, [Actions] for automated checks, [security policy] for reporting, and [third-party notices] for bundled license terms. Repository code is licensed under the [MIT License](LICENSE).

[FlClash]: https://github.com/concord-net/FlClash/releases
[override script]: examples/flclash-override.js
[Actions]: https://github.com/XDE10/claude-swithcer/actions/workflows/auto-update-windows.yml
[Windows acceptance]: https://github.com/XDE10/claude-swithcer/actions/runs/46466757292
[acceptance commit]: https://github.com/XDE10/claude-swithcer/commit/b8c4e1e4d235742b21f0c931afcb0ad27d766c39
[security policy]: .github/SECURITY.md
[third-party notices]: third-party/README.md
