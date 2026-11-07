AI Switcher Lite（原生 C++ 候选版）
=====================================

当前目标：
- Claude / Kiro 共用一个原生 C++ 会话管理器。
- 正常会话期间不常驻 Python 或 PowerShell 管理器。
- FlClash 是唯一代理出口；本地网关 127.0.0.1:17891 转发至 127.0.0.1:17892。
- 看门狗独立运行；主程序挂起时先恢复两组 WFP 锁，再结束主程序及受保护进程组。
- Lite 全部常驻进程工作集严格低于 20,000,000 字节。

当前版本状态：候选版，尚未获准正式替换。

入口：
Open-Claude.cmd / Open-Kiro.cmd
  -> 已配置的 AISLite-Protected-Claude / AISLite-Protected-Kiro 计划任务
  -> windows/Lite-Hidden-TaskHost.vbs
  -> bin/AISLiteNative.exe

不要把 legacy/Start-Lite.ps1 或 legacy/Lite-Task-Runner.ps1 注册成当前会话管理器。Python 模块仅保留作历史对照，不应在正常 Lite 会话中运行。

源码应用（不会替换 EXE，也不会修改 WFP）：
1. 将 ZIP 下载到 Downloads。
2. 在 Windows PowerShell 5.1 中执行以下命令：

  $project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
  $zip = Join-Path $env:USERPROFILE 'Downloads\AI_Switcher_Lite_native_hardened_2026-11-07_verified.zip'
  $stage = Join-Path $project 'runtime\apply-package'
  New-Item -ItemType Directory -Force -Path $stage | Out-Null
  Expand-Archive -LiteralPath $zip -DestinationPath $stage -Force
  & (Join-Path $stage 'Apply-NativeHardening.ps1') -PackageZip $zip -ProjectRoot $project

脚本会验证两个受保护任务仍指向原生 VBS 入口，检查所有文件 SHA-256，在项目 backups/ 下备份被覆盖文件，并将旧的活动路径 PowerShell 启动器隔离到备份。它不会改动 private/、bin 中现有 WFP helper、当前 EXE 或任何 WFP 规则。

构建：
在 Windows PowerShell 5.1 中运行：
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\Build-Native.ps1

构建仅生成：
  bin/AISLiteNative.next.exe
  bin/AISLiteWatchdog.next.exe
  tests/AISLiteWfpRegression.exe

不会安装、修改 WFP 或替换当前版本。

验收：
右键以管理员身份运行 tests/Run-NativeAcceptance.cmd。
验收前保存工作并退出 Claude、Kiro。脚本会检查 WFP、双开启动、17 项隔离探针、整个管理器挂起后的看门狗接管，以及内存门槛；无论通过或失败，都会先核对两组 WFP 锁，再恢复两份原有二进制；DNS/IPv6/DoH 验收前禁止自动正式替换。

重要未完成项：
- Windows DNS Client 代发验证尚未通过。
- 外部 IPv6 / DoH 真实出站验证尚未完成。
- 本次审查环境不能代替目标 Windows 主机进行原生构建、WFP 故障注入或正式版本替换。
- 不能仅凭历史 17 项 WFP 测试或 19.73 MB 历史峰值宣布正式版合格。

所有日志、报告、运行状态和备份均应保留在项目根目录下的 logs/、reports/、runtime/、backups/。

GitHub 完整源码发布（不会读取或上传 private、logs、runtime、reports、backups）：
  & (Join-Path $stage 'Publish-ReviewedSource.ps1') -PackageZip $zip -ProjectRoot $project

该步骤需要电脑上的 Git 已登录 GitHub 并具备仓库写入权限；提交至 native-hardening-2026-11-07 分支，不覆盖 main。


注意：Run-NativeAcceptance.cmd 当前是预验收，完成后恢复原版本。PREACCEPTANCE_PASS 不等于生产部署通过。
