# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

GitHub 的 `native-hardening-2026-11-07` 分支包含可审查的完整脱敏源码；这是**源码候选**，不是已经通过生产验收的 EXE。`main` 暂不合并。

## Windows PowerShell：复制这一整段运行一次

```powershell
$ErrorActionPreference = 'Stop'
$project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
$checkout = 'D:\AIS_Lite_Review\claude-swithcer'
$branch = 'native-hardening-2026-11-07'
if (-not (Get-Command git.exe -ErrorAction SilentlyContinue)) { throw '请先安装 Git for Windows。' }
if (Test-Path -LiteralPath (Join-Path $checkout '.git')) {
    if (@(git -C $checkout status --porcelain).Count -ne 0) { throw '仓库有未提交修改，请勿覆盖。' }
    git -C $checkout fetch origin $branch
    if ($LASTEXITCODE -ne 0) { throw 'GitHub fetch 失败' }
    git -C $checkout switch $branch
    if ($LASTEXITCODE -ne 0) { throw 'Git 分支切换失败' }
    git -C $checkout merge --ff-only "origin/$branch"
    if ($LASTEXITCODE -ne 0) { throw 'Git 快进更新失败' }
} elseif (Test-Path -LiteralPath $checkout) {
    throw "目标目录已存在，但不是 Git 仓库：$checkout"
} else {
    git clone --branch $branch --single-branch 'https://github.com/XDE10/claude-swithcer.git' $checkout
    if ($LASTEXITCODE -ne 0) { throw 'GitHub 克隆失败；请确认 Git 已认证' }
}
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $checkout 'windows\OneClick-Prepare.ps1') -ProjectRoot $project
if ($LASTEXITCODE -ne 0) { throw '预备流程未全部通过，查看项目 reports/github-once 中的报告' }
```

只需在提示时**保存工作并关闭 Claude 和 Kiro，然后按回车**。不要删除本地私密配置和原版 EXE。

## 这段命令做什么

- 从 GitHub 获取源文件，验证 `SOURCE_MANIFEST.json` 中所有文件的 SHA-256。
- 如果旧版 Claude 与 Kiro 已经双开，先记录 60 秒内存基线（仅采样，不保证所有短时峰值）。
- 两个应用退出后，调用事务化更新器备份并替换源码，不触碰 `private/`、现有 EXE 和 WFP 规则。
- 如果 MinGW-w64 工具链存在，在项目 `bin/` 生成 `AISLiteNative.next.exe` 和 `AISLiteWatchdog.next.exe` 候选文件。
- 保存报告到项目 `reports/github-once/` 和 `reports/native-build/`。

## 这段命令不会做什么

- 不会直接推广或替换正在工作的生产 EXE，也不会修改系统 WFP 策略。
- 不会凭历史 19.73 MB 断言新版本内存合格。
- 不会虚构 Windows DNS Client 代发、DoH、外部 IPv6 或整个管理器挂起后的实机通过记录。

生产替换必须完成真实 Windows 管理员验收、两个 EXE 的可靠回滚、双开低于 20 MB 且没有内存回归，以及独立网络出口抓包。出现失败则保留旧版。
