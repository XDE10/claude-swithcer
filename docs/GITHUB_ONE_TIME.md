# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

GitHub 的 \`native-hardening-2026-11-07\` 分支包含完整脱敏源码；这是**源码候选**，不是已经通过生产验收的 EXE。PR #1 保持 Draft，\`main\` 暂不合并。

## Windows PowerShell：只运行这一整段

\`\`\`powershell
$ErrorActionPreference = 'Stop'
$project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
$checkout = 'D:\AIS_Lite_Review\claude-swithcer'
$branch = 'native-hardening-2026-11-07'
$repoUrl = 'https://github.com/XDE10/claude-swithcer.git'

if (-not (Get-Command git.exe -ErrorAction SilentlyContinue)) { throw '请先安装 Git for Windows。' }
if (-not (Test-Path -LiteralPath $project -PathType Container)) { throw "项目目录不存在：$project" }

if (Test-Path -LiteralPath (Join-Path $checkout '.git')) {
    $origin = (& git -C $checkout remote get-url origin).Trim()
    if ($LASTEXITCODE -ne 0 -or $origin -notmatch 'github\.com[:/]XDE10/claude-swithcer(\.git)?$') {
        throw "现有 checkout 的 origin 不是目标仓库：$origin"
    }
    if (@(git -C $checkout status --porcelain).Count -ne 0) {
        throw 'GitHub checkout 有未提交修改。为避免覆盖，已停止。'
    }
    git -C $checkout fetch origin $branch
    if ($LASTEXITCODE -ne 0) { throw 'GitHub fetch 失败。' }

    git -C $checkout show-ref --verify --quiet "refs/heads/$branch"
    if ($LASTEXITCODE -eq 0) {
        git -C $checkout switch $branch
        if ($LASTEXITCODE -ne 0) { throw '切换修复分支失败。' }
    } else {
        git -C $checkout switch --track -c $branch "origin/$branch"
        if ($LASTEXITCODE -ne 0) { throw '创建本地跟踪分支失败。' }
    }
    git -C $checkout pull --ff-only origin $branch
    if ($LASTEXITCODE -ne 0) { throw 'Git pull --ff-only 失败；没有强制覆盖本地历史。' }
} elseif (Test-Path -LiteralPath $checkout) {
    throw "目标 checkout 目录已存在但不是 Git 仓库：$checkout"
} else {
    git clone --branch $branch --single-branch $repoUrl $checkout
    if ($LASTEXITCODE -ne 0) { throw 'Git clone 失败；请检查网络和 GitHub 登录状态。' }
}

$head = (& git -C $checkout rev-parse HEAD).Trim()
Write-Host "已同步 GitHub 分支 $branch，commit=$head"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $checkout 'windows\OneClick-Prepare.ps1') -ProjectRoot $project
if ($LASTEXITCODE -ne 0) { throw '源码准备/候选构建未全部通过。查看项目 reports/github-once 中最新报告。' }
\`\`\`

**运行前：** 保持旧版 Claude、Kiro 和 Lite 正常运行，让脚本先测旧版内存基线。脚本随后会要求你保存工作、关闭 Claude 和 Kiro，再继续。不要手动删除旧 EXE、\`private/\` 或任何配置。

## 自动完成的工作

1. 更新或克隆 GitHub 修复分支（本机无需下载 ZIP）。
2. 校验 GitHub 源码清单中的文件 SHA-256。
3. 采集旧版 Claude + Kiro 双开时的 Lite 内存基线。
4. 关闭应用后，在项目内备份并事务化更新源码。
5. 尝试构建 \`AISLiteNative.next.exe\`、\`AISLiteWatchdog.next.exe\` 和 WFP 回归探针。
6. 把报告保存在项目的 \`reports/\`、\`backups/\`、\`logs/\` 目录内。

## 安全边界

- 不会直接替换当前生产 EXE，不会修改 WFP 规则。
- 如果旧版内存基线无法采集、源码哈希不匹配、应用未退出或构建失败，会停止并留下报告。
- 19.73 MB 是历史数据，不是候选版本验收结果。
- 生产替换还需要 Windows 管理员验收、候选版本同口径内存对照（严格低于 20,000,000 bytes 且不高于旧版）、DNS Client/DoH/外部 IPv6 抓包和回滚验证。没有这些证据，不发布生产版本。
