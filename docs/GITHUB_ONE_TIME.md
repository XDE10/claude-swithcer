# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

分支 \`native-hardening-2026-11-07\` 是原生 C++ 源码候选。它不是已经通过 Windows 生产验收的 EXE。PR #1 保持 Draft，main 不变。

## 已有 checkout：在 PowerShell 逐行粘贴也能执行

~~~powershell
$ErrorActionPreference = 'Stop'
$checkout = 'D:\AIS_Lite_Review\claude-swithcer'
$project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
$branch = 'native-hardening-2026-11-07'

if (-not (Test-Path -LiteralPath (Join-Path $checkout '.git'))) {
    throw "GitHub checkout 不存在：$checkout。首次使用请先运行 git clone --branch $branch --single-branch https://github.com/XDE10/claude-swithcer.git $checkout"
}

$origin = (& git -C $checkout remote get-url origin).Trim()
if ($LASTEXITCODE -ne 0 -or $origin -notmatch 'github\.com[:/]XDE10/claude-swithcer(\.git)?$') {
    throw "origin 不是目标仓库：$origin"
}
if (@(git -C $checkout status --porcelain).Count -gt 0) {
    throw 'GitHub checkout 有未提交修改。先备份/提交，不要强制覆盖。'
}

$currentBranch = (& git -C $checkout branch --show-current).Trim()
if ($currentBranch -ne $branch) {
    git -C $checkout switch $branch
    if ($LASTEXITCODE -ne 0) { throw '切换修复分支失败' }
}

git -C $checkout fetch origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git fetch 失败' }

git -C $checkout pull --ff-only origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git pull 失败' }

Write-Host '已同步 GitHub：'
git -C $checkout log -1 --oneline

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $checkout 'windows\OneClick-Prepare.ps1') -ProjectRoot $project
if ($LASTEXITCODE -ne 0) { throw '源码准备或候选构建失败；查看项目 reports\github-once' }
~~~

## 运行前

- 先启动当前正在使用的 Lite，并同时打开 Claude 和 Kiro，让脚本测量旧版基线。
- 脚本要求你保存工作并退出 Claude/Kiro 后才会更新源码。
- 不要手动删除 \`private/\`、当前 EXE 或配置文件。
- 脚本按 UTF-8/LF 规范化 Git 检出的文本行尾后校验 SHA-256，并把规范化后的文件打入内部临时包；因此兼容 Windows Git 的 \`core.autocrlf=true\`。

## 自动完成

1. 同步 GitHub 修复分支，不下载 ZIP。
2. 校验全部清单源码的规范化 SHA-256。
3. 采集旧版双开内存基线。
4. 备份并事务化更新项目源码。
5. 构建原生候选 EXE 和 WFP 测试探针。
6. 保存报告到项目内部。

## 不会自动做的事

- 不会替换当前生产 EXE。
- 不会修改 WFP 规则。
- 不会声称 19.73 MB 历史值就是新版实测。
- DNS Client 代发、DoH、外部 IPv6、整进程挂起恢复和重启验收仍需真实 Windows 测试。只有候选内存严格低于 20,000,000 bytes 且不高于旧版、并且所有安全测试通过，才允许正式替换。
