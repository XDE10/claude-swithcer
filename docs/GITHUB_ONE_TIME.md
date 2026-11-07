# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

\`directory-root-ai-switcher-2026-11-07\` 是原生 C++ 源码候选，不是已通过 Windows 生产验收的 EXE。PR #1 保持 Draft，main 不变。

## 新目录布局与迁移前置条件

统一项目根目录为 `D:\AI-Switcher\`，GitHub 源码检出放在其子目录 `D:\AI-Switcher\source\`。因此：
- 运行中的项目文件、`bin\`、`private\`、`logs\`、`reports\`、`runtime\`、`backups\` 均归属 `D:\AI-Switcher\`。
- Git 工作树仅在 `D:\AI-Switcher\source\`；不要把整个项目根目录直接作为 Git clone 目标。
- `OneClick-Prepare.ps1` 的默认 `ProjectRoot` 已改为 `D:\AI-Switcher\`。

**重要：不能只把旧文件夹重命名或复制到新路径就直接启动。** 当前 Windows 计划任务动作、WFP manifest 中的可执行文件绝对路径、`private/config.json` 中的 FlClash 配置与应用 EXE 路径，都可能仍指向旧目录。必须先做路径盘点，再迁移/重建这些绑定并逐项验证。不要在这一步删除旧目录，也不要先解锁 WFP 规则。若任务或 manifest 仍引用旧路径，准备脚本会停止；这是预期的 fail-closed 行为。

## 先完成目录迁移盘点（只读）

在真正迁移到 D:\AI-Switcher 前，先运行新的只读盘点脚本。它会检查：
- 目标目录是否已经存在、是否有内容；
- private、bin、system 等目录及配置文件名；
- JSON 配置的属性名和路径类字段（不会输出 controller secret/token/password）；
- WFP manifest 中的应用身份路径及 WFP helper 的文件哈希；
- 两个受保护计划任务的完整动作；
- Claude/Kiro 的 MSIX、卸载注册表和当前进程路径；
- 项目文本文件中对旧根目录的引用。

它只写一份报告到旧项目的 reports\path-migration，不启动/结束应用，不修改任务，不调用 WFP helper，不修改防火墙，也不复制或删除文件。

~~~powershell
$ErrorActionPreference = 'Stop'
$checkout = 'D:\AIS_Lite_Review\claude-swithcer'
$project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
$target = 'D:\AI-Switcher'
$branch = 'directory-root-ai-switcher-2026-11-07'

if (-not (Test-Path -LiteralPath (Join-Path $checkout '.git'))) {
    throw "GitHub checkout not found: $checkout"
}
if (@(git -C $checkout status --porcelain).Count -ne 0) {
    throw 'GitHub checkout has local changes. Inspect them before switching branches.'
}
git -C $checkout fetch origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git fetch failed' }

git -C $checkout show-ref --verify --quiet "refs/heads/$branch"
$localBranchExists = ($LASTEXITCODE -eq 0)
if ($localBranchExists) {
    git -C $checkout switch $branch
    if ($LASTEXITCODE -ne 0) { throw 'Git branch switch failed' }
}
if (-not $localBranchExists) {
    git -C $checkout switch --track -c $branch "origin/$branch"
    if ($LASTEXITCODE -ne 0) { throw 'Creating tracking branch failed' }
}

git -C $checkout pull --ff-only origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git pull failed' }

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $checkout 'windows\Collect-DirectoryMigrationInventory.ps1') -ProjectRoot $project -TargetRoot $target
if ($LASTEXITCODE -ne 0) { throw 'Read-only migration inventory failed' }
~~~

把报告 JSON 的内容发回后，再生成正式迁移脚本。当前阶段不要移动旧目录、不要删除文件、不要修改任务或 WFP。

## Windows PowerShell：同步后只运行一次准备脚本

不需要下载 ZIP，不需要手动修改 \`core.autocrlf\`，不需要删除 Git index，也不需要 \`git reset --hard\`。

~~~powershell
$ErrorActionPreference = 'Stop'
$checkout = 'D:\AI-Switcher\source'
$project = 'D:\AI-Switcher'
$branch = 'directory-root-ai-switcher-2026-11-07'

if (-not (Test-Path -LiteralPath (Join-Path $checkout '.git'))) {
    throw "GitHub checkout 不存在：$checkout"
}
if (@(git -C $checkout status --porcelain).Count -ne 0) {
    throw 'GitHub checkout 有本地修改；先检查并备份，不要强制覆盖。'
}

git -C $checkout fetch origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git fetch 失败' }

$currentBranch = (git -C $checkout branch --show-current).Trim()
if ($currentBranch -ne $branch) {
    git -C $checkout switch $branch
    if ($LASTEXITCODE -ne 0) { throw '切换分支失败' }
}

git -C $checkout pull --ff-only origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git pull 失败' }

Write-Host 'GitHub 最新提交：'
git -C $checkout log -1 --oneline

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $checkout 'windows\OneClick-Prepare.ps1') -ProjectRoot $project
if ($LASTEXITCODE -ne 0) {
    throw '源码准备或候选构建失败；查看项目 reports\github-once 中最新 JSON 报告。'
}
~~~

## 旧版内存基线如何准备

准备脚本会自动检查并使用已安装的两个受保护计划任务：

- \`AISLite-Protected-Claude\`
- \`AISLite-Protected-Kiro\`

当当前原生 Lite 和两个客户端都未运行时，脚本会先检查计划任务确实指向当前安装目录的 \`windows\Lite-Hidden-TaskHost.vbs\`，再通过计划任务依次启动 Claude 和 Kiro。随后等待 \`AISLiteNative\`、\`AISLiteWatchdog\`、Claude 和 Kiro 四类进程全部出现，才开始采集 60 秒旧版内存基线。

如果发现 Claude 或 Kiro 已经打开、但原生 Lite 管理器没有运行，脚本不会结束或接管这些应用，而会停止并要求先保存工作、关闭两个应用后重试。

基线采集完成后，脚本会提示保存工作并退出 Claude/Kiro，确认旧版管理器和看门狗退出后，才更新源码。

## 为什么 CRLF/LF 不再影响审查哈希

- \`SOURCE_MANIFEST.json\` 和每个源码文件都从当前 Git commit 的原始 blob 读取。
- 使用 \`git rev-parse HEAD:path\` 解析 blob，再用 \`git cat-file blob\` 的二进制标准输出取得原始字节。
- 哈希验证和内部 ZIP 打包使用同一份原始 blob 字节，不读取经过 Windows checkout 转换的工作区文件。
- 内部事务更新器仍会对 ZIP 解出的原始字节执行第二次 SHA-256 校验。

## 安全边界

- 不会自动结束任何已经打开的 Claude/Kiro 进程。
- 源码更新前会备份受影响文件。
- 只更新源码并构建候选 EXE；不会替换生产 EXE，也不会修改 WFP 规则。
- 正式替换前仍须通过内存不高于旧版且严格低于 20,000,000 bytes、WFP、DNS Client 代发、DoH、外部 IPv6、整进程挂起恢复及重启验收。
