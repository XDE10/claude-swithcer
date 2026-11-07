# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

\`directory-root-ai-switcher-2026-11-07\` 是原生 C++ 源码候选，不是已通过 Windows 生产验收的 EXE。PR #1 保持 Draft，main 不变。

## 新目录布局与迁移前置条件

统一项目根目录为 `D:\AI-Switcher\`，GitHub 源码检出放在其子目录 `D:\AI-Switcher\source\`。因此：
- 运行中的项目文件、`bin\`、`private\`、`logs\`、`reports\`、`runtime\`、`backups\` 均归属 `D:\AI-Switcher\`。
- Git 工作树仅在 `D:\AI-Switcher\source\`；不要把整个项目根目录直接作为 Git clone 目标。
- `OneClick-Prepare.ps1` 的默认 `ProjectRoot` 已改为 `D:\AI-Switcher\`。

**重要：不能只把旧文件夹重命名或复制到新路径就直接启动。** 当前 Windows 计划任务动作、WFP manifest 中的可执行文件绝对路径、`private/config.json` 中的 FlClash 配置与应用 EXE 路径，都可能仍指向旧目录。必须先做路径盘点，再迁移/重建这些绑定并逐项验证。不要在这一步删除旧目录，也不要先解锁 WFP 规则。若任务或 manifest 仍引用旧路径，准备脚本会停止；这是预期的 fail-closed 行为。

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
