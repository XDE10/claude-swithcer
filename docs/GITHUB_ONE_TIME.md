# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

\`native-hardening-2026-11-07\` 是原生 C++ 源码候选，不是已通过 Windows 生产验收的 EXE。PR #1 保持 Draft，main 不变。

## Windows PowerShell：同步后只运行一次准备脚本

不需要下载 ZIP，不需要手动修改 \`core.autocrlf\`，不需要删除 Git index，也不需要 \`git reset --hard\`。

~~~powershell
$ErrorActionPreference = 'Stop'
$checkout = 'D:\AIS_Lite_Review\claude-swithcer'
$project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
$branch = 'native-hardening-2026-11-07'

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
