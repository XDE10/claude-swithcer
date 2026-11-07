# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

\`native-hardening-2026-11-07\` 是原生 C++ 源码候选，不是已通过 Windows 生产验收的 EXE。PR #1 保持 Draft，main 不变。

## Windows PowerShell：只需同步并运行

无需下载 ZIP、修改 core.autocrlf、执行 checkout-index 或清理 Git 索引。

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
    if ($LASTEXITCODE -ne 0) { throw '切换修复分支失败' }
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

## 为什么不会再被 CRLF/LF 转换影响

- SOURCE_MANIFEST.json 的校验对象是 Git commit 中的原始 blob。
- OneClick-Prepare.ps1 使用 \`git rev-parse HEAD:path\` 找到每个文件的 blob，再通过 \`git cat-file blob\` 的二进制标准输出读取原始字节。
- 哈希校验、内部 ZIP 打包都使用同一份 Git blob 字节；不读取 Windows 工作区文件内容。
- 因此不论本机 core.autocrlf、.gitattributes 或旧 checkout 是否把 .gitignore 改成 CRLF，准备器都不会把转换后的工作区字节误当成审查源文件。
- 内部事务更新器仍会对 ZIP 解出的原始字节做第二次 SHA-256 校验。

## 运行前与安全边界

- 先启动当前 Lite，并同时打开 Claude、Kiro，让脚本测量旧版内存。
- 脚本要求保存工作并退出 Claude/Kiro 后才更新源码。
- 不要手动删除 private/、当前 EXE 或配置文件。
- 该流程只更新源码并构建候选 EXE；不会替换生产 EXE，也不会修改 WFP 规则。
- 正式替换前仍须在这台 Windows 机器上通过内存不高于旧版且严格低于 20,000,000 bytes、WFP、DNS Client 代发、DoH、外部 IPv6、整进程挂起恢复及重启验收。
