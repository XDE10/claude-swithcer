# 一次性 GitHub 工作流（不下载 ZIP）

## 当前状态

\`native-hardening-2026-11-07\` 是原生 C++ 源码候选，不是已通过 Windows 生产验收的 EXE。PR #1 保持 Draft，main 不变。

## Windows PowerShell：完整复制执行

先确保 GitHub checkout 没有未提交修改。以下命令不使用 ZIP，也不使用 \`git reset --hard\` 或删除索引：

~~~powershell
$ErrorActionPreference = 'Stop'
$checkout = 'D:\AIS_Lite_Review\claude-swithcer'
$project = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
$branch = 'native-hardening-2026-11-07'

if (-not (Test-Path -LiteralPath (Join-Path $checkout '.git'))) {
    throw "GitHub checkout 不存在：$checkout"
}
if (@(git -C $checkout status --porcelain).Count -gt 0) {
    throw 'GitHub checkout 有未提交修改或未跟踪文件。先检查并备份，不要强制覆盖。'
}

# 关闭本仓库的自动换行转换；仓库 .gitattributes 的 * -text 是最终保障。
git -C $checkout config --local core.autocrlf false
if ($LASTEXITCODE -ne 0) { throw '设置 core.autocrlf=false 失败' }

git -C $checkout fetch origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git fetch 失败' }

git -C $checkout switch $branch
if ($LASTEXITCODE -ne 0) { throw '切换修复分支失败' }

git -C $checkout pull --ff-only origin $branch
if ($LASTEXITCODE -ne 0) { throw 'Git pull 失败' }

# 按仓库属性重新写出所有已跟踪文件；不删除索引、不触碰未跟踪文件。
git -C $checkout checkout-index --all --force
if ($LASTEXITCODE -ne 0) { throw '按仓库属性重新检出文件失败' }

if (@(git -C $checkout status --porcelain).Count -gt 0) {
    throw '重新检出后工作区仍不干净；停止，不运行准备脚本。'
}

Write-Host 'GitHub 最新提交：'
git -C $checkout log -1 --oneline

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $checkout 'windows\OneClick-Prepare.ps1') -ProjectRoot $project
if ($LASTEXITCODE -ne 0) {
    throw '源码准备或候选构建失败；查看项目 reports\github-once 中最新 JSON 报告。'
}
~~~

## 为什么这次不会再因 CRLF/LF 误报

- 清单记录的是每个 Git 文件的**原始字节**，不是统一 LF 的文本。
- 仓库新增了 \`.gitattributes\`：\`* -text\`，明确禁止 Git 对文件进行换行转换；这比只依赖某台机器的 \`core.autocrlf\` 设置更可靠。
- 本仓库同时设置 \`core.autocrlf=false\`，并用 \`git checkout-index --all --force\` 按新属性重新写出跟踪文件。
- \`OneClick-Prepare.ps1\` 对磁盘原始字节直接计算 SHA-256，并把同一批原始字节写入内部临时包；不再做任何 CRLF/LF 规范化。
- 内部事务更新器再次按相同原始字节校验 ZIP 内容。

## 运行前与安全边界

- 先启动当前 Lite，并同时打开 Claude、Kiro，让脚本测量旧版内存。
- 脚本要求保存工作并退出 Claude/Kiro 后才更新源码。
- 不要手动删除 \`private/\`、当前 EXE 或配置文件。
- 该流程只更新源码并构建候选 EXE；**不会替换生产 EXE，也不会修改 WFP 规则**。
- 正式替换前仍须在这台 Windows 机器上通过内存不高于旧版且严格低于 20,000,000 bytes、WFP、DNS Client 代发、DoH、外部 IPv6、整进程挂起恢复及重启验收。
