AI Switcher Lite — GitHub 更新版（2026-11-07）
==========================================

GitHub 仓库：https://github.com/XDE10/claude-swithcer
审核分支：directory-root-ai-switcher-2026-11-07
项目目录：D:\AI-Switcher\
Git 检出目录：D:\AI-Switcher\source\

不再下载 ZIP。使用 Git 克隆/更新审核分支（放到单独的兄弟目录），然后在 D:\AI-Switcher\source 中运行：
  .\windows\OneClick-Prepare.ps1 -ProjectRoot 'D:\AI-Switcher'

一键准备脚本完成：校验源文件 SHA-256 →（双开时）记录当前旧版内存基线 → 等用户保存并关闭 Claude/Kiro → 备份、更新源文件 → 编译候选主程序和看门狗 → 生成报告。

这不是直接替换生产 EXE：不会修改当前运行的 AISLiteNative.exe/AISLiteWatchdog.exe， 不会修改 WFP，也不会上传 private、logs、reports、runtime 或备份。没有真实 Windows DNS/IPv6/DoH 验收数据，禁止宣布新版发布成功。

内存标准：Claude + Kiro 双开时，Lite 主进程、看门狗及辅助进程合计工作集峰值必须严格低于 20,000,000 字节，且不能比相同环境的旧版更占内存。历史 19.73 MB 不能作为新候选的证明。

注意：迁移前必须同步更新计划任务和 WFP manifests 中的旧绝对路径，并完成验证；不能只移动文件夹。

详细命令：docs/GITHUB_ONE_TIME.md
