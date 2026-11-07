AI Switcher Lite — GitHub 更新版（2026-11-07）
==========================================

GitHub 仓库：https://github.com/XDE10/claude-swithcer
审核分支：native-hardening-2026-11-07
源码目录：D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly

不再下载 ZIP。使用 Git 克隆/更新审核分支（放到单独的兄弟目录），然后运行：
  .\windows\OneClick-Prepare.ps1 -ProjectRoot 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'

一键准备脚本完成：校验源文件 SHA-256 →（双开时）记录当前旧版内存基线 → 等用户保存并关闭 Claude/Kiro → 备份、更新源文件 → 编译候选主程序和看门狗 → 生成报告。

这不是直接替换生产 EXE：不会修改当前运行的 AISLiteNative.exe/AISLiteWatchdog.exe， 不会修改 WFP，也不会上传 private、logs、reports、runtime 或备份。没有真实 Windows DNS/IPv6/DoH 验收数据，禁止宣布新版发布成功。

内存标准：Claude + Kiro 双开时，Lite 主进程、看门狗及辅助进程合计工作集峰值必须严格低于 20,000,000 字节，且不能比相同环境的旧版更占内存。历史 19.73 MB 不能作为新候选的证明。

详细命令：docs/GITHUB_ONE_TIME.md
