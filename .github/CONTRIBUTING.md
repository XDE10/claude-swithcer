# Contributing / 贡献指南

Open an issue for ordinary bugs or proposals. Include your Windows version, PowerShell version, and the shortest steps to reproduce the issue. Remove controller secrets, node details, exit IPs, and local paths from any output you share. Follow the [security policy](SECURITY.md) for vulnerabilities.

Run the Windows build and tests listed in the [README](../README.md#maintenance-and-tests) before opening a pull request. Changes to the launcher, watchdog, or firewall must preserve the fail-closed requirements in [AGENTS.md](../AGENTS.md). Describe what you verified and any checks that require a configured Windows machine.

普通故障和改进建议可以发 Issue。请提供 Windows 和 PowerShell 版本、最短复现步骤，并从分享的输出中移除 Controller 密钥、节点信息、出口 IP 和本机路径。漏洞请按[安全政策](SECURITY.md)报告。

提交 PR 前，请运行[首页](../README.md#维护与测试)列出的 Windows 构建与测试。修改启动器、看门狗或防火墙时，须遵守 [AGENTS.md](../AGENTS.md) 中的失效锁网约束。请写明已验证的内容，以及哪些检查需要配置完成的 Windows 机器。
