# Integration: mod page troubleshooting snippet

Suggested three-line block for a mod description / troubleshooting section
(adjust the link to your release page):

```markdown
### 崩溃 / 报错怎么反馈？
1. 不要直接贴几万行日志：下载 [re-log-triage](https://github.com/wdre9/re-log-triage/releases/latest) 的 `re-log-triage-windows-x64.exe`（单文件、无需 Python），双击后点“一键诊断”。
2. 页面会告诉你问题在哪、该找谁（模组作者 / REFramework / 环境），点“复制给我去提问”。
3. 把复制的卡片（以及 `reframework_crash.dmp`，如果自动发现已附带则无需手动上传）贴到反馈里即可。
```

What this buys both sides: reports arrive as an attributed evidence card
(verdict, confidence, top finding, evidence, suspect list without core
components such as `coreclr.dll`/`REFramework.NET.dll`, and `re2_framework_log.prev.txt`
/ dump already correlated by auto-discovery) instead of a raw multi-megabyte log.

If the log is from a custom/portable install outside Steam libraries, ask the
user to start the UI with the folder explicitly:
`re-log-triage.exe ui --scan-dir "D:\Path\To\GameFolder"`.
