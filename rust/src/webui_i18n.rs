//! Bilingual UI template support: PAGE_HTML is authored in Chinese (with English
//! technical terms); English mode translates every user-facing string and sets
//! `<html lang="en">`. `?lang=zh|en` and `ui --lang zh|en` choose the language.
use crate::i18n::Lang;

pub fn localize_page(html: &str, lang: Lang) -> String {
    let code = lang.code();
    let base = html.replace("__UI_LANG__", code);
    if lang.is_zh() {
        return base.replace("<html lang=\"en\">", "<html lang=\"zh-CN\">");
    }
    let mut out = base.replace("<html lang=\"zh-CN\">", "<html lang=\"en\">");
    for (zh, en) in TRANSLATIONS {
        out = out.replace(zh, en);
    }
    out
}

/// Chinese -> English UI string pairs. Longer strings must precede their substrings.
pub const TRANSLATIONS: &[(&str, &str)] = &[
    ("时间线（结束前的最后变化） Timeline", "Timeline (last changes before the end)"),
    ("Wine +seh 轨迹 ", "Wine +seh trace "),
    ("已复制时间线。", "Timeline copied."),
    ("复制时间线", "Copy timeline"),
    ("无时间戳", "no timestamp"),
    (" · 证据基础：", " · basis: "),
    (" · 结论类型：", " · class: "),
    ("测试运行环境问题：", "Test run environment issue: "),
    ("不是被测代码失败，先按下面建议修好测试环境，再看测试结果。", "This is not a failure in the code under test; fix the test setup first, then judge the test results."),
    ("想和之前对比？把旧日志一起拖进页面，或在“手动选择文件”里选旧日志（正常时的日志），会自动做前后对比。", "Want a before/after comparison? Drop the older log as well, or pick it under \"Manual file selection\" (a log from a normal run); the report will compare them automatically."),
    ("title=\"中文\"", "title=\"Chinese\""),
    (
        "手动选择文件（可选）：拖入日志 / 旧日志 / 崩溃转储 / 两份配置",
        "Manual file selection (optional): drop a log / older log / crash dump / config pair",
    ),
    (
        "配置对比需要同时选择旧日志、当前日志、旧配置和当前配置。",
        "Config diff needs the older log, current log, older config and current config all selected.",
    ),
    (
        "re2_fw_config.txt（改动前 / 上次操作前；需同时提供旧日志和当前配置）",
        "re2_fw_config.txt (before the change / before the last action; also choose logs and current config)",
    ),
    (
        "re2_fw_config.txt（改动后；与旧配置配对生成配置变更证据）",
        "re2_fw_config.txt (after the change; paired with the older config for config-change evidence)",
    ),
    ("4. 可选：旧配置（对比用）", "4. Optional: older config (for comparison)"),
    ("5. 可选：当前配置", "5. Optional: current config"),
    ("'最新 Newest'", "'Newest'"),
    (
        "也可以一次拖入/选择多份文件（日志、含 prev/old/before 的旧日志、.dmp、两份 re2_fw_config.txt），会按文件名和时间自动分到对应格子。",
        "You can also drop/select several files at once (log, older log containing prev/old/before, .dmp, two re2_fw_config.txt files); they are assigned to the right slots by file name and modification time.",
    ),
    (
        "没有可分配的文件。",
        "No assignable files found.",
    ),
    ("'已自动分配：'", "'Auto-assigned: '"),
    ("'旧配置 '", "'older config '"),
    ("'当前配置 '", "'current config '"),
    ("'旧日志 '", "'older log '"),
    ("'崩溃转储 '", "'crash dump '"),
    ("'忽略 '", "'ignored '"),
    ("' 个非日志文件'", "' non-log file(s)'"),
    ("'，'", "', '"),
    (
        "个含 REFramework 文件的位置（最新在前），点“一键诊断”直接出结果。",
        " location(s) with REFramework files (newest first). Click \"Diagnose\" to get the result directly.",
    ),
    ("'无'", "'none'"),
    (
        "请重新选择文件。",
        "Choose files again.",
    ),
    (
        "展开完整证据卡文本（与报告一致，无需另开报告）",
        "Expand the full evidence card text (same as the report; no separate report needed)",
    ),
    (
        "没有自动找到 REFramework 日志。请用下方手动选择日志，或把游戏目录加入扫描（环境变量 RE_LOG_TRIAGE_SCAN_DIRS 或 --scan-dir）。",
        "No REFramework log was found automatically. Choose a log manually below, or add your game folder to the scan (RE_LOG_TRIAGE_SCAN_DIRS or --scan-dir).",
    ),
    (
        "完成上方诊断后，这里会直接显示报告里的汇总分析：关键事实、测试、崩溃转储、故障组、错误摘要、信号，以及完整证据卡文本 —— 不需要再单独打开报告或翻原始日志。",
        "After diagnosing above, this panel shows the report summary directly: key facts, tests, crash dump, fault groups, error digest, signals and the full evidence card text - no need to open or download a separate report.",
    ),
    (
        "双击打开后自动查找本机 Steam 游戏目录里的最新 REFramework 日志与崩溃转储",
        "Finds the newest REFramework log and crash dump in your Steam game folders automatically after launch",
    ),
    (
        "选择日志文件后点击“开始诊断”。（只有 dump 没有日志也可以诊断，把 dump 放到第 3 格）",
        "Choose a log file and click Diagnose. (A dump alone also works: drop it into slot 3)",
    ),
    (
        "已用“上次操作前的日志快照”作为基线：复现后重新诊断会自动对比，确认问题是否真的解决。",
        "Using the \"log snapshot from before the last action\" as baseline: re-diagnosing after reproducing compares automatically to confirm the problem is really gone.",
    ),
    (
        "（所有改动只是移动到 re_log_triage_backup 备份目录，不删除任何文件）",
        " (all changes only move files into the re_log_triage_backup folder; nothing is deleted)",
    ),
    (
        "搜索到位置（最新在前），点“一键诊断”直接出结果。",
        "Search result(s) with REFramework files (newest first). Click \"Diagnose\" to get the result directly.",
    ),
    (
        "崩溃了？告诉你先禁用哪个模组、不要删文件、怎么复测确认",
        "Crashed? Find out which mod to disable first, what not to delete, and how to confirm with a retest",
    ),
    (
        "我的模组为什么没加载 / 为什么抛异常 / 升版后为什么变了",
        "Why didn't my mod load, why does it throw, and what changed after an update?",
    ),
    (
        "已撤销并还原备份",
        "Backup restored",
    ),
    (
        "正在用操作前基线对比当前日志…",
        "Comparing the pre-action baseline with the current log…",
    ),
    (
        "请启动游戏复现一次，然后点“我已复现，重新诊断验收”确认是否解决。",
        ". Launch the game and reproduce once, then click \"I reproduced it - re-diagnose to verify\".",
    ),
    (
        "同时查询 Windows 事件日志（1026/1000）",
        "Also query Windows event log (1026/1000)",
    ),
    (
        "reframework_crash.dmp（挂到第一份日志；对比模式下挂到较新的日志）",
        "reframework_crash.dmp (attached to the first log; in compare mode to the newer log)",
    ),
    (
        "正常时的旧日志，用来发现回归 / 复测确认",
        "Older log from a normal run, used to spot regressions and confirm retests",
    ),
    (
        "2. 可选：拖入旧日志（前后对比）",
        "2. Optional: drop an older log (before/after comparison)",
    ),
    (
        "嫌疑人排序（一次只处理一个；先备份移出，可一键撤销）",
        "Suspects (handle one at a time; back up and move out first, undo is one click)",
    ),
    (
        "核心组件（REFramework/运行时自带，勿移出）",
        "Core components (bundled with REFramework/runtime - do not move out)",
    ),
    (
        "还缺哪些证据（能确认/排除结论）",
        "Missing evidence (to confirm or rule out the findings)",
    ),
    (
        "可执行建议 · 备份 → 复现 → 验收 → 可撤销",
        "Actionable steps · back up → reproduce → verify → undo",
    ),
    (
        "已自动对比游戏目录里的旧日志 re2_framework_log.prev.txt。",
        "Automatically compared against the older log re2_framework_log.prev.txt in the game folder.",
    ),
    (
        "没有旧日志/基线：本次仅做单次诊断。",
        "No older log / baseline: this is a single-run diagnosis.",
    ),
    (
        "已复制提问卡片，可直接粘贴到论坛/issue/聊天。",
        "Ask card copied - paste it into a forum post, issue or chat.",
    ),
    (
        "浏览器不允许自动复制，请展开下方卡片文本手动复制。",
        "The browser blocked clipboard access; expand the card text below and copy it manually.",
    ),
    (
        "复制失败，请手动选择文本复制。",
        "Copy failed; select the text manually.",
    ),
    (
        "1. 拖入日志（必填）",
        "1. Drop a log (required)",
    ),
    (
        "3. 可选：拖入崩溃转储",
        "3. Optional: drop a crash dump",
    ),
    (
        "纯本地运行（127.0.0.1），文件不离开这台电脑 · Offline, evidence-based triage. No Python needed.",
        "Runs locally only (127.0.0.1); files never leave this machine · Offline, evidence-based triage. No Python needed.",
    ),
    (
        "备份记录（最新在前）",
        "Backup records (newest first)",
    ),
    (
        "纯本地运行（127.0.0.1），文件不离开这台电脑",
        "Runs locally only (127.0.0.1); files never leave this machine",
    ),
    (
        "没有自动找到 REFramework 日志。请用下方手动选择日志，或把游戏目录加入扫描（环境变量 RE_LOG_TRIAGE_SCAN_DIRS 或 --scan-dir）。",
        "No REFramework log was found automatically. Choose a log manually below, or add your game folder to the scan (RE_LOG_TRIAGE_SCAN_DIRS or --scan-dir).",
    ),
    (
        "自动发现 · 一键诊断",
        "Auto-discovery · One-click diagnosis",
    ),
    (
        "正在查找本机游戏目录…",
        "Scanning local game folders…",
    ),
    (
        "重新扫描本机游戏目录",
        "Rescan local game folders",
    ),
    (
        "我是玩家 / I'm a player",
        "I'm a player",
    ),
    (
        "我是模组作者 / I'm a mod author",
        "I'm a mod author",
    ),
    (
        "你的模组/插件名：",
        "Your mod/plugin name:",
    ),
    (
        "例如 my_mod 或 my_mod.dll",
        "e.g. my_mod or my_mod.dll",
    ),
    (
        "还没有选择文件",
        "No file selected",
    ),
    (
        "开始对比诊断 Compare",
        "Compare logs",
    ),
    (
        "开始诊断 Diagnose",
        "Diagnose",
    ),
    (
        "隐藏用户名路径",
        "Hide user names in paths",
    ),
    (
        "汇总分析 Summary analysis",
        "Summary analysis",
    ),
    (
        "下载 HTML 诊断卡",
        "Download HTML diagnosis card",
    ),
    (
        "重新选择文件",
        "Choose files again",
    ),
    (
        "re-log-triage-rs · 证据驱动诊断 · 不删除任何文件 · 结论附置信度与证据",
        "re-log-triage · evidence-based diagnosis · never deletes files · verdicts include confidence and evidence",
    ),
    (
        "展开完整证据卡文本（与报告一致，无需另开报告）",
        "Expand the full evidence card text (same as the report; no separate report needed)",
    ),
    (
        "查看/手动复制提问卡片文本",
        "View / copy the ask card text manually",
    ),
    (
        "该找谁 · Who to contact",
        "Who to contact",
    ),
    (
        "复制给我去提问",
        "Copy ask card",
    ),
    (
        "诊断结论（按优先级）",
        "Findings (in priority order)",
    ),
    (
        "接下来做什么 What to do",
        "What to do",
    ),
    (
        "证据 Evidence",
        "Evidence",
    ),
    (
        "下一步 Next steps",
        "Next steps",
    ),
    (
        "复测清单 Retest checklist",
        "Retest checklist",
    ),
    (
        "[核心组件，勿移出] ",
        "[core component - do not move out] ",
    ),
    (
        "移出并备份（可撤销）",
        "Move out & back up (undoable)",
    ),
    (
        "我已复现，重新诊断验收",
        "I reproduced it - re-diagnose to verify",
    ),
    (
        "撤销并还原 ",
        "Undo and restore ",
    ),
    (
        "一键诊断",
        "Diagnose",
    ),
    (
        "未命名目录",
        "Unnamed folder",
    ),
    (
        "未发现问题 / NO PROBLEM",
        "No problem detected / NO PROBLEM",
    ),
    (
        "未发现问题",
        "No problem detected",
    ),
    (
        "未发现需要处理的问题",
        "no problem detected",
    ),
    (
        "需要处理 / action needed",
        "action needed",
    ),
    (
        "需要处理",
        "action needed",
    ),
    (
        "操作前日志快照",
        "pre-action log snapshot",
    ),
    (
        "旧日志 re2_framework_log.prev.txt",
        "older log re2_framework_log.prev.txt",
    ),
    (
        "已将 ",
        "Moved ",
    ),
    (
        " 移到备份目录",
        " to the backup folder",
    ),
    (
        "正在执行：",
        "Running: ",
    ),
    (
        "已完成：",
        "Done: ",
    ),
    (
        "正在读取 ",
        "Reading ",
    ),
    (
        " 的日志并诊断…",
        " log and diagnosing…",
    ),
    (
        "诊断完成：",
        "Diagnosis complete: ",
    ),
    (
        "（对比基线：",
        " (baseline: ",
    ),
    (
        "正在本地分析并生成诊断…",
        "Analyzing locally and generating the diagnosis…",
    ),
    (
        "请先选择一份日志（或崩溃转储）。",
        "Choose a log (or crash dump) first.",
    ),
    (
        "已清空。",
        "Cleared.",
    ),
    (
        "自动发现失败：",
        "Auto-discovery failed: ",
    ),
    (
        "服务返回错误 ",
        "Server error ",
    ),
    (
        "无法读取 ",
        "Cannot read ",
    ),
    (
        "已选择：",
        "Selected: ",
    ),
    (
        "游戏",
        "game",
    ),
    (
        "（最新在前）",
        " (newest first)",
    ),
    (
        "找到 ",
        "Found ",
    ),
    (
        "点“",
        "click \"",
    ),
    (
        "”直接出结果。",
        "\" for the result directly.",
    ),
    (
        "诊断结论",
        "Findings",
    ),
    (
        "已撤销",
        "undone",
    ),
    (
        "生效中",
        "active",
    ),
    (
        "操作目录：",
        "Game folder: ",
    ),
    (
        "日志 ",
        "Log ",
    ),
    (
        "未知时间",
        "unknown time",
    ),
    (
        "含旧日志",
        "older log",
    ),
    (
        "含崩溃转储",
        "crash dump",
    ),
    (
        "含配置",
        "config",
    ),
    (
        "还没有选择文件",
        "No file selected",
    ),
    (
        "未发现问题",
        "No problem detected",
    ),
    (
        "开始诊断",
        "Diagnose",
    ),
    (
        "开始对比诊断",
        "Compare logs",
    ),
    (
        "清空",
        "Clear",
    ),
    (
        "模式：",
        "Mode: ",
    ),
    (
        " · 视角：",
        " · Persona: ",
    ),
    (
        "模组作者",
        "mod author",
    ),
    (
        "玩家",
        "player",
    ),
    (
        " · 范围：",
        " · Scope: ",
    ),
    (
        "状态：",
        "Status: ",
    ),
    (
        " 严重度：",
        " severity: ",
    ),
    (
        " · 类别：",
        " · category: ",
    ),
    (
        " · 归属：",
        " · side: ",
    ),
    (
        " · 对象：",
        " · owner: ",
    ),
    (
        " · 证据等级：",
        " · proof: ",
    ),
    (
        "“",
        "\"",
    ),
    (
        "”",
        "\"",
    ),
    (
        " · ",
        " · ",
    ),
];
