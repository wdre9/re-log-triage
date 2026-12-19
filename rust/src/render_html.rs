//! Self-contained HTML renderer (port of render_html.py; no external assets).
use crate::models::*;
use crate::parser::{fmt_commas, format_hex, kind_label};
use crate::render::{clip_detail, env_game_text, env_ref_text, fmt_g, fmt_scalar, BLOCK_SIZE_DEFINITION};
use crate::render_md::{fmt_duration_md, TEST_CHANGE_LABELS, TEST_CHANGE_ORDER};
use serde_json::Value;

fn plugins_text(env: &EnvironmentInfo) -> String {
    let loaded = env.plugins.iter().filter(|p| p.status == "loaded").count();
    let skipped = env.plugins.iter().filter(|p| p.status == "skipped").count();
    let other = env.plugins.iter().filter(|p| p.status != "loaded" && p.status != "skipped").count();
    let mut parts = vec![format!("{loaded} loaded")];
    if skipped > 0 {
        parts.push(format!("{skipped} skipped"));
    }
    if other > 0 {
        parts.push(format!("{other} referenced"));
    }
    parts.join(", ")
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

const CSS: &str = concat!(
    "\n",
    r#":root{--bg:#f6f7f9;--card:#fff;--ink:#17202a;--muted:#5b6775;--line:#dfe4ea;--accent:#1f6feb;--accent-soft:#e8f0ff;--red:#b42318;--red-soft:#fef0ee;--amber:#8a5a00;--amber-soft:#fff6df;--green:#176b3a;--green-soft:#eaf7ef;--code:#f2f4f7;--radius:12px}
@media (prefers-color-scheme:dark){:root{--bg:#0f1419;--card:#161d26;--ink:#e7ecf2;--muted:#9aa7b6;--line:#2a3441;--accent:#6aa5ff;--accent-soft:#18263b;--red:#ff8f84;--red-soft:#361c1a;--amber:#f2c56b;--amber-soft:#33280f;--green:#7ddba3;--green-soft:#15301f;--code:#0c1117}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,"Microsoft YaHei",sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:28px 18px 48px}
header.top{display:flex;flex-direction:column;gap:8px;margin-bottom:22px}
.eyebrow{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--accent);font-weight:700}
h1{font-size:28px;line-height:1.2;margin:0}
h2{font-size:19px;margin:28px 0 10px}
h3{font-size:16px;margin:18px 0 8px}
.sub{color:var(--muted);word-break:break-word}
code{font:12.5px/1.45 Consolas,"Cascadia Mono",ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--code);padding:1px 5px;border-radius:5px;word-break:break-word}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0 6px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:12px 14px}
.card .num{font-size:24px;font-weight:700;line-height:1.15;font-variant-numeric:tabular-nums}
.card .lbl{font-size:12px;color:var(--muted);margin-top:3px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px;margin:10px 0}
.signals{border-left:4px solid var(--amber);background:var(--amber-soft)}
.signals ul{margin:6px 0 0;padding-left:20px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:6px 18px;margin:0}
.meta div{color:var(--muted);word-break:break-word}
.meta b{color:var(--ink);font-weight:600}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{text-align:left;padding:8px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;font-weight:700}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
tr:last-child td{border-bottom:0}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);background:var(--card)}
.badge{display:inline-block;font-size:11.5px;font-weight:700;padding:2px 7px;border-radius:999px;white-space:nowrap}
.k-invoke{background:var(--amber-soft);color:var(--amber)}
.k-global_crash{background:var(--red-soft);color:var(--red)}
.k-other{background:var(--accent-soft);color:var(--accent)}
.bar{height:5px;background:var(--line);border-radius:99px;margin-top:5px;overflow:hidden}
.bar span{display:block;height:100%;background:var(--accent);border-radius:99px}
.toolbar{display:flex;gap:10px;align-items:center;margin:8px 0 10px;flex-wrap:wrap}
.toolbar input{flex:1;min-width:220px;padding:8px 11px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);font:inherit}
.toolbar .hint{font-size:12.5px;color:var(--muted)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:9px 12px;margin:8px 0}
details summary{cursor:pointer;font-weight:600;word-break:break-word}
details[open] summary{margin-bottom:8px}
pre{background:var(--code);padding:10px 12px;border-radius:8px;overflow-x:auto;font:12px/1.5 Consolas,"Cascadia Mono",ui-monospace,monospace;white-space:pre;}
.regs{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 10px}
.regs code{font-size:12px}
.small{font-size:12.5px;color:var(--muted)}
.delta-pos{color:var(--red);font-weight:700}
.delta-neg{color:var(--green);font-weight:700}
.delta-zero{color:var(--muted)}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}
footer{margin-top:32px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media(max-width:640px){h1{font-size:23px}.wrap{padding:18px 12px 36px}.card .num{font-size:21px}}
"#
);

const JS: &str = concat!(
    "\n",
    r#"(function(){
  var input=document.getElementById('group-filter');
  if(input){
    input.addEventListener('input',function(){
      var q=input.value.trim().toLowerCase();
      var rows=document.querySelectorAll('#group-table tbody tr');
      var shown=0;
      rows.forEach(function(r){
        var ok=!q||(r.getAttribute('data-search')||'').indexOf(q)!==-1;
        r.style.display=ok?'':'none';
        if(ok)shown++;
      });
      var c=document.getElementById('group-count');
      if(c)c.textContent=shown+' / '+rows.length+' shown';
    });
  }
})();
"#
);

pub fn esc(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn code(value: &str) -> String {
    format!("<code>{}</code>", esc(value))
}

fn kind_label_str(kind: &str) -> &str {
    kind_label(kind)
}

fn kind_badge(kind: &str) -> String {
    format!(
        "<span class=\"badge k-{}\">{}</span>",
        esc(kind),
        esc(kind_label_str(kind))
    )
}

fn page(title: &str, body: &str) -> String {
    let lang = crate::i18n::global();
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let footer = if lang.is_zh() {
        format!("由 re-log-triage {VERSION} 离线生成于 {stamp}。所有数字直接由日志文件计算；未使用符号服务器、游戏进程或网络服务。除非传入 --no-sanitize，否则路径已脱敏。")
    } else {
        format!("Generated offline by re-log-triage {VERSION} at {stamp}. Numbers are computed directly from the log file; no symbols, game process or network service were used. Paths are sanitised unless --no-sanitize was passed.")
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<div class=\"wrap\">\n{body}\n<footer>{}</footer>\n</div>\n<script>{JS}</script>\n</body>\n</html>\n",
        lang.code(),
        esc(title),
        esc(&footer)
    )
}

fn stat(value: &str, label: &str) -> String {
    format!("<div class=\"card\"><div class=\"num\">{}</div><div class=\"lbl\">{}</div></div>", esc(value), esc(label))
}

fn registers_html(registers: &std::collections::BTreeMap<String, String>) -> String {
    let order = ["RIP", "RSP", "RCX", "RDX", "R8", "R9", "RAX", "RBX", "RBP", "RSI", "RDI"];
    let mut parts: Vec<String> = Vec::new();
    for key in order {
        if let Some(v) = registers.get(key) {
            let val = if key.starts_with("RIP") { format_hex(v) } else { v.clone() };
            parts.push(code(&format!("{key}={val}")));
        }
    }
    if parts.is_empty() {
        parts.push(code("no register lines found"));
    }
    format!("<div class=\"regs\">{}</div>", parts.join(""))
}

fn group_details_html(g: &FaultGroup, idx: usize) -> String {
    let frames = if g.sample_frames.is_empty() {
        "(no stack frames parsed)".to_string()
    } else {
        g.sample_frames.iter().take(12).cloned().collect::<Vec<_>>().join("\n")
    };
    format!(
        "<details><summary>{idx}. {} — {} dump(s), {}, RIP {}</summary><div class=\"small\">First seen {} · last seen {} · average block {} lines ({n}–{x})</div>{}<pre>{}</pre></details>",
        code(&g.method),
        fmt_commas(g.count),
        esc(kind_label_str(&g.kind)),
        code(&format_hex(&g.rip)),
        esc(&g.first_seen.clone().unwrap_or_else(|| "unknown".to_string())),
        esc(&g.last_seen.clone().unwrap_or_else(|| "unknown".to_string())),
        fmt_g(g.avg_block_lines),
        registers_html(&g.registers),
        esc(&frames),
        n = g.min_block_lines,
        x = g.max_block_lines
    )
}

fn fault_table(result: &AnalysisResult) -> String {
    let total = result.call_stack_total;
    let max_count = result.fault_groups.iter().map(|g| g.count).max().unwrap_or(1);
    let mut rows: Vec<String> = Vec::new();
    for g in &result.fault_groups {
        let share = if total > 0 { g.count as f64 / total as f64 * 100.0 } else { 0.0 };
        let width = if max_count > 0 { g.count as f64 / max_count as f64 * 100.0 } else { 0.0 };
        let search = format!(
            "{} {} {} {} {}",
            g.kind,
            g.rip,
            format_hex(&g.rip),
            g.method,
            kind_label_str(&g.kind)
        )
        .to_lowercase();
        rows.push(format!(
            "<tr data-search=\"{}\"><td class=\"num\"><b>{}</b><div class=\"bar\"><span style=\"width:{width:.1}%\"></span></div></td><td class=\"num\">{share:.1}%</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td></tr>",
            esc(&search),
            fmt_commas(g.count),
            kind_badge(&g.kind),
            code(&format_hex(&g.rip)),
            code(&g.method),
            fmt_g(g.avg_block_lines),
            esc(&g.first_seen.clone().unwrap_or_else(|| "unknown".to_string())),
            esc(&g.last_seen.clone().unwrap_or_else(|| "unknown".to_string()))
        ));
    }
    format!(
        "<div class=\"toolbar\"><input id=\"group-filter\" type=\"search\" placeholder=\"Filter by method, RIP or kind…\" aria-label=\"Filter fault groups\"><span class=\"hint\" id=\"group-count\">{n} / {n} shown</span></div><div class=\"table-wrap\"><table id=\"group-table\"><thead><tr><th class=\"num\">Dumps</th><th class=\"num\">Share</th><th>Kind</th><th>Faulting RIP</th><th>Method (TDB or top frame)</th><th class=\"num\">Avg lines</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>{rows}</tbody></table></div><p class=\"small\">{defn}</p>",
        n = rows.len(),
        rows = rows.join(""),
        defn = esc(BLOCK_SIZE_DEFINITION)
    )
}

fn dump_category(category: &str) -> String {
    match category {
        "game_exe" | "game_dir" | "reframework" | "plugin" | "system" | "other" | "unmapped" => {
            dump_category_label(category).to_string()
        }
        "" => "unknown".to_string(),
        other => other.to_string(),
    }
}

fn environment_html(result: &AnalysisResult) -> String {
    let env = &result.environment;
    let mut meta: Vec<String> = vec![format!("<div><b>REFramework</b> · {}</div>", esc(&env_ref_text(env)))];
    let mut game_bits: Vec<String> = Vec::new();
    if !env.game.is_empty() {
        game_bits.push(code(&env.game));
    }
    if !env.game_module_base.is_empty() {
        game_bits.push(format!("module base {}", code(&env.game_module_base)));
    }
    if !env.game_module_size.is_empty() {
        game_bits.push(format!("size {}", code(&env.game_module_size)));
    }
    if !game_bits.is_empty() {
        meta.push(format!("<div><b>Game</b> · {}</div>", game_bits.join(", ")));
    }
    if !env.game_path.is_empty() {
        meta.push(format!("<div><b>Game path</b> · {}</div>", code(&env.game_path)));
    }
    if !env.tdb_version.is_empty() {
        meta.push(format!("<div><b>TDB version</b> · {}</div>", code(&env.tdb_version)));
    }
    if !env.os_version.is_empty() {
        meta.push(format!("<div><b>OS</b> · Windows {}</div>", code(&env.os_version)));
    }
    meta.push(format!("<div><b>Plugins</b> · {}</div>", esc(&plugins_text(env))));
    if !result.scripts.is_empty() {
        meta.push(format!(
            "<div><b>Scripts</b> · {} path(s) seen (see Scripts observed)</div>",
            fmt_commas(result.scripts.len())
        ));
    }
    let mut parts: Vec<String> = vec![
        crate::i18n::tr(crate::i18n::global(), "<h2>Environment</h2>", "<h2>环境</h2>").to_string(),
        format!("<div class=\"panel\"><div class=\"meta\">{}</div></div>", meta.join("")),
    ];
    if !env.plugins.is_empty() {
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Plugin</th><th>Status</th><th>Required version</th><th>Detail</th></tr></thead><tbody>".to_string());
        for p in &env.plugins {
            let detail = if !p.detail.is_empty() {
                p.detail.clone()
            } else if p.status == "skipped" {
                p.path.clone()
            } else {
                String::new()
            };
            let version = if p.required_version.is_empty() { "—".to_string() } else { code(&p.required_version) };
            let detail_html = if detail.is_empty() { "—".to_string() } else { code(&detail) };
            parts.push(format!(
                "<tr><td>{}</td><td>{}</td><td>{version}</td><td>{detail_html}</td></tr>",
                code(&p.name),
                esc(&p.status)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    parts.join("\n")
}

fn crash_dump_html(dump: &CrashDumpInfo) -> String {
    let mut meta: Vec<String> = vec![
        format!("<div><b>File</b> · {} ({} bytes)</div>", code(&dump.source_name), fmt_commas(dump.size_bytes as usize)),
        format!("<div><b>SHA-256</b> · {}</div>", code(&dump.sha256)),
    ];
    let mut bits: Vec<String> = Vec::new();
    if !dump.processor_arch.is_empty() {
        bits.push(esc(&dump.processor_arch));
    }
    if !dump.os_version.is_empty() {
        bits.push(format!("Windows {}", esc(&dump.os_version)));
    }
    bits.push(format!("{} module(s)", fmt_commas(dump.module_count)));
    meta.push(format!("<div><b>Dump</b> · {}</div>", bits.join(", ")));
    if !dump.exception_address.is_empty() {
        let mut exc = code(&format!("0x{}", dump.exception_code));
        if !dump.exception_kind.is_empty() && dump.exception_kind != dump.exception_code {
            exc.push_str(&format!(" — {}", esc(&dump.exception_kind)));
        }
        exc.push_str(&format!(" at {}", code(&format!("0x{}", dump.exception_address))));
        if let Some(tid) = dump.exception_thread_id {
            exc.push_str(&format!(" (thread {tid})"));
        }
        if !dump.exception_access_address.is_empty() {
            exc.push_str(&format!("; data address {}", code(&dump.exception_access_address)));
        }
        meta.push(format!("<div><b>Exception</b> · {exc}</div>"));
        if !dump.exception_parameters.is_empty() {
            meta.push(format!(
                "<div><b>Exception parameters</b> · {}</div>",
                dump.exception_parameters
                    .iter()
                    .enumerate()
                    .map(|(i, v)| format!("#{} {}", i + 1, code(v)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !dump.faulting_module.is_empty() {
            meta.push(format!(
                "<div><b>Faulting module</b> · {} + {} — {}</div><div><b>Faulting path</b> · {}</div>",
                code(&dump.faulting_module),
                code(&dump.faulting_module_offset),
                esc(&dump_category(&dump.faulting_category)),
                code(&dump.faulting_module_path)
            ));
        } else if dump.faulting_category == "unmapped" {
            meta.push("<div><b>Faulting module</b> · address is not inside any loaded module (bad pointer, JIT code or unmapped memory)</div>".to_string());
        }
    } else {
        meta.push("<div><b>Exception</b> · the dump has no exception stream</div>".to_string());
    }
    if !dump.log_note.is_empty() {
        meta.push(format!("<div><b>Log cross-check</b> · {}</div>", esc(&dump.log_note)));
    }
    if !dump.registers.is_empty() {
        meta.push(format!(
            "<div><b>Registers</b> · {}</div>",
            crate::render_md::ordered_register_items(&dump.registers)
                .iter()
                .map(|(name, value)| format!("{} {}", esc(&name.to_uppercase()), code(value)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        if !dump.context_note.is_empty() {
            meta.push(format!("<div><b>Context note</b> · {}</div>", esc(&dump.context_note)));
        }
    }
    if !dump.plugins.is_empty() {
        meta.push(format!(
            "<div><b>Plugins loaded at crash</b> · {}</div>",
            dump.plugins.iter().map(|n| code(n)).collect::<Vec<_>>().join(", ")
        ));
    }
    let mut parts: Vec<String> = vec![
        "<h2>Crash dump</h2>".to_string(),
        format!("<div class=\"panel\"><div class=\"meta\">{}</div></div>", meta.join("")),
    ];
    if let Some(sw) = &dump.stackwalk {
        let crash_bits = [sw.crash_type.as_str(), sw.crash_address.as_str()]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        parts.push(format!(
            "<div class=\"panel\"><b>Stackwalk ({})</b> · {} frame(s) on the crashing thread{} · symbols loaded for {}/{} module(s)",
            esc(&sw.source),
            sw.frames.len(),
            if crash_bits.is_empty() { String::new() } else { format!(" · {}", esc(&crash_bits)) },
            sw.loaded_symbols,
            sw.module_count
        ));
        if !sw.frames.is_empty() {
            parts.push("<div class=\"table-wrap\"><table><thead><tr><th class=\"num\">#</th><th>Module</th><th>Offset</th><th>Function</th><th>Trust</th></tr></thead><tbody>".to_string());
            for frame in sw.frames.iter().take(16) {
                parts.push(format!(
                    "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    frame.index,
                    if frame.module.is_empty() { "—".to_string() } else { code(&frame.module) },
                    if frame.module_offset.is_empty() { "—".to_string() } else { code(&frame.module_offset) },
                    if frame.function.is_empty() { "—".to_string() } else { code(&frame.function) },
                    esc(if frame.trust.is_empty() { "—" } else { &frame.trust })
                ));
            }
            if sw.frames.len() > 16 {
                parts.push(format!(
                    "<tr><td colspan=\"5\">… {} more frame(s) in the JSON output</td></tr>",
                    sw.frames.len() - 16
                ));
            }
            parts.push("</tbody></table></div>".to_string());
        }
        parts.push("</div>".to_string());
    }
    if !dump.stack_candidates.is_empty() {
        parts.push(format!(
            "<div class=\"panel\"><b>Stack scan candidates ({})</b> · {}</div>",
            dump.stack_candidates.len(),
            esc(&dump.stack_scan_note)
        ));
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Stack offset</th><th>Value</th><th>Module</th><th>Module offset</th><th>Category</th></tr></thead><tbody>".to_string());
        for c in dump.stack_candidates.iter().take(16) {
            parts.push(format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                code(&c.stack_offset),
                code(&c.value),
                code(&c.module),
                code(&c.module_offset),
                esc(&dump_category(&c.category))
            ));
        }
        if dump.stack_candidates.len() > 16 {
            parts.push(format!(
                "<tr><td colspan=\"5\">… {} more candidate(s) in the JSON output</td></tr>",
                dump.stack_candidates.len() - 16
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !dump.non_system_modules.is_empty() {
        parts.push(format!(
            "<p class=\"small\">Non-system modules loaded at crash ({}):</p><div class=\"table-wrap\"><table><thead><tr><th>Module</th><th>Category</th><th>Base</th><th class=\"num\">Size</th><th>Path</th></tr></thead><tbody>",
            fmt_commas(dump.non_system_modules.len())
        ));
        for m in dump.non_system_modules.iter().take(40) {
            parts.push(format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td></tr>",
                code(&m.name),
                esc(&dump_category(&m.category)),
                code(&m.base),
                fmt_commas(m.size as usize),
                code(&m.path)
            ));
        }
        if dump.non_system_modules.len() > 40 {
            parts.push(format!(
                "<tr><td colspan=\"5\">… {} more in the JSON output</td></tr>",
                fmt_commas(dump.non_system_modules.len() - 40)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    parts.join("\n")
}

fn windows_events_html(result: &AnalysisResult) -> String {
    let mut parts: Vec<String> = vec![
        crate::i18n::tr(crate::i18n::global(), "<h2>Windows events</h2>", "<h2>Windows 事件</h2>").to_string(),
        "<div class=\"panel\"><div class=\"small\">Matched from the Windows Application event log by time window and application name.</div></div>".to_string(),
    ];
    for event in &result.windows_events {
        let mut meta: Vec<String> = vec![format!(
            "<div><b>{} {}</b> · {}</div>",
            esc(&event.provider),
            event.event_id,
            code(&event.timestamp_utc)
        )];
        let mut extra = String::new();
        if event.provider == ".NET Runtime" && event.event_id == 1026 {
            meta.push(format!(
                "<div><b>Application</b> · {} · <b>CoreCLR</b> · {} · <b>.NET</b> · {}</div>",
                code(&event.application),
                code(&event.coreclr_version),
                code(&event.dotnet_version)
            ));
            if !event.description.is_empty() {
                meta.push(format!("<div><b>Description</b> · {}</div>", esc(&event.description)));
            }
            if !event.stack.is_empty() {
                let mut items = event.stack.iter().take(16).map(|f| format!("<li>{}</li>", code(f))).collect::<Vec<_>>().join("");
                if event.stack.len() > 16 {
                    items.push_str(&format!("<li>… {} more frame(s) in the JSON output</li>", event.stack.len() - 16));
                }
                extra = format!("<div><b>Managed stack ({} frame(s))</b><ul>{items}</ul></div>", event.stack.len());
            }
        } else if event.provider == "Application Error" && event.event_id == 1000 {
            meta.push(format!(
                "<div><b>Application</b> · {} · <b>Faulting module</b> · {} {} + {} · <b>Code</b> · {}</div>",
                code(&event.application),
                code(&event.faulting_module),
                code(&event.module_version),
                code(&event.fault_offset),
                code(&event.exception_code)
            ));
            if !event.application_path.is_empty() {
                meta.push(format!("<div><b>Faulting app path</b> · {}</div>", code(&event.application_path)));
            }
        } else {
            meta.push(format!("<div>{}</div>", esc(&event.summary)));
        }
        parts.push(format!("<div class=\"panel\"><div class=\"meta\">{}</div>{extra}</div>", meta.join("")));
    }
    parts.join("\n")
}

fn event_digest_html(result: &AnalysisResult) -> String {
    let actionable: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    let noise: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| g.is_noise).collect();
    let mut parts: Vec<String> = vec![
        crate::i18n::tr(crate::i18n::global(), "<h2>Error and warning digest</h2>", "<h2>错误与警告摘要</h2>").to_string(),
        format!(
            "<div class=\"panel\">{} actionable group(s) ({} line(s)) · {} known-noise group(s) ({} line(s))<div class=\"small\">Errors and warnings outside register dumps, invoke errors, managed exceptions and test results, grouped by component and message pattern (addresses are replaced with 0xADDR and numbers with N).</div></div>",
            fmt_commas(actionable.len()),
            fmt_commas(actionable.iter().map(|g| g.count).sum::<usize>()),
            fmt_commas(noise.len()),
            fmt_commas(noise.iter().map(|g| g.count).sum::<usize>())
        ),
    ];
    if !actionable.is_empty() {
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th class=\"num\">Lines</th><th>Level</th><th>Component</th><th>Example</th><th>Last seen</th></tr></thead><tbody>".to_string());
        for g in actionable.iter().take(30) {
            parts.push(format!(
                "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                fmt_commas(g.count),
                esc(&g.level),
                code(&g.component),
                code(&clip_detail(&g.example, 220)),
                esc(&g.last_seen.clone().unwrap_or_else(|| "unknown".to_string()))
            ));
        }
        if actionable.len() > 30 {
            parts.push(format!(
                "<tr><td colspan=\"5\">… {} more group(s) in the JSON output</td></tr>",
                fmt_commas(actionable.len() - 30)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    } else {
        parts.push("<div class=\"panel\">No actionable error or warning lines were found.</div>".to_string());
    }
    if !noise.is_empty() {
        parts.push(format!(
            "<div class=\"panel\"><b>Known noise ({} group(s), {} line(s))</b><ul>",
            fmt_commas(noise.len()),
            fmt_commas(noise.iter().map(|g| g.count).sum::<usize>())
        ));
        for g in &noise {
            parts.push(format!(
                "<li>{}: {} × {} ({})</li>",
                code(&g.component),
                code(&g.signature),
                fmt_commas(g.count),
                esc(&g.level)
            ));
        }
        parts.push("</ul></div>".to_string());
    }
    parts.join("\n")
}

fn sidecar_html(result: &AnalysisResult) -> String {
    let mut parts: Vec<String> = vec!["<h2>Sidecar metrics</h2>".to_string()];
    for sm in &result.sidecar {
        parts.push(format!("<h3>{}</h3>", code(&sm.source)));
        if !sm.values.is_empty() {
            parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>".to_string());
            for (key, value) in sm.values.iter() {
                parts.push(format!("<tr><td>{}</td><td>{}</td></tr>", code(key), esc(&fmt_scalar(value))));
            }
            parts.push("</tbody></table></div>".to_string());
        } else {
            parts.push("<div class=\"panel\">No scalar values were found in this file.</div>".to_string());
        }
        let mut notes: Vec<String> = Vec::new();
        if sm.truncated {
            notes.push("truncated to the first scalar entries".to_string());
        }
        if sm.skipped > 0 {
            notes.push(format!("{} large/unflattenable item(s) skipped", fmt_commas(sm.skipped)));
        }
        if !notes.is_empty() {
            parts.push(format!("<p class=\"small\">Note: {}.</p>", esc(&notes.join("; "))));
        }
    }
    parts.join("\n")
}

fn suite_counts_text(suite: &TestSuiteResult) -> String {
    let mut text = format!(
        "{} passed, {} failed, {} skipped, {} pending",
        suite.passed, suite.failed, suite.skipped, suite.pending
    );
    if suite.pending_resolved > 0 {
        text.push_str(&format!(", {} pending resolved", suite.pending_resolved));
    }
    text
}

fn opt_or(v: &Option<String>, fallback: &str) -> String {
    v.clone().unwrap_or_else(|| fallback.to_string())
}

fn sorted_counts(map: &std::collections::BTreeMap<String, usize>) -> Vec<(&String, &usize)> {
    let mut list: Vec<(&String, &usize)> = map.iter().collect();
    list.sort_by(|a, b| (-(*a.1 as i64), a.0).cmp(&(-(*b.1 as i64), b.0)));
    list
}

pub fn render_analysis_html(result: &AnalysisResult) -> String {
    let m = &result.meta;
    let mut parts: Vec<String> = Vec::new();
    parts.push("<header class=\"top\">".to_string());
    parts.push(format!(
        "<div class=\"eyebrow\">re-log-triage {} · {}</div>",
        esc(VERSION),
        crate::i18n::tr(crate::i18n::global(), "REFramework log report", "REFramework 日志报告")
    ));
    parts.push(crate::i18n::tr(crate::i18n::global(), "<h1>REFramework Log Triage</h1>", "<h1>REFramework 日志诊断</h1>").to_string());
    let short_sha = format!("{}…", m.sha256.chars().take(16).collect::<String>());
    parts.push(format!(
        "<div class=\"sub\">{} · SHA-256 {} · {} bytes</div>",
        code(&m.source_name),
        code(&short_sha),
        fmt_commas(m.size_bytes as usize)
    ));
    parts.push("</header>".to_string());

    let mut cards: Vec<String> = vec![
        stat(&fmt_commas(result.call_stack_total), "Call stack dumps"),
        stat(&fmt_commas(result.kind_counts.get("invoke").copied().unwrap_or(0)), "Invoke dump blocks"),
        stat(&fmt_commas(result.kind_counts.get("global_crash").copied().unwrap_or(0)), "Global crash blocks"),
        stat(&fmt_commas(result.invoke_errors), "Invoke errors"),
        stat(&fmt_commas(result.suppressed_total), "Suppressed repeats"),
        stat(&fmt_commas(result.managed_exceptions), "Managed exceptions"),
        stat(&fmt_commas(result.fault_groups.len()), "Unique fault groups"),
        stat(&fmt_duration_md(m.duration_seconds), "Session length"),
    ];
    if !result.test_suites.is_empty() {
        let (passed, failed, _, pending, _) = test_totals(&result.test_suites);
        cards.push(stat(&fmt_commas(passed), "Tests passed"));
        cards.push(stat(&fmt_commas(failed + pending), "Tests failed / pending"));
    }
    parts.push(format!("<div class=\"cards\">{}</div>", cards.join("")));

    let levels = if m.level_counts.is_empty() {
        "none".to_string()
    } else {
        m.level_counts
            .iter()
            .map(|(k, v)| format!("{k}={}", fmt_commas(*v)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut meta_items: Vec<String> = vec![
        format!(
            "<div><b>Lines</b> · {} total, {} non-empty, {} blank</div>",
            fmt_commas(m.total_lines),
            fmt_commas(m.non_empty_lines),
            fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines))
        ),
        format!(
            "<div><b>Session</b> · {} → {}</div>",
            esc(&opt_or(&m.first_timestamp, "unknown")),
            esc(&opt_or(&m.last_timestamp, "unknown"))
        ),
        format!("<div><b>Log levels</b> · {}</div>", esc(&levels)),
        format!(
            "<div><b>Info lines</b> · {} (last: {})</div>",
            fmt_commas(m.info_line_count),
            esc(&m.last_info_timestamp.clone().unwrap_or_else(|| "none".to_string()))
        ),
    ];
    if let Some(avg) = result.avg_invoke_block_lines {
        meta_items.push(format!(
            "<div><b>Invoke dump size</b> · avg {} lines, median {}</div>",
            fmt_g(avg),
            fmt_g(result.median_invoke_block_lines.unwrap_or(0.0))
        ));
    }
    meta_items.push(format!("<div><b>SHA-256</b> · {}</div>", code(&m.sha256)));
    parts.push(format!("<div class=\"panel\"><div class=\"meta\">{}</div></div>", meta_items.join("")));

    if result.environment.has_data() {
        parts.push(environment_html(result));
    }
    if !result.warnings.is_empty() {
        parts.push("<div class=\"panel signals\"><b>Signals</b><ul>".to_string());
        for w in &result.warnings {
            parts.push(format!("<li>{}</li>", esc(w)));
        }
        parts.push("</ul></div>".to_string());
    }
    if !result.windows_events.is_empty() {
        parts.push(windows_events_html(result));
    }
    if let Some(dump) = &result.crash_dump {
        parts.push(crash_dump_html(dump));
    }
    if !result.test_suites.is_empty() {
        let (passed, failed, skipped, pending, resolved) = test_totals(&result.test_suites);
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Test suites</h2>", "<h2>测试套件 (Test suites)</h2>").to_string());
        parts.push(format!(
            "<div class=\"panel\"><b>{} suite(s)</b> · {} passed · {} failed · {} skipped · {} pending unresolved{}</div>",
            result.test_suites.len(),
            fmt_commas(passed),
            fmt_commas(failed),
            fmt_commas(skipped),
            fmt_commas(pending),
            if resolved > 0 { format!(" · {} pending resolved", fmt_commas(resolved)) } else { String::new() }
        ));
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Suite</th><th class=\"num\">Passed</th><th class=\"num\">Failed</th><th class=\"num\">Skipped</th><th class=\"num\">Pending</th><th class=\"num\">Pending resolved</th><th>Last DONE</th><th>Matches DONE</th></tr></thead><tbody>".to_string());
        for s in &result.test_suites {
            let last_done = if s.done_snapshots > 0 {
                format!(
                    "pass={} fail={} skip={} ({} snapshot(s))",
                    s.done_pass.map(|v| v.to_string()).unwrap_or_else(|| "None".to_string()),
                    s.done_fail.map(|v| v.to_string()).unwrap_or_else(|| "None".to_string()),
                    s.done_skip.map(|v| v.to_string()).unwrap_or_else(|| "None".to_string()),
                    s.done_snapshots
                )
            } else {
                "—".to_string()
            };
            let m = match s.counts_match_done {
                None => "—",
                Some(true) => "yes",
                Some(false) => "no",
            };
            parts.push(format!(
                "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td></tr>",
                code(&s.suite),
                fmt_commas(s.passed),
                fmt_commas(s.failed),
                fmt_commas(s.skipped),
                fmt_commas(s.pending),
                fmt_commas(s.pending_resolved),
                esc(&last_done),
                esc(m)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
        parts.push("<p class=\"small\">Test states are the last outcome logged per test name (pending entries overwritten by a later PASS are counted as pending resolved, not as failures).</p>".to_string());
        for (title, status) in [("Failed tests", "FAIL"), ("Unresolved pending tests", "PENDING"), ("Skipped tests", "SKIP")] {
            let mut items: Vec<(&str, &TestCase)> = Vec::new();
            for suite in &result.test_suites {
                for case in &suite.tests {
                    if case.status == status {
                        items.push((suite.suite.as_str(), case));
                    }
                }
            }
            if items.is_empty() {
                continue;
            }
            parts.push(format!("<div class=\"panel\"><b>{} ({})</b><ul>", esc(title), fmt_commas(items.len())));
            for (suite_name, case) in items.iter().take(50) {
                let detail = if case.detail.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", esc(&clip_detail(&case.detail, 400)))
                };
                parts.push(format!("<li>{}: {}{detail}</li>", code(suite_name), code(&case.name)));
            }
            if items.len() > 50 {
                parts.push(format!("<li>… {} more in the JSON output</li>", fmt_commas(items.len() - 50)));
            }
            parts.push("</ul></div>".to_string());
        }
    }
    if !result.event_groups.is_empty() {
        parts.push(event_digest_html(result));
    }
    if !result.sidecar.is_empty() {
        parts.push(sidecar_html(result));
    }
    parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Fault groups</h2>", "<h2>故障组</h2>").to_string());
    if !result.fault_groups.is_empty() {
        parts.push(fault_table(result));
    } else {
        parts.push("<div class=\"panel\">No Call stack dumps were found in this log.</div>".to_string());
    }
    if !result.global_exceptions.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Global unhandled exceptions</h2>", "<h2>全局未处理异常</h2>").to_string());
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Timestamp</th><th>Exception code</th><th>RIP</th><th>Method (TDB or top frame)</th></tr></thead><tbody>".to_string());
        for e in &result.global_exceptions {
            parts.push(format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&opt_or(&e.timestamp, "unknown")),
                code(&format_hex(&e.code)),
                code(&format_hex(&e.rip)),
                code(&e.method)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !result.managed_exception_types.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Managed exceptions</h2>", "<h2>托管异常</h2>").to_string());
        parts.push("<div class=\"panel\"><div class=\"table-wrap\"><table><thead><tr><th>Exception type</th><th class=\"num\">Count</th></tr></thead><tbody>".to_string());
        for (name, count) in sorted_counts(&result.managed_exception_types) {
            parts.push(format!("<tr><td>{}</td><td class=\"num\">{}</td></tr>", code(name), fmt_commas(*count)));
        }
        parts.push("</tbody></table></div></div>".to_string());
    }
    if !result.suppressed_repeats.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Suppressed duplicate dumps</h2>", "<h2>被抑制的重复 dump</h2>").to_string());
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th class=\"num\">Suppressed lines</th><th>Faulting RIP</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>".to_string());
        for s in &result.suppressed_repeats {
            parts.push(format!(
                "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                fmt_commas(s.count),
                code(&format_hex(&s.rip)),
                esc(&opt_or(&s.first_seen, "unknown")),
                esc(&opt_or(&s.last_seen, "unknown"))
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !result.invoke_error_methods.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Invoke error methods</h2>", "<h2>Invoke 错误方法</h2>").to_string());
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th class=\"num\">Invoke errors</th><th>Method</th></tr></thead><tbody>".to_string());
        let methods = sorted_counts(&result.invoke_error_methods);
        for (name, count) in methods.iter().take(25) {
            parts.push(format!("<tr><td class=\"num\">{}</td><td>{}</td></tr>", fmt_commas(**count), code(name)));
        }
        if methods.len() > 25 {
            parts.push(format!("<tr><td class=\"num\">…</td><td>{} more method(s)</td></tr>", methods.len() - 25));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !result.scripts.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Scripts observed</h2>", "<h2>观察到的脚本</h2>").to_string());
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th class=\"num\">Loads</th><th>First seen</th><th>Last seen</th><th>Path</th></tr></thead><tbody>".to_string());
        for s in &result.scripts {
            parts.push(format!(
                "<tr><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                s.loads,
                esc(&opt_or(&s.first_seen, "unknown")),
                esc(&opt_or(&s.last_seen, "unknown")),
                code(&s.path)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !result.fault_groups.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Fault details</h2>", "<h2>故障详情</h2>").to_string());
        for (i, g) in result.fault_groups.iter().enumerate() {
            parts.push(group_details_html(g, i + 1));
        }
    }
    page(&format!("REFramework log triage — {}", m.source_name), &parts.join("\n"))
}

fn metric_val(value: Option<f64>, unit: &str) -> String {
    let Some(v) = value else {
        return "—".to_string();
    };
    let text = if v.fract() == 0.0 {
        let rounded = v.round() as i64;
        if rounded < 0 {
            format!("-{}", fmt_commas(rounded.unsigned_abs() as usize))
        } else {
            fmt_commas(rounded as usize)
        }
    } else {
        fmt_g(v)
    };
    if unit.is_empty() {
        text
    } else {
        format!("{text} {unit}")
    }
}

fn delta_html(row: &MetricRow) -> String {
    let Some(delta) = row.delta else {
        return "<span class=\"delta-zero\">—</span>".to_string();
    };
    if delta == 0.0 {
        return "<span class=\"delta-zero\">0</span>".to_string();
    }
    let up_is_good = row.key == "tests_passed";
    let cls = if up_is_good {
        if delta > 0.0 { "delta-neg" } else { "delta-pos" }
    } else if delta > 0.0 {
        "delta-pos"
    } else {
        "delta-neg"
    };
    let mut text = if delta.fract() != 0.0 {
        let sign = if delta > 0.0 { "+" } else { "" };
        format!("{sign}{}", fmt_g(delta))
    } else {
        let i = delta.round() as i64;
        if i > 0 {
            format!("+{}", fmt_commas(i.unsigned_abs() as usize))
        } else {
            format!("-{}", fmt_commas(i.unsigned_abs() as usize))
        }
    };
    if let Some(p) = row.delta_pct {
        text.push_str(&format!(" ({p:+.1}%)"));
    }
    format!("<span class=\"{cls}\">{}</span>", esc(&text))
}

pub fn render_comparison_html(cmp: &ComparisonResult) -> String {
    let (b, a) = (&cmp.before, &cmp.after);
    let mut parts: Vec<String> = Vec::new();
    parts.push("<header class=\"top\">".to_string());
    parts.push(format!(
        "<div class=\"eyebrow\">re-log-triage {} · {}</div>",
        esc(VERSION),
        crate::i18n::tr(crate::i18n::global(), "before / after", "前后对比")
    ));
    parts.push(crate::i18n::tr(crate::i18n::global(), "<h1>REFramework Log Comparison</h1>", "<h1>REFramework 日志对比</h1>").to_string());
    parts.push("<div class=\"two\">".to_string());
    for (label, res) in [("Before", b), ("After", a)] {
        let env_line = if res.environment.has_data() {
            let env = &res.environment;
            let bits: Vec<String> = [env_ref_text(env), env_game_text(env)]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect();
            format!("<div class=\"small\">{}</div>", esc(&bits.join("; ")))
        } else {
            String::new()
        };
        parts.push(format!(
            "<div class=\"panel\"><div class=\"small\">{}</div><h3>{}</h3><div class=\"small\">{} lines · {} → {} · {}</div>{env_line}</div>",
            esc(label),
            code(&res.meta.source_name),
            fmt_commas(res.meta.total_lines),
            esc(&opt_or(&res.meta.first_timestamp, "?")),
            esc(&opt_or(&res.meta.last_timestamp, "?")),
            esc(&fmt_duration_md(res.meta.duration_seconds))
        ));
    }
    parts.push("</div>".to_string());
    parts.push("</header>".to_string());
    parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Metrics</h2>", "<h2>指标</h2>").to_string());
    parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Metric</th><th class=\"num\">Before</th><th class=\"num\">After</th><th class=\"num\">Delta</th></tr></thead><tbody>".to_string());
    for row in &cmp.metrics {
        parts.push(format!(
            "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
            esc(&row.label),
            esc(&metric_val(row.before, &row.unit)),
            esc(&metric_val(row.after, &row.unit)),
            delta_html(row)
        ));
    }
    parts.push("</tbody></table></div>".to_string());
    if !cmp.config_changes.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Config changes (re2_fw_config.txt)</h2>", "<h2>Config 变化（re2_fw_config.txt）</h2>").to_string());
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Key</th><th>Before</th><th>After</th></tr></thead><tbody>".to_string());
        for c in &cmp.config_changes {
            let b = c.before.clone().unwrap_or_else(|| "—".to_string());
            let a = c.after.clone().unwrap_or_else(|| "—".to_string());
            parts.push(format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>", code(&c.key), esc(&b), esc(&a)));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !cmp.sidecar_deltas.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Sidecar metrics: before vs after</h2>", "<h2>Sidecar metrics：前后对比</h2>").to_string());
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Metric</th><th class=\"num\">Before</th><th class=\"num\">After</th><th class=\"num\">Delta</th></tr></thead><tbody>".to_string());
        for row in &cmp.sidecar_deltas {
            let bv = match row.before {
                None => "—".to_string(),
                Some(v) => fmt_scalar(&Value::from(v)),
            };
            let av = match row.after {
                None => "—".to_string(),
                Some(v) => fmt_scalar(&Value::from(v)),
            };
            parts.push(format!(
                "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                code(&row.label),
                esc(&bv),
                esc(&av),
                delta_html(row)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    }
    if !b.test_suites.is_empty() || !a.test_suites.is_empty() {
        parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Test results: before vs after</h2>", "<h2>测试结果：前后对比</h2>").to_string());
        let mut suite_names: Vec<String> = Vec::new();
        for s in &b.test_suites {
            if !suite_names.contains(&s.suite) {
                suite_names.push(s.suite.clone());
            }
        }
        for s in &a.test_suites {
            if !suite_names.contains(&s.suite) {
                suite_names.push(s.suite.clone());
            }
        }
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Suite</th><th>Before</th><th>After</th></tr></thead><tbody>".to_string());
        for name in &suite_names {
            let bs = b.test_suites.iter().find(|s| &s.suite == name);
            let as_ = a.test_suites.iter().find(|s| &s.suite == name);
            parts.push(format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                code(name),
                esc(&bs.map(suite_counts_text).unwrap_or_else(|| "—".to_string())),
                esc(&as_.map(suite_counts_text).unwrap_or_else(|| "—".to_string()))
            ));
        }
        parts.push("</tbody></table></div>".to_string());
        if !cmp.test_changes.is_empty() {
            parts.push(crate::i18n::tr(crate::i18n::global(), "<h3>Test changes</h3>", "<h3>测试变化</h3>").to_string());
            for change in TEST_CHANGE_ORDER {
                let items: Vec<&TestCaseDelta> = cmp.test_changes.iter().filter(|c| c.change == *change).collect();
                if items.is_empty() {
                    continue;
                }
                let title = TEST_CHANGE_LABELS.iter().find(|(k, _)| k == change).map(|(_, v)| *v).unwrap_or(change);
                parts.push(format!("<div class=\"panel\"><b>{} ({})</b><ul>", esc(title), fmt_commas(items.len())));
                for c in items {
                    let mut extra = String::new();
                    if c.change == "still_failing" || c.change == "skipped" {
                        extra = format!(
                            " ({} → {})",
                            esc(&c.before.clone().unwrap_or_else(|| "None".to_string())),
                            esc(&c.after.clone().unwrap_or_else(|| "None".to_string()))
                        );
                        if !c.after_detail.is_empty() {
                            extra.push_str(&format!(" — {}", esc(&clip_detail(&c.after_detail, 400))));
                        }
                    }
                    parts.push(format!("<li>{}: {}{extra}</li>", code(&c.suite), code(&c.name)));
                }
                parts.push("</ul></div>".to_string());
            }
        } else {
            parts.push("<div class=\"panel\">No per-test status changes.</div>".to_string());
        }
    }
    parts.push(crate::i18n::tr(crate::i18n::global(), "<h2>Fault groups: before vs after</h2>", "<h2>故障组：前后对比</h2>").to_string());
    if !cmp.groups.is_empty() {
        parts.push("<div class=\"table-wrap\"><table><thead><tr><th>Kind</th><th>Faulting RIP</th><th>Method (TDB or top frame)</th><th class=\"num\">Before</th><th class=\"num\">After</th><th class=\"num\">Delta</th></tr></thead><tbody>".to_string());
        for g in &cmp.groups {
            let (dcls, dtext) = if g.delta > 0 {
                ("delta-pos", format!("+{}", fmt_commas(g.delta as usize)))
            } else if g.delta < 0 {
                ("delta-neg", format!("-{}", fmt_commas(g.delta.unsigned_abs() as usize)))
            } else {
                ("delta-zero", "0".to_string())
            };
            parts.push(format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\"><span class=\"{dcls}\">{dtext}</span></td></tr>",
                kind_badge(&g.kind),
                code(&format_hex(&g.rip)),
                code(&g.method),
                fmt_commas(g.before.max(0) as usize),
                fmt_commas(g.after.max(0) as usize)
            ));
        }
        parts.push("</tbody></table></div>".to_string());
    } else {
        parts.push("<div class=\"panel\">No fault groups in either log.</div>".to_string());
    }
    if !cmp.new_groups.is_empty() || !cmp.removed_groups.is_empty() {
        parts.push("<h2>New or disappeared groups</h2><div class=\"panel\"><ul>".to_string());
        for g in &cmp.new_groups {
            parts.push(format!(
                "<li>New after: {} ({}, {}) × {}</li>",
                code(&g.method),
                esc(kind_label_str(&g.kind)),
                code(&format_hex(&g.rip)),
                fmt_commas(g.after.max(0) as usize)
            ));
        }
        for g in &cmp.removed_groups {
            parts.push(format!(
                "<li>Only before: {} ({}, {}) × {}</li>",
                code(&g.method),
                esc(kind_label_str(&g.kind)),
                code(&format_hex(&g.rip)),
                fmt_commas(g.before.max(0) as usize)
            ));
        }
        parts.push("</ul></div>".to_string());
    }
    if !b.warnings.is_empty() || !a.warnings.is_empty() {
        parts.push("<div class=\"panel signals\"><b>Signals</b><ul>".to_string());
        for (label, res) in [("Before", b), ("After", a)] {
            for w in &res.warnings {
                parts.push(format!("<li><b>{}</b>: {}</li>", esc(label), esc(w)));
            }
        }
        parts.push("</ul></div>".to_string());
    }
    let page_title = crate::i18n::tr(crate::i18n::global(), "REFramework log comparison", "REFramework 日志对比");
    page(&page_title, &parts.join("\n"))
}
