//! Local one-click web UI (pure Rust, standard library HTTP server).
//! Serves a self-contained page on 127.0.0.1 and exposes POST /api/diagnose.
use crate::compare::compare_analyses;
use crate::diagnose::{
    diagnose_compare, diagnose_single, render_diagnosis_html, DiagOptions,
};
use crate::minidump::{correlate_log_and_dump, parse_minidump_bytes};
use crate::models::AnalysisResult;
use crate::parser::{analyze_bytes, analyze_dump_only};
use crate::win_events::{attach_windows_events, query_windows_events};
use base64::Engine;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 10 * 1024 * 1024;
const MAX_DUMP_BYTES: usize = 16 * 1024 * 1024;

pub const PAGE_HTML: &str = r####"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>re-log-triage · 一键诊断</title>
<style>
:root { --bg:#f3f5f9; --card:#fff; --ink:#1b2430; --muted:#5b6675; --line:#d9dee7; --accent:#1f5fbf; --ok:#1f7a3d; --warn:#8a4b00; --bad:#a41f1f; }
* { box-sizing:border-box; }
body { margin:0; font:15px/1.55 -apple-system,"Segoe UI",Roboto,"Microsoft YaHei",Arial,sans-serif; background:var(--bg); color:var(--ink); }
header { padding:22px 24px 8px; max-width:980px; margin:0 auto; }
h1 { margin:0 0 4px; font-size:22px; letter-spacing:-.01em; }
.sub { color:var(--muted); font-size:13px; }
main { max-width:980px; margin:0 auto; padding:8px 24px 40px; }
.panel { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; margin:14px 0; }
.modes { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:12px; }
.mode { flex:1 1 220px; border:1.5px solid var(--line); border-radius:10px; padding:10px 12px; cursor:pointer; background:#fbfcfe; }
.mode.active { border-color:var(--accent); background:#eef4fd; }
.mode b { display:block; font-size:14px; }
.mode span { color:var(--muted); font-size:12.5px; }
.modrow { display:none; margin:2px 0 12px; }
.modrow.show { display:flex; gap:8px; align-items:center; }
.modrow input[type=text] { flex:1; padding:9px 11px; border:1px solid var(--line); border-radius:8px; font:inherit; }
.slots { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
@media (max-width:760px){ .slots { grid-template-columns:1fr; } }
.slot { border:1.5px dashed var(--line); border-radius:10px; padding:14px; text-align:center; cursor:pointer; background:#fbfcfe; transition:border-color .12s,background .12s; }
.slot:hover,.slot.over { border-color:var(--accent); background:#f1f6fd; }
.slot.wide { grid-column:1 / -1; padding:11px; }
.slot .title { font-weight:600; }
.slot .hint { color:var(--muted); font-size:12.5px; margin-top:2px; }
.slot .file { color:var(--accent); font-size:13px; margin-top:6px; min-height:20px; word-break:break-all; }
.slot input { display:none; }
.controls { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-top:14px; }
button { font:inherit; border-radius:8px; border:1px solid var(--accent); background:var(--accent); color:#fff; padding:9px 16px; cursor:pointer; }
button.secondary { background:#fff; color:var(--ink); border-color:var(--line); }
button:disabled { opacity:.5; cursor:default; }
label.check { color:var(--muted); font-size:13.5px; display:flex; gap:6px; align-items:center; }
.status { margin-top:10px; font-size:13.5px; color:var(--muted); min-height:20px; }
.status.err { color:var(--bad); }
.hidden { display:none; }
.verdict { background:#fff; border:1px solid var(--line); border-left:6px solid var(--accent); border-radius:12px; padding:16px 18px; margin:14px 0; }
.verdict h2 { margin:6px 0 4px; font-size:19px; }
.verdict p { margin:2px 0; color:var(--muted); font-size:13.5px; }
.badge { display:inline-block; padding:2px 9px; border-radius:999px; font-size:12px; font-weight:700; letter-spacing:.03em; }
.badge.confirmed { background:#fde7e7; color:var(--bad); }
.badge.likely { background:#ffefd6; color:var(--warn); }
.badge.possible { background:#e8f0fe; color:#1f4f9c; }
.badge.info,.badge.unknown { background:#eef1f5; color:var(--muted); }
.badge.ok { background:#e3f5e8; color:var(--ok); }
.card { background:#fff; border:1px solid var(--line); border-radius:12px; padding:15px 18px; margin:12px 0; }
.card h3 { margin:8px 0 4px; font-size:16.5px; }
.card h4 { margin:12px 0 4px; font-size:12.5px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }
.card ul,.card ol,.panel ul,.panel ol { margin:4px 0 4px 20px; padding:0; }
.card li,.panel li { margin:3px 0; }
.meta { font-size:12.5px; color:var(--muted); }
.section-title { font-size:17px; margin:18px 0 6px; }
.result-actions { display:flex; gap:10px; flex-wrap:wrap; margin:12px 0; }
code { background:#eef1f5; border-radius:4px; padding:1px 5px; font:12.5px ui-monospace,Consolas,monospace; }
footer { color:var(--muted); font-size:12px; text-align:center; padding:0 24px 24px; }
</style>
</head>
<body>
<header>
  <h1>re-log-triage <span class="sub">v__VERSION__ · 一键诊断</span></h1>
  <div class="sub">纯本地运行（127.0.0.1），文件不离开这台电脑 · Offline, evidence-based triage. No Python needed.</div>
</header>
<main>
  <div class="panel" id="formPanel">
    <div class="modes">
      <div class="mode active" id="modePlayer" tabindex="0">
        <b>我是玩家 / I'm a player</b>
        <span>崩溃了？告诉你先禁用哪个模组、不要删文件、怎么复测确认</span>
      </div>
      <div class="mode" id="modeAuthor" tabindex="0">
        <b>我是模组作者 / I'm a mod author</b>
        <span>我的模组为什么没加载 / 为什么抛异常 / 升版后为什么变了</span>
      </div>
    </div>
    <div class="modrow" id="modRow">
      <label for="modName">你的模组/插件名：</label>
      <input type="text" id="modName" placeholder="例如 my_mod 或 my_mod.dll">
    </div>
    <div class="slots">
      <div class="slot" id="slotAfter" tabindex="0">
        <div class="title">1. 拖入日志（必填）</div>
        <div class="hint">re2_framework_log.txt</div>
        <div class="file" id="nameAfter">还没有选择文件</div>
        <input type="file" id="fileAfter" accept=".txt,.log,text/plain">
      </div>
      <div class="slot" id="slotBefore" tabindex="0">
        <div class="title">2. 可选：拖入旧日志（前后对比）</div>
        <div class="hint">正常时的旧日志，用来发现回归 / 复测确认</div>
        <div class="file" id="nameBefore">还没有选择文件</div>
        <input type="file" id="fileBefore" accept=".txt,.log,text/plain">
      </div>
      <div class="slot wide" id="slotDump" tabindex="0">
        <div class="title">3. 可选：拖入崩溃转储</div>
        <div class="hint">reframework_crash.dmp（挂到第一份日志；对比模式下挂到较新的日志）</div>
        <div class="file" id="nameDump">还没有选择文件</div>
        <input type="file" id="fileDump" accept=".dmp">
      </div>
    </div>
    <div class="controls">
      <button id="run" disabled>开始诊断 Diagnose</button>
      <button id="clear" class="secondary">清空</button>
      <label class="check"><input type="checkbox" id="events"> 同时查询 Windows 事件日志（1026/1000）</label>
      <label class="check"><input type="checkbox" id="sanitize" checked> 隐藏用户名路径</label>
    </div>
    <div class="status" id="status">选择日志文件后点击“开始诊断”。（只有 dump 没有日志也可以诊断，把 dump 放到第 3 格）</div>
  </div>
  <div id="resultArea" class="hidden">
    <div class="result-actions">
      <button id="downloadHtml" class="secondary">下载 HTML 诊断卡</button>
      <button id="again" class="secondary">再诊断一次</button>
    </div>
    <div id="report"></div>
  </div>
</main>
<footer>re-log-triage-rs · 证据驱动诊断 · 不删除任何文件 · 结论附置信度与证据</footer>
<script>
(function(){
  var state = { after:null, before:null, dump:null, persona:'player', busy:false, lastHtml:'' };
  var $ = function(id){ return document.getElementById(id); };
  function setStatus(t, err){ var s=$('status'); s.textContent=t; s.className='status'+(err?' err':''); }
  function refresh(){
    $('nameAfter').textContent = state.after ? state.after.name : '还没有选择文件';
    $('nameBefore').textContent = state.before ? state.before.name : '还没有选择文件';
    $('nameDump').textContent = state.dump ? state.dump.name : '还没有选择文件';
    $('run').disabled = state.busy || (!state.after && !state.dump);
    $('run').textContent = state.before ? '开始对比诊断 Compare' : '开始诊断 Diagnose';
  }
  function setPersona(p){
    state.persona = p;
    $('modePlayer').classList.toggle('active', p==='player');
    $('modeAuthor').classList.toggle('active', p==='author');
    $('modRow').classList.toggle('show', p==='author');
  }
  $('modePlayer').addEventListener('click', function(){ setPersona('player'); });
  $('modeAuthor').addEventListener('click', function(){ setPersona('author'); });
  function wireDrop(slotId, inputId, key){
    var slot=$(slotId), input=$(inputId);
    function take(file){ if(!file) return; state[key]=file; refresh(); setStatus('已选择：'+file.name, false); }
    slot.addEventListener('click', function(){ input.click(); });
    slot.addEventListener('keydown', function(e){ if(e.key==='Enter'||e.key===' '){ e.preventDefault(); input.click(); } });
    input.addEventListener('change', function(){ take(input.files[0]); });
    ['dragenter','dragover'].forEach(function(ev){ slot.addEventListener(ev, function(e){ e.preventDefault(); slot.classList.add('over'); }); });
    ['dragleave','drop'].forEach(function(ev){ slot.addEventListener(ev, function(e){ e.preventDefault(); slot.classList.remove('over'); }); });
    slot.addEventListener('drop', function(e){ if(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) take(e.dataTransfer.files[0]); });
  }
  function readText(file){
    return new Promise(function(resolve,reject){
      var r=new FileReader();
      r.onload=function(){ resolve(String(r.result||'')); };
      r.onerror=function(){ reject(new Error('无法读取 '+file.name)); };
      r.readAsText(file);
    });
  }
  function readBase64(file){
    return new Promise(function(resolve,reject){
      var r=new FileReader();
      r.onload=function(){
        var bytes=new Uint8Array(r.result), parts=[];
        for(var i=0;i<bytes.length;i+=0x8000){ parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i+0x8000))); }
        resolve(btoa(parts.join('')));
      };
      r.onerror=function(){ reject(new Error('无法读取 '+file.name)); };
      r.readAsArrayBuffer(file);
    });
  }
  function el(tag, cls, text){ var e=document.createElement(tag); if(cls) e.className=cls; if(text!==undefined && text!==null) e.textContent=text; return e; }
  function addList(parent, title, items, ordered){
    if(!items || !items.length) return;
    parent.appendChild(el('h4', null, title));
    var list=document.createElement(ordered?'ol':'ul');
    items.forEach(function(it){ list.appendChild(el('li', null, it)); });
    parent.appendChild(list);
  }
  function renderReport(report, html){
    var root=$('report'); root.innerHTML='';
    var v=el('div','verdict');
    var conf=report.confidence;
    var cls = report.healthy ? 'ok' : (['confirmed','likely','possible','info'].indexOf(conf)>=0 ? conf : 'unknown');
    v.appendChild(el('span','badge '+cls, report.healthy ? '未发现问题 / NO PROBLEM' : conf.toUpperCase()));
    v.appendChild(el('h2', null, report.verdict));
    v.appendChild(el('p', null, '模式：'+report.mode+' · 视角：'+(report.persona==='author'?'模组作者':'玩家')+' · 范围：'+report.source));
    v.appendChild(el('p', null, '状态：'+(report.healthy?'未发现需要处理的问题':'需要处理 / action needed')));
    root.appendChild(v);
    if(!report.healthy && report.findings && report.findings.length){
      root.appendChild(el('h3','section-title','诊断结论（按优先级）'));
      report.findings.forEach(function(f, i){
        var c=el('article','card');
        var row=el('div');
        row.appendChild(el('span','badge '+f.confidence, f.confidence));
        var meta=' 严重度：'+f.severity+' · 类别：'+f.category;
        if(f.attribution){
          if(f.attribution.side && f.attribution.side!=='unknown') meta+=' · 归属：'+f.attribution.side;
          if(f.attribution.owner) meta+=' · 对象：'+f.attribution.owner;
          if(f.attribution.proof) meta+=' · 证据等级：'+f.attribution.proof;
        }
        row.appendChild(el('span','meta',meta));
        c.appendChild(row);
        c.appendChild(el('h3', null, (i+1)+'. '+f.title));
        c.appendChild(el('p', null, f.summary));
        addList(c, '证据 Evidence', f.evidence, false);
        addList(c, '接下来做什么 What to do', f.actions, true);
        root.appendChild(c);
      });
    }
    if(report.suspects && report.suspects.length){
      var p=el('section','panel'); p.appendChild(el('h3','section-title','嫌疑人排序（一次只禁用一个，先移走不要删）'));
      var ul=document.createElement('ul');
      report.suspects.forEach(function(s){
        var li=document.createElement('li');
        li.appendChild(el('b', null, '['+s.strength+'] '));
        li.appendChild(document.createTextNode(s.kind+' '+s.name+' — '+s.reason));
        ul.appendChild(li);
      });
      p.appendChild(ul); root.appendChild(p);
    }
    if(report.missing_evidence && report.missing_evidence.length){
      var m=el('section','panel'); m.appendChild(el('h3','section-title','还缺哪些证据（能确认/排除结论）'));
      var ml=document.createElement('ul');
      report.missing_evidence.forEach(function(x){ ml.appendChild(el('li',null,x)); });
      m.appendChild(ml); root.appendChild(m);
    }
    if(report.next_steps && report.next_steps.length){
      var n=el('section','panel'); n.appendChild(el('h3','section-title','下一步 Next steps'));
      var nl=document.createElement('ol');
      report.next_steps.forEach(function(x){ nl.appendChild(el('li',null,x)); });
      n.appendChild(nl); root.appendChild(n);
    }
    if(report.retest && report.retest.length){
      var r=el('section','panel'); r.appendChild(el('h3','section-title','复测清单 Retest checklist'));
      var rl=document.createElement('ol');
      report.retest.forEach(function(x){ rl.appendChild(el('li',null,x)); });
      r.appendChild(rl); root.appendChild(r);
    }
    state.lastHtml = html || '';
    $('formPanel').classList.add('hidden');
    $('resultArea').classList.remove('hidden');
    window.scrollTo(0,0);
  }
  $('run').addEventListener('click', async function(){
    if(state.busy) return;
    if(!state.after && !state.dump){ setStatus('请先选择一份日志（或崩溃转储）。', true); return; }
    state.busy=true; refresh(); setStatus('正在本地分析并生成诊断…', false);
    try{
      var payload = { persona: state.persona, mod: $('modName').value.trim(), sanitize: $('sanitize').checked, events: $('events').checked };
      if(state.after){ payload.log = { filename: state.after.name, text: await readText(state.after) }; }
      if(state.before){ payload.before = { filename: state.before.name, text: await readText(state.before) }; }
      if(state.dump){ payload.dump = { filename: state.dump.name, data_base64: await readBase64(state.dump) }; }
      var resp = await fetch('/api/diagnose', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload) });
      var data = null; try { data = await resp.json(); } catch(e) { data = null; }
      if(!resp.ok) throw new Error((data && data.error) ? data.error : ('服务返回错误 '+resp.status));
      renderReport(data.report, data.html);
    }catch(err){
      setStatus(String(err && err.message ? err.message : err), true);
    }finally{
      state.busy=false; refresh();
    }
  });
  $('clear').addEventListener('click', function(){
    state.after=null; state.before=null; state.dump=null; state.lastHtml='';
    $('fileAfter').value=''; $('fileBefore').value=''; $('fileDump').value=''; $('modName').value='';
    refresh(); setStatus('已清空。', false);
  });
  $('again').addEventListener('click', function(){
    $('resultArea').classList.add('hidden'); $('formPanel').classList.remove('hidden'); window.scrollTo(0,0);
  });
  $('downloadHtml').addEventListener('click', function(){
    if(!state.lastHtml) return;
    var blob=new Blob([state.lastHtml], {type:'text/html;charset=utf-8'});
    var url=URL.createObjectURL(blob), a=document.createElement('a');
    a.href=url; a.download='re-log-triage-diagnosis.html'; document.body.appendChild(a); a.click();
    setTimeout(function(){ URL.revokeObjectURL(url); a.remove(); }, 500);
  });
  wireDrop('slotAfter','fileAfter','after'); wireDrop('slotBefore','fileBefore','before'); wireDrop('slotDump','fileDump','dump');
  refresh();
})();
</script>
</body>
</html>
"####;

fn clean_name(name: &str) -> String {
    let base = name.replace('\\', "/");
    let base = base.rsplit('/').next().unwrap_or("file");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ' || !c.is_ascii())
        .filter(|c| !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() { "file".to_string() } else { trimmed.chars().take(120).collect() }
}

fn upload_text(obj: &Value, label: &str) -> Result<String, String> {
    let text = obj.get("text").and_then(|v| v.as_str()).ok_or_else(|| format!("{label}.text must be a string"))?;
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!("{label} is too large (limit {} bytes)", MAX_TEXT_BYTES));
    }
    Ok(text.to_string())
}

fn attach_upload_dump(result: &mut AnalysisResult, dump: &Value, sanitize: bool) -> Result<(), String> {
    let encoded = dump.get("data_base64").and_then(|v| v.as_str()).ok_or("dump.data_base64 must be a base64 string")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| "dump.data_base64 is not valid base64".to_string())?;
    if raw.len() > MAX_DUMP_BYTES {
        return Err(format!("crash dump is too large (limit {} bytes)", MAX_DUMP_BYTES));
    }
    let name = clean_name(dump.get("filename").and_then(|v| v.as_str()).unwrap_or("reframework_crash.dmp"));
    let mut info = parse_minidump_bytes(&raw, &name, sanitize).map_err(|e| format!("crash dump could not be parsed: {e}"))?;
    correlate_log_and_dump(result, &mut info);
    result.crash_dump = Some(info);
    Ok(())
}

/// Core API used by the local UI: JSON payload -> {report, html}.
pub fn api_diagnose(payload: &Value) -> Result<Value, String> {
    let sanitize = payload.get("sanitize").and_then(|v| v.as_bool()).unwrap_or(true);
    let persona = payload.get("persona").and_then(|v| v.as_str()).unwrap_or("player").to_lowercase();
    if persona != "player" && persona != "author" {
        return Err("persona must be 'player' or 'author'".to_string());
    }
    let mod_name = payload.get("mod").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let log_obj = payload.get("log").filter(|v| !v.is_null());
    let before_obj = payload.get("before").filter(|v| !v.is_null());
    let dump_obj = payload.get("dump").filter(|v| !v.is_null());
    if log_obj.is_none() && dump_obj.is_none() {
        return Err("provide a log (and/or a crash dump)".to_string());
    }
    let use_events = payload.get("events").and_then(|v| v.as_bool()).unwrap_or(false);
    let opts = DiagOptions { persona: persona.clone(), mod_name: mod_name.clone() };

    // Analyzed (newer) log or dump-only.
    let mut after: AnalysisResult = if let Some(log) = log_obj {
        if !log.is_object() {
            return Err("log must be an object with filename and text".to_string());
        }
        let text = upload_text(log, "log")?;
        let name = clean_name(log.get("filename").and_then(|v| v.as_str()).unwrap_or("re2_framework_log.txt"));
        analyze_bytes(text.as_bytes(), &name, "", sanitize)
    } else {
        let dump = dump_obj.unwrap();
        if !dump.is_object() {
            return Err("dump must be an object with filename and data_base64".to_string());
        }
        let encoded = dump.get("data_base64").and_then(|v| v.as_str()).ok_or("dump.data_base64 must be a base64 string")?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|_| "dump.data_base64 is not valid base64".to_string())?;
        if raw.len() > MAX_DUMP_BYTES {
            return Err(format!("crash dump is too large (limit {} bytes)", MAX_DUMP_BYTES));
        }
        let name = clean_name(dump.get("filename").and_then(|v| v.as_str()).unwrap_or("reframework_crash.dmp"));
        let info = parse_minidump_bytes(&raw, &name, sanitize).map_err(|e| format!("crash dump could not be parsed: {e}"))?;
        AnalysisResult {
            meta: crate::models::LogMeta {
                source_name: name,
                sha256: info.sha256.clone(),
                size_bytes: info.size_bytes,
                ..Default::default()
            },
            crash_dump: Some(info),
            warnings: vec!["No log was supplied; this report covers the crash dump only.".to_string()],
            ..Default::default()
        }
    };
    if let (Some(log), Some(dump)) = (log_obj, dump_obj) {
        if !log.is_object() {
            return Err("log must be an object with filename and text".to_string());
        }
        if !dump.is_object() {
            return Err("dump must be an object with filename and data_base64".to_string());
        }
        let _ = log;
        attach_upload_dump(&mut after, dump, sanitize)?;
    }
    if use_events {
        let events = query_windows_events(sanitize)?;
        attach_windows_events(&mut after, &events, 5.0, None, 30.0);
    }

    let report = if let Some(before) = before_obj {
        if !before.is_object() {
            return Err("before must be an object with filename and text".to_string());
        }
        let text = upload_text(before, "before")?;
        let name = clean_name(before.get("filename").and_then(|v| v.as_str()).unwrap_or("before.log"));
        let b = analyze_bytes(text.as_bytes(), &name, "", sanitize);
        diagnose_compare(&compare_analyses(&b, &after), &opts)
    } else {
        diagnose_single(&after, &opts)
    };
    let html = render_diagnosis_html(&report);
    Ok(json!({ "report": report, "html": html }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn respond_json(stream: &mut TcpStream, status: &str, payload: &Value) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"error\":\"serialization failed\"}".to_vec());
    respond(stream, status, "application/json; charset=utf-8", &body);
}

fn handle_client(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    header_end = pos;
                    break;
                }
                if buf.len() > 64 * 1024 {
                    respond_json(&mut stream, "431 Request Header Fields Too Large", &json!({"error": "request headers too large"}));
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let head_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let body_start = header_end + 4;
    if method == "POST" {
        let len = content_length.unwrap_or(0);
        if len > MAX_BODY_BYTES {
            respond_json(&mut stream, "413 Payload Too Large", &json!({"error": "request body too large"}));
            return;
        }
        let mut body = buf[body_start.min(buf.len())..].to_vec();
        while body.len() < len {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        if path != "/api/diagnose" {
            respond_json(&mut stream, "404 Not Found", &json!({"error": "not found"}));
            return;
        }
        let payload: Value = match serde_json::from_slice(&body[..body.len().min(len)]) {
            Ok(v) => v,
            Err(_) => {
                respond_json(&mut stream, "400 Bad Request", &json!({"error": "request body must be UTF-8 JSON"}));
                return;
            }
        };
        match api_diagnose(&payload) {
            Ok(data) => respond_json(&mut stream, "200 OK", &data),
            Err(err) => respond_json(&mut stream, "400 Bad Request", &json!({"error": err})),
        }
        return;
    }
    if method == "GET" || method == "HEAD" {
        match path {
            "/" | "/index.html" => {
                let page = PAGE_HTML.replace("__VERSION__", VERSION);
                respond(&mut stream, "200 OK", "text/html; charset=utf-8", page.as_bytes());
            }
            "/healthz" => respond_json(&mut stream, "200 OK", &json!({"ok": true, "version": VERSION})),
            _ => respond_json(&mut stream, "404 Not Found", &json!({"error": "not found"})),
        }
        return;
    }
    respond_json(&mut stream, "405 Method Not Allowed", &json!({"error": "method not allowed"}));
}

/// Serve on an already-bound listener (used by tests and `serve`).
pub fn serve_listener(listener: TcpListener, open_browser: bool, announce: bool) -> Result<(), String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let port = addr.port();
    let url = format!("http://127.0.0.1:{port}/");
    if announce {
        println!("re-log-triage UI running at {url}");
        println!("Local only (127.0.0.1). Press Ctrl+C to stop.");
    }
    if open_browser {
        let url_clone = url.clone();
        thread::spawn(move || {
            if cfg!(windows) {
                let _ = std::process::Command::new("cmd").args(["/c", "start", "", &url_clone]).spawn();
            } else if cfg!(target_os = "macos") {
                let _ = std::process::Command::new("open").arg(&url_clone).spawn();
            } else {
                let _ = std::process::Command::new("xdg-open").arg(&url_clone).spawn();
            }
        });
    }
    let shared = Arc::new(());
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _guard = Arc::clone(&shared);
                thread::spawn(move || handle_client(stream));
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

pub fn serve(port: u16, open_browser: bool) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("could not bind 127.0.0.1:{port}: {e}"))?;
    serve_listener(listener, open_browser, true)
}

/// For tests: bind 127.0.0.1:0 and return (port, join handle).
pub fn spawn_test_server() -> Result<(u16, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let handle = thread::spawn(move || {
        let _ = serve_listener(listener, false, false);
    });
    Ok((port, handle))
}

#[allow(dead_code)]
fn _unused(_: &Path) {}
