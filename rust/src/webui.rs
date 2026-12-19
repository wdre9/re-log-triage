//! Local one-click web UI (pure Rust, standard library HTTP server).
//! Serves a self-contained page on 127.0.0.1 and exposes POST /api/diagnose.
use crate::compare::compare_analyses;
use crate::diagnose::{
    diagnose_compare, diagnose_single, render_diagnosis_html, DiagOptions,
};
use crate::minidump::{correlate_log_and_dump, parse_minidump_bytes};
use crate::models::{test_totals, AnalysisResult};
use crate::parser::{analyze_bytes, fmt_commas, format_hex, kind_label};
use crate::render::{
    clip_detail, env_game_text, env_ref_text, render_analysis_summary, render_comparison_summary,
};
use crate::win_events::{attach_windows_events, describe_event, query_windows_events};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
.facts { display:grid; grid-template-columns:repeat(auto-fit,minmax(250px,1fr)); gap:10px; margin:8px 0 4px; }
.fact { border:1px solid var(--line); border-radius:10px; padding:10px 12px; background:#fbfcfe; }
.fact .k { font-size:11.5px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
.fact .v { font-size:14px; word-break:break-word; white-space:pre-wrap; margin-top:2px; }
.summary-panel h4 { margin:14px 0 4px; font-size:12.5px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }
.summary-panel ul { margin:4px 0 4px 20px; padding:0; }
details { margin-top:10px; }
details summary { cursor:pointer; color:var(--accent); font-size:13.5px; }
pre.summary-text { white-space:pre-wrap; word-break:break-word; background:#0f1720; color:#e6edf3; border-radius:10px; padding:14px; font:12.5px/1.5 ui-monospace,Consolas,monospace; max-height:420px; overflow:auto; margin:8px 0 0; }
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
  <div class="panel" id="placeholderPanel">
    <h2 class="section-title" style="margin-top:0">汇总分析 Summary analysis</h2>
    <div class="status">完成上方诊断后，这里会直接显示报告里的汇总分析：关键事实、测试、崩溃转储、故障组、错误摘要、信号，以及完整证据卡文本 —— 不需要再单独打开报告或翻原始日志。</div>
  </div>
  <div id="resultArea" class="hidden">
    <div class="result-actions">
      <button id="downloadHtml" class="secondary">下载 HTML 诊断卡</button>
      <button id="again" class="secondary">重新选择文件</button>
    </div>
    <div id="report"></div>
  </div>
</main>
<footer>re-log-triage-rs · 证据驱动诊断 · 不删除任何文件 · 结论附置信度与证据</footer>
<script>
(function(){
  var state = { after:null, before:null, dump:null, persona:'player', busy:false, lastHtml:'' };
  var $ = function(id){ return document.getElementById(id); };
  var TOKEN = new URLSearchParams(window.location.search).get('token') || '';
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
  function renderSummaryPanel(summary, summaryText){
    var box=el('section','panel summary-panel');
    box.appendChild(el('h2','section-title','汇总分析 Summary analysis'));
    var grid=el('div','facts');
    ((summary && summary.facts) || []).forEach(function(f){
      var card=el('div','fact');
      card.appendChild(el('div','k', f.label));
      card.appendChild(el('div','v', f.value));
      grid.appendChild(card);
    });
    box.appendChild(grid);
    ((summary && summary.sections) || []).forEach(function(sec){
      box.appendChild(el('h4', null, sec.title));
      var ul=document.createElement('ul');
      (sec.lines || []).forEach(function(line){ ul.appendChild(el('li', null, line)); });
      box.appendChild(ul);
    });
    if(summaryText){
      var det=document.createElement('details');
      det.appendChild(el('summary', null, '展开完整证据卡文本（与报告一致，无需另开报告）'));
      det.appendChild(el('pre','summary-text', summaryText));
      box.appendChild(det);
    }
    return box;
  }
  function renderReport(report, summary, summaryText, html){
    var root=$('report'); root.innerHTML='';
    var v=el('div','verdict');
    var conf=report.confidence;
    var cls = report.healthy ? 'ok' : (['confirmed','likely','possible','info'].indexOf(conf)>=0 ? conf : 'unknown');
    v.appendChild(el('span','badge '+cls, report.healthy ? '未发现问题 / NO PROBLEM' : conf.toUpperCase()));
    v.appendChild(el('h2', null, report.verdict));
    v.appendChild(el('p', null, '模式：'+report.mode+' · 视角：'+(report.persona==='author'?'模组作者':'玩家')+' · 范围：'+report.source));
    v.appendChild(el('p', null, '状态：'+(report.healthy?'未发现需要处理的问题':'需要处理 / action needed')));
    root.appendChild(v);
    root.appendChild(renderSummaryPanel(summary, summaryText));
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
    $('placeholderPanel').classList.add('hidden');
    $('resultArea').classList.remove('hidden');
    $('resultArea').scrollIntoView({ behavior:'smooth', block:'start' });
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
      var resp = await fetch('/api/diagnose', { method:'POST', headers:{'Content-Type':'application/json','X-RLT-Token':TOKEN}, body: JSON.stringify(payload) });
      var data = null; try { data = await resp.json(); } catch(e) { data = null; }
      if(!resp.ok) throw new Error((data && data.error) ? data.error : ('服务返回错误 '+resp.status));
      renderReport(data.report, data.summary, data.summary_text, data.html);
    }catch(err){
      setStatus(String(err && err.message ? err.message : err), true);
    }finally{
      state.busy=false; refresh();
    }
  });
  function resetResults(){
    $('resultArea').classList.add('hidden');
    $('placeholderPanel').classList.remove('hidden');
    $('report').innerHTML='';
    state.lastHtml='';
  }
  $('clear').addEventListener('click', function(){
    state.after=null; state.before=null; state.dump=null;
    $('fileAfter').value=''; $('fileBefore').value=''; $('fileDump').value=''; $('modName').value='';
    resetResults(); refresh(); setStatus('已清空。', false);
  });
  $('again').addEventListener('click', function(){
    state.after=null; state.before=null; state.dump=null;
    $('fileAfter').value=''; $('fileBefore').value=''; $('fileDump').value='';
    resetResults(); refresh(); setStatus('请重新选择文件。', false); window.scrollTo(0,0);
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

    let (report, summary_text) = if let Some(before) = before_obj {
        if !before.is_object() {
            return Err("before must be an object with filename and text".to_string());
        }
        let text = upload_text(before, "before")?;
        let name = clean_name(before.get("filename").and_then(|v| v.as_str()).unwrap_or("before.log"));
        let b = analyze_bytes(text.as_bytes(), &name, "", sanitize);
        let cmp = compare_analyses(&b, &after);
        let report = diagnose_compare(&cmp, &opts);
        let summary_text = render_comparison_summary(&cmp);
        (report, summary_text)
    } else {
        let report = diagnose_single(&after, &opts);
        let summary_text = render_analysis_summary(&after);
        (report, summary_text)
    };
    let summary = build_summary_view(&after);
    let html = render_diagnosis_html(&report);
    Ok(json!({ "report": report, "summary": summary, "summary_text": summary_text, "html": html }))
}

/// Structured "summary analysis" shown directly in the UI page below the drop area.
fn build_summary_view(result: &AnalysisResult) -> Value {
    let m = &result.meta;
    let env = &result.environment;
    let (passed, failed, skipped, pending, resolved) = test_totals(&result.test_suites);
    let session = match (&m.first_timestamp, &m.last_timestamp) {
        (Some(f), Some(l)) => format!("{f} → {l}（{}）", fmt_duration_short(m.duration_seconds)),
        _ => "未识别到时间戳".to_string(),
    };
    let env_text = if env.has_data() {
        let mut bits = env_ref_text(env);
        let game = env_game_text(env);
        if !game.is_empty() {
            bits.push_str("; ");
            bits.push_str(&game);
        }
        bits
    } else {
        "未识别到环境信息".to_string()
    };
    let loaded = env.plugins.iter().filter(|p| p.status == "loaded").count();
    let skipped_plugins = env.plugins.iter().filter(|p| p.status == "skipped").count();
    let other_plugins = env.plugins.len().saturating_sub(loaded + skipped_plugins);
    let plugins_text = if env.plugins.is_empty() {
        "无插件记录".to_string()
    } else {
        format!("{loaded} loaded, {skipped_plugins} skipped, {other_plugins} referenced")
    };
    let dumps_text = format!(
        "{} dumps（{} invoke, {} global crash, {} other）；{} invoke errors；{} managed exceptions；{} suppressed",
        fmt_commas(result.call_stack_total),
        fmt_commas(*result.kind_counts.get("invoke").unwrap_or(&0)),
        fmt_commas(*result.kind_counts.get("global_crash").unwrap_or(&0)),
        fmt_commas(*result.kind_counts.get("other").unwrap_or(&0)),
        fmt_commas(result.invoke_errors),
        fmt_commas(result.managed_exceptions),
        fmt_commas(result.suppressed_total)
    );
    let tests_text = if result.test_suites.is_empty() {
        "无测试套件".to_string()
    } else {
        format!(
            "{} 套件：{} passed, {} failed, {} skipped, {} pending unresolved{}",
            result.test_suites.len(),
            fmt_commas(passed),
            fmt_commas(failed),
            fmt_commas(skipped),
            fmt_commas(pending),
            if resolved > 0 { format!(", {} pending resolved", fmt_commas(resolved)) } else { String::new() }
        )
    };
    let crash_text = match &result.crash_dump {
        None => "未附带崩溃转储".to_string(),
        Some(d) if d.exception_address.is_empty() => format!("{}: no exception stream", d.source_name),
        Some(d) => format!(
            "{}: 0x{} {} @ 0x{}（thread {}）→ {} + {}（{}）；log cross-check: {}",
            d.source_name,
            d.exception_code,
            d.exception_kind,
            d.exception_address,
            d.exception_thread_id.map(|t| t.to_string()).unwrap_or_else(|| "?".to_string()),
            if d.faulting_module.is_empty() { "(unmapped)" } else { &d.faulting_module },
            d.faulting_module_offset,
            crate::models::dump_category_label(&d.faulting_category),
            d.log_match
        ),
    };
    let events_text = if result.windows_events.is_empty() {
        "未匹配到 Windows 事件（可勾选“查询 Windows 事件日志”或使用 CLI --events-xml）".to_string()
    } else {
        result.windows_events.iter().map(describe_event).collect::<Vec<_>>().join("\n")
    };
    let facts = json!([
        {"label": "文件 / File", "value": m.source_name},
        {"label": "行数 / Lines", "value": format!("{} 行（{} 非空，{} 空行）", fmt_commas(m.total_lines), fmt_commas(m.non_empty_lines), fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines)))},
        {"label": "会话 / Session", "value": session},
        {"label": "环境 / Environment", "value": env_text},
        {"label": "插件 / Plugins", "value": plugins_text},
        {"label": "调用栈与异常 / Dumps", "value": dumps_text},
        {"label": "测试 / Tests", "value": tests_text},
        {"label": "崩溃转储 / Crash dump", "value": crash_text},
        {"label": "Windows 事件 / Events", "value": events_text},
    ]);

    let mut sections: Vec<Value> = Vec::new();
    let mut test_lines: Vec<String> = Vec::new();
    for suite in &result.test_suites {
        test_lines.push(format!(
            "{}: {} passed, {} failed, {} skipped, {} pending",
            suite.suite, suite.passed, suite.failed, suite.skipped, suite.pending
        ));
        for case in suite.tests.iter().filter(|c| c.status == "FAIL" || c.status == "PENDING").take(6) {
            let detail = if case.detail.is_empty() { String::new() } else { format!(" -- {}", clip_detail(&case.detail, 140)) };
            test_lines.push(format!("  [{}] {}: {}{detail}", case.status, suite.suite, case.name));
        }
    }
    if !test_lines.is_empty() {
        sections.push(json!({"title": "测试详情 / Tests", "lines": test_lines}));
    }
    let fault_lines: Vec<String> = result
        .fault_groups
        .iter()
        .take(5)
        .map(|g| format!("{} dump(s): {} · RIP {} · {}", g.count, kind_label(&g.kind), format_hex(&g.rip), g.method))
        .collect();
    if !fault_lines.is_empty() {
        sections.push(json!({"title": "故障组 Top / Fault groups", "lines": fault_lines}));
    }
    let actionable: Vec<&crate::models::LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    if !actionable.is_empty() {
        let lines: Vec<String> = actionable
            .iter()
            .take(5)
            .map(|g| format!("{}x [{}] {}: {}", g.count, g.level, g.component, clip_detail(&g.signature, 120)))
            .collect();
        sections.push(json!({"title": "错误/警告摘要 Top / Error digest", "lines": lines}));
    }
    if !result.warnings.is_empty() {
        let lines: Vec<String> = result.warnings.iter().take(8).cloned().collect();
        sections.push(json!({"title": "信号 / Signals", "lines": lines}));
    }
    json!({"facts": facts, "sections": sections})
}

fn fmt_duration_short(seconds: Option<f64>) -> String {
    let Some(s) = seconds else { return "unknown".to_string(); };
    if s < 60.0 {
        return format!("{s:.1}s");
    }
    let total = s.round() as i64;
    let (m, sec) = (total / 60, total % 60);
    if m < 60 {
        format!("{m}m {sec}s")
    } else {
        format!("{}h {}m {sec}s", m / 60, m % 60)
    }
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

struct ServerCtx {
    token: String,
    port: u16,
    last: Mutex<Instant>,
    idle: Duration,
}

fn make_token() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let pid = std::process::id();
    let local = 0u8;
    let addr = &local as *const u8 as usize;
    let mut h = Sha256::new();
    h.update(now.as_nanos().to_le_bytes());
    h.update(pid.to_le_bytes());
    h.update(addr.to_le_bytes());
    let hex = format!("{:x}", h.finalize());
    hex.chars().take(32).collect()
}

fn query_token(query: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == "token" {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Hardened request handler: loopback Host check, optional Origin check, session token,
/// body drained before replies (avoids Windows connection resets).
fn handle_client_secure(mut stream: TcpStream, ctx: Arc<ServerCtx>) {
    let _ = stream.set_nonblocking(false);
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
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut content_length: Option<usize> = None;
    let mut host = String::new();
    let mut origin = String::new();
    let mut header_token = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_lowercase();
            let value = value.trim().to_string();
            match name.as_str() {
                "content-length" => content_length = value.parse::<usize>().ok(),
                "host" => host = value,
                "origin" => origin = value,
                "x-rlt-token" => header_token = value,
                _ => {}
            }
        }
    }
    let host_l = host.to_lowercase();
    let host_ok = host_l.starts_with("127.0.0.1") || host_l.starts_with("localhost");
    let origin_l = origin.to_lowercase();
    let origin_ok = origin_l.is_empty()
        || origin_l.starts_with("http://127.0.0.1")
        || origin_l.starts_with("http://localhost");
    let token_ok = header_token == ctx.token || query_token(query).as_deref() == Some(ctx.token.as_str());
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
        if !host_ok || !origin_ok || !token_ok {
            respond_json(&mut stream, "403 Forbidden", &json!({"error": "forbidden: invalid session token, Host or Origin"}));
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
                if !host_ok || !token_ok {
                    let msg = "Forbidden: open the full URL printed by re-log-triage ui (it contains ?token=...). The token changes on every start.";
                    respond(&mut stream, "403 Forbidden", "text/plain; charset=utf-8", msg.as_bytes());
                    return;
                }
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

fn launch_browser(url: &str) {
    let url_clone = url.to_string();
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

fn serve_loop(listener: TcpListener, token: String, open_browser: bool, idle_secs: u64, announce: bool) -> Result<(), String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let port = addr.port();
    let url = format!("http://127.0.0.1:{port}/?token={token}");
    if announce {
        println!("re-log-triage UI running at {url}");
        let _ = std::io::stdout().flush();
        println!("Local only (127.0.0.1), session token required{}. Press Ctrl+C to stop.", if idle_secs > 0 { format!(", exits after {idle_secs}s idle") } else { String::new() });
        let _ = std::io::stdout().flush();
    }
    if open_browser {
        launch_browser(&url);
    }
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let ctx = Arc::new(ServerCtx {
        token,
        port,
        last: Mutex::new(Instant::now()),
        idle: Duration::from_secs(idle_secs),
    });
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Ok(mut last) = ctx.last.lock() {
                    *last = Instant::now();
                }
                let c = Arc::clone(&ctx);
                thread::spawn(move || handle_client_secure(stream, c));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if idle_secs > 0 {
                    let expired = ctx.last.lock().map(|l| l.elapsed() >= ctx.idle).unwrap_or(false);
                    if expired {
                        println!("No UI request for {idle_secs}s; stopping the local UI automatically.");
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    Ok(())
}

/// Bind 127.0.0.1:port (0 = any free port); if a fixed port is busy, fall back to any free port.
pub fn serve(port: u16, open_browser: bool, idle_secs: u64) -> Result<(), String> {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) if port != 0 => {
            eprintln!("Port 127.0.0.1:{port} is not available ({e}); picking a free port instead.");
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e2| format!("could not bind a local port: {e2}"))?
        }
        Err(e) => return Err(format!("could not bind 127.0.0.1:{port}: {e}")),
    };
    let token = make_token();
    serve_loop(listener, token, open_browser, idle_secs, true)
}

/// For tests: bind 127.0.0.1:0 and return (port, token, join handle).
pub fn spawn_test_server() -> Result<(u16, String, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = make_token();
    let token_clone = token.clone();
    let handle = thread::spawn(move || {
        let _ = serve_loop(listener, token_clone, false, 0, false);
    });
    Ok((port, token, handle))
}
