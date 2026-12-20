//! Local one-click web UI (pure Rust, standard library HTTP server).
//! Serves a self-contained page on 127.0.0.1 and exposes POST /api/diagnose.
use crate::compare::compare_analyses;
use crate::diagnose::{
    diagnose_compare, diagnose_single, render_ask_card, render_diagnosis_html, DiagOptions,
};
use crate::{actions, discover};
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
:root {
  --bg:#f2f5fa; --bg2:#e9eef7; --card:#ffffff; --ink:#172130; --muted:#5d6b7d; --line:#dde3ec;
  --accent:#1f5fbf; --accent-2:#2f7bff; --accent-soft:#edf4ff; --ok:#18794e; --ok-soft:#e7f6ee;
  --warn:#9a5b00; --warn-soft:#fff4df; --bad:#b42318; --bad-soft:#fdecea; --violet:#6b46c1;
  --code:#f1f4f8; --shadow:0 1px 2px rgba(16,24,40,.05), 0 8px 24px rgba(16,24,40,.06);
  --radius:14px;
}
@media (prefers-color-scheme: dark) {
  :root { --bg:#0d1219; --bg2:#0a0f15; --card:#151c26; --ink:#e9eef5; --muted:#9aa8ba; --line:#28313e;
    --accent:#6aa6ff; --accent-2:#7db2ff; --accent-soft:#182740; --ok:#7bdca6; --ok-soft:#12291d;
    --warn:#f2c46b; --warn-soft:#2f260f; --bad:#ff9b91; --bad-soft:#351b19; --violet:#c4b5fd;
    --code:#0f151d; --shadow:0 1px 2px rgba(0,0,0,.35), 0 10px 28px rgba(0,0,0,.28); }
}
* { box-sizing:border-box; }
html { scroll-behavior:smooth; }
body { margin:0; font:15px/1.58 -apple-system,"Segoe UI",Roboto,"Microsoft YaHei",Arial,sans-serif; color:var(--ink);
  background:radial-gradient(1200px 500px at 10% -10%, var(--accent-soft), transparent 60%), linear-gradient(180deg, var(--bg), var(--bg2)); min-height:100vh; }
header { padding:26px 24px 6px; max-width:1020px; margin:0 auto; display:flex; flex-direction:column; gap:4px; }
h1 { margin:0; font-size:23px; letter-spacing:-.015em; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
h1 .brand-mark { display:inline-flex; width:30px; height:30px; border-radius:9px; align-items:center; justify-content:center;
  background:linear-gradient(135deg, var(--accent), var(--accent-2)); color:#fff; font-size:15px; box-shadow:var(--shadow); }
.sub { color:var(--muted); font-size:13px; font-weight:400; }
.lang-switch { margin-left:auto; font-size:12.5px; font-weight:700; background:var(--card); border:1px solid var(--line); border-radius:999px; padding:3px 10px; box-shadow:var(--shadow); }
.lang-switch a { color:var(--muted); text-decoration:none; padding:1px 5px; border-radius:999px; }
.lang-switch a.active { color:#fff; background:var(--accent); }
main { max-width:1020px; margin:0 auto; padding:10px 24px 40px; }
.panel { background:var(--card); border:1px solid var(--line); border-radius:var(--radius); padding:18px 20px; margin:14px 0; box-shadow:var(--shadow); }
.auto-panel { border-top:4px solid var(--accent); }
.progress { height:4px; overflow:hidden; background:var(--line); border-radius:999px; margin:8px 0 2px; }
.progress span { display:block; height:100%; width:36%; border-radius:999px; background:linear-gradient(90deg, var(--accent), var(--accent-2)); animation:slide 1.1s ease-in-out infinite; }
@keyframes slide { 0% { transform:translateX(-110%); } 100% { transform:translateX(310%); } }
.modes { display:flex; gap:12px; flex-wrap:wrap; align-items:stretch; margin-bottom:12px; }
.mode { flex:1 1 230px; border:1.5px solid var(--line); border-radius:12px; padding:11px 13px; cursor:pointer; background:var(--card); transition:border-color .12s, background .12s, transform .12s; }
.mode:hover { transform:translateY(-1px); border-color:var(--accent); }
.mode.active { border-color:var(--accent); background:var(--accent-soft); box-shadow:inset 0 0 0 1px var(--accent); }
.mode b { display:block; font-size:14px; }
.mode span { color:var(--muted); font-size:12.5px; }
.modrow { display:none; margin:2px 0 12px; }
.modrow.show { display:flex; gap:8px; align-items:center; }
.modrow input[type=text] { flex:1; padding:10px 12px; border:1px solid var(--line); border-radius:9px; font:inherit; background:var(--card); color:var(--ink); }
.slots { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
@media (max-width:760px){ .slots { grid-template-columns:1fr; } main, header { padding-left:14px; padding-right:14px; } h1 { font-size:20px; } }
.slot { border:1.5px dashed var(--line); border-radius:12px; padding:16px 14px; text-align:center; cursor:pointer; background:var(--card); transition:border-color .12s, background .12s, transform .12s; }
.slot:hover,.slot.over { border-color:var(--accent); background:var(--accent-soft); transform:translateY(-1px); }
.slot.wide { grid-column:1 / -1; padding:13px; }
.slot .title { font-weight:650; }
.slot .hint { color:var(--muted); font-size:12.5px; margin-top:2px; }
.slot .file { color:var(--accent); font-size:13px; margin-top:7px; min-height:20px; word-break:break-all; }
.slot input { display:none; }
.controls { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-top:14px; }
button { font:inherit; font-weight:600; border-radius:9px; border:1px solid transparent; background:linear-gradient(180deg, var(--accent-2), var(--accent)); color:#fff; padding:9px 17px; cursor:pointer; box-shadow:0 2px 6px rgba(31,95,191,.25); transition:transform .1s, filter .12s, box-shadow .12s; }
button:hover:not(:disabled) { filter:brightness(1.06); transform:translateY(-1px); }
button:active:not(:disabled) { transform:translateY(0); }
button.secondary { background:var(--card); color:var(--ink); border-color:var(--line); box-shadow:none; }
button.secondary:hover:not(:disabled) { border-color:var(--accent); color:var(--accent); }
button:disabled { opacity:.45; cursor:default; box-shadow:none; }
button:focus-visible, .slot:focus-visible, .mode:focus-visible, summary:focus-visible, a:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
label.check { color:var(--muted); font-size:13.5px; display:flex; gap:6px; align-items:center; }
.status { margin-top:10px; font-size:13.5px; color:var(--muted); min-height:20px; }
.status.err { color:var(--bad); font-weight:600; }
.hidden { display:none !important; }
.verdict { background:var(--card); border:1px solid var(--line); border-left:6px solid var(--accent); border-radius:var(--radius); padding:18px 20px; margin:14px 0; box-shadow:var(--shadow); }
.verdict.confirmed { border-left-color:var(--bad); }
.verdict.likely { border-left-color:var(--warn); }
.verdict.possible { border-left-color:#3b82f6; }
.verdict.info { border-left-color:var(--muted); }
.verdict.ok { border-left-color:var(--ok); }
.verdict h2 { margin:8px 0 6px; font-size:21px; line-height:1.3; }
.verdict p { margin:2px 0; color:var(--muted); font-size:13.5px; }
.badge { display:inline-block; padding:2px 10px; border-radius:999px; font-size:11.5px; font-weight:700; letter-spacing:.04em; }
.badge.confirmed { background:var(--bad-soft); color:var(--bad); }
.badge.likely { background:var(--warn-soft); color:var(--warn); }
.badge.possible { background:var(--accent-soft); color:var(--accent); }
.badge.info,.badge.unknown { background:var(--code); color:var(--muted); }
.badge.ok { background:var(--ok-soft); color:var(--ok); }
.card { background:var(--card); border:1px solid var(--line); border-radius:var(--radius); padding:16px 18px; margin:12px 0; box-shadow:0 1px 2px rgba(16,24,40,.04); }
.card h3 { margin:8px 0 4px; font-size:16.5px; }
.card h4 { margin:12px 0 4px; font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }
.card ul,.card ol,.panel ul,.panel ol { margin:4px 0 4px 20px; padding:0; }
.card li,.panel li { margin:4px 0; }
.meta { font-size:12.5px; color:var(--muted); }
.section-title { font-size:17px; margin:18px 0 8px; display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.section-title::before { content:""; display:inline-block; width:4px; height:16px; border-radius:2px; background:var(--accent); }
.result-actions { display:flex; gap:10px; flex-wrap:wrap; margin:12px 0; align-items:center; }
.facts { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:10px; margin:8px 0 4px; }
.fact { border:1px solid var(--line); border-radius:11px; padding:10px 12px; background:var(--code); }
.fact .k { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; font-weight:700; }
.fact .v { font-size:13.5px; word-break:break-word; white-space:pre-wrap; margin-top:3px; }
.summary-panel h4 { margin:14px 0 4px; font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }
.summary-panel ul { margin:4px 0 4px 20px; padding:0; }
details { margin-top:10px; }
details summary { cursor:pointer; color:var(--accent); font-size:13.5px; font-weight:600; }
.manual { margin:16px 0; }
.manual > summary { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:11px 15px; list-style:none; box-shadow:0 1px 2px rgba(16,24,40,.04); }
.manual > summary::-webkit-details-marker { display:none; }
.manual > summary::before { content:"▸ "; display:inline-block; margin-right:2px; }
.manual[open] > summary::before { content:"▾ "; }
.manual > .panel { margin-top:10px; box-shadow:none; }
pre.summary-text { white-space:pre-wrap; word-break:break-word; background:#0f1720; color:#e6edf3; border-radius:11px; padding:14px; font:12.5px/1.55 ui-monospace,Consolas,monospace; max-height:420px; overflow:auto; margin:8px 0 0; }
code { background:var(--code); border-radius:4px; padding:1px 5px; font:12.5px ui-monospace,Consolas,monospace; }
.hint { color:var(--muted); font-size:12.5px; font-weight:400; }
.auto-run { display:flex; flex-wrap:wrap; gap:12px; align-items:center; justify-content:space-between; border:1px solid var(--line); border-radius:12px; padding:12px 14px; margin:9px 0; background:var(--card); transition:border-color .12s, box-shadow .12s, transform .12s; }
.auto-run:hover { border-color:var(--accent); box-shadow:0 4px 14px rgba(31,95,191,.12); transform:translateY(-1px); }
.auto-run.newest { border-color:var(--accent); background:var(--accent-soft); }
.auto-run .g { font-weight:650; font-size:15px; display:flex; align-items:center; gap:6px; flex-wrap:wrap; }
.auto-run .p { color:var(--muted); font-size:12.5px; word-break:break-all; margin-top:1px; }
.auto-run .tags span { display:inline-block; background:var(--code); border-radius:999px; padding:1px 8px; font-size:11.5px; margin:5px 5px 0 0; color:var(--muted); }
.pill-new { background:var(--accent); color:#fff; border-radius:999px; padding:1px 8px; font-size:11px; font-weight:700; }
.contact-panel { border-left:6px solid var(--ok); }
.contact-panel.none { border-left-color:var(--line); }
.infra-item { color:var(--muted); }
.ask-card { white-space:pre-wrap; word-break:break-word; background:var(--code); border:1px dashed var(--line); border-radius:10px; padding:12px; font:12.5px/1.55 ui-monospace,Consolas,monospace; margin-top:8px; }
.act-row { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:6px 0; }
.toast { position:fixed; left:50%; bottom:26px; transform:translate(-50%, 20px); opacity:0; pointer-events:none; background:#111827; color:#fff; padding:10px 16px; border-radius:10px; font-size:13.5px; box-shadow:0 10px 30px rgba(0,0,0,.25); transition:opacity .18s, transform .18s; z-index:50; max-width:90vw; }
.toast.show { opacity:1; transform:translate(-50%, 0); }
.toast.err { background:var(--bad); }
footer { color:var(--muted); font-size:12px; text-align:center; padding:0 24px 28px; }
.env-alert { background:#fff7e6; border:1px solid #f0c36d; border-left:5px solid #d48806; border-radius:8px; padding:10px 14px; margin:10px 0 0; color:#5c3b00; font-size:13px; }
.compare-hint { margin:8px 0 0; font-size:13px; color:var(--muted); }
</style>
</head>
<body>
<header>
  <h1>re-log-triage <span class="sub">v__VERSION__ · 一键诊断</span><span class="lang-switch"><a href="#" id="setLangZh" title="中文">ZH</a> / <a href="#" id="setLangEn" title="English">EN</a></span></h1>
  <div class="sub">纯本地运行（127.0.0.1），文件不离开这台电脑 · Offline, evidence-based triage. No Python needed.</div>
</header>
<main>
  <div id="progress" class="progress hidden" aria-hidden="true"><span></span></div>
  <div class="panel auto-panel" id="autoPanel">
    <h2 class="section-title" style="margin-top:0">自动发现 · 一键诊断 <span class="hint">双击打开后自动查找本机 Steam 游戏目录里的最新 REFramework 日志与崩溃转储</span></h2>
    <div class="status" id="autoStatus">正在查找本机游戏目录…</div>
    <div id="autoRuns"></div>
    <div class="result-actions"><button id="rescan" class="secondary">重新扫描本机游戏目录</button></div>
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
  <details class="manual" id="manualDetails">
    <summary>手动选择文件（可选）：拖入日志 / 旧日志 / 崩溃转储 / 两份配置</summary>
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
          <input type="file" id="fileAfter" accept=".txt,.log,text/plain" multiple>
        </div>
        <div class="slot" id="slotBefore" tabindex="0">
          <div class="title">2. 可选：拖入旧日志（前后对比）</div>
          <div class="hint">正常时的旧日志，用来发现回归 / 复测确认</div>
          <div class="file" id="nameBefore">还没有选择文件</div>
          <input type="file" id="fileBefore" accept=".txt,.log,text/plain" multiple>
        </div>
        <div class="slot wide" id="slotDump" tabindex="0">
          <div class="title">3. 可选：拖入崩溃转储</div>
          <div class="hint">reframework_crash.dmp（挂到第一份日志；对比模式下挂到较新的日志）</div>
          <div class="file" id="nameDump">还没有选择文件</div>
          <input type="file" id="fileDump" accept=".dmp" multiple>
        </div>
        <div class="slot" id="slotCfgBefore" tabindex="0">
          <div class="title">4. 可选：旧配置（对比用）</div>
          <div class="hint">re2_fw_config.txt（改动前 / 上次操作前；需同时提供旧日志和当前配置）</div>
          <div class="file" id="nameCfgBefore">还没有选择文件</div>
          <input type="file" id="fileCfgBefore" accept=".txt,.log,text/plain">
        </div>
        <div class="slot" id="slotCfgAfter" tabindex="0">
          <div class="title">5. 可选：当前配置</div>
          <div class="hint">re2_fw_config.txt（改动后；与旧配置配对生成配置变更证据）</div>
          <div class="file" id="nameCfgAfter">还没有选择文件</div>
          <input type="file" id="fileCfgAfter" accept=".txt,.log,text/plain">
        </div>
      </div>
      <div class="hint" style="margin-top:8px">也可以一次拖入/选择多份文件（日志、含 prev/old/before 的旧日志、.dmp、两份 re2_fw_config.txt），会按文件名和时间自动分到对应格子。</div>
      <div class="controls">
        <button id="run" disabled>开始诊断 Diagnose</button>
        <button id="clear" class="secondary">清空</button>
        <label class="check"><input type="checkbox" id="events"> 同时查询 Windows 事件日志（1026/1000）</label>
        <label class="check"><input type="checkbox" id="sanitize" checked> 隐藏用户名路径</label>
      </div>
      <div class="status" id="status">选择日志文件后点击“开始诊断”。（只有 dump 没有日志也可以诊断，把 dump 放到第 3 格）</div>
    </div>
  </details>
</main>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<footer>re-log-triage-rs · 证据驱动诊断 · 不删除任何文件 · 结论附置信度与证据</footer>
<script>
(function(){
  var LANG = "__UI_LANG__";
  (function(){
    var q=new URLSearchParams(window.location.search);
    function bindLang(id, code){ var a=$(id); if(!a) return; if(LANG===code) a.className='active';
      a.addEventListener('click', function(ev){ ev.preventDefault(); q.set('lang', code); q.set('token', TOKEN); window.location.search=q.toString(); }); }
    window.__bindLang=function(){ bindLang('setLangZh','zh'); bindLang('setLangEn','en'); };
  })();
  var state = { after:null, before:null, dump:null, wine:null, configBefore:null, configAfter:null, persona:'player', busy:false, lastHtml:'', askCard:'', runs:[], autoRun:null, autoRunIndex:-1, lastMeta:null };
  var $ = function(id){ return document.getElementById(id); };
  var TOKEN = new URLSearchParams(window.location.search).get('token') || '';
  function setStatus(t, err){ var s=$('status'); s.textContent=t; s.className='status'+(err?' err':''); }
  var toastTimer=null;
  function toast(msg, err){
    var t=$('toast'); if(!t) return;
    t.textContent=msg; t.className='toast show'+(err?' err':'');
    if(toastTimer) clearTimeout(toastTimer);
    toastTimer=setTimeout(function(){ t.className='toast'; }, 2800);
  }
  function manualCopy(text){
    try{ var ta=document.createElement('textarea'); ta.value=text; ta.style.position='fixed'; ta.style.opacity='0'; document.body.appendChild(ta); ta.select(); var ok=document.execCommand('copy'); ta.remove(); return ok; }catch(e){ return false; }
  }
  function copyAsk(){
    var text=state.askCard||''; if(!text) return;
    function done(ok){ var m=ok?'已复制提问卡片，可直接粘贴到论坛/issue/聊天。':'浏览器不允许自动复制，请展开下方卡片文本手动复制。'; setStatus(m, !ok); toast(m, !ok); }
    if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(text).then(function(){ done(true); }, function(){ done(manualCopy(text)); }); }
    else { done(manualCopy(text)); }
  }
  function copyText(text, okMsg){
    function done(ok){ var m=ok?okMsg:'复制失败，请手动选择文本复制。'; setStatus(m, !ok); toast(m, !ok); }
    if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(text).then(function(){ done(true); }, function(){ done(manualCopy(text)); }); }
    else { done(manualCopy(text)); }
  }
  function refresh(){
    $('nameAfter').textContent = state.after ? state.after.name : '还没有选择文件';
    $('nameBefore').textContent = state.before ? state.before.name : '还没有选择文件';
    $('nameDump').textContent = state.dump ? state.dump.name : '还没有选择文件';
    $('nameCfgBefore').textContent = state.configBefore ? state.configBefore.name : '还没有选择文件';
    $('nameCfgAfter').textContent = state.configAfter ? state.configAfter.name : '还没有选择文件';
    $('run').disabled = state.busy || (!state.after && !state.dump);
    $('run').textContent = state.before ? '开始对比诊断 Compare' : '开始诊断 Diagnose';
    var pr=$('progress'); if(pr) pr.classList.toggle('hidden', !state.busy);
    document.body.classList.toggle('is-busy', !!state.busy);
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
    input.addEventListener('change', function(){ if(input.files && input.files.length>1) assignFiles(input.files); else take(input.files[0]); });
    ['dragenter','dragover'].forEach(function(ev){ slot.addEventListener(ev, function(e){ e.preventDefault(); slot.classList.add('over'); }); });
    ['dragleave','drop'].forEach(function(ev){ slot.addEventListener(ev, function(e){ e.preventDefault(); slot.classList.remove('over'); }); });
    slot.addEventListener('drop', function(e){
      if(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length){
        if(e.dataTransfer.files.length>1) assignFiles(e.dataTransfer.files); else take(e.dataTransfer.files[0]);
      }
    });
  }
  // Multi-file drop / selection: classify by name and modification time.
  function assignFiles(files){
    files=Array.prototype.slice.call(files||[]);
    if(!files.length) return;
    var dumpFile=null, wineFile=null, prev=null, normals=[], cfgFiles=[], ignored=0;
    files.forEach(function(f){
      var n=(f.name||'').toLowerCase();
      if(n.slice(-4)==='.dmp'){ dumpFile=f; return; }
      if(n.indexOf('fw_config')>=0){ cfgFiles.push(f); return; }
      if(/(seh|wine|proton)/.test(n) && (n.slice(-4)==='.txt' || n.slice(-4)==='.log')){ if(!wineFile) wineFile=f; else ignored++; return; }
      if(n==='probe.json' || n==='reframework_revision.txt' || n.slice(-5)==='.json'){ ignored++; return; }
      if(n.slice(-4)==='.txt' || n.slice(-4)==='.log' || (f.type||'').indexOf('text')===0){
        if(/(^|[._-])(prev|previous|old|before|baseline)([._-]|$)/.test(n)){ if(!prev) prev=f; else normals.push(f); }
        else normals.push(f);
      } else { ignored++; }
    });
    normals.sort(function(a,b){ return (b.lastModified||0)-(a.lastModified||0); });
    var cfgBefore=null, cfgAfter=null;
    cfgFiles.sort(function(a,b){ return (a.lastModified||0)-(b.lastModified||0); });
    if(cfgFiles.length>=2){
      var oldIdx=-1;
      for(var ci=0;ci<cfgFiles.length;ci++){ if(/(^|[._-])(prev|previous|old|before|baseline|bak|backup|orig)([._-]|$)/.test((cfgFiles[ci].name||'').toLowerCase())){ oldIdx=ci; break; } }
      if(oldIdx<0) oldIdx=0;
      cfgBefore=cfgFiles[oldIdx];
      for(var cj=cfgFiles.length-1;cj>=0;cj--){ if(cj!==oldIdx){ cfgAfter=cfgFiles[cj]; break; } }
    } else if(cfgFiles.length===1){ ignored++; }
    if(dumpFile) state.dump=dumpFile;
    if(wineFile) state.wine=wineFile;
    if(prev) state.before=prev;
    if(cfgBefore) state.configBefore=cfgBefore;
    if(cfgAfter) state.configAfter=cfgAfter;
    if(normals.length>=1){
      if(!prev && normals.length>=2){ state.after=normals[0]; state.before=normals[1]; }
      else if(prev){ state.after=normals[0]; }
      else if(!state.after){ state.after=normals[0]; }
      else if(!state.before){ state.before=normals[0]; }
      else { state.after=normals[0]; }
    }
    var md=$('manualDetails'); if(md && (state.after||state.before||state.dump||state.configBefore||state.configAfter)) md.open=true;
    refresh();
    var parts=[];
    if(state.after) parts.push('日志 '+state.after.name);
    if(state.before) parts.push('旧日志 '+state.before.name);
    if(state.dump) parts.push('崩溃转储 '+state.dump.name);
    if(state.wine) parts.push('Wine +seh 轨迹 '+state.wine.name);
    if(state.configBefore) parts.push('旧配置 '+state.configBefore.name);
    if(state.configAfter) parts.push('当前配置 '+state.configAfter.name);
    if(ignored) parts.push('忽略 '+ignored+' 个非日志文件');
    var msg=parts.length ? ('已自动分配：'+parts.join('，')) : '没有可分配的文件。';
    setStatus(msg, !parts.length); toast(msg, !parts.length);
  }
  document.addEventListener('dragover', function(e){ e.preventDefault(); });
  document.addEventListener('drop', function(e){
    e.preventDefault();
    if(e.target && e.target.closest && e.target.closest('.slot')) return;
    if(e.dataTransfer && e.dataTransfer.files) assignFiles(e.dataTransfer.files);
  });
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
  function renderReport(report, summary, summaryText, html, data){
    var root=$('report'); root.innerHTML='';
    document.title = (report.healthy ? '未发现问题' : report.verdict) + ' · re-log-triage';
    var v=el('div','verdict');
    var conf=report.confidence;
    var cls = report.healthy ? 'ok' : (['confirmed','likely','possible','info'].indexOf(conf)>=0 ? conf : 'unknown');
    if(cls!=='unknown') v.classList.add(cls);
    v.appendChild(el('span','badge '+cls, report.healthy ? '未发现问题 / NO PROBLEM' : conf.toUpperCase()));
    v.appendChild(el('h2', null, report.verdict));
    v.appendChild(el('p', null, '模式：'+report.mode+' · 视角：'+(report.persona==='author'?'模组作者':'玩家')+' · 范围：'+report.source));
    v.appendChild(el('p', null, '状态：'+(report.healthy?'未发现需要处理的问题':'需要处理 / action needed')));
    root.appendChild(v);
    var envIssue = (report.findings||[]).filter(function(f){ return f.id==='test-helper-missing' || f.id==='run-incomplete'; });
    if(envIssue.length){
      var ea=el('div','env-alert');
      ea.appendChild(el('b', null, '测试运行环境问题：'));
      ea.appendChild(el('span', null, '不是被测代码失败，先按下面建议修好测试环境，再看测试结果。'));
      root.appendChild(ea);
    }
    if(report.mode==='single'){
      root.appendChild(el('p','compare-hint','想和之前对比？把旧日志一起拖进页面，或在“手动选择文件”里选旧日志（正常时的日志），会自动做前后对比。'));
    }
    state.askCard = (data && data.ask_card) ? data.ask_card : '';
    if(report.contact){
      var cp=el('section','panel contact-panel'+(report.contact.target==='none'?' none':''));
      cp.appendChild(el('h3','section-title','该找谁 · Who to contact'));
      var cl=el('div');
      cl.appendChild(el('b', null, report.contact.label));
      if(report.contact.owner) cl.appendChild(el('span','meta',' — '+report.contact.owner));
      cp.appendChild(cl);
      if(report.contact.reason) cp.appendChild(el('p','meta', report.contact.reason));
      if(state.askCard){
        var cb=el('button','secondary','复制给我去提问'); cb.id='copyAsk'; cb.addEventListener('click', copyAsk);
        cp.appendChild(cb);
        var det=document.createElement('details');
        det.appendChild(el('summary', null, '查看/手动复制提问卡片文本'));
        det.appendChild(el('pre','ask-card', state.askCard));
        cp.appendChild(det);
      }
      root.appendChild(cp);
    }
    root.appendChild(renderSummaryPanel(summary, summaryText));
    if(report.timeline && report.timeline.length){
      var tp=el('section','panel');
      tp.appendChild(el('h3','section-title','时间线（结束前的最后变化） Timeline'));
      var tul=document.createElement('ul');
      report.timeline.forEach(function(e){
        var li=document.createElement('li');
        li.textContent='['+(e.timestamp||'无时间戳')+'] '+e.kind+': '+e.text;
        tul.appendChild(li);
      });
      tp.appendChild(tul);
      var tbtn=el('button','secondary','复制时间线'); tbtn.id='copyTimeline';
      tbtn.addEventListener('click', function(){
        copyText(report.timeline.map(function(e){ return '['+(e.timestamp||'no timestamp')+'] '+e.kind+': '+e.text; }).join('\n'), '已复制时间线。');
      });
      tp.appendChild(tbtn);
      root.appendChild(tp);
    }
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
          if(f.basis) meta+=' · 证据基础：'+f.basis;
          if(f.claim_class) meta+=' · 结论类型：'+f.claim_class;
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
      var p=el('section','panel'); p.appendChild(el('h3','section-title','嫌疑人排序（一次只处理一个；先备份移出，可一键撤销）'));
      var ul=document.createElement('ul');
      var infraUl=null;
      report.suspects.forEach(function(s){
        var li=document.createElement('li');
        if(s.strength==='infrastructure'){
          if(!infraUl){ infraUl=document.createElement('ul'); }
          var ili=el('li','infra-item');
          ili.appendChild(el('b', null, '[核心组件，勿移出] '));
          ili.appendChild(document.createTextNode(s.name+' — '+s.reason));
          infraUl.appendChild(ili);
          return;
        }
        li.appendChild(el('b', null, '['+s.strength+'] '));
        li.appendChild(document.createTextNode(s.kind+' '+s.name+' — '+s.reason+' '));
        if(state.autoRun && (s.strength==='strong' || s.strength==='loaded')){
          var db=el('button','secondary','移出并备份（可撤销）'); db.className='secondary act-disable';
          db.addEventListener('click', function(){ disablePlugin(s.name); });
          li.appendChild(db);
        }
        ul.appendChild(li);
      });
      if(ul.childNodes.length) p.appendChild(ul);
      if(infraUl){
        p.appendChild(el('h4', null, '核心组件（REFramework/运行时自带，勿移出）'));
        p.appendChild(infraUl);
      }
      root.appendChild(p);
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
    if(state.autoRun && state.lastMeta){
      var meta=state.lastMeta;
      var ap=el('section','panel'); ap.id='actionPanel';
      ap.appendChild(el('h3','section-title','可执行建议 · 备份 → 复现 → 验收 → 可撤销'));
      var baseText = meta.baseline==='backup' ? '已用“上次操作前的日志快照”作为基线：复现后重新诊断会自动对比，确认问题是否真的解决。' : (meta.baseline==='prev_log' ? '已自动对比游戏目录里的旧日志 re2_framework_log.prev.txt。' : '没有旧日志/基线：本次仅做单次诊断。');
      ap.appendChild(el('p','meta', '操作目录：'+state.autoRun.game_dir+'（所有改动只是移动到 re_log_triage_backup 备份目录，不删除任何文件）'));
      ap.appendChild(el('p', null, baseText));
      var acts=meta.actions||[];
      if(acts.length){
        ap.appendChild(el('h4', null, '备份记录（最新在前）'));
        acts.slice(0,6).forEach(function(a){
          var row=el('div','act-row');
          row.appendChild(el('span','badge '+(a.undone?'ok':'likely'), a.undone?'已撤销':'生效中'));
          row.appendChild(el('span', null, a.action+' '+a.target+' · '+a.created));
          if(!a.undone){
            var ub=el('button','secondary','撤销并还原 '+a.target); ub.className='secondary act-undo';
            ub.addEventListener('click', function(){ undoAction(a.id); });
            row.appendChild(ub);
          }
          ap.appendChild(row);
        });
      }
      var rb=el('button', null, '我已复现，重新诊断验收'); rb.id='retestBtn';
      rb.addEventListener('click', function(){ retestNow(); });
      ap.appendChild(rb);
      root.appendChild(ap);
    }
    state.lastHtml = html || '';
    $('placeholderPanel').classList.add('hidden');
    $('resultArea').classList.remove('hidden');
    $('resultArea').scrollIntoView({ behavior:'smooth', block:'start' });
  }
  async function autoDiscover(){
    var st=$('autoStatus'), box=$('autoRuns'); box.innerHTML=''; st.className='status'; st.textContent='正在查找本机游戏目录…';
    try{
      var resp = await fetch('/api/discover', { headers:{'X-RLT-Token':TOKEN} });
      var data=null; try{ data=await resp.json(); }catch(e){ data=null; }
      if(!resp.ok) throw new Error((data && data.error) ? data.error : ('服务返回错误 '+resp.status));
      var runs=(data && data.runs) || []; state.runs=runs;
      if(!runs.length){ st.textContent='没有自动找到 REFramework 日志。请用下方手动选择日志，或把游戏目录加入扫描（环境变量 RE_LOG_TRIAGE_SCAN_DIRS 或 --scan-dir）。'; return; }
      st.textContent='找到 '+runs.length+' 个含 REFramework 文件的位置（最新在前），点“一键诊断”直接出结果。';
      runs.forEach(function(r,i){
        var row=el('div','auto-run'+(i===0?' newest':''));
        var left=el('div');
        var gEl=el('div','g', r.game || '未命名目录');
        if(i===0) gEl.appendChild(el('span','pill-new','最新 Newest'));
        left.appendChild(gEl);
        left.appendChild(el('div','p', r.game_dir));
        var tags=el('div','tags');
        tags.appendChild(el('span', null, '日志 '+(r.log_modified || '未知时间')));
        if(r.prev_log) tags.appendChild(el('span', null, '含旧日志'));
        if(r.dump) tags.appendChild(el('span', null, '含崩溃转储'));
        if(r.config) tags.appendChild(el('span', null, '含配置'));
        left.appendChild(tags); row.appendChild(left);
        var btn=el('button', null, '一键诊断'); btn.className='act-auto';
        btn.addEventListener('click', function(){ autoDiagnose(i); });
        row.appendChild(btn); box.appendChild(row);
      });
    }catch(err){ var em='自动发现失败：'+(err && err.message ? err.message : err); st.className='status err'; st.textContent=em; toast(em, true); }
  }
  async function autoDiagnose(index){
    if(state.busy) return;
    var run=state.runs && state.runs[index]; if(!run) return;
    state.busy=true; refresh(); setStatus('正在读取 '+(run.game||'游戏')+' 的日志并诊断…', false);
    try{
      var payload={ auto:{ index:index }, persona:state.persona, mod:$('modName').value.trim(), sanitize:$('sanitize').checked, events:$('events').checked, lang:LANG };
      var resp = await fetch('/api/diagnose', { method:'POST', headers:{'Content-Type':'application/json','X-RLT-Token':TOKEN}, body: JSON.stringify(payload) });
      var data=null; try{ data=await resp.json(); }catch(e){ data=null; }
      if(!resp.ok) throw new Error((data && data.error) ? data.error : ('服务返回错误 '+resp.status));
      state.autoRun = (data.auto && data.auto.run) ? data.auto.run : run;
      state.autoRunIndex = index; state.lastMeta = data.auto || null;
      renderReport(data.report, data.summary, data.summary_text, data.html, data);
      var bl = (data.auto && data.auto.baseline==='backup') ? '操作前日志快照' : ((data.auto && data.auto.baseline==='prev_log') ? '旧日志 re2_framework_log.prev.txt' : '无');
      var dm='诊断完成：'+(run.game||'游戏')+'（对比基线：'+bl+'）';
      setStatus(dm, false); toast(dm, false);
    }catch(err){
      var em=String(err && err.message ? err.message : err); setStatus(em, true); toast(em, true);
    }finally{ state.busy=false; refresh(); }
  }
  async function doAction(payload, okMsg){
    if(state.busy || !state.autoRun) return;
    state.busy=true; refresh(); setStatus('正在执行：'+okMsg+'…', false);
    try{
      payload.game_dir = state.autoRun.game_dir;
      var resp = await fetch('/api/actions', { method:'POST', headers:{'Content-Type':'application/json','X-RLT-Token':TOKEN}, body: JSON.stringify(payload) });
      var data=null; try{ data=await resp.json(); }catch(e){ data=null; }
      if(!resp.ok) throw new Error((data && data.error) ? data.error : ('服务返回错误 '+resp.status));
      state.busy=false;
      await autoDiagnose(state.autoRunIndex);
      var dm='已完成：'+okMsg+'。请启动游戏复现一次，然后点“我已复现，重新诊断验收”确认是否解决。';
      setStatus(dm, false); toast(dm, false);
    }catch(err){
      var em=String(err && err.message ? err.message : err); setStatus(em, true); toast(em, true);
      state.busy=false; refresh();
    }
  }
  function disablePlugin(name){ doAction({ op:'disable-plugin', plugin:name }, '已将 '+name+' 移到备份目录'); }
  function undoAction(id){ doAction({ op:'undo', id:id }, '已撤销并还原备份'); }
  function retestNow(){ if(state.autoRun && state.autoRunIndex>=0){ setStatus('正在用操作前基线对比当前日志…', false); autoDiagnose(state.autoRunIndex); } }
  $('run').addEventListener('click', async function(){
    if(state.busy) return;
    if(!state.after && !state.dump){ setStatus('请先选择一份日志（或崩溃转储）。', true); return; }
    if((state.configBefore || state.configAfter) && (!state.after || !state.before || !state.configBefore || !state.configAfter)){
      var cm='配置对比需要同时选择旧日志、当前日志、旧配置和当前配置。'; setStatus(cm, true); toast(cm, true);
      var md=$('manualDetails'); if(md) md.open=true; return;
    }
    state.busy=true; state.autoRun=null; state.autoRunIndex=-1; state.lastMeta=null; refresh(); setStatus('正在本地分析并生成诊断…', false);
    try{
      var payload = { persona: state.persona, mod: $('modName').value.trim(), sanitize: $('sanitize').checked, events: $('events').checked, lang: LANG };
    if(state.after){ payload.log = { filename: state.after.name, text: await readText(state.after) }; }
    if(state.wine){ payload.wine = { filename: state.wine.name, text: await readText(state.wine) }; }
    if(state.before){ payload.before = { filename: state.before.name, text: await readText(state.before) }; }
      if(state.dump){ payload.dump = { filename: state.dump.name, data_base64: await readBase64(state.dump) }; }
      if(state.configBefore && state.configAfter){
        payload.before_config = { filename: state.configBefore.name, text: await readText(state.configBefore) };
        payload.config_after = { filename: state.configAfter.name, text: await readText(state.configAfter) };
      }
      var resp = await fetch('/api/diagnose', { method:'POST', headers:{'Content-Type':'application/json','X-RLT-Token':TOKEN}, body: JSON.stringify(payload) });
      var data = null; try { data = await resp.json(); } catch(e) { data = null; }
      if(!resp.ok) throw new Error((data && data.error) ? data.error : ('服务返回错误 '+resp.status));
      renderReport(data.report, data.summary, data.summary_text, data.html, data);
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
    state.lastHtml=''; state.askCard=''; state.autoRun=null; state.autoRunIndex=-1; state.lastMeta=null;
    document.title='re-log-triage · 一键诊断';
  }
  $('clear').addEventListener('click', function(){
    state.after=null; state.before=null; state.dump=null; state.configBefore=null; state.configAfter=null;
    $('fileAfter').value=''; $('fileBefore').value=''; $('fileDump').value=''; $('fileCfgBefore').value=''; $('fileCfgAfter').value=''; $('modName').value='';
    resetResults(); refresh(); setStatus('已清空。', false);
  });
  $('again').addEventListener('click', function(){
    state.after=null; state.before=null; state.dump=null; state.configBefore=null; state.configAfter=null;
    $('fileAfter').value=''; $('fileBefore').value=''; $('fileDump').value=''; $('fileCfgBefore').value=''; $('fileCfgAfter').value='';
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
  wireDrop('slotCfgBefore','fileCfgBefore','configBefore'); wireDrop('slotCfgAfter','fileCfgAfter','configAfter');
  $('rescan').addEventListener('click', function(){ autoDiscover(); });
  refresh();
  if(window.__bindLang) window.__bindLang();
  autoDiscover();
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
    let cfg_before_obj = payload.get("before_config").filter(|v| !v.is_null());
    let cfg_after_obj = payload.get("config_after").filter(|v| !v.is_null());
    if log_obj.is_none() && dump_obj.is_none() {
        return Err("provide a log (and/or a crash dump)".to_string());
    }
    if cfg_before_obj.is_some() != cfg_after_obj.is_some() {
        return Err("provide both before_config and config_after for a config diff".to_string());
    }
    if cfg_before_obj.is_some() && before_obj.is_none() {
        return Err("config diff requires an older log (before) for comparison".to_string());
    }
    let use_events = payload.get("events").and_then(|v| v.as_bool()).unwrap_or(false);
    let lang = crate::i18n::Lang::from_loose(payload.get("lang").and_then(|v| v.as_str()));
    let opts = DiagOptions { persona: persona.clone(), mod_name: mod_name.clone(), lang };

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
    if let Some(wine_obj) = payload.get("wine").filter(|v| !v.is_null()) {
        if !wine_obj.is_object() {
            return Err("wine must be an object with filename and text".to_string());
        }
        let text = upload_text(wine_obj, "wine")?;
        let name = clean_name(wine_obj.get("filename").and_then(|v| v.as_str()).unwrap_or("wine_seh.log"));
        crate::wine::attach_wine_bytes(&mut after, text.as_bytes(), &name, sanitize);
    }

    let (report, summary_text) = if let Some(before) = before_obj {
        if !before.is_object() {
            return Err("before must be an object with filename and text".to_string());
        }
        let text = upload_text(before, "before")?;
        let name = clean_name(before.get("filename").and_then(|v| v.as_str()).unwrap_or("before.log"));
        let b = analyze_bytes(text.as_bytes(), &name, "", sanitize);
        let mut cmp = compare_analyses(&b, &after);
        if let (Some(cb), Some(ca)) = (cfg_before_obj, cfg_after_obj) {
            if !cb.is_object() || !ca.is_object() {
                return Err("before_config and config_after must be objects with filename and text".to_string());
            }
            let before_cfg = upload_text(cb, "before_config")?;
            let after_cfg = upload_text(ca, "config_after")?;
            cmp.config_changes = crate::compare::diff_fw_configs(&before_cfg, &after_cfg);
        }
        let report = diagnose_compare(&cmp, &opts);
        let summary_text = crate::render::render_comparison_summary_lang(&cmp, lang);
        (report, summary_text)
    } else {
        let report = diagnose_single(&after, &opts);
        let summary_text = crate::render::render_analysis_summary_lang(&after, lang);
        (report, summary_text)
    };
    let summary = build_summary_view(&after, lang);
    let html = render_diagnosis_html(&report);
    let ask_card = render_ask_card(&report);
    Ok(json!({ "report": report, "summary": summary, "summary_text": summary_text, "html": html, "ask_card": ask_card }))
}

/// Resolve an `auto` request (a previously discovered run index) into a normal
/// diagnose payload by reading the local files. Only folders returned by
/// `discover_runs` can be selected, so the UI never accepts arbitrary paths.
pub fn api_diagnose_auto(payload: &Value, extra_dirs: &[String]) -> Result<Value, String> {
    let auto = payload.get("auto").cloned().unwrap_or(Value::Null);
    let index = auto.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let runs = discover::discover_runs(extra_dirs);
    let run = runs.get(index).ok_or_else(|| "discovered game folder no longer exists; rescan".to_string())?;
    let sanitize = payload.get("sanitize").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut new_payload = payload.clone();
    if let Some(obj) = new_payload.as_object_mut() {
        obj.remove("auto");
    }
    let game_dir = std::path::Path::new(&run.game_dir);
    if !run.log_path.is_empty() && std::path::Path::new(&run.log_path).is_file() {
        let bytes = std::fs::read(&run.log_path).map_err(|e| format!("cannot read {}: {e}", run.log_path))?;
        if bytes.len() > MAX_TEXT_BYTES {
            return Err("log file is too large for the UI (limit 10 MB)".to_string());
        }
        let text = String::from_utf8_lossy(&bytes).to_string();
        new_payload["log"] = json!({"filename": "re2_framework_log.txt", "text": text});
    }
    // A saved Wine/Proton +seh trace next to the discovered log is attached (one-click run).
    if let Some(w) = crate::bundle::from_dir(game_dir).wine {
        if let Ok(bytes) = std::fs::read(&w) {
            if bytes.len() <= MAX_TEXT_BYTES {
                let name = w.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "wine_seh.log".to_string());
                new_payload["wine"] = json!({"filename": name, "text": String::from_utf8_lossy(&bytes).to_string()});
            }
        }
    }
    if let Some(dump) = &run.dump {
        let p = std::path::Path::new(dump);
        if p.is_file() {
            if let Ok(meta) = std::fs::metadata(p) {
                if meta.len() as usize <= MAX_DUMP_BYTES {
                    if let Ok(raw) = std::fs::read(p) {
                        use base64::Engine as _;
                        new_payload["dump"] = json!({"filename": "reframework_crash.dmp", "data_base64": base64::engine::general_purpose::STANDARD.encode(raw)});
                    }
                }
            }
        }
    }
    // Baseline for retest: newest backup log snapshot (from an action taken in
    // this tool) wins over the game's previous log, because it captures the log
    // right before the plugin was moved out / config changed.
    let mut baseline = "none";
    for rec in actions::list_actions(game_dir) {
        if let Some(snap) = &rec.log_snapshot {
            if std::path::Path::new(snap).is_file() {
                if let Ok(bytes) = std::fs::read(snap) {
                    if bytes.len() <= MAX_TEXT_BYTES {
                        new_payload["before"] = json!({"filename": "before_action.log", "text": String::from_utf8_lossy(&bytes).to_string()});
                        baseline = if rec.undone { "prev_log" } else { "backup" };
                        break;
                    }
                }
            }
        }
    }
    if baseline != "backup" {
        if let Some(prev) = &run.prev_log {
            if let Ok(bytes) = std::fs::read(prev) {
                if bytes.len() <= MAX_TEXT_BYTES {
                    new_payload["before"] = json!({"filename": "re2_framework_log.prev.txt", "text": String::from_utf8_lossy(&bytes).to_string()});
                    baseline = "prev_log";
                }
            }
        }
    }
    let mut data = api_diagnose(&new_payload)?;
    let list = actions::list_actions(game_dir);
    if let Some(obj) = data.as_object_mut() {
        obj.insert("auto".to_string(), json!({
            "run": run,
            "baseline": baseline,
            "sanitize": sanitize,
            "actions": list,
            "can_act": true,
        }));
    }
    Ok(data)
}

/// Backup-first, undoable actions for discovered game folders.
pub fn api_actions(payload: &Value, extra_dirs: &[String]) -> Result<Value, String> {
    let op = payload.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let dir_raw = payload.get("game_dir").and_then(|v| v.as_str()).unwrap_or("").trim();
    if dir_raw.is_empty() {
        return Err("game_dir is required".to_string());
    }
    let runs = discover::discover_runs(extra_dirs);
    let norm = |s: &str| s.trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase();
    let allowed = runs.iter().any(|r| norm(&r.game_dir) == norm(dir_raw));
    if !allowed {
        return Err("game_dir is not a discovered REFramework game folder".to_string());
    }
    let game_dir = std::path::Path::new(dir_raw);
    match op {
        "list" => Ok(json!({"ok": true, "actions": actions::list_actions(game_dir)})),
        "disable-plugin" => {
            let plugin = payload.get("plugin").and_then(|v| v.as_str()).unwrap_or("");
            let rec = actions::disable_plugin(game_dir, plugin)?;
            Ok(json!({"ok": true, "action": rec, "actions": actions::list_actions(game_dir)}))
        }
        "config-set" => {
            let key = payload.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let value = payload.get("value").and_then(|v| v.as_str()).unwrap_or("");
            let rec = actions::config_set(game_dir, key, value)?;
            Ok(json!({"ok": true, "action": rec, "actions": actions::list_actions(game_dir)}))
        }
        "undo" => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let rec = actions::undo(game_dir, id)?;
            Ok(json!({"ok": true, "action": rec, "actions": actions::list_actions(game_dir)}))
        }
        other => Err(format!("unknown action op '{other}'")),
    }
}

/// Structured "summary analysis" shown directly in the UI page below the drop area.
fn build_summary_view(result: &AnalysisResult, lang: crate::i18n::Lang) -> Value {
    let zh = lang.is_zh();
    let m = &result.meta;
    let env = &result.environment;
    let (passed, failed, skipped, pending, resolved) = test_totals(&result.test_suites);
    let session = match (&m.first_timestamp, &m.last_timestamp) {
        (Some(f), Some(l)) if zh => format!("{f} → {l}（{}）", fmt_duration_short(m.duration_seconds)),
        (Some(f), Some(l)) => format!("{f} → {l} ({})", fmt_duration_short(m.duration_seconds)),
        _ => if zh { "未识别到时间戳".to_string() } else { "No timestamps recognised".to_string() },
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
        if zh { "未识别到环境信息".to_string() } else { "No environment info recognised".to_string() }
    };
    let loaded = env.plugins.iter().filter(|p| p.status == "loaded").count();
    let skipped_plugins = env.plugins.iter().filter(|p| p.status == "skipped").count();
    let other_plugins = env.plugins.len().saturating_sub(loaded + skipped_plugins);
    let plugins_text = if env.plugins.is_empty() {
        if zh { "无插件记录".to_string() } else { "No plugins recorded".to_string() }
    } else {
        format!("{loaded} loaded, {skipped_plugins} skipped, {other_plugins} referenced")
    };
    let dumps_text = if zh {
        format!(
            "{} dumps（{} invoke, {} global crash, {} other）；{} invoke errors；{} managed exceptions；{} suppressed",
            fmt_commas(result.call_stack_total),
            fmt_commas(*result.kind_counts.get("invoke").unwrap_or(&0)),
            fmt_commas(*result.kind_counts.get("global_crash").unwrap_or(&0)),
            fmt_commas(*result.kind_counts.get("other").unwrap_or(&0)),
            fmt_commas(result.invoke_errors),
            fmt_commas(result.managed_exceptions),
            fmt_commas(result.suppressed_total)
        )
    } else {
        format!(
            "{} dumps ({} invoke, {} global crash, {} other); {} invoke errors; {} managed exceptions; {} suppressed",
            fmt_commas(result.call_stack_total),
            fmt_commas(*result.kind_counts.get("invoke").unwrap_or(&0)),
            fmt_commas(*result.kind_counts.get("global_crash").unwrap_or(&0)),
            fmt_commas(*result.kind_counts.get("other").unwrap_or(&0)),
            fmt_commas(result.invoke_errors),
            fmt_commas(result.managed_exceptions),
            fmt_commas(result.suppressed_total)
        )
    };
    let tests_text = if result.test_suites.is_empty() {
        if zh { "无测试套件".to_string() } else { "No test suites".to_string() }
    } else if zh {
        format!(
            "{} 套件：{} passed, {} failed, {} skipped, {} pending unresolved{}",
            result.test_suites.len(),
            fmt_commas(passed),
            fmt_commas(failed),
            fmt_commas(skipped),
            fmt_commas(pending),
            if resolved > 0 { format!(", {} pending resolved", fmt_commas(resolved)) } else { String::new() }
        )
    } else {
        format!(
            "{} suite(s): {} passed, {} failed, {} skipped, {} pending unresolved{}",
            result.test_suites.len(),
            fmt_commas(passed),
            fmt_commas(failed),
            fmt_commas(skipped),
            fmt_commas(pending),
            if resolved > 0 { format!(", {} pending resolved", fmt_commas(resolved)) } else { String::new() }
        )
    };
    let crash_text = match &result.crash_dump {
        None => if zh { "未附带崩溃转储".to_string() } else { "No crash dump attached".to_string() },
        Some(d) if d.exception_address.is_empty() => format!("{}: no exception stream", d.source_name),
        Some(d) => {
            let base = format!(
                "{}: 0x{} {} @ 0x{}{} {} + {} ({})",
                d.source_name,
                d.exception_code,
                d.exception_kind,
                d.exception_address,
                if zh { format!("（thread {}）", d.exception_thread_id.map(|t| t.to_string()).unwrap_or_else(|| "?".to_string())) } else { format!(" (thread {})", d.exception_thread_id.map(|t| t.to_string()).unwrap_or_else(|| "?".to_string())) },
                if d.faulting_module.is_empty() { "(unmapped)" } else { &d.faulting_module },
                d.faulting_module_offset,
                crate::models::dump_category_label(&d.faulting_category),
            );
            format!("{base}{}log cross-check: {}", if zh { "；" } else { "; " }, d.log_match)
        }
    };
    let events_text = if result.windows_events.is_empty() {
        if zh {
            "未匹配到 Windows 事件（可勾选“查询 Windows 事件日志”或使用 CLI --events-xml）".to_string()
        } else {
            "No Windows events matched (enable the Windows event log query or use CLI --events-xml)".to_string()
        }
    } else {
        result.windows_events.iter().map(describe_event).collect::<Vec<_>>().join("\n")
    };
    let label = |zh_label: &str, en_label: &str| if zh { zh_label.to_string() } else { en_label.to_string() };
    let facts = json!([
        {"label": label("文件 / File", "File"), "value": m.source_name},
        {"label": label("行数 / Lines", "Lines"), "value": if zh { format!("{} 行（{} 非空，{} 空行）", fmt_commas(m.total_lines), fmt_commas(m.non_empty_lines), fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines))) } else { format!("{} lines ({} non-empty, {} blank)", fmt_commas(m.total_lines), fmt_commas(m.non_empty_lines), fmt_commas(m.total_lines.saturating_sub(m.non_empty_lines))) }},
        {"label": label("会话 / Session", "Session"), "value": session},
        {"label": label("环境 / Environment", "Environment"), "value": env_text},
        {"label": label("插件 / Plugins", "Plugins"), "value": plugins_text},
        {"label": label("调用栈与异常 / Dumps", "Dumps"), "value": dumps_text},
        {"label": label("测试 / Tests", "Tests"), "value": tests_text},
        {"label": label("崩溃转储 / Crash dump", "Crash dump"), "value": crash_text},
        {"label": label("Windows 事件 / Events", "Events"), "value": events_text},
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
        sections.push(json!({"title": if zh { "测试详情 / Tests" } else { "Test details" }, "lines": test_lines}));
    }
    let fault_lines: Vec<String> = result
        .fault_groups
        .iter()
        .take(5)
        .map(|g| format!("{} dump(s): {} · RIP {} · {}", g.count, kind_label(&g.kind), format_hex(&g.rip), g.method))
        .collect();
    if !fault_lines.is_empty() {
        sections.push(json!({"title": if zh { "故障组 Top / Fault groups" } else { "Top fault groups" }, "lines": fault_lines}));
    }
    let actionable: Vec<&crate::models::LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    if !actionable.is_empty() {
        let lines: Vec<String> = actionable
            .iter()
            .take(5)
            .map(|g| format!("{}x [{}] {}: {}", g.count, g.level, g.component, clip_detail(&g.signature, 120)))
            .collect();
        sections.push(json!({"title": if zh { "错误/警告摘要 Top / Error digest" } else { "Top error/warning digest" }, "lines": lines}));
    }
    if !result.warnings.is_empty() {
        let lines: Vec<String> = result.warnings.iter().take(8).cloned().collect();
        sections.push(json!({"title": if zh { "信号 / Signals" } else { "Signals" }, "lines": lines}));
    }
    // Crash timeline card: last changes before the end (sorted; trailing entries last).
    let timeline = crate::timeline::build_timeline(result, &[], 12);
    if !timeline.is_empty() {
        let lines: Vec<String> = timeline
            .iter()
            .map(|e| {
                format!(
                    "[{}] {}: {}",
                    if e.timestamp.is_empty() { "no timestamp" } else { e.timestamp.as_str() },
                    e.kind,
                    clip_detail(&e.text, 160)
                )
            })
            .collect();
        sections.insert(
            0,
            json!({"title": if zh { "时间线 / Timeline（结束前的最后变化）" } else { "Timeline (last changes before the end)" }, "lines": lines}),
        );
    }
    // Wine/Proton +seh exception flood / crash card.
    if let Some(w) = &result.wine_trace {
        let mut lines: Vec<String> = Vec::new();
        lines.push(format!(
            "{} dispatch_exception event(s): {} repeated in handled loops, {} unwound; trace: {}",
            w.total_dispatches, w.flood_total, w.unwound_total, w.source_name
        ));
        for g in w.flood_groups.iter().take(3) {
            lines.push(format!(
                "flood: thread {} {} at 0x{} x{}{}",
                g.thread,
                g.code,
                g.addr,
                g.count,
                if g.unwound { " (unwound)" } else { " (handled)" }
            ));
        }
        for ev in w.crash_events.iter().rev().take(2) {
            let top = ev.backtrace.first().map(|s| s.as_str()).unwrap_or("(no frames)");
            lines.push(format!("unwound crash: 0x{} at 0x{} (thread {}) top: {}", ev.code, ev.addr, ev.thread, top));
        }
        for n in w.notes.iter().take(2) {
            lines.push(n.clone());
        }
        sections.push(json!({"title": if zh { "Wine/Proton +seh 异常" } else { "Wine/Proton +seh exceptions" }, "lines": lines}));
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
    extra_dirs: Vec<String>,
    default_lang: crate::i18n::Lang,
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

/// Translate the single-page UI template into English when requested; Chinese is the source text.
fn localize_page(html: &str, lang: crate::i18n::Lang) -> String {
    crate::webui_i18n::localize_page(html, lang)
}

fn query_param(query: &str, wanted: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == wanted {
                return Some(v.to_string());
            }
        }
    }
    None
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
        if path != "/api/diagnose" && path != "/api/actions" {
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
        let result = if path == "/api/actions" {
            api_actions(&payload, &ctx.extra_dirs)
        } else if payload.get("auto").map(|v| !v.is_null()).unwrap_or(false) {
            api_diagnose_auto(&payload, &ctx.extra_dirs)
        } else {
            api_diagnose(&payload)
        };
        match result {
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
                let lang = query_param(query, "lang")
                    .map(|v| crate::i18n::Lang::from_loose(Some(v.as_str())))
                    .unwrap_or(ctx.default_lang);
                let page = localize_page(&PAGE_HTML.replace("__VERSION__", VERSION), lang);
                respond(&mut stream, "200 OK", "text/html; charset=utf-8", page.as_bytes());
            }
            "/healthz" => respond_json(&mut stream, "200 OK", &json!({"ok": true, "version": VERSION})),
            "/api/discover" => {
                if !host_ok || !token_ok {
                    respond_json(&mut stream, "403 Forbidden", &json!({"error": "forbidden: invalid session token or Host"}));
                    return;
                }
                let runs = discover::discover_runs(&ctx.extra_dirs);
                respond_json(&mut stream, "200 OK", &json!({"runs": runs, "version": VERSION}));
            }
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

fn serve_loop(listener: TcpListener, token: String, open_browser: bool, idle_secs: u64, announce: bool, extra_dirs: Vec<String>, default_lang: crate::i18n::Lang) -> Result<(), String> {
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
        extra_dirs,
        default_lang,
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
    serve_with_dirs(port, open_browser, idle_secs, Vec::new(), crate::i18n::global())
}

/// Same as `serve` but with extra folders to scan for REFramework logs (`--scan-dir`) and a default UI language.
pub fn serve_with_dirs(port: u16, open_browser: bool, idle_secs: u64, extra_dirs: Vec<String>, lang: crate::i18n::Lang) -> Result<(), String> {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) if port != 0 => {
            eprintln!("Port 127.0.0.1:{port} is not available ({e}); picking a free port instead.");
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e2| format!("could not bind a local port: {e2}"))?
        }
        Err(e) => return Err(format!("could not bind 127.0.0.1:{port}: {e}")),
    };
    let token = make_token();
    serve_loop(listener, token, open_browser, idle_secs, true, extra_dirs, lang)
}

/// For tests: bind 127.0.0.1:0 and return (port, token, join handle).
pub fn spawn_test_server() -> Result<(u16, String, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = make_token();
    let token_clone = token.clone();
    let handle = thread::spawn(move || {
        let _ = serve_loop(listener, token_clone, false, 0, false, Vec::new(), crate::i18n::Lang::En);
    });
    Ok((port, token, handle))
}
