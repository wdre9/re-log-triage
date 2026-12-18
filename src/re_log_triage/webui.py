"""Local web UI: drag-and-drop a log (or two) and read the plain-text evidence card.

Standard library only. Binds 127.0.0.1 by default; files are sent to the local
Python process over HTTP and never leave the machine.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import urlparse

from . import __version__
from .compare import compare_analyses
from .minidump import MinidumpError, correlate_log_and_dump, parse_minidump_bytes
from .models import AnalysisResult, CrashDumpInfo
from .parser import analyze_bytes
from .render_markdown import render_analysis_summary, render_comparison_summary

MAX_BODY_BYTES = 64 * 1024 * 1024
MAX_TEXT_CHARS = 10 * 1024 * 1024
MAX_DUMP_BYTES = 16 * 1024 * 1024

PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>re-log-triage</title>
<style>
:root { --bg:#f5f6f8; --card:#ffffff; --ink:#1c2430; --muted:#5b6675; --line:#d9dee6;
        --accent:#1f5fbf; --accent-ink:#ffffff; --ok:#1f7a3d; --err:#b3261e; --radius:10px; }
* { box-sizing: border-box; }
body { margin:0; font:15px/1.5 -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
       background:var(--bg); color:var(--ink); }
header { padding:22px 24px 10px; max-width:1040px; margin:0 auto; }
h1 { margin:0 0 4px; font-size:22px; letter-spacing:-0.01em; }
.sub { color:var(--muted); font-size:13px; }
main { max-width:1040px; margin:0 auto; padding:8px 24px 40px; }
.panel { background:var(--card); border:1px solid var(--line); border-radius:var(--radius);
         padding:16px; margin:14px 0; }
.slots { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
@media (max-width: 760px) { .slots { grid-template-columns:1fr; } }
.slot { border:1.5px dashed var(--line); border-radius:var(--radius); padding:16px; text-align:center;
        transition:border-color .12s, background .12s; cursor:pointer; background:#fbfcfe; }
.slot:hover, .slot.over { border-color:var(--accent); background:#f2f6fd; }
.slot .title { font-weight:600; margin-bottom:4px; }
.slot .hint { color:var(--muted); font-size:12.5px; }
.slot .file { margin-top:8px; font-size:13px; color:var(--accent); word-break:break-all; min-height:20px; }
.slot.wide { grid-column:1 / -1; padding:12px; background:#fbfcfe; }
.slot input { display:none; }
.controls { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-top:14px; }
button { font:inherit; border-radius:8px; border:1px solid var(--accent); background:var(--accent);
         color:var(--accent-ink); padding:8px 14px; cursor:pointer; }
button.secondary { background:#fff; color:var(--ink); border-color:var(--line); }
button:disabled { opacity:.5; cursor:default; }
label.check { display:flex; gap:6px; align-items:center; color:var(--muted); font-size:13.5px; margin-left:auto; }
.status { font-size:13px; color:var(--muted); min-height:20px; }
.status.err { color:var(--err); }
pre.out { margin:0; white-space:pre-wrap; word-break:break-word; font:13px/1.5 ui-monospace, Consolas,
          "Courier New", monospace; background:#0f1720; color:#e6edf3; padding:16px; border-radius:var(--radius);
          max-height:70vh; overflow:auto; }
.hidden { display:none; }
footer { color:var(--muted); font-size:12px; text-align:center; padding:0 24px 24px; }
</style>
</head>
<body>
<header>
  <h1>re-log-triage <span class="sub">v__VERSION__</span></h1>
  <div class="sub">Local-only REFramework log triage. Files are processed by the local Python process and never leave this computer.</div>
</header>
<main>
  <div class="panel">
    <div class="slots">
      <div class="slot" id="slotAfter" tabindex="0">
        <div class="title">1. Drop a log here</div>
        <div class="hint">re2_framework_log.txt (or any REFramework log)</div>
        <div class="file" id="nameAfter">no file yet</div>
        <input type="file" id="fileAfter" accept=".txt,.log,text/plain">
      </div>
      <div class="slot" id="slotBefore" tabindex="0">
        <div class="title">2. Optional: drop an older log to compare</div>
        <div class="hint">before/after tests, faults, errors and metrics</div>
        <div class="file" id="nameBefore">no file yet</div>
        <input type="file" id="fileBefore" accept=".txt,.log,text/plain">
      </div>
      <div class="slot wide" id="slotDump" tabindex="0">
        <div class="title">3. Optional: add a crash dump</div>
        <div class="hint">reframework_crash.dmp — attached to the first log (in compare mode: the newer log)</div>
        <div class="file" id="nameDump">no file yet</div>
        <input type="file" id="fileDump" accept=".dmp">
      </div>
    </div>
    <div class="controls">
      <button id="run" disabled>Analyze</button>
      <button id="clear" class="secondary">Clear</button>
      <button id="copy" class="secondary" disabled>Copy evidence card</button>
      <label class="check"><input type="checkbox" id="sanitize" checked> Sanitize user paths</label>
    </div>
    <div class="status" id="status">Choose a file to begin.</div>
  </div>
  <div class="panel hidden" id="outPanel"><pre class="out" id="output"></pre></div>
</main>
<footer>Markdown, HTML and JSON reports: use the CLI (analyze / compare / matrix / check).</footer>
<script>
(function () {
  var state = { after: null, before: null, dump: null, busy: false };
  var $ = function (id) { return document.getElementById(id); };
  function setStatus(text, isError) {
    var el = $('status');
    el.textContent = text;
    el.className = 'status' + (isError ? ' err' : '');
  }
  function refresh() {
    $('nameAfter').textContent = state.after ? state.after.name : 'no file yet';
    $('nameBefore').textContent = state.before ? state.before.name : 'no file yet';
    $('nameDump').textContent = state.dump ? state.dump.name : 'no file yet';
    $('run').disabled = state.busy || !state.after;
    $('run').textContent = state.before ? 'Compare' : 'Analyze';
  }
  function wireDrop(slotId, inputId, key) {
    var slot = $(slotId), input = $(inputId);
    function take(file) {
      if (!file) return;
      state[key] = file;
      refresh();
      if (!state.after) { setStatus('Now drop the log to triage in slot 1.', false); return; }
      var what = state.before ? 'compare ' + state.before.name + ' -> ' + state.after.name : 'analyze ' + state.after.name;
      setStatus('Ready: ' + what + (state.dump ? ' + dump ' + state.dump.name : ''), false);
    }
    slot.addEventListener('click', function () { input.click(); });
    slot.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
    input.addEventListener('change', function () { take(input.files[0]); });
    ['dragenter', 'dragover'].forEach(function (ev) {
      slot.addEventListener(ev, function (e) { e.preventDefault(); slot.classList.add('over'); });
    });
    ['dragleave', 'drop'].forEach(function (ev) {
      slot.addEventListener(ev, function (e) { e.preventDefault(); slot.classList.remove('over'); });
    });
    slot.addEventListener('drop', function (e) {
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) take(e.dataTransfer.files[0]);
    });
  }
  function readFile(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () { resolve(String(reader.result || '')); };
      reader.onerror = function () { reject(new Error('Could not read ' + file.name)); };
      reader.readAsText(file);
    });
  }
  function readFileBase64(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var bytes = new Uint8Array(reader.result);
        var parts = [];
        for (var i = 0; i < bytes.length; i += 0x8000) {
          parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
        }
        resolve(btoa(parts.join('')));
      };
      reader.onerror = function () { reject(new Error('Could not read ' + file.name)); };
      reader.readAsArrayBuffer(file);
    });
  }
  async function post(path, payload) {
    var resp = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    var data = null;
    try { data = await resp.json(); } catch (e) { data = null; }
    if (!resp.ok) throw new Error((data && data.error) ? data.error : ('Server error ' + resp.status));
    return data;
  }
  $('run').addEventListener('click', async function () {
    if (!state.after || state.busy) return;
    state.busy = true; refresh();
    setStatus('Reading and analyzing...', false);
    try {
      var sanitize = $('sanitize').checked;
      var afterFile = state.after, beforeFile = state.before, dumpFile = state.dump;
      var afterText = await readFile(afterFile);
      var dumpPayload = dumpFile ? { filename: dumpFile.name, data_base64: await readFileBase64(dumpFile) } : null;
      var data;
      if (beforeFile) {
        var beforeText = await readFile(beforeFile);
        data = await post('/api/compare', {
          before: { filename: beforeFile.name, text: beforeText },
          after: { filename: afterFile.name, text: afterText },
          sanitize: sanitize,
          dump: dumpPayload
        });
      } else {
        data = await post('/api/analyze', { filename: afterFile.name, text: afterText, sanitize: sanitize, dump: dumpPayload });
      }
      $('output').textContent = data.summary || '';
      $('outPanel').classList.remove('hidden');
      $('copy').disabled = false;
      setStatus(beforeFile ? 'Comparison ready.' : 'Analysis ready.', false);
    } catch (err) {
      setStatus(String(err && err.message ? err.message : err), true);
    } finally {
      state.busy = false; refresh();
    }
  });
  $('clear').addEventListener('click', function () {
    state.after = null; state.before = null; state.dump = null;
    $('fileAfter').value = ''; $('fileBefore').value = ''; $('fileDump').value = '';
    $('output').textContent = ''; $('outPanel').classList.add('hidden'); $('copy').disabled = true;
    setStatus('Choose a file to begin.', false);
    refresh();
  });
  $('copy').addEventListener('click', async function () {
    var text = $('output').textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setStatus('Evidence card copied to the clipboard.', false);
    } catch (e) {
      var range = document.createRange(); range.selectNodeContents($('output'));
      var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
      setStatus('Clipboard unavailable: text selected, press Ctrl+C to copy.', false);
    }
  });
  wireDrop('slotAfter', 'fileAfter', 'after');
  wireDrop('slotBefore', 'fileBefore', 'before');
  wireDrop('slotDump', 'fileDump', 'dump');
  refresh();
})();
</script>
</body>
</html>
""".replace("__VERSION__", __version__)


def _clean_name(name: object) -> str:
    base = os.path.basename(str(name or "").replace("\\", "/"))
    base = "".join(ch for ch in base if ch.isprintable() and ch not in '<>:"|?*')
    return base[:120] or "log.txt"


def _decode_dump(dump: object, sanitize: bool) -> Optional[CrashDumpInfo]:
    """Decode and parse an optional crash-dump upload ({filename, data_base64})."""
    if dump is None:
        return None
    if not isinstance(dump, dict):
        raise ValueError("dump must be an object with filename and data_base64")
    encoded = dump.get("data_base64")
    if not isinstance(encoded, str) or not encoded.strip():
        raise ValueError("dump.data_base64 must be a non-empty base64 string")
    try:
        raw = base64.b64decode(encoded.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("dump.data_base64 is not valid base64") from exc
    if len(raw) > MAX_DUMP_BYTES:
        raise ValueError(f"crash dump is too large (limit {MAX_DUMP_BYTES:,} bytes)")
    name = _clean_name(dump.get("filename") or "reframework_crash.dmp")
    try:
        return parse_minidump_bytes(raw, source_name=name, sanitize=sanitize)
    except MinidumpError as exc:
        raise ValueError(f"crash dump could not be parsed: {exc}") from exc


def _attach_dump(result: AnalysisResult, dump: object, sanitize: bool) -> None:
    info = _decode_dump(dump, sanitize)
    if info is None:
        return
    result.crash_dump = info
    correlate_log_and_dump(result, info)


def analyze_payload(
    filename: object, text: object, sanitize: bool = True, dump: object = None
) -> dict[str, Any]:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_TEXT_CHARS:
        raise ValueError(f"log is too large (limit {MAX_TEXT_CHARS:,} characters)")
    name = _clean_name(filename)
    result = analyze_bytes(text.encode("utf-8", errors="replace"), source_name=name, sanitize=sanitize)
    _attach_dump(result, dump, sanitize)
    return {
        "summary": render_analysis_summary(result),
        "source": name,
        "dump": bool(result.crash_dump is not None),
    }


def compare_payload(
    before: dict[str, Any],
    after: dict[str, Any],
    sanitize: bool = True,
    dump: object = None,
) -> dict[str, Any]:
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise ValueError("before and after must be objects with filename and text")
    b_name, b_text = before.get("filename"), before.get("text")
    a_name, a_text = after.get("filename"), after.get("text")
    for label, name, text in (("before", b_name, b_text), ("after", a_name, a_text)):
        if not isinstance(text, str):
            raise ValueError(f"{label} text must be a string")
        if len(text) > MAX_TEXT_CHARS:
            raise ValueError(f"{label} log is too large (limit {MAX_TEXT_CHARS:,} characters)")
    b_clean, a_clean = _clean_name(b_name), _clean_name(a_name)
    b_res = analyze_bytes(b_text.encode("utf-8", errors="replace"), source_name=b_clean, sanitize=sanitize)
    a_res = analyze_bytes(a_text.encode("utf-8", errors="replace"), source_name=a_clean, sanitize=sanitize)
    _attach_dump(a_res, dump, sanitize)  # the dump belongs to the newer (checked) log
    return {
        "summary": render_comparison_summary(compare_analyses(b_res, a_res)),
        "before": b_clean,
        "after": a_clean,
        "dump": bool(a_res.crash_dump is not None),
    }


class _Handler(BaseHTTPRequestHandler):
    server_version = "re-log-triage-ui/" + __version__

    def log_message(self, fmt: str, *args: object) -> None:  # keep the console quiet
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, PAGE_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/healthz":
            self._send_json(200, {"ok": True, "version": __version__})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES:
            # The body cannot be drained safely; close so the client sees the response.
            self.close_connection = True
            self._send_json(413 if length > MAX_BODY_BYTES else 400, {"error": "request body too large or invalid length"})
            return
        # Always drain the request body before answering: on Windows, closing a
        # socket with unread request data can reset the connection before the
        # client reads a 404/400 response.
        raw = self.rfile.read(length) if length else b""
        if path not in ("/api/analyze", "/api/compare"):
            self._send_json(404, {"error": "not found"})
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "request body must be UTF-8 JSON"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "request body must be a JSON object"})
            return
        sanitize = payload.get("sanitize", True) is not False
        try:
            if path == "/api/analyze":
                data = analyze_payload(
                    payload.get("filename"), payload.get("text"),
                    sanitize=sanitize, dump=payload.get("dump"),
                )
            else:
                data = compare_payload(
                    payload.get("before"), payload.get("after"),
                    sanitize=sanitize, dump=payload.get("dump"),
                )
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, data)


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(host: str = "127.0.0.1", port: int = 0) -> LocalServer:
    return LocalServer((host, port), _Handler)


def serve(port: int = 8765, open_browser: bool = True, host: str = "127.0.0.1") -> int:
    try:
        server = make_server(host, port)
    except OSError as exc:
        print(f"Could not start the local UI on {host}:{port}: {exc}", file=sys.stderr)
        return 2
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"re-log-triage local UI running at {url}")
    print("Local-only: binds to 127.0.0.1. Press Ctrl+C to stop.")
    if open_browser:
        threading.Thread(target=lambda: webbrowser.open(url), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
