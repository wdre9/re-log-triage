"""Self-contained HTML renderer (no external CSS, JS, fonts or images)."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Optional

from . import __version__
from .compare import TEST_CHANGE_LABELS, TEST_CHANGE_ORDER
from .models import AnalysisResult, ComparisonResult, FaultGroup, test_totals
from .parser import KIND_LABELS, format_hex
from .render_markdown import BLOCK_SIZE_DEFINITION, clip_detail, fmt_duration

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#17202a;--muted:#5b6775;--line:#dfe4ea;--accent:#1f6feb;--accent-soft:#e8f0ff;--red:#b42318;--red-soft:#fef0ee;--amber:#8a5a00;--amber-soft:#fff6df;--green:#176b3a;--green-soft:#eaf7ef;--code:#f2f4f7;--radius:12px}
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
"""

JS = """
(function(){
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
"""


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def code(value: object) -> str:
    return f"<code>{esc(value)}</code>"


def _kind_label(kind: str) -> str:
    return KIND_LABELS.get(kind, kind)


def _kind_badge(kind: str) -> str:
    return f'<span class="badge k-{esc(kind)}">{esc(_kind_label(kind))}</span>'


def _page(title: str, body: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n<style>{CSS}</style>\n</head>\n<body>\n"
        f'<div class="wrap">\n{body}\n'
        f"<footer>Generated offline by re-log-triage {__version__} at {stamp}. "
        "Numbers are computed directly from the log file; no symbols, game process or "
        "network service were used. Paths are sanitised unless --no-sanitize was passed."
        "</footer>\n</div>\n"
        f"<script>{JS}</script>\n</body>\n</html>\n"
    )


def _stat(value: str, label: str) -> str:
    return f'<div class="card"><div class="num">{esc(value)}</div><div class="lbl">{esc(label)}</div></div>'


def _registers_html(registers: dict[str, str]) -> str:
    order = ["RIP", "RSP", "RCX", "RDX", "R8", "R9", "RAX", "RBX", "RBP", "RSI", "RDI"]
    parts = []
    for key in order:
        if key in registers:
            val = format_hex(registers[key]) if key.startswith("RIP") else registers[key]
            parts.append(code(f"{key}={val}"))
    if not parts:
        parts = [code("no register lines found")]
    return '<div class="regs">' + "".join(parts) + "</div>"


def _group_details_html(g: FaultGroup, idx: int) -> str:
    frames = "\n".join(g.sample_frames[:12]) if g.sample_frames else "(no stack frames parsed)"
    return (
        "<details>"
        f"<summary>{idx}. {code(g.method)} — {g.count:,} dump(s), "
        f"{esc(_kind_label(g.kind))}, RIP {code(format_hex(g.rip))}</summary>"
        f'<div class="small">First seen {esc(g.first_seen or "unknown")} · last seen '
        f'{esc(g.last_seen or "unknown")} · average block {g.avg_block_lines:g} lines '
        f'({g.min_block_lines}–{g.max_block_lines})</div>'
        + _registers_html(g.registers)
        + "<pre>"
        + esc(frames)
        + "</pre></details>"
    )


def _fault_table(result: AnalysisResult) -> str:
    total = result.call_stack_total
    max_count = max((g.count for g in result.fault_groups), default=1)
    rows = []
    for g in result.fault_groups:
        share = (g.count / total * 100.0) if total else 0.0
        width = (g.count / max_count * 100.0) if max_count else 0.0
        search = f"{g.kind} {g.rip} {format_hex(g.rip)} {g.method} {_kind_label(g.kind)}".lower()
        rows.append(
            f'<tr data-search="{esc(search)}">'
            f'<td class="num"><b>{g.count:,}</b><div class="bar"><span style="width:{width:.1f}%"></span></div></td>'
            f'<td class="num">{share:.1f}%</td>'
            f"<td>{_kind_badge(g.kind)}</td>"
            f"<td>{code(format_hex(g.rip))}</td>"
            f"<td>{code(g.method)}</td>"
            f'<td class="num">{g.avg_block_lines:g}</td>'
            f"<td>{esc(g.first_seen or 'unknown')}</td>"
            f"<td>{esc(g.last_seen or 'unknown')}</td>"
            "</tr>"
        )
    return (
        '<div class="toolbar">'
        '<input id="group-filter" type="search" placeholder="Filter by method, RIP or kind…" aria-label="Filter fault groups">'
        f'<span class="hint" id="group-count">{len(rows)} / {len(rows)} shown</span>'
        "</div>"
        '<div class="table-wrap"><table id="group-table"><thead><tr>'
        '<th class="num">Dumps</th><th class="num">Share</th><th>Kind</th><th>Faulting RIP</th>'
        '<th>Method (TDB or top frame)</th><th class="num">Avg lines</th><th>First seen</th><th>Last seen</th>'
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        f'<p class="small">{esc(BLOCK_SIZE_DEFINITION)}</p>'
    )


def _suite_counts_text(suite) -> str:
    text = (
        f"{suite.passed} passed, {suite.failed} failed, "
        f"{suite.skipped} skipped, {suite.pending} pending"
    )
    if suite.pending_resolved:
        text += f", {suite.pending_resolved} pending resolved"
    return text


def render_analysis_html(result: AnalysisResult) -> str:
    m = result.meta
    parts: list[str] = []
    parts.append('<header class="top">')
    parts.append(f'<div class="eyebrow">re-log-triage {esc(__version__)} · REFramework log report</div>')
    parts.append("<h1>REFramework Log Triage</h1>")
    parts.append(
        f'<div class="sub">{code(m.source_name)} · SHA-256 {code(m.sha256[:16] + "…")} · '
        f"{m.size_bytes:,} bytes</div>"
    )
    parts.append("</header>")

    cards = [
        _stat(f"{result.call_stack_total:,}", "Call stack dumps"),
        _stat(f"{result.kind_counts.get('invoke', 0):,}", "Invoke dump blocks"),
        _stat(f"{result.kind_counts.get('global_crash', 0):,}", "Global crash blocks"),
        _stat(f"{result.invoke_errors:,}", "Invoke errors"),
        _stat(f"{result.suppressed_total:,}", "Suppressed repeats"),
        _stat(f"{result.managed_exceptions:,}", "Managed exceptions"),
        _stat(f"{len(result.fault_groups):,}", "Unique fault groups"),
        _stat(fmt_duration(m.duration_seconds), "Session length"),
    ]
    if result.test_suites:
        totals = test_totals(result.test_suites)
        cards.append(_stat(f"{totals['passed']:,}", "Tests passed"))
        cards.append(_stat(f"{totals['failed'] + totals['pending']:,}", "Tests failed / pending"))
    parts.append('<div class="cards">' + "".join(cards) + "</div>")

    levels = ", ".join(f"{k}={v:,}" for k, v in m.level_counts.items()) or "none"
    meta_items = [
        f"<div><b>Lines</b> · {m.total_lines:,} total, {m.non_empty_lines:,} non-empty, "
        f"{m.total_lines - m.non_empty_lines:,} blank</div>",
        f"<div><b>Session</b> · {esc(m.first_timestamp or 'unknown')} → {esc(m.last_timestamp or 'unknown')}</div>",
        f"<div><b>Log levels</b> · {esc(levels)}</div>",
        f"<div><b>Info lines</b> · {m.info_line_count:,} (last: {esc(m.last_info_timestamp or 'none')})</div>",
    ]
    if result.avg_invoke_block_lines is not None:
        meta_items.append(
            f"<div><b>Invoke dump size</b> · avg {result.avg_invoke_block_lines:g} lines, "
            f"median {result.median_invoke_block_lines:g}</div>"
        )
    meta_items.append(f"<div><b>SHA-256</b> · {code(m.sha256)}</div>")
    parts.append('<div class="panel"><div class="meta">' + "".join(meta_items) + "</div></div>")

    if result.warnings:
        parts.append('<div class="panel signals"><b>Signals</b><ul>')
        for w in result.warnings:
            parts.append(f"<li>{esc(w)}</li>")
        parts.append("</ul></div>")

    if result.test_suites:
        totals = test_totals(result.test_suites)
        parts.append("<h2>Test suites</h2>")
        parts.append(
            '<div class="panel">'
            f"<b>{len(result.test_suites)} suite(s)</b> · {totals['passed']:,} passed · "
            f"{totals['failed']:,} failed · {totals['skipped']:,} skipped · "
            f"{totals['pending']:,} pending unresolved"
            + (
                f" · {totals['pending_resolved']:,} pending resolved"
                if totals["pending_resolved"]
                else ""
            )
            + "</div>"
        )
        parts.append(
            '<div class="table-wrap"><table><thead><tr><th>Suite</th>'
            '<th class="num">Passed</th><th class="num">Failed</th>'
            '<th class="num">Skipped</th><th class="num">Pending</th>'
            '<th class="num">Pending resolved</th><th>Last DONE</th>'
            "<th>Matches DONE</th></tr></thead><tbody>"
        )
        for s in result.test_suites:
            if s.done_snapshots:
                last_done = (
                    f"pass={s.done_pass} fail={s.done_fail} skip={s.done_skip} "
                    f"({s.done_snapshots} snapshot(s))"
                )
            else:
                last_done = "—"
            match = "—" if s.counts_match_done is None else ("yes" if s.counts_match_done else "no")
            parts.append(
                f"<tr><td>{code(s.suite)}</td>"
                f'<td class="num">{s.passed:,}</td><td class="num">{s.failed:,}</td>'
                f'<td class="num">{s.skipped:,}</td><td class="num">{s.pending:,}</td>'
                f'<td class="num">{s.pending_resolved:,}</td>'
                f"<td>{esc(last_done)}</td><td>{esc(match)}</td></tr>"
            )
        parts.append("</tbody></table></div>")
        parts.append(
            '<p class="small">Test states are the last outcome logged per test name '
            "(pending entries overwritten by a later PASS are counted as pending resolved, "
            "not as failures).</p>"
        )
        for title, status in (
            ("Failed tests", "FAIL"),
            ("Unresolved pending tests", "PENDING"),
            ("Skipped tests", "SKIP"),
        ):
            items = [
                (suite.suite, case)
                for suite in result.test_suites
                for case in suite.by_status(status)
            ]
            if not items:
                continue
            parts.append(f'<div class="panel"><b>{esc(title)} ({len(items):,})</b><ul>')
            for suite_name, case in items[:50]:
                detail = f" — {esc(clip_detail(case.detail))}" if case.detail else ""
                parts.append(f"<li>{code(suite_name)}: {code(case.name)}{detail}</li>")
            if len(items) > 50:
                parts.append(f"<li>… {len(items) - 50:,} more in the JSON output</li>")
            parts.append("</ul></div>")

    parts.append("<h2>Fault groups</h2>")
    if result.fault_groups:
        parts.append(_fault_table(result))
    else:
        parts.append('<div class="panel">No Call stack dumps were found in this log.</div>')

    if result.global_exceptions:
        parts.append("<h2>Global unhandled exceptions</h2>")
        parts.append('<div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Exception code</th><th>RIP</th><th>Method (TDB or top frame)</th></tr></thead><tbody>')
        for e in result.global_exceptions:
            parts.append(
                f"<tr><td>{esc(e.timestamp or 'unknown')}</td><td>{code(format_hex(e.code))}</td>"
                f"<td>{code(format_hex(e.rip))}</td><td>{code(e.method)}</td></tr>"
            )
        parts.append("</tbody></table></div>")

    if result.managed_exception_types:
        parts.append("<h2>Managed exceptions</h2>")
        parts.append('<div class="panel"><div class="table-wrap"><table><thead><tr><th>Exception type</th><th class="num">Count</th></tr></thead><tbody>')
        for name, count in result.managed_exception_types.items():
            parts.append(f"<tr><td>{code(name)}</td><td class=\"num\">{count:,}</td></tr>")
        parts.append("</tbody></table></div></div>")

    if result.suppressed_repeats:
        parts.append("<h2>Suppressed duplicate dumps</h2>")
        parts.append('<div class="table-wrap"><table><thead><tr><th class="num">Suppressed lines</th><th>Faulting RIP</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>')
        for s in result.suppressed_repeats:
            parts.append(
                f'<tr><td class="num">{s.count:,}</td><td>{code(format_hex(s.rip))}</td>'
                f"<td>{esc(s.first_seen or 'unknown')}</td><td>{esc(s.last_seen or 'unknown')}</td></tr>"
            )
        parts.append("</tbody></table></div>")

    if result.invoke_error_methods:
        parts.append("<h2>Invoke error methods</h2>")
        parts.append('<div class="table-wrap"><table><thead><tr><th class="num">Invoke errors</th><th>Method</th></tr></thead><tbody>')
        for name, count in list(result.invoke_error_methods.items())[:25]:
            parts.append(f'<tr><td class="num">{count:,}</td><td>{code(name)}</td></tr>')
        if len(result.invoke_error_methods) > 25:
            parts.append(f'<tr><td class="num">…</td><td>{len(result.invoke_error_methods) - 25} more method(s)</td></tr>')
        parts.append("</tbody></table></div>")

    if result.scripts:
        parts.append("<h2>Scripts observed</h2>")
        parts.append('<div class="table-wrap"><table><thead><tr><th class="num">Loads</th><th>First seen</th><th>Last seen</th><th>Path</th></tr></thead><tbody>')
        for s in result.scripts:
            parts.append(
                f'<tr><td class="num">{s.loads}</td><td>{esc(s.first_seen or "unknown")}</td>'
                f"<td>{esc(s.last_seen or 'unknown')}</td><td>{code(s.path)}</td></tr>"
            )
        parts.append("</tbody></table></div>")

    if result.fault_groups:
        parts.append("<h2>Fault details</h2>")
        for i, g in enumerate(result.fault_groups, 1):
            parts.append(_group_details_html(g, i))

    return _page(f"REFramework log triage — {m.source_name}", "\n".join(parts))


def _metric_val(value: Optional[float], unit: str = "") -> str:
    if value is None:
        return "—"
    if float(value).is_integer():
        text = f"{int(value):,}"
    else:
        text = f"{value:g}"
    return f"{text} {unit}".strip()


def _delta_html(row) -> str:
    if row.delta is None:
        return '<span class="delta-zero">—</span>'
    if row.delta == 0:
        return '<span class="delta-zero">0</span>'
    up_is_good = row.key == "tests_passed"
    cls = ("delta-neg" if row.delta > 0 else "delta-pos") if up_is_good else ("delta-pos" if row.delta > 0 else "delta-neg")
    text = f"{row.delta:+,g}" if not float(row.delta).is_integer() else f"{int(row.delta):+,}"
    if row.delta_pct is not None:
        text += f" ({row.delta_pct:+.1f}%)"
    return f'<span class="{cls}">{esc(text)}</span>'


def render_comparison_html(cmp: ComparisonResult) -> str:
    b, a = cmp.before, cmp.after
    parts: list[str] = []
    parts.append('<header class="top">')
    parts.append(f'<div class="eyebrow">re-log-triage {esc(__version__)} · before / after</div>')
    parts.append("<h1>REFramework Log Comparison</h1>")
    parts.append('<div class="two">')
    for label, res in (("Before", b), ("After", a)):
        parts.append(
            '<div class="panel"><div class="small">' + esc(label) + "</div>"
            f"<h3>{code(res.meta.source_name)}</h3>"
            f'<div class="small">{res.meta.total_lines:,} lines · '
            f"{esc(res.meta.first_timestamp or '?')} → {esc(res.meta.last_timestamp or '?')} · "
            f"{esc(fmt_duration(res.meta.duration_seconds))}</div></div>"
        )
    parts.append("</div>")
    parts.append("</header>")

    parts.append("<h2>Metrics</h2>")
    parts.append('<div class="table-wrap"><table><thead><tr><th>Metric</th><th class="num">Before</th><th class="num">After</th><th class="num">Delta</th></tr></thead><tbody>')
    for row in cmp.metrics:
        parts.append(
            f"<tr><td>{esc(row.label)}</td>"
            f'<td class="num">{esc(_metric_val(row.before, row.unit))}</td>'
            f'<td class="num">{esc(_metric_val(row.after, row.unit))}</td>'
            f'<td class="num">{_delta_html(row)}</td></tr>'
        )
    parts.append("</tbody></table></div>")

    if b.test_suites or a.test_suites:
        parts.append("<h2>Test results: before vs after</h2>")
        bmap = {s.suite: s for s in b.test_suites}
        amap = {s.suite: s for s in a.test_suites}
        suite_names = list(bmap.keys()) + [n for n in amap.keys() if n not in bmap]
        parts.append(
            '<div class="table-wrap"><table><thead><tr><th>Suite</th>'
            "<th>Before</th><th>After</th></tr></thead><tbody>"
        )
        for name in suite_names:
            bs = bmap.get(name)
            as_ = amap.get(name)
            parts.append(
                f"<tr><td>{code(name)}</td>"
                f"<td>{esc(_suite_counts_text(bs)) if bs else '—'}</td>"
                f"<td>{esc(_suite_counts_text(as_)) if as_ else '—'}</td></tr>"
            )
        parts.append("</tbody></table></div>")

        if cmp.test_changes:
            parts.append("<h3>Test changes</h3>")
            for change in TEST_CHANGE_ORDER:
                items = [c for c in cmp.test_changes if c.change == change]
                if not items:
                    continue
                parts.append(
                    f'<div class="panel"><b>{esc(TEST_CHANGE_LABELS[change])} ({len(items):,})</b><ul>'
                )
                for c in items:
                    extra = ""
                    if c.change == "still_failing":
                        extra = f" ({esc(c.before)} → {esc(c.after)})"
                        if c.after_detail:
                            extra += f" — {esc(clip_detail(c.after_detail))}"
                    parts.append(f"<li>{code(c.suite)}: {code(c.name)}{extra}</li>")
                parts.append("</ul></div>")
        else:
            parts.append('<div class="panel">No per-test status changes.</div>')

    parts.append("<h2>Fault groups: before vs after</h2>")
    if cmp.groups:
        parts.append('<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Faulting RIP</th><th>Method (TDB or top frame)</th><th class="num">Before</th><th class="num">After</th><th class="num">Delta</th></tr></thead><tbody>')
        for g in cmp.groups:
            if g.delta > 0:
                dcls, dtext = "delta-pos", f"+{g.delta:,}"
            elif g.delta < 0:
                dcls, dtext = "delta-neg", f"{g.delta:,}"
            else:
                dcls, dtext = "delta-zero", "0"
            parts.append(
                f"<tr><td>{_kind_badge(g.kind)}</td><td>{code(format_hex(g.rip))}</td>"
                f'<td>{code(g.method)}</td><td class="num">{g.before:,}</td>'
                f'<td class="num">{g.after:,}</td><td class="num"><span class="{dcls}">{dtext}</span></td></tr>'
            )
        parts.append("</tbody></table></div>")
    else:
        parts.append('<div class="panel">No fault groups in either log.</div>')

    if cmp.new_groups or cmp.removed_groups:
        parts.append("<h2>New or disappeared groups</h2><div class=\"panel\"><ul>")
        for g in cmp.new_groups:
            parts.append(f"<li>New after: {code(g.method)} ({esc(_kind_label(g.kind))}, {code(format_hex(g.rip))}) × {g.after:,}</li>")
        for g in cmp.removed_groups:
            parts.append(f"<li>Only before: {code(g.method)} ({esc(_kind_label(g.kind))}, {code(format_hex(g.rip))}) × {g.before:,}</li>")
        parts.append("</ul></div>")

    if b.warnings or a.warnings:
        parts.append('<div class="panel signals"><b>Signals</b><ul>')
        for label, res in (("Before", b), ("After", a)):
            for w in res.warnings:
                parts.append(f"<li><b>{esc(label)}</b>: {esc(w)}</li>")
        parts.append("</ul></div>")

    return _page("REFramework log comparison", "\n".join(parts))
