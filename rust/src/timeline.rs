//! "Crash timeline / last changes before the end" builder shared by diagnose, renderers and the UI.
use crate::models::*;
use chrono::NaiveDateTime;

fn ts_key(ts: &str) -> Option<f64> {
    let t = ts.trim();
    if t.is_empty() {
        return None;
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(t, fmt) {
            let dt = dt.and_utc();
            return Some(dt.timestamp() as f64 + dt.timestamp_subsec_millis() as f64 / 1000.0);
        }
    }
    crate::win_events::parse_utc_timestamp(t)
}

fn clip(value: &str, max: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max {
        collapsed
    } else {
        let s: String = collapsed.chars().take(max.saturating_sub(3)).collect();
        format!("{}...", s.trim_end())
    }
}

/// Build the timeline from an analysis plus optional trailing entries (for example config changes).
/// Entries are sorted by timestamp (when parseable) and limited to the last `limit` entries;
/// entries without a timestamp are kept at the end in insertion order.
pub fn build_timeline(result: &AnalysisResult, extra: &[TimelineEntry], limit: usize) -> Vec<TimelineEntry> {
    let mut keyed: Vec<(f64, usize, TimelineEntry)> = Vec::new();
    let mut trailing: Vec<TimelineEntry> = Vec::new();
    let mut order = 0usize;
    let mut push = |ts: &str, kind: &str, text: String| {
        order += 1;
        let entry = TimelineEntry {
            timestamp: ts.trim().to_string(),
            kind: kind.to_string(),
            text,
        };
        if let Some(k) = ts_key(ts) {
            keyed.push((k, order, entry));
        } else {
            trailing.push(entry);
        }
    };

    for e in result.global_exceptions.iter().rev().take(3).collect::<Vec<_>>().into_iter().rev() {
        let ts = e.timestamp.clone().unwrap_or_default();
        push(&ts, "exception", format!("{} at {} ({})", e.code, e.rip, e.method));
    }
    for g in result.fault_groups.iter().take(3) {
        let ts = g.last_seen.clone().unwrap_or_default();
        push(&ts, "fault", format!("{} {} ({}) x{}", g.kind, g.rip, clip(&g.method, 60), g.count));
    }
    let mut scripts: Vec<&ScriptRun> = result.scripts.iter().collect();
    scripts.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
    for s in scripts.into_iter().take(4) {
        let ts = s.first_seen.clone().or_else(|| s.last_seen.clone()).unwrap_or_default();
        push(&ts, "script", format!("loaded {} (x{})", clip(&s.path, 80), s.loads));
    }
    let mut events: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| !g.is_noise).collect();
    events.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| b.last_seen.cmp(&a.last_seen)));
    for g in events.into_iter().take(4) {
        let ts = g.last_seen.clone().unwrap_or_default();
        push(
            &ts,
            "error",
            format!("[{}] {} {} x{}: {}", g.level, clip(&g.component, 24), clip(&g.signature, 70), g.count, clip(&g.example, 70)),
        );
    }
    let mut noise: Vec<&LogEventGroup> = result.event_groups.iter().filter(|g| g.is_noise && g.count >= 20).collect();
    noise.sort_by(|a, b| b.count.cmp(&a.count));
    if let Some(g) = noise.first() {
        let ts = g.last_seen.clone().unwrap_or_default();
        push(&ts, "noise", format!("{} {} x{}", clip(&g.component, 24), clip(&g.signature, 70), g.count));
    }
    for e in result.windows_events.iter().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
        let text = if !e.summary.is_empty() { e.summary.clone() } else { e.description.clone() };
        push(&e.timestamp_utc, "event", format!("Event {} ({}): {}", e.event_id, e.provider, clip(&text, 100)));
    }

    if let Some(w) = &result.wine_trace {
        for g in w.flood_groups.iter().take(2) {
            trailing.push(TimelineEntry {
                timestamp: String::new(),
                kind: "wine".to_string(),
                text: format!(
                    "Wine +seh handled-exception loop: thread {} {} at 0x{} x{}",
                    g.thread, g.code, g.addr, g.count
                ),
            });
        }
        for ev in w.crash_events.iter().rev().take(2).collect::<Vec<_>>().into_iter().rev() {
            let top = ev.backtrace.first().map(|s| s.as_str()).unwrap_or("(no backtrace)");
            trailing.push(TimelineEntry {
                timestamp: String::new(),
                kind: "wine".to_string(),
                text: format!("Wine +seh crash: 0x{} at 0x{} (thread {}) top frame {}", ev.code, ev.addr, ev.thread, top),
            });
        }
    }
    if let Some(d) = &result.crash_dump {
        if !d.exception_code.is_empty() {
            trailing.push(TimelineEntry {
                timestamp: String::new(),
                kind: "dump".to_string(),
                text: format!(
                    "Crash dump: 0x{} at 0x{} in {} (log cross-check: {})",
                    d.exception_code,
                    d.exception_address,
                    if d.faulting_module.is_empty() { "(unmapped)" } else { &d.faulting_module },
                    d.log_match
                ),
            });
        }
    }
    trailing.extend(extra.iter().cloned());

    keyed.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1)));
    let mut out: Vec<TimelineEntry> = keyed.into_iter().map(|(_, _, e)| e).collect();
    out.extend(trailing);
    if limit > 0 && out.len() > limit {
        out = out.split_off(out.len() - limit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn timeline_orders_events_and_keeps_trailing_changes() {
        let mut r = AnalysisResult::default();
        r.global_exceptions.push(GlobalException {
            timestamp: Some("2026-12-20 10:00:05.000".to_string()),
            code: "c0000005".to_string(),
            rip: "14001000".to_string(),
            method: "Game::Update".to_string(),
            ..Default::default()
        });
        r.scripts.push(ScriptRun {
            path: "reframework/autorun/test.lua".to_string(),
            first_seen: Some("2026-12-20 10:00:01.000".to_string()),
            last_seen: Some("2026-12-20 10:00:09.000".to_string()),
            loads: 1,
        });
        r.event_groups.push(LogEventGroup {
            component: "PluginLoader".to_string(),
            signature: "failed to load x.dll".to_string(),
            level: "error".to_string(),
            count: 1,
            example: "[PluginLoader] failed to load x.dll".to_string(),
            first_seen: Some("2026-12-20 10:00:03.000".to_string()),
            last_seen: Some("2026-12-20 10:00:03.000".to_string()),
            is_noise: false,
        });
        let extra = vec![TimelineEntry {
            timestamp: String::new(),
            kind: "config".to_string(),
            text: "config changed: VR_Enabled: true -> false".to_string(),
        }];
        let tl = build_timeline(&r, &extra, 10);
        assert_eq!(tl.len(), 4);
        assert_eq!(tl[0].kind, "script");
        assert_eq!(tl[1].kind, "error");
        assert_eq!(tl[2].kind, "exception");
        assert_eq!(tl[3].kind, "config");
        // limit keeps the newest entries
        let short = build_timeline(&r, &extra, 2);
        assert_eq!(short.len(), 2);
        assert_eq!(short[0].kind, "exception");
        assert_eq!(short[1].kind, "config");
        let _ = BTreeMap::<String, String>::new();
    }
}
