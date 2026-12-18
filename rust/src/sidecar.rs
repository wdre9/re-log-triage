//! JSON sidecar flattening (probe / test metrics).
use crate::models::SidecarMetrics;
use crate::sanitize::sanitize_text;
use serde_json::{Map, Number, Value};
use std::path::Path;

pub const MAX_LEAVES: usize = 80;
pub const MAX_DEPTH: usize = 5;
pub const MAX_LIST_ITEMS: usize = 8;

struct WalkState {
    values: Map<String, Value>,
    truncated: bool,
    skipped: usize,
}

fn walk(node: &Value, path: &str, depth: usize, state: &mut WalkState) {
    if state.values.len() >= MAX_LEAVES {
        state.truncated = true;
        return;
    }
    match node {
        Value::Object(map) => {
            if depth >= MAX_DEPTH && !map.is_empty() {
                state.skipped += 1;
                return;
            }
            for (key, value) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                walk(value, &child, depth + 1, state);
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                let key = if path.is_empty() { "value" } else { path };
                state.values.insert(key.to_string(), Value::String("[]".to_string()));
                return;
            }
            if items.len() > MAX_LIST_ITEMS || depth >= MAX_DEPTH {
                state.skipped += items.len();
                return;
            }
            for (idx, value) in items.iter().enumerate() {
                let child = if path.is_empty() {
                    format!("[{idx}]")
                } else {
                    format!("{path}[{idx}]")
                };
                walk(value, &child, depth + 1, state);
            }
        }
        Value::Bool(_) => {
            let key = if path.is_empty() { "value" } else { path };
            state.values.insert(key.to_string(), node.clone());
        }
        Value::Number(n) => {
            let key = if path.is_empty() { "value" } else { path };
            if let Some(f) = n.as_f64() {
                if f.is_nan() || f.is_infinite() {
                    state.values.insert(key.to_string(), Value::String(format!("{f}")));
                    return;
                }
            }
            state.values.insert(key.to_string(), Value::Number(n.clone()));
            let _ = Number::from(0);
        }
        Value::String(_) => {
            let key = if path.is_empty() { "value" } else { path };
            state.values.insert(key.to_string(), node.clone());
        }
        Value::Null => {
            state.skipped += 1;
        }
    }
}

pub fn flatten_scalars(payload: &Value) -> (Map<String, Value>, bool, usize) {
    let mut state = WalkState {
        values: Map::new(),
        truncated: false,
        skipped: 0,
    };
    walk(payload, "", 0, &mut state);
    (state.values, state.truncated, state.skipped)
}

pub fn numeric_value(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(_) => None,
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    }
}

pub fn load_sidecar(path: &Path, sanitize: bool) -> Result<SidecarMetrics, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let raw = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &raw[3..]
    } else {
        &raw[..]
    };
    let text = String::from_utf8_lossy(raw);
    let payload: Value = serde_json::from_str(&text)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    let (mut values, truncated, skipped) = flatten_scalars(&payload);
    if sanitize {
        let mut sanitized = Map::new();
        for (k, v) in values.iter() {
            let key = sanitize_text(k);
            let value = match v {
                Value::String(s) => Value::String(sanitize_text(s)),
                other => other.clone(),
            };
            sanitized.insert(key, value);
        }
        values = sanitized;
    }
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let source = if sanitize { sanitize_text(&name) } else { name };
    Ok(SidecarMetrics {
        source,
        values,
        truncated,
        skipped,
    })
}
