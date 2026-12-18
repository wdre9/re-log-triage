//! Offline parser for REFramework crash dumps (Windows minidump, MiniDumpNormal).
use crate::models::{AnalysisResult, CrashDumpInfo, DumpModule, StackCandidate};
use crate::sanitize::sanitize_text;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

pub const MDMP_SIGNATURE: u32 = 0x504D_444D;
const STREAM_THREAD_LIST: u32 = 3;
const STREAM_MODULE_LIST: u32 = 4;
const STREAM_EXCEPTION: u32 = 6;
const STREAM_SYSTEM_INFO: u32 = 7;
const MODULE_STRIDE: usize = 108;

const X64_CONTEXT_FLAG: u32 = 0x0010_0000;
const X64_CONTEXT_MIN_SIZE: u32 = 0x100;
const REGISTER_ORDER: [&str; 17] = [
    "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
    "r12", "r13", "r14", "r15",
];
fn register_offset(name: &str) -> usize {
    match name {
        "rax" => 0x78, "rcx" => 0x80, "rdx" => 0x88, "rbx" => 0x90,
        "rsp" => 0x98, "rbp" => 0xA0, "rsi" => 0xA8, "rdi" => 0xB0,
        "r8" => 0xB8, "r9" => 0xC0, "r10" => 0xC8, "r11" => 0xD0,
        "r12" => 0xD8, "r13" => 0xE0, "r14" => 0xE8, "r15" => 0xF0,
        "rip" => 0xF8,
        _ => 0,
    }
}
const ACCESS_OPERATIONS: [(u64, &str); 3] = [(0, "read"), (1, "write"), (8, "execute")];
const LOW_ADDRESS_THRESHOLD: u64 = 0x10000;
const STACK_SCAN_BYTES: u64 = 0x2000;
const STACK_SCAN_MAX_CANDIDATES: usize = 48;

static WINDOWS_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[a-z]:\\(?:windows|winnt)\\").unwrap());

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u64_at(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8).map(|b| {
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        u64::from_le_bytes(a)
    })
}

fn read_utf16_string(data: &[u8], rva: usize, limit: usize) -> String {
    if rva == 0 || rva + 4 > data.len() {
        return String::new();
    }
    let length = u32_at(data, rva).unwrap_or(0) as usize;
    let length = length.min(limit);
    let start = rva + 4;
    let end = (start + length).min(data.len());
    if start >= end {
        return String::new();
    }
    let mut units = Vec::new();
    let mut i = start;
    while i + 1 < end {
        units.push(u16::from_le_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    let s = String::from_utf16_lossy(&units);
    s.trim_end_matches('\0').to_string()
}

fn basename(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

fn dirname_lower(path: &str) -> String {
    let parts: Vec<&str> = path.split(['\\', '/']).collect();
    if parts.len() <= 1 {
        return String::new();
    }
    parts[..parts.len() - 1].join("\\").to_lowercase()
}

fn is_system(path: &str) -> bool {
    WINDOWS_PATH_RE.is_match(&path.to_lowercase())
}

fn classify(path: &str, game_exe: &str, game_dir: &str) -> &'static str {
    let lower = path.to_lowercase();
    let base = basename(&lower);
    if is_system(path) {
        return "system";
    }
    if lower.contains("\\reframework\\plugins\\") {
        return "plugin";
    }
    if base == "dinput8.dll" || (base.starts_with("reframework") && base.ends_with(".dll")) {
        return "reframework";
    }
    if !game_exe.is_empty() && base == game_exe {
        return "game_exe";
    }
    if !game_dir.is_empty()
        && (dirname_lower(path) == game_dir || lower.starts_with(&(game_dir.to_string() + "\\")))
    {
        return "game_dir";
    }
    "other"
}

fn category_order(cat: &str) -> usize {
    match cat {
        "game_exe" => 0,
        "reframework" => 1,
        "plugin" => 2,
        "game_dir" => 3,
        "other" => 4,
        "unmapped" => 5,
        "system" => 6,
        _ => 7,
    }
}

fn apply_exception_kind(dump: &mut CrashDumpInfo, code: &str, params: &[u64]) {
    let code = code.to_lowercase();
    let label = match code.as_str() {
        "c0000005" => "access violation",
        "c0000094" => "integer divide by zero",
        "c00000fd" => "stack overflow",
        "c0000409" => "stack buffer overrun / fail fast",
        "c000001d" => "illegal instruction",
        "80000003" => "breakpoint",
        "c0000006" => "in-page I/O error",
        "c0000017" => "out of memory",
        _ => "",
    };
    if code == "c0000005" && params.len() >= 2 {
        let raw_op = params[0];
        let operation = ACCESS_OPERATIONS
            .iter()
            .find(|(v, _)| *v == raw_op)
            .map(|(_, name)| *name);
        let address = params[1];
        dump.exception_access_address = format!("0x{address:x}");
        if let Some(op) = operation {
            dump.exception_operation = op.to_string();
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some(op) = operation {
            parts.push(op.to_string());
        }
        if address < LOW_ADDRESS_THRESHOLD {
            parts.push("null pointer".to_string());
        }
        let detail = if parts.is_empty() {
            format!("operation {}", params[0])
        } else {
            parts.join(", ")
        };
        dump.exception_kind = format!("access violation ({detail})");
        return;
    }
    dump.exception_kind = label.to_string();
}

pub fn parse_minidump_bytes(
    data: &[u8],
    source_name: &str,
    sanitize: bool,
) -> Result<CrashDumpInfo, String> {
    if data.len() < 32 {
        return Err("file is too small to be a minidump".to_string());
    }
    let sig = u32_at(data, 0).unwrap();
    let nstreams = u32_at(data, 8).unwrap() as usize;
    let dir_rva = u32_at(data, 12).unwrap() as usize;
    if sig != MDMP_SIGNATURE {
        return Err("not a Windows minidump (missing MDMP signature)".to_string());
    }
    if nstreams > 4096 || dir_rva + nstreams * 12 > data.len() {
        return Err("minidump stream directory is out of range".to_string());
    }
    let mut streams: HashMap<u32, (usize, usize)> = HashMap::new();
    for i in 0..nstreams {
        let off = dir_rva + i * 12;
        let (stype, size, rva) = (
            u32_at(data, off).unwrap(),
            u32_at(data, off + 4).unwrap() as usize,
            u32_at(data, off + 8).unwrap() as usize,
        );
        if size > 0 && rva > 0 && rva + size <= data.len() {
            streams.insert(stype, (rva, size));
        }
    }

    let mut digest = Sha256::new();
    digest.update(data);
    let sha256 = format!("{:x}", digest.finalize());
    let mut dump = CrashDumpInfo {
        source_name: if sanitize {
            sanitize_text(source_name)
        } else {
            source_name.to_string()
        },
        sha256,
        size_bytes: data.len() as u64,
        log_match: "not-checked".to_string(),
        ..Default::default()
    };

    if let Some(&(rva, size)) = streams.get(&STREAM_SYSTEM_INFO) {
        if size >= 32 {
            let arch = u16_at(data, rva).unwrap_or(0);
            let major = u32_at(data, rva + 8).unwrap_or(0);
            let minor = u32_at(data, rva + 12).unwrap_or(0);
            let build = u32_at(data, rva + 16).unwrap_or(0);
            dump.processor_arch = match arch {
                0 => "x86".to_string(),
                9 => "x64".to_string(),
                12 => "ARM64".to_string(),
                other => format!("arch {other}"),
            };
            if major != 0 || minor != 0 || build != 0 {
                dump.os_version = format!("{major}.{minor}.{build}");
            }
        }
    }

    let mut exception_addr: Option<u64> = None;
    let mut exception_tid: Option<u32> = None;
    if let Some(&(rva, size)) = streams.get(&STREAM_EXCEPTION) {
        if size >= 32 {
            let tid = u32_at(data, rva).unwrap();
            let code = u32_at(data, rva + 8).unwrap();
            let eaddr = u64_at(data, rva + 24).unwrap();
            let nparams = u32_at(data, rva + 32).unwrap();
            dump.exception_thread_id = Some(tid);
            dump.exception_code = format!("{code:08x}");
            dump.exception_address = format!("{eaddr:x}");
            exception_addr = Some(eaddr);
            exception_tid = Some(tid);
            let mut params: Vec<u64> = Vec::new();
            for i in 0..(nparams.min(15) as usize) {
                let off = rva + 40 + i * 8;
                if off + 8 > rva + size || off + 8 > data.len() {
                    break;
                }
                params.push(u64_at(data, off).unwrap());
            }
            dump.exception_parameters = params.iter().map(|v| format!("0x{v:x}")).collect();
            let code_str = dump.exception_code.clone();
            apply_exception_kind(&mut dump, &code_str, &params);
        }
    }

    let mut crash_stack: Option<(u64, u32, u32)> = None;
    if let Some(&(rva, size)) = streams.get(&STREAM_THREAD_LIST) {
        if let Some(tid_target) = exception_tid {
            if size >= 4 {
                let thread_count = u32_at(data, rva).unwrap_or(0) as usize;
                for i in 0..thread_count.min(4096) {
                    let off = rva + 4 + i * 48;
                    if off + 48 > rva + size || off + 48 > data.len() {
                        break;
                    }
                    let thread_id = u32_at(data, off).unwrap();
                    if thread_id != tid_target {
                        continue;
                    }
                    let stack_start = u64_at(data, off + 24).unwrap_or(0);
                    let stack_size = u32_at(data, off + 32).unwrap_or(0);
                    let stack_rva = u32_at(data, off + 36).unwrap_or(0);
                    let ctx_size = u32_at(data, off + 40).unwrap_or(0);
                    let ctx_rva = u32_at(data, off + 44).unwrap_or(0);
                    if stack_start != 0 && stack_size != 0 && stack_rva != 0 {
                        crash_stack = Some((stack_start, stack_size, stack_rva));
                    }
                    if ctx_rva != 0
                        && ctx_size >= X64_CONTEXT_MIN_SIZE
                        && (ctx_rva as usize + ctx_size as usize) <= data.len()
                    {
                        let base = ctx_rva as usize;
                        let flags = u32_at(data, base + 0x30).unwrap_or(0);
                        if flags & X64_CONTEXT_FLAG != 0 {
                            let mut regs: BTreeMap<String, String> = BTreeMap::new();
                            for name in REGISTER_ORDER {
                                let reg_off = base + register_offset(name);
                                if reg_off + 8 > base + ctx_size as usize {
                                    continue;
                                }
                                if let Some(v) = u64_at(data, reg_off) {
                                    regs.insert(name.to_string(), format!("0x{v:x}"));
                                }
                            }
                            dump.registers = regs;
                        }
                    }
                    break;
                }
            }
        }
    }

    let mut raw_modules: Vec<(u64, u32, String)> = Vec::new();
    if let Some(&(rva, size)) = streams.get(&STREAM_MODULE_LIST) {
        if size >= 4 {
            let count = u32_at(data, rva).unwrap_or(0) as usize;
            for i in 0..count.min(10000) {
                let off = rva + 4 + i * MODULE_STRIDE;
                if off + MODULE_STRIDE > data.len() {
                    break;
                }
                let base = u64_at(data, off).unwrap_or(0);
                let image_size = u32_at(data, off + 8).unwrap_or(0);
                let name_rva = u32_at(data, off + 20).unwrap_or(0) as usize;
                let name = read_utf16_string(data, name_rva, 4096);
                if !name.is_empty() {
                    raw_modules.push((base, image_size, name));
                }
            }
        }
    }
    dump.module_count = raw_modules.len();

    let mut game_exe = String::new();
    let mut game_dir = String::new();
    let exe_candidates: Vec<(u32, &str)> = raw_modules
        .iter()
        .filter(|(_, _, name)| {
            name.to_lowercase().ends_with(".exe") && !is_system(name)
        })
        .map(|(_, size, name)| (*size, name.as_str()))
        .collect();
    if let Some((_, exe_path)) = exe_candidates.iter().max_by_key(|(size, _)| *size) {
        game_exe = basename(&exe_path.to_lowercase()).to_lowercase();
        game_dir = dirname_lower(exe_path);
    }

    let mut categories: HashMap<u64, &'static str> = HashMap::new();
    let mut interesting: Vec<DumpModule> = Vec::new();
    let mut plugin_set: HashSet<String> = HashSet::new();
    for (base, image_size, full_path) in &raw_modules {
        let category = classify(full_path, &game_exe, &game_dir);
        categories.insert(*base, category);
        if category == "system" {
            continue;
        }
        let name = basename(full_path);
        if category == "plugin" {
            plugin_set.insert(name.clone());
        }
        interesting.push(DumpModule {
            name,
            path: if sanitize {
                sanitize_text(full_path)
            } else {
                full_path.clone()
            },
            base: format!("0x{base:x}"),
            size: *image_size as u64,
            category: category.to_string(),
        });
    }
    interesting.sort_by(|a, b| {
        (category_order(&a.category), a.name.to_lowercase())
            .cmp(&(category_order(&b.category), b.name.to_lowercase()))
    });
    dump.non_system_modules = interesting;
    let mut plugins: Vec<String> = plugin_set.into_iter().collect();
    plugins.sort_by_key(|s| s.to_lowercase());
    dump.plugins = plugins;

    if let Some(addr) = exception_addr {
        let mut found = None;
        for (base, image_size, full_path) in &raw_modules {
            if *base <= addr && addr < *base + *image_size as u64 {
                found = Some((*base, full_path));
                break;
            }
        }
        match found {
            None => dump.faulting_category = "unmapped".to_string(),
            Some((base, full_path)) => {
                dump.faulting_module = basename(full_path);
                dump.faulting_module_path = if sanitize {
                    sanitize_text(full_path)
                } else {
                    full_path.clone()
                };
                dump.faulting_module_base = format!("0x{base:x}");
                dump.faulting_module_offset = format!("0x{:x}", addr - base);
                dump.faulting_category = categories
                    .get(&base)
                    .copied()
                    .unwrap_or("other")
                    .to_string();
            }
        }
    }

    // Context note when the saved context RIP differs from ExceptionAddress.
    if let (Some(ctx_rip), Some(exc_addr)) =
        (dump.registers.get("rip").cloned(), exception_addr)
    {
        let rip_int = u64::from_str_radix(ctx_rip.trim_start_matches("0x"), 16).ok();
        if let Some(rip_int) = rip_int {
            if rip_int != exc_addr {
                let mut location = String::new();
                for (base, image_size, full_path) in &raw_modules {
                    if *base <= rip_int && rip_int < *base + *image_size as u64 {
                        location = format!(" ({} + 0x{:x})", basename(full_path), rip_int - base);
                        break;
                    }
                }
                dump.context_note = format!(
                    "The saved thread context RIP {ctx_rip}{location} differs from the \
                     exception address {}; the registers may reflect exception dispatching \
                     rather than the faulting instruction.",
                    dump.exception_address
                );
            }
        }
    }

    if let Some(stack) = crash_stack {
        scan_stack(data, &mut dump, stack, &raw_modules, &categories);
    }
    Ok(dump)
}

fn scan_stack(
    data: &[u8],
    dump: &mut CrashDumpInfo,
    crash_stack: (u64, u32, u32),
    raw_modules: &[(u64, u32, String)],
    categories: &HashMap<u64, &'static str>,
) {
    let (stack_start, mut stack_size, stack_rva) = crash_stack;
    let stack_rva = stack_rva as usize;
    if stack_rva + stack_size as usize > data.len() {
        let size = data.len().saturating_sub(stack_rva);
        if size < 8 {
            return;
        }
        stack_size = size as u32;
    }
    let size = stack_size as u64;
    let raw_rsp = dump.registers.get("rsp").cloned();
    let mut rsp: Option<u64> = None;
    if let Some(raw) = raw_rsp {
        if let Ok(v) = u64::from_str_radix(raw.trim_start_matches("0x"), 16) {
            if v >= stack_start && v < stack_start + size {
                rsp = Some(v);
            }
        }
    }
    let scan_start = rsp.unwrap_or(stack_start);
    let scan_end = (stack_start + size).min(scan_start + STACK_SCAN_BYTES);
    if scan_end <= scan_start {
        return;
    }
    let first = stack_start + ((scan_start - stack_start + 7) / 8) * 8;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut candidates: Vec<StackCandidate> = Vec::new();
    let mut addr = first;
    while addr < scan_end {
        let off = stack_rva + (addr - stack_start) as usize;
        if let Some(value) = u64_at(data, off) {
            if value != 0 && !seen.contains(&value) {
                for (base, image_size, full_path) in raw_modules {
                    if value >= *base && value < *base + *image_size as u64 {
                        let offset = value - base;
                        if offset != 0 && offset % 0x1000 != 0 {
                            seen.insert(value);
                            candidates.push(StackCandidate {
                                stack_offset: format!("+0x{:x}", addr - scan_start),
                                value: format!("0x{value:x}"),
                                module: basename(full_path),
                                module_offset: format!("0x{offset:x}"),
                                category: categories.get(base).copied().unwrap_or("other").to_string(),
                            });
                        }
                        break;
                    }
                }
            }
        }
        if candidates.len() >= STACK_SCAN_MAX_CANDIDATES {
            break;
        }
        addr += 8;
    }
    dump.stack_candidates = candidates;
    if !dump.stack_candidates.is_empty() {
        let base_label = if rsp.is_some() {
            "RSP"
        } else {
            "the stack start (RSP unavailable)"
        };
        dump.stack_scan_note = format!(
            "Scanned {} byte(s) of the crashing thread's stack from {base_label} for 8-byte \
             values pointing inside a loaded module (skipping page-aligned offsets and \
             duplicates). These are candidate return addresses or pointers, not a call stack.",
            crate::parser::fmt_commas((scan_end - scan_start) as usize)
        );
    }
}

pub fn parse_minidump_file(
    path: &std::path::Path,
    sanitize: bool,
    source_name: Option<&str>,
) -> Result<CrashDumpInfo, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = source_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            path.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string())
        });
    parse_minidump_bytes(&data, &name, sanitize)
}

/// Compare the dump exception with the last 'Exception occurred' block in the log.
pub fn correlate_log_and_dump(result: &mut AnalysisResult, dump: &mut CrashDumpInfo) {
    if dump.exception_address.is_empty() {
        dump.log_match = "no-dump-exception".to_string();
        dump.log_note = "The dump has no exception stream to compare.".to_string();
        return;
    }
    let Some(last) = result.global_exceptions.last().cloned() else {
        dump.log_match = "no-log-exception".to_string();
        dump.log_note =
            "The log has no 'Exception occurred:' block to compare with the dump.".to_string();
        return;
    };
    let log_rip = last
        .rip
        .to_lowercase()
        .trim_start_matches("0x")
        .to_string();
    let dump_rip = dump.exception_address.to_lowercase();
    let code_match =
        last.code.is_empty() || last.code.to_lowercase() == dump.exception_code.to_lowercase();
    if log_rip == dump_rip && code_match {
        dump.log_match = "match".to_string();
        let mut note = format!(
            "The dump exception ({} at 0x{dump_rip}) matches the last 'Exception occurred' block in the log",
            dump.exception_code
        );
        let mut base_conflict = false;
        if !dump.faulting_module.is_empty() && !last.module_path.is_empty() {
            let log_mod = basename(&last.module_path);
            if log_mod.to_lowercase() == dump.faulting_module.to_lowercase() {
                let mut detail = format!("same module {}", dump.faulting_module);
                if !last.module_base.is_empty() && !dump.faulting_module_base.is_empty() {
                    let log_base = u64::from_str_radix(last.module_base.trim_start_matches("0x"), 16);
                    let dump_base =
                        u64::from_str_radix(dump.faulting_module_base.trim_start_matches("0x"), 16);
                    if let (Ok(lb), Ok(db)) = (log_base, dump_base) {
                        if lb == db {
                            dump.module_base_check = "match".to_string();
                            detail.push_str(", module base matches");
                        } else {
                            dump.module_base_check = "mismatch".to_string();
                            base_conflict = true;
                            note.push_str(&format!(
                                " ({detail}); but the log Module: base {} differs from the dump module base {}",
                                last.module_base, dump.faulting_module_base
                            ));
                        }
                    }
                }
                if !base_conflict {
                    note.push_str(&format!(" ({detail})"));
                }
            } else {
                note.push_str(&format!(
                    "; note: the log's Module line names {log_mod}, while the dump maps the address to {}",
                    dump.faulting_module
                ));
            }
        }
        if base_conflict {
            dump.log_match = "mismatch".to_string();
            note.push('.');
            dump.log_note = note;
            result.warnings.push(format!(
                "Crash dump {}: log Module: base {} differs from dump module base {} for {} although RIP and exception code match; the dump and log likely come from different launches.",
                dump.source_name, last.module_base, dump.faulting_module_base, dump.faulting_module
            ));
        } else {
            note.push('.');
            dump.log_note = note;
        }
    } else {
        dump.log_match = "mismatch".to_string();
        let mut reasons: Vec<String> = Vec::new();
        if log_rip != dump_rip {
            let shown = if last.rip.is_empty() { "unknown" } else { &last.rip };
            reasons.push(format!("log RIP {shown} vs dump 0x{dump_rip}"));
        }
        if !code_match {
            reasons.push(format!(
                "log code {} vs dump {}",
                last.code, dump.exception_code
            ));
        }
        let joined = reasons.join("; ");
        dump.log_note = format!(
            "The dump does not match the last 'Exception occurred' block in the log ({joined}); they may come from different runs."
        );
        result.warnings.push(format!(
            "Crash dump {} does not match the last exception in the log: {joined}. The dump may be from a different run.",
            dump.source_name
        ));
    }
    if dump.faulting_category == "plugin" && !dump.faulting_module.is_empty() {
        result.warnings.push(format!(
            "The crash dump exception is inside REFramework plugin {} (+{}).",
            dump.faulting_module, dump.faulting_module_offset
        ));
    }
}
