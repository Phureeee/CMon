use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TraceArg {
    pub t: String,
    pub v: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawEvent {
    pub ev: String,
    pub ts: u64,
    pub id: u64,
    pub pid: u32,
    pub tid: u32,
    pub dll: String,
    #[serde(rename = "fn")]
    pub func: String,
    pub caller: String,
    pub caller_mod: String,
    #[serde(default)]
    pub args: Vec<TraceArg>,
    #[serde(default)]
    pub ret: Option<String>,
    #[serde(default)]
    pub ret_i: Option<i64>,
    #[serde(default)]
    pub gle: Option<u32>,
    #[serde(default)]
    pub buf: Option<String>,
    #[serde(default)]
    pub buf_len: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairedCall {
    pub id: u64,
    pub pid: u32,
    pub tid: u32,
    pub ts_call: u64,
    pub ts_ret: Option<u64>,
    pub dur_us: Option<u64>,
    pub dll: String,
    pub func: String,
    pub caller: String,
    pub caller_mod: String,
    pub args: Vec<TraceArg>,
    pub ret: Option<String>,
    pub ret_i: Option<i64>,
    pub gle: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buf_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buf_in_len: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buf_out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buf_out_len: Option<u32>,
}

pub fn hex_to_ascii_preview(hex: &str) -> String {
    let mut out = String::new();
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let Ok(pair) = std::str::from_utf8(&bytes[i..i + 2]) {
            if let Ok(b) = u8::from_str_radix(pair, 16) {
                match b {
                    b'\n' => out.push_str("\\n"),
                    b'\r' => out.push_str("\\r"),
                    b'\t' => out.push_str("\\t"),
                    0x20..=0x7e => out.push(b as char),
                    _ => out.push('.'),
                }
            }
        }
        i += 2;
    }
    out
}

impl PairedCall {
    pub fn full_name(&self) -> String {
        format!("{}.{}", self.dll, self.func)
    }

    pub fn format_args(&self) -> String {
        self.args
            .iter()
            .map(|a| {
                if let Some(ref s) = a.s {
                    format!("{}=\"{}\"", a.v, escape_preview(s, 80))
                } else {
                    a.v.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn escape_preview(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn load_paired_calls(path: &Path) -> Result<(Vec<PairedCall>, usize), String> {
    let file = File::open(path).map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let reader = BufReader::new(file);

    let mut calls: Vec<PairedCall> = Vec::new();
    let mut open_idx: HashMap<(u32, u64), usize> = HashMap::new();
    let mut skipped = 0usize;

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: RawEvent = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };

        if ev.ev == "call" {
            let idx = calls.len();
            open_idx.insert((ev.pid, ev.id), idx);
            calls.push(PairedCall {
                id: ev.id,
                pid: ev.pid,
                tid: ev.tid,
                ts_call: ev.ts,
                ts_ret: None,
                dur_us: None,
                dll: ev.dll,
                func: ev.func,
                caller: ev.caller,
                caller_mod: ev.caller_mod,
                args: ev.args,
                ret: None,
                ret_i: None,
                gle: None,
                buf_in: ev.buf,
                buf_in_len: ev.buf_len,
                buf_out: None,
                buf_out_len: None,
            });
        } else if ev.ev == "ret" {
            if let Some(idx) = open_idx.remove(&(ev.pid, ev.id)) {
                let c = &mut calls[idx];
                c.ts_ret = Some(ev.ts);
                c.dur_us = ev.ts.checked_sub(c.ts_call);
                c.ret = ev.ret;
                c.ret_i = ev.ret_i;
                c.gle = ev.gle;
                c.buf_out = ev.buf;
                c.buf_out_len = ev.buf_len;
            }
        }
    }

    Ok((calls, skipped))
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowUse {
    pub call_id: u64,
    pub arg_idx: usize,
    pub full_name: String,
    pub caller_mod: String,
    pub ret: String,
    pub gle: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValueFlow {
    pub value: String,
    pub producer_id: u64,
    pub producer_fn: String,
    pub producer_caller: String,
    pub uses: Vec<FlowUse>,
}

/// Returns true for non-trivial handle/pointer values worth tracking across API calls.
fn is_trackable_value(v: &str) -> bool {
    let hex = v.trim_start_matches("0x").trim_start_matches("0X");
    if hex.is_empty() {
        return false;
    }
    match u64::from_str_radix(hex, 16) {
        Ok(n) => n >= 0x10 && n != u64::MAX && n != 0xffffffff,
        Err(_) => false,
    }
}

pub fn normalize_hex(v: &str) -> String {
    let hex = v.trim_start_matches("0x").trim_start_matches("0X");
    match u64::from_str_radix(hex, 16) {
        Ok(n) => format!("0x{:x}", n),
        Err(_) => v.to_lowercase(),
    }
}

/// Tracks values returned by producer APIs and records every subsequent API call
/// that receives that same handle/pointer as an argument.
pub fn build_value_flows<'a>(calls: impl IntoIterator<Item = &'a PairedCall>) -> Vec<ValueFlow> {
    let mut active: HashMap<String, usize> = HashMap::new();
    let mut flows: Vec<ValueFlow> = Vec::new();

    for c in calls {
        // First record uses of any previously produced handles/pointers
        for (arg_idx, arg) in c.args.iter().enumerate() {
            if !is_trackable_value(&arg.v) {
                continue;
            }
            let key = normalize_hex(&arg.v);
            if let Some(&flow_idx) = active.get(&key) {
                let flow = &mut flows[flow_idx];
                flow.uses.push(FlowUse {
                    call_id: c.id,
                    arg_idx,
                    full_name: c.full_name(),
                    caller_mod: c.caller_mod.clone(),
                    ret: c.ret.clone().unwrap_or_else(|| "?".into()),
                    gle: c.gle.unwrap_or(0),
                });
            }
        }

        // If this call returns a trackable value, start tracking it
        if let Some(ref ret) = c.ret {
            if is_trackable_value(ret) {
                let key = normalize_hex(ret);
                let flow_idx = flows.len();
                flows.push(ValueFlow {
                    value: key.clone(),
                    producer_id: c.id,
                    producer_fn: c.full_name(),
                    producer_caller: c.caller_mod.clone(),
                    uses: Vec::new(),
                });
                active.insert(key, flow_idx);
            }
        }
    }

    flows
}

pub fn print_stats(calls: &[PairedCall], skipped: usize) {
    let mut by_api: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_dll: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_caller: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_gle: BTreeMap<u32, usize> = BTreeMap::new();
    let mut errors = 0usize;

    for c in calls {
        *by_api.entry(c.full_name()).or_default() += 1;
        *by_dll.entry(c.dll.clone()).or_default() += 1;
        *by_caller.entry(c.caller_mod.clone()).or_default() += 1;
        if let Some(g) = c.gle {
            if g != 0 {
                errors += 1;
                *by_gle.entry(g).or_default() += 1;
            }
        }
    }

    let flows = build_value_flows(calls);
    let active_flows = flows.iter().filter(|f| !f.uses.is_empty()).count();

    println!("=== CMon Trace Summary ===");
    println!("Total calls    : {}", calls.len());
    println!("Unique DLLs    : {}", by_dll.len());
    println!("Unique APIs    : {}", by_api.len());
    println!("Value flows    : {} (with >=1 downstream use)", active_flows);
    println!("Non-zero GLE   : {}", errors);
    if skipped > 0 {
        println!("Skipped lines  : {}", skipped);
    }

    let mut top_apis: Vec<_> = by_api.into_iter().collect();
    top_apis.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\nTop APIs:");
    for (name, count) in top_apis.iter().take(15) {
        println!("  {:>6}  {}", count, name);
    }

    let mut top_callers: Vec<_> = by_caller.into_iter().collect();
    top_callers.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\nTop Callers:");
    for (caller, count) in top_callers.iter().take(15) {
        println!("  {:>6}  {}", count, caller);
    }

    if !by_gle.is_empty() {
        let mut top_gle: Vec<_> = by_gle.into_iter().collect();
        top_gle.sort_by(|a, b| b.1.cmp(&a.1));
        println!("\nTop Non-Zero LastError Codes:");
        for (code, count) in top_gle.iter().take(10) {
            println!("  {:>6}  gle={}", count, code);
        }
    }
}
