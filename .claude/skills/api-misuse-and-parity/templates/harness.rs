//! Misuse harness, Rust side (template of the skill api-misuse-and-parity).
//!
//! misuse_harness.py emit copies this file to src/main.rs and writes src/dispatch.rs: one match
//! arm per C function of the case table, generated from the Rust signature of its counterpart.
//! This file reads the case table (cases.txt, format in misuse_cases.py), runs every case and
//! prints one line per case:
//!
//!   case=<id> steps=<v0>,<v1>,... out.<name>=<hex>
//!
//! A verdict is ok, err:<code> (HpkeError::code(), or the NcError variant), value:<n> or
//! na:<reason>: the input cannot be expressed in Rust (a NULL pointer, an integer outside the
//! parameter's type, a slice for a fixed-size array of another length: "type-refused"). Rust
//! returns owned buffers, so outputs on error and buffer capacities do not exist here.
//!
//! Usage: nc_misuse_<module> <cases.txt> [first case id]. "begin <id>" is printed before each
//! case, so that the runner can restart after a panic and blame the right case.

use std::any::Any;
use std::collections::HashMap;
use std::io::{BufRead, Write};

type Handles = HashMap<(usize, String), Box<dyn Any>>;

enum Arg {
    Bytes(Vec<u8>),
    Null(usize),
    Missing,
}

struct Kase {
    id: i64,
    steps: usize,
    kv: HashMap<String, String>,
}

impl Kase {
    fn get(&self, s: usize, name: &str) -> Option<&String> {
        self.kv.get(&format!("arg.{}.{}", s, name))
    }
    fn int(&self, s: usize, name: &str) -> Option<i128> {
        self.get(s, name)?.strip_prefix("int:")?.parse().ok()
    }
    fn bytes(&self, s: usize, name: &str) -> Arg {
        match self.get(s, name) {
            None => Arg::Missing,
            Some(v) => {
                if let Some(n) = v.strip_prefix("null:") {
                    Arg::Null(n.parse().unwrap_or(0))
                } else if let Some(h) = v.strip_prefix("hex:") {
                    let b = h.as_bytes();
                    let mut out = Vec::with_capacity(b.len() / 2);
                    for i in 0..b.len() / 2 {
                        let hi = (b[2 * i] as char).to_digit(16).unwrap_or(0) as u8;
                        let lo = (b[2 * i + 1] as char).to_digit(16).unwrap_or(0) as u8;
                        out.push(hi << 4 | lo);
                    }
                    Arg::Bytes(out)
                } else {
                    Arg::Missing
                }
            }
        }
    }
    fn handle_ref(&self, s: usize, name: &str) -> Option<(usize, String)> {
        let v = self.get(s, name)?.strip_prefix("ref:")?;
        let (st, n) = v.split_once('.')?;
        Some((st.parse().ok()?, n.to_string()))
    }
}

#[derive(Default)]
struct Verdict {
    verdict: String,
    outs: Vec<(String, Vec<u8>)>,
    value: Option<i128>,
    new_handles: Vec<(usize, String, Box<dyn Any>)>,
}

impl Verdict {
    fn na(why: &str) -> Verdict {
        Verdict { verdict: format!("na:{}", why), ..Default::default() }
    }
    fn err(v: String) -> Verdict {
        Verdict { verdict: v, ..Default::default() }
    }
    fn out(&mut self, name: &str, b: &[u8]) {
        self.outs.push((name.to_string(), b.to_vec()));
    }
    fn handle(&mut self, s: usize, name: &str, b: Box<dyn Any>) {
        self.new_handles.push((s, name.to_string(), b));
    }
}

include!("dispatch.rs");

fn run_case(k: &Kase) {
    println!("begin {}", k.id);
    let _ = std::io::stdout().flush();
    let mut handles: Handles = HashMap::new();
    let mut verdicts = Vec::new();
    let mut last = Verdict::default();
    for s in 0..k.steps {
        let fname = match k.kv.get(&format!("call.{}", s)) {
            Some(f) => f.clone(),
            None => break,
        };
        let mut v = match dispatch(&fname, k, s, &mut handles) {
            Some(v) => v,
            None => Verdict::na("no-adapter"),
        };
        if v.verdict == "ok" {
            if let Some(n) = v.value {
                v.verdict = format!("value:{}", n);
            }
        }
        for (st, n, b) in v.new_handles.drain(..) {
            handles.insert((st, n), b);
        }
        verdicts.push(v.verdict.clone());
        let stop = v.verdict.starts_with("na:");
        last = v;
        if stop {
            break;
        }
    }
    let mut line = format!("case={} steps={}", k.id, verdicts.join(","));
    if last.verdict == "ok" || last.verdict.starts_with("value:") {
        for (n, b) in &last.outs {
            line.push_str(&format!(" out.{}=", n));
            for x in b {
                line.push_str(&format!("{:02x}", x));
            }
        }
    }
    println!("{}", line);
    let _ = std::io::stdout().flush();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} cases.txt [first-id]", args[0]);
        std::process::exit(2);
    }
    let from: i64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let f = std::fs::File::open(&args[1]).expect("cannot open the case table");
    let mut cur = Kase { id: -1, steps: 0, kv: HashMap::new() };
    let mut have = false;
    let mut lines: Vec<String> = std::io::BufReader::new(f).lines().map(|l| l.unwrap_or_default()).collect();
    lines.push(String::new());
    for line in lines {
        let t = line.trim();
        if t.is_empty() {
            if have && cur.id >= from {
                run_case(&cur);
            }
            cur = Kase { id: -1, steps: 0, kv: HashMap::new() };
            have = false;
            continue;
        }
        if t.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = t.split_once(" = ") {
            have = true;
            match key.trim() {
                "case" => cur.id = val.trim().parse().unwrap_or(-1),
                "steps" => cur.steps = val.trim().parse().unwrap_or(0),
                k2 if k2.starts_with("arg.") || k2.starts_with("call.") => {
                    cur.kv.insert(k2.to_string(), val.trim().to_string());
                }
                _ => {}
            }
        }
    }
    println!("end");
}
