//! What a hive held before, as its transaction logs still have it:
//! `cargo run --release --example hive_history -- <hive> [-v]`.
//!
//! Reads the logs next to the hive, applies them when the hive is dirty, and prints the
//! values and keys their entries carry that the hive no longer has that way. `-v` prints
//! every one; without it, the counts and the values that hold text.

use std::path::Path;

use blockcarve::hive_history::{history, Fate};
use blockcarve::hive_logs::{log_entries, logs_beside, replay, LogFile};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("usage: hive_history <hive> [-v]");
        std::process::exit(2);
    };
    let verbose = args.iter().any(|a| a == "-v");
    let raw = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(1);
        }
    };
    let logs: Vec<LogFile> = logs_beside(Path::new(path)).into_iter().filter_map(|p| std::fs::read(&p).ok().map(|data| LogFile { path: p, data })).collect();
    for log in &logs {
        let entries = log_entries(&log.data);
        let seqs: Vec<u32> = entries.iter().map(|e| e.sequence).collect();
        println!("{}: {} bytes, {} verified entr(ies), sequences {:?} to {:?}", log.path.display(), log.data.len(), entries.len(), seqs.iter().min(), seqs.iter().max());
    }
    let replayed = replay(&raw, &logs);
    println!("replay: {:?}", replayed.outcome);
    let started = std::time::Instant::now();
    let slices: Vec<&[u8]> = logs.iter().map(|l| l.data.as_slice()).collect();
    let Some(h) = history(&replayed.data, &slices) else {
        eprintln!("{path}: not a hive");
        std::process::exit(1);
    };
    println!(
        "history: {} entr(ies), {} read (sequences {} to {}), {} past value(s) ({} changed, {} gone), {} past key(s), {:.0} ms{}",
        h.entries,
        h.read,
        h.from_seq,
        h.to_seq,
        h.values.len(),
        h.values.iter().filter(|v| v.fate == Fate::Changed).count(),
        h.values.iter().filter(|v| v.fate == Fate::Gone).count(),
        h.keys.len(),
        started.elapsed().as_secs_f64() * 1000.0,
        if h.truncated { ", cut" } else { "" }
    );
    for v in &h.values {
        let text = v.value.text();
        if !verbose && text.as_deref().is_none_or(|t| t.trim().is_empty()) {
            continue;
        }
        let shown = match (&text, v.value.number(), &v.value.data) {
            (Some(t), _, _) => t.clone(),
            (None, Some(n), _) => n.to_string(),
            (None, None, Some(d)) => format!("{} byte(s)", d.len()),
            (None, None, None) => "(data not in the logs)".to_string(),
        };
        println!("  seq {} {:?} {}\\{} = {}", v.sequence, v.fate, v.key_path.as_deref().unwrap_or("?"), v.value.name, shown.chars().take(160).collect::<String>());
    }
    if verbose {
        for k in &h.keys {
            println!("  seq {} key {}", k.sequence, k.path);
        }
    }
}
