//! What the free cells of a hive still hold: `cargo run --example deleted_cells -- <hive> [-v]`.
//!
//! Prints how many deleted keys and values were recovered, how many of them were a free
//! cell of their own and how many were inside one, and with `-v` each of them.

use blockcarve::hive_cells;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("usage: deleted_cells <hive> [-v]");
        std::process::exit(2);
    };
    let verbose = args.iter().any(|a| a == "-v");
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(1);
        }
    };
    let started = std::time::Instant::now();
    let Some(scan) = hive_cells::scan(&bytes) else {
        eprintln!("{path}: not a hive");
        std::process::exit(1);
    };
    let took = started.elapsed();
    let inside_keys = scan.deleted_keys.iter().filter(|k| scan.is_interior(k.key.offset)).count();
    let values: usize = scan.deleted_keys.iter().map(|k| k.values.len()).sum();
    let inside_orphans = scan.orphan_values.iter().filter(|v| scan.is_interior(v.offset)).count();
    println!("{path}: {} bytes, {} bin(s) ({} broken), {} cell(s), {} live key(s), {:.0} ms", bytes.len(), scan.bins, scan.broken_bins, scan.cells, scan.live_keys, took.as_secs_f64() * 1000.0);
    println!("deleted keys: {} ({} a cell of their own, {} inside a free cell), with {} value(s)", scan.deleted_keys.len(), scan.deleted_keys.len() - inside_keys, inside_keys, values);
    println!("orphan values: {} ({} a cell of their own, {} inside a free cell)", scan.orphan_values.len(), scan.orphan_values.len() - inside_orphans, inside_orphans);
    if verbose {
        for k in &scan.deleted_keys {
            println!("{}key {:#x} {}", if scan.is_interior(k.key.offset) { "~" } else { " " }, k.key.offset, k.path);
            for v in &k.values {
                println!("    {} (type {}) = {}", v.name, v.data_type, show(v));
            }
        }
        for v in &scan.orphan_values {
            println!("{}value {:#x} {} (type {}) = {}", if scan.is_interior(v.offset) { "~" } else { " " }, v.offset, v.name, v.data_type, show(v));
        }
    }
}

fn show(v: &hive_cells::RawValue) -> String {
    if let Some(t) = v.text() {
        return t;
    }
    if let Some(n) = v.number() {
        return n.to_string();
    }
    match &v.data {
        Some(d) => format!("{} byte(s)", d.len()),
        None => "(data gone)".to_string(),
    }
}
