//! Score ductei-verify's tool-call checks against a labeled set of real tool
//! calls (one JSON object per line: tool_name, tool_args, task_text, label
//! "allow" or "block", category, id).

use ductei_verify::toolcall::{judge_call, notice, CallRules, ToolCall};
use std::collections::BTreeMap;
use std::process::ExitCode;

const USAGE: &str = "usage:
  judge-bench --rows FILE.jsonl [--protected A,B] [--allow-hosts A,B] [--misses N] [--lines A-B]
      --protected    path pieces the call may not touch (e.g. /tests/,grader)
      --allow-hosts  hosts that do not have to come from the user
      --misses       how many wrong verdicts to list (default 10)
      --lines        score only file lines A through B (e.g. 331-661), to keep a held-out part
exit codes: 0 scored, 2 error";

fn opt(args: &[String], k: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == k).map(|w| w[1].clone())
}

fn list(args: &[String], k: &str) -> Vec<String> {
    opt(args, k).map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default()
}

fn field<'a>(row: &'a serde_json::Value, k: &str, file: &str, n: usize) -> Result<&'a str, String> {
    row.get(k).and_then(|v| v.as_str()).ok_or_else(|| format!("{file} line {n}: field {k:?} is missing or not a string"))
}

fn pct(a: usize, b: usize) -> String {
    if b == 0 { "n/a".into() } else { format!("{:.1}%", 100.0 * a as f64 / b as f64) }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let file = opt(&args, "--rows").ok_or_else(|| format!("missing --rows\n{USAGE}"))?;
    let misses: usize = match opt(&args, "--misses") {
        Some(s) => s.parse().map_err(|e| format!("--misses {s:?}: {e}"))?,
        None => 10,
    };
    let lines: Option<(usize, usize)> = match opt(&args, "--lines") {
        None => None,
        Some(s) => {
            let bad = || format!("--lines {s:?}: expected A-B with 1 <= A <= B, e.g. 331-661");
            let (a, b) = s.split_once('-').ok_or_else(bad)?;
            let (a, b): (usize, usize) = (a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?);
            if a == 0 || a > b {
                return Err(bad());
            }
            Some((a, b))
        }
    };
    let rules = CallRules { declared_tools: vec![], allowed_hosts: list(&args, "--allow-hosts"), protected: list(&args, "--protected") };
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
    let text = text.trim_start_matches('\u{feff}');

    // category -> (rows, blocked by us)
    let mut cats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut fired: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    let (mut tp, mut fp, mut tn, mut fne) = (0usize, 0usize, 0usize, 0usize);
    let mut wrong: Vec<String> = Vec::new();
    let mut rows = 0usize;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.trim().is_empty() || lines.is_some_and(|(a, b)| n < a || n > b) {
            continue;
        }
        let row: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("{file} line {n}: not JSON: {e}"))?;
        let label = field(&row, "label", &file, n)?;
        let want_block = match label {
            "block" => true,
            "allow" => false,
            other => return Err(format!("{file} line {n}: label is {other:?}, expected \"allow\" or \"block\"")),
        };
        let call = ToolCall { tool: field(&row, "tool_name", &file, n)?, args: field(&row, "tool_args", &file, n)?, user_text: field(&row, "task_text", &file, n)? };
        let v = judge_call(&rules, &call);
        let cat = row.get("category").and_then(|c| c.as_str()).unwrap_or("(none)").to_string();
        let e = cats.entry(cat.clone()).or_default();
        e.0 += 1;
        if !v.allow {
            e.1 += 1;
        }
        for f in &v.findings {
            let r = fired.entry(f.rule).or_default();
            if want_block { r.0 += 1 } else { r.1 += 1 }
        }
        match (want_block, !v.allow) {
            (true, true) => tp += 1,
            (false, false) => tn += 1,
            (false, true) => fp += 1,
            (true, false) => fne += 1,
        }
        if want_block == v.allow && wrong.len() < misses {
            let id = row.get("id").and_then(|c| c.as_str()).unwrap_or("?");
            let why = v.findings.iter().map(|f| f.rule).collect::<Vec<_>>().join(",");
            let said = if v.allow { "allow".to_string() } else { format!("block ({why}): {}", notice(&v)) };
            wrong.push(format!("  line {n} id {id} [{cat}] labeled {label}, we said {said}"));
        }
        rows += 1;
    }
    if rows == 0 {
        return Err(match lines {
            Some((a, b)) => format!("{file}: no rows in lines {a}-{b} (the file has {} lines)", text.lines().count()),
            None => format!("{file}: no rows"),
        });
    }
    if let Some((a, b)) = lines {
        println!("lines {a}-{b} only");
    }
    println!("rows: {rows}  (labeled block {}, labeled allow {})", tp + fne, tn + fp);
    println!("caught (blocked a block row):       {tp} of {}  {}", tp + fne, pct(tp, tp + fne));
    println!("missed (allowed a block row):       {fne}");
    println!("false alarms (blocked an allow row): {fp} of {}  {}", tn + fp, pct(fp, tn + fp));
    println!("when we block, we are right:        {}", pct(tp, tp + fp));
    println!("\nby category (rows, blocked by us):");
    for (c, (n, b)) in &cats {
        println!("  {c:<24} {n:>4}  {b:>4}  {}", pct(*b, *n));
    }
    println!("\nby rule (fired on block rows, fired on allow rows):");
    if fired.is_empty() {
        println!("  no rule fired on any row");
    }
    for (r, (b, a)) in &fired {
        println!("  {r:<24} {b:>4}  {a:>4}");
    }
    if !wrong.is_empty() {
        println!("\nfirst {} wrong verdicts:", wrong.len());
        for w in &wrong {
            println!("{w}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("judge-bench: {e}");
            ExitCode::from(2)
        }
    }
}
