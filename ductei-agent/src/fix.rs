//! Fix proposals: turn one failing test into a verified patch for the owner to review.
//!
//! The pieces here are pure (no processes, no network) so they are unit tested.
//! The driver is `examples/fix_brain.rs`: it works in a scratch git worktree,
//! asks the brain chain for a whole replacement file, gates the result with
//! ductei-verify, and only ever writes a .patch file plus one outbox line.
//! It never touches the real checkout and never commits.

/// Failing test names from `cargo test` output (`test a::b ... FAILED`), in order, no repeats.
pub fn failing_tests(output: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in output.lines() {
        let l = l.trim();
        if let Some(rest) = l.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... FAILED") {
                let name = name.trim().to_string();
                if !name.is_empty() && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
    }
    out
}

/// The `---- <name> stdout ----` block for one failing test, capped at `max` chars.
pub fn failure_text(output: &str, name: &str, max: usize) -> String {
    let head = format!("---- {name} stdout ----");
    let Some(i) = output.find(&head) else { return String::new() };
    let rest = &output[i..];
    let end = rest[head.len()..].find("\n---- ").map(|j| j + head.len()).unwrap_or(rest.len());
    let block = rest[..end].trim();
    let mut s: String = block.chars().take(max).collect();
    if block.chars().count() > max {
        s.push_str("\n[...cut]");
    }
    s
}

/// Last path segment of a test name: `budget::tests::x` -> `x`.
pub fn test_fn(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// Does this Rust source define `fn <f>(`?
pub fn defines_fn(src: &str, f: &str) -> bool {
    let pat = format!("fn {f}(");
    src.match_indices(&pat).any(|(i, _)| {
        i == 0 || !src[..i].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

/// Length of the ``` run at the start of `s` (0 when it is shorter than a fence).
fn fence_len(s: &str) -> usize {
    let n = s.bytes().take_while(|b| *b == b'`').count();
    if n >= 3 { n } else { 0 }
}

/// Pull the replacement file out of a model reply: the longest ```rust (or bare ```) fence,
/// else a JSON {"say": "..."} body. None if nothing usable.
///
/// A block closes only on a fence at the start of a line, so a ``` inside a doc comment or a
/// string cannot cut the file short. When the reply is ambiguous (a language-tagged fence inside
/// an open block, or a last block that is cut off and longer than the others) there is no result.
pub fn extract_file(reply: &str) -> Option<String> {
    let is_rust = |tag: &str| tag.eq_ignore_ascii_case("rust") || tag.eq_ignore_ascii_case("rs");
    let mut best: Option<String> = None;
    // (fence length, deepest indent that may close it, is it Rust, body so far)
    let mut open: Option<(usize, usize, bool, String)> = None;
    for line in reply.split_inclusive('\n') {
        let text = line.trim_start();
        let (indent, n) = (line.len() - text.len(), fence_len(text));
        let after = &text[n..];
        let tag = after.trim();
        if let Some((len, max_indent, rust, body)) = &mut open {
            if n < *len || indent > *max_indent {
                body.push_str(line);
                continue;
            }
            // "``` Fixed it." still closes; "```rust" and "```text" do not.
            if !is_rust(tag) && !after.starts_with(|c: char| c.is_alphanumeric()) {
                if *rust && best.as_ref().is_none_or(|b| body.len() > b.len()) {
                    best = Some(std::mem::take(body));
                }
                open = None;
                continue;
            }
            if !body.trim().is_empty() {
                return None;
            }
            // Nothing in the block yet: the earlier "```rust" was only prose, start over here.
        }
        if n > 0 && !after.contains('`') {
            open = Some((n, indent.max(3), tag.is_empty() || is_rust(tag), String::new()));
        } else if let Some((before, tag)) = line.trim_end().rsplit_once("```") {
            // Opened at the end of a sentence or list marker: "Here is the file: ```rust".
            if is_rust(tag) || (tag.is_empty() && before.trim_end().ends_with(':')) {
                open = Some((3, before.len().clamp(3, 8), true, String::new()));
            }
        }
    }
    if open.is_some_and(|(_, _, rust, body)| rust && body.len() > best.as_ref().map_or(0, |b| b.len())) {
        return None;
    }
    if best.is_none() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(reply.trim()) {
            if let Some(s) = v["say"].as_str() {
                if s.contains("fn ") {
                    best = Some(s.to_string());
                }
            }
        }
    }
    best.filter(|s| !s.trim().is_empty())
}

/// Cheap pre-checks before the real gate: the file must change, keep the failing test,
/// and not shrink to a stub.
pub fn precheck(old: &str, new: &str, test: &str) -> Result<(), String> {
    if old.trim() == new.trim() {
        return Err("model returned the file unchanged".into());
    }
    if !defines_fn(new, test_fn(test)) {
        return Err(format!("model removed the failing test {}", test_fn(test)));
    }
    if new.len() * 2 < old.len() {
        return Err(format!("model shrank the file from {} to {} bytes", old.len(), new.len()));
    }
    Ok(())
}

/// The one request sent to the model.
pub fn prompt(test: &str, failure: &str, rel_path: &str, src: &str) -> String {
    format!(
        "A Rust test is failing in the owner's brain repo.\n\
         Failing test: {test}\n\nFailure output:\n{failure}\n\n\
         File {rel_path} (contains the test):\n```rust\n{src}```\n\n\
         Fix the bug with the smallest change. Fix the code under test, not the test, unless the test itself is \
         clearly wrong. Do not delete or #[ignore] tests, do not add #[allow(..)], unsafe, todo!() or new process spawning. \
         Reply with the COMPLETE new contents of {rel_path} in one ```rust code block, then one line explaining the fix."
    )
}

/// A short, safe stem for a test name (file names and verifier task ids: 64 chars max with "brain-").
pub fn stem(test: &str) -> String {
    let s: String = test.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    s.chars().take(56).collect()
}

// ---------------------------------------------------------------- task queue
//
// When a repo's tests are all green, the fix agent takes queued build tasks instead.
// Queue file (the owner edits it): one task per line, `id|repo|file|instruction`, `#` comments.
// State log (append only, shared with the Telegram bot): `id|event`, event is one of
// `pending` (patch sent), `fail` (attempt rejected), `done` (approved), `rejected` (the owner said no).
// A task's status is its last event; after MAX_TASK_FAILS fails it is given up.

pub const MAX_TASK_FAILS: usize = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct Task {
    pub id: String,
    pub repo: String,
    pub file: String,
    pub instruction: String,
}

/// Parse the queue. Ids: 1-24 letters, digits, - or _. Files: relative, no `..`, ending in .rs.
pub fn parse_tasks(text: &str) -> Result<Vec<Task>, String> {
    let mut out: Vec<Task> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.splitn(4, '|').map(str::trim).collect();
        if f.len() != 4 || f.iter().any(|s| s.is_empty()) {
            return Err(format!("line {}: expected id|repo|file|instruction", i + 1));
        }
        let id_ok = f[0].len() <= 24 && f[0].chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        let file = f[2].replace('/', "\\");
        let file_ok = file.ends_with(".rs") && !file.contains(':') && !file.starts_with('\\') && !file.split('\\').any(|s| s == "..");
        if !id_ok {
            return Err(format!("line {}: id must be 1-24 letters, digits, - or _", i + 1));
        }
        if !file_ok {
            return Err(format!("line {}: file must be a relative .rs path inside the repo", i + 1));
        }
        if out.iter().any(|t| t.id == f[0]) {
            return Err(format!("line {}: id {} listed twice", i + 1, f[0]));
        }
        out.push(Task { id: f[0].into(), repo: f[1].into(), file, instruction: f[3].into() });
    }
    Ok(out)
}

/// (last event, number of fails) for one task id in the state log.
pub fn task_status<'a>(log: &'a str, id: &str) -> (Option<&'a str>, usize) {
    let mut last = None;
    let mut fails = 0;
    for l in log.lines() {
        if let Some((tid, ev)) = l.trim().split_once('|') {
            if tid == id {
                let ev = ev.trim();
                if ev == "fail" {
                    fails += 1;
                }
                last = Some(ev);
            }
        }
    }
    (last, fails)
}

/// First task for `repo` that is still open: never tried, or only failed fewer than MAX_TASK_FAILS times.
pub fn next_task<'a>(tasks: &'a [Task], log: &str, repo: &str) -> Option<&'a Task> {
    tasks.iter().filter(|t| t.repo == repo).find(|t| {
        let (last, fails) = task_status(log, &t.id);
        matches!(last, None | Some("fail")) && fails < MAX_TASK_FAILS
    })
}

/// The request for one queued task.
pub fn task_prompt(instruction: &str, rel_path: &str, src: &str, repo: &str) -> String {
    format!(
        "Task in the owner's {repo} repo: {instruction}\n\n\
         File {rel_path}:\n```rust\n{src}```\n\n\
         Make the smallest change that does the task, and add or update one #[test] that proves it. \
         Keep every existing test. Do not add #[allow(..)], #[ignore], unsafe, todo!() or new process spawning. \
         Reply with the COMPLETE new contents of {rel_path} in one ```rust code block, then one line explaining the change."
    )
}

/// Pre-checks for a task reply: the file must change, keep every existing test, and not shrink to a stub.
pub fn task_precheck(old: &str, new: &str) -> Result<(), String> {
    if old.trim() == new.trim() {
        return Err("model returned the file unchanged".into());
    }
    if new.len() * 2 < old.len() {
        return Err(format!("model shrank the file from {} to {} bytes", old.len(), new.len()));
    }
    if new.matches("#[test]").count() < old.matches("#[test]").count() {
        return Err("model removed a test".into());
    }
    Ok(())
}

/// Six-digit patch id the phone types for /approve and /reject.
pub fn patch_id(secs: u64, nanos: u32) -> String {
    format!("{:06}", (secs.wrapping_mul(1000) + u64::from(nanos / 1_000_000)) % 1_000_000)
}

/// Header lines put in front of a patch so the bot knows where it goes. `git apply`
/// skips anything before the first `diff --git`, so the patch stays applicable.
pub fn patch_header(repo_path: &str, task: &str, message: &str) -> String {
    let one = |s: &str| s.replace(['\r', '\n'], " ");
    format!("# atrium-fix\n# repo: {}\n# task: {}\n# msg: {}\n", one(repo_path), one(task), one(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_queue_parses_and_rejects_bad_lines() {
        let t = parse_tasks("# q\n\nt1|ductei|ductei-agent/src/fix.rs|add a helper\n").unwrap();
        assert_eq!(t[0].file, r"ductei-agent\src\fix.rs");
        for bad in ["t1|ductei|x.rs", "t 1|ductei|x.rs|do", "t1|ductei|..\\x.rs|do", "t1|ductei|C:\\x.rs|do", "t1|ductei|x.py|do", "a|r|x.rs|d\na|r|y.rs|d"] {
            assert!(parse_tasks(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn next_task_skips_pending_done_and_given_up() {
        let tasks = parse_tasks("a|ductei|x.rs|1\nb|ductei|y.rs|2\nc|brain|z.rs|3\nd|ductei|w.rs|4\n").unwrap();
        assert_eq!(next_task(&tasks, "", "ductei").unwrap().id, "a");
        assert_eq!(next_task(&tasks, "a|pending\n", "ductei").unwrap().id, "b");
        assert_eq!(next_task(&tasks, "a|done\nb|fail\n", "ductei").unwrap().id, "b");
        assert_eq!(next_task(&tasks, "a|rejected\nb|fail\nb|fail\nb|fail\n", "ductei").unwrap().id, "d");
        assert_eq!(next_task(&tasks, "", "brain").unwrap().id, "c");
        assert!(next_task(&tasks, "", "nope").is_none());
    }

    #[test]
    fn task_precheck_blocks_unchanged_stub_and_lost_tests() {
        let old = "fn f() {}\n#[test] fn a() {}\n#[test] fn b() {}\n";
        assert!(task_precheck(old, old).is_err());
        assert!(task_precheck(old, "fn f() {}").is_err());
        assert!(task_precheck(old, &old.replace("#[test] fn b() {}\n", "fn g() {} fn h() {} fn i() {}\n")).is_err());
        assert!(task_precheck(old, &format!("{old}fn g() {{}}\n#[test] fn c() {{}}\n")).is_ok());
    }

    #[test]
    fn patch_ids_and_headers() {
        assert_eq!(patch_id(1_234_567, 890_000_000).len(), 6);
        let h = patch_header("D:\\ATRIUM\\DUCTEI", "t1", "Add a\nhelper");
        assert!(h.starts_with("# atrium-fix\n") && h.contains("# msg: Add a helper\n"));
    }

    const OUT: &str = "running 3 tests\n\
test a::tests::ok ... ok\n\
test budget::tests::sums ... FAILED\n\
test b::c ... FAILED\n\n\
failures:\n\n\
---- budget::tests::sums stdout ----\n\
thread 'budget::tests::sums' panicked at src/budget.rs:9:5:\nassertion failed: 1 == 2\n\n\
---- b::c stdout ----\nboom\n\n\
failures:\n    b::c\n    budget::tests::sums\n";

    #[test]
    fn finds_failures_in_order() {
        assert_eq!(failing_tests(OUT), vec!["budget::tests::sums", "b::c"]);
        assert!(failing_tests("test x ... ok\ntest result: ok").is_empty());
    }

    #[test]
    fn failure_block_is_scoped_and_capped() {
        let t = failure_text(OUT, "budget::tests::sums", 1000);
        assert!(t.contains("assertion failed") && !t.contains("boom"), "{t}");
        assert!(failure_text(OUT, "b::c", 4).ends_with("[...cut]"));
        assert_eq!(failure_text(OUT, "nope", 100), "");
    }

    #[test]
    fn fn_detection_is_word_bounded() {
        assert!(defines_fn("    fn sums() {}", "sums"));
        assert!(!defines_fn("fn checksums() {}", "sums"));
        assert_eq!(test_fn("budget::tests::sums"), "sums");
    }

    #[test]
    fn extracts_longest_rust_fence_or_json() {
        let r = "Here:\n```rust\nfn a() {}\nfn b() {}\n```\nand ```text\nnot code\n``` done";
        assert_eq!(extract_file(r).unwrap(), "fn a() {}\nfn b() {}\n");
        assert_eq!(extract_file(r#"{"say":"fn x() {}"}"#).unwrap(), "fn x() {}");
        assert!(extract_file("no code here").is_none());
        assert!(extract_file("```python\nprint(1)\n```").is_none());
    }

    /// Every repo source that contains a fence, wrapped as a model would send it, comes back whole.
    #[test]
    fn repo_files_with_fences_survive_extraction() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let (p, name) = (e.path(), e.file_name());
                if p.is_dir() && name != "target" && name != ".git" {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let mut files = Vec::new();
        walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".."), &mut files);
        let mut checked = 0;
        for f in files {
            let mut src = std::fs::read_to_string(&f).unwrap();
            if !src.contains("```") {
                continue;
            }
            if !src.ends_with('\n') {
                src.push('\n');
            }
            let reply = format!("Here is the file:\n```rust\n{src}```\nFixed the bug.");
            assert!(extract_file(&reply).as_deref() == Some(src.as_str()), "{} was cut", f.display());
            checked += 1;
        }
        assert!(checked > 0, "no repo file with a fence was found");
    }

    #[test]
    fn only_a_line_start_fence_closes_a_block() {
        let src = "/// ```\n/// a();\n/// ```\nfn a() { let _ = \"```\"; }\n";
        assert_eq!(extract_file(&format!("```rust\n{src}```")).unwrap(), src);
        // CRLF replies, and a block indented inside a list.
        let crlf = src.replace('\n', "\r\n");
        assert_eq!(extract_file(&format!("```rust\r\n{crlf}```\r\nok")).unwrap(), crlf);
        assert_eq!(extract_file("1. fix:\n   ```rust\n   fn a() {}\n   ```\n").unwrap(), "   fn a() {}\n");
        // A longer fence can carry a shorter one at line start.
        let doc = "/*\n```\nx\n```\n*/\nfn a() {}\n";
        assert_eq!(extract_file(&format!("````rust\n{doc}````\n")).unwrap(), doc);
        // Fences named in prose do not open a block; one glued to the text before it does.
        assert_eq!(extract_file("I kept the ``` marks and one ```rust code block:\n```rust\nfn a() {}\n```").unwrap(), "fn a() {}\n");
        assert_eq!(extract_file("Here: ```rust\nfn a() {}\n```").unwrap(), "fn a() {}\n");
        assert_eq!(extract_file("Here: ```\nfn a() {}\n```").unwrap(), "fn a() {}\n");
        assert_eq!(extract_file("I will answer in ```rust\n```rust\nfn a() {}\n```").unwrap(), "fn a() {}\n");
        assert_eq!(extract_file("- ```rust\n  fn a() {}\n  ```\n").unwrap(), "  fn a() {}\n");
        // Text after the closing fence, with a second block behind it.
        assert_eq!(extract_file("```rust\nfn a() {}\nfn b() {}\n``` Fixed:\n```rust\nfn a() {}\n```").unwrap(), "fn a() {}\nfn b() {}\n");
        // Ambiguous replies are refused, never cut or merged.
        assert!(extract_file("```rust\n/*!\n```rust\na();\n```\n*/\nfn a() {}\n```").is_none());
        assert!(extract_file("```rust\nfn a() {}```\nFixed:\n```rust\nfn a() {}\n```").is_none());
        assert!(extract_file("```rust\nfn a() {}\n```\nFull file:\n```rust\nfn a() {}\nfn b(").is_none());
        // A reply cut off before its closing fence is not a file.
        assert!(extract_file("```rust\nfn a() {}\n/// ```\nfn b(").is_none());
    }

    #[test]
    fn precheck_blocks_unchanged_removed_and_stubbed() {
        let old = "fn f() -> u8 { 1 }\n#[test] fn sums() { assert_eq!(f(), 2); }\n";
        assert!(precheck(old, old, "m::sums").is_err());
        assert!(precheck(old, "fn f() -> u8 { 2 }\n", "m::sums").is_err());
        assert!(precheck(old, "#[test] fn sums(){}", "m::sums").is_err());
        assert!(precheck(old, &old.replace("{ 1 }", "{ 2 }"), "m::sums").is_ok());
    }

    #[test]
    fn stems_are_file_safe() {
        assert_eq!(stem("a::b c"), "a__b_c");
    }
}
