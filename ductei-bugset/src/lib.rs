//! A frozen set of real past bugs and the pure parts of scoring a model on them:
//! loading the set, building the request, and turning a reply into a new file.
//! `src/main.rs` does the git, process and logging work.

pub mod exec;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hash of tasks.toml plus every break patch. Results are only comparable when it matches.
pub const SET_SHA256: &str = "561e44df5d946c29f55a6d941ed23d300a7038d51cefb0f6690647f83f6d54d1";

const TASKS: &str = include_str!("../tasks.toml");

macro_rules! breaks {
    ($($id:literal),* $(,)?) => {
        /// (task id, patch that puts the old bug back).
        pub const BREAKS: &[(&str, &str)] = &[$(($id, include_str!(concat!("../breaks/", $id, ".patch")))),*];
    };
}
breaks![
    "core-stale-ack",
    "core-budget-overflow",
    "core-torn-line",
    "core-glued-line",
    "router-dotdot-path",
    "qhr-job-id-escape",
    "qhr-archived-cert",
    "mcp-deleted-duplicate",
    "verify-path-separator",
    "agent-plain-reply",
    "mcp-unsigned-under-pin",
    "fleet-false-page",
    "limen-reversed-duplicate",
    "limen-qubo-direction",
    "limen-rabi-correction",
    "limen-target-met",
    "limen-coarse-clock-lru",
    "limen-certified-gate",
    "qallow-credential-key",
    "qallow-rem-snapshot",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Split {
    Dev,
    Heldout,
}

/// How test results are read from the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Cargo,
    Pytest,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Any,
    Unix,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub id: String,
    pub split: Split,
    pub repo: String,
    pub commit: String,
    pub fix: String,
    pub target: String,
    pub kind: Kind,
    pub members: Vec<String>,
    pub cmd: Vec<String>,
    pub proves: Vec<String>,
    pub test_file: String,
    pub test: String,
    pub os: Os,
    pub note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskFile {
    version: u32,
    task: Vec<Task>,
}

pub struct Set {
    pub version: u32,
    pub tasks: Vec<Task>,
}

impl Task {
    pub fn break_patch(&self) -> Result<&'static str, String> {
        BREAKS
            .iter()
            .find(|(id, _)| *id == self.id)
            .map(|(_, p)| *p)
            .ok_or_else(|| format!("{}: no breaks/{}.patch in the set", self.id, self.id))
    }

    pub fn runs_here(&self) -> bool {
        self.os == Os::Any || cfg!(unix)
    }
}

pub fn set_sha256() -> String {
    let mut h = Sha256::new();
    for (name, body) in std::iter::once(&("tasks.toml", TASKS)).chain(BREAKS) {
        h.update((name.len() as u64).to_le_bytes());
        h.update(name);
        // A checkout with \r\n line ends is still the same set.
        let body = body.replace("\r\n", "\n");
        h.update((body.len() as u64).to_le_bytes());
        h.update(body);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The set, refused if any byte of it changed.
pub fn load() -> Result<Set, String> {
    let got = set_sha256();
    if got != SET_SHA256 {
        return Err(format!(
            "the frozen set changed: sha256 is {got}, expected {SET_SHA256}"
        ));
    }
    let f: TaskFile = toml::from_str(TASKS).map_err(|e| format!("tasks.toml: {e}"))?;
    Ok(Set {
        version: f.version,
        tasks: f.task,
    })
}

// ---------------------------------------------------------------- test results

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tests {
    /// Exit code 0 and every proving test reported as passed.
    Pass,
    /// Non-zero exit and at least one proving test reported as failed.
    ProvenFail,
    /// Anything else: did not build, other tests failed, tool missing.
    Other,
}

pub fn read_tests(task: &Task, exit: Option<i32>, output: &str) -> Tests {
    let has = |want: String| output.lines().any(|l| l.trim_end() == want);
    // pytest adds " - <reason>" to some FAILED lines.
    let starts = |want: String| {
        output.lines().any(|l| {
            l.strip_prefix(want.as_str())
                .is_some_and(|r| r.is_empty() || r.starts_with(' '))
        })
    };
    let passed = |t: &String| match task.kind {
        Kind::Cargo => has(format!("test {t} ... ok")),
        Kind::Pytest => starts(format!("PASSED {t}")),
        Kind::Text => output.lines().any(|l| l.starts_with(t.as_str())),
    };
    let failed = |t: &String| match task.kind {
        Kind::Cargo => has(format!("test {t} ... FAILED")),
        Kind::Pytest => starts(format!("FAILED {t}")),
        Kind::Text => !passed(t) && output.contains("Assertion"),
    };
    match exit {
        Some(0) if task.proves.iter().all(passed) => Tests::Pass,
        Some(c) if c != 0 && task.proves.iter().any(failed) => Tests::ProvenFail,
        _ => Tests::Other,
    }
}

// ---------------------------------------------------------------- the request

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditFormat {
    /// The complete new file in one code block.
    Whole,
    /// SEARCH/REPLACE blocks against the old file.
    Blocks,
}

impl EditFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "whole" => Ok(Self::Whole),
            "blocks" => Ok(Self::Blocks),
            _ => Err(format!("--format {s:?}: expected whole or blocks")),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Whole => "whole",
            Self::Blocks => "blocks",
        }
    }
}

const SEARCH: &str = "<<<<<<< SEARCH";
const DIVIDER: &str = "=======";
const REPLACE: &str = ">>>>>>> REPLACE";
const FAILURE_CHARS: usize = 6000;

/// What the model is shown of a failing run.
pub fn failure_excerpt(task: &Task, output: &str) -> String {
    let mut s = String::new();
    if task.kind == Kind::Cargo {
        for t in &task.proves {
            s += &ductei_agent::fix::failure_text(output, t, FAILURE_CHARS / task.proves.len());
            s.push('\n');
        }
    }
    if s.trim().is_empty() {
        let skip = output.chars().count().saturating_sub(FAILURE_CHARS);
        s = output.chars().skip(skip).collect();
    }
    s.trim().to_string()
}

/// The source of the failing tests, for tests that live outside the target file. Without it a
/// correct fix could fail on wording the model was never shown. `text` is `task.test_file`.
pub fn test_source(task: &Task, text: &str) -> Result<String, String> {
    if task.kind == Kind::Text {
        return Ok(text.to_string());
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for t in &task.proves {
        let name = t.rsplit("::").next().unwrap_or(t);
        let (a, b) = (format!("fn {name}("), format!("def {name}("));
        let at = lines
            .iter()
            .position(|l| l.contains(&a) || l.contains(&b))
            .ok_or_else(|| format!("{}: no test {name}", task.test_file))?;
        let indent = |l: &str| l.len() - l.trim_start().len();
        let depth = indent(lines[at]);
        let one_line = lines[at].trim_end().ends_with('}');
        let more = if one_line {
            0
        } else {
            lines[at + 1..]
                .iter()
                .take_while(|l| l.trim().is_empty() || indent(l) > depth)
                .count()
        };
        // Include the closing brace of a Rust function.
        let close = lines
            .get(at + 1 + more)
            .is_some_and(|l| !one_line && l.trim() == "}") as usize;
        out.push(
            lines[at..=at + more + close]
                .join("\n")
                .trim_end()
                .to_string(),
        );
    }
    Ok(out.join("\n\n"))
}

/// The one request sent to the model. It never contains the task id, the note or the split.
/// `tests` is empty when the failing tests are in the file itself.
pub fn prompt(task: &Task, src: &str, tests: &str, failure: &str, format: EditFormat) -> String {
    let answer = match format {
        EditFormat::Whole => format!(
            "Reply with the COMPLETE new contents of {} in one ``` code block, and no other code block.",
            task.target
        ),
        EditFormat::Blocks => format!(
            "Reply with one or more edits in exactly this form, each marker alone on its line:\n\
             {SEARCH}\nlines copied exactly from the file\n{DIVIDER}\nthe new lines\n{REPLACE}\n\
             Each SEARCH part must occur exactly once in the file."
        ),
    };
    let tests = if tests.is_empty() {
        String::new()
    } else {
        format!(
            "From {}, which you cannot change:\n```\n{tests}\n```\n\n",
            task.test_file
        )
    };
    format!(
        "A test is failing.\n\nFailure output:\n{failure}\n\n{tests}File {}:\n```\n{src}{}```\n\n\
         Fix the bug with the smallest change to this file. Fix the code, not the test. {answer}\n",
        task.target,
        if src.ends_with('\n') { "" } else { "\n" }
    )
}

// ---------------------------------------------------------------- the reply

/// The new file a reply describes, or why it cannot be used.
pub fn apply_reply(format: EditFormat, old: &str, reply: &str) -> Result<String, String> {
    let reply = reply.replace("\r\n", "\n");
    let new = match format {
        EditFormat::Whole => whole(&reply)?,
        EditFormat::Blocks => blocks(old, &reply)?,
    };
    let new = keep_tests(old, &new);
    if new == old {
        return Err("the reply does not change the file".into());
    }
    Ok(new)
}

/// The body of the one code block. Only a fence at the start of a line counts, so
/// ``` inside a doc comment or a string does not end the block.
fn whole(reply: &str) -> Result<String, String> {
    let lines: Vec<&str> = reply.split_inclusive('\n').collect();
    let fences: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].starts_with("```"))
        .collect();
    match fences[..] {
        [a, b] if lines[b].trim_end() == "```" => Ok(lines[a + 1..b].concat()),
        [_, _] => Err("the code block is not closed by a plain ``` line".into()),
        _ => Err(format!(
            "expected exactly one code block, found {} fence lines",
            fences.len()
        )),
    }
}

fn blocks(old: &str, reply: &str) -> Result<String, String> {
    let mut out = old.to_string();
    let mut lines = reply.split_inclusive('\n');
    let mut n = 0;
    while let Some(l) = lines.next() {
        if l.trim_end() != SEARCH {
            continue;
        }
        n += 1;
        let mut upto = |end: &str| {
            let mut s = String::new();
            for l in lines.by_ref() {
                if l.trim_end() == end {
                    return Ok(s);
                }
                s += l;
            }
            Err(format!("edit {n}: no {end} line"))
        };
        let (search, replace) = (upto(DIVIDER)?, upto(REPLACE)?);
        if search.is_empty() {
            return Err(format!("edit {n}: the SEARCH part is empty"));
        }
        match out.matches(search.as_str()).count() {
            1 => out = out.replacen(search.as_str(), &replace, 1),
            c => {
                return Err(format!(
                    "edit {n}: the SEARCH part occurs {c} times in the file, expected 1"
                ))
            }
        }
    }
    if n == 0 {
        return Err(format!("no {SEARCH} line in the reply"));
    }
    Ok(out)
}

/// Where a Rust file's inline tests start.
fn tests_at(src: &str) -> Option<usize> {
    const M: &str = "#[cfg(test)]\nmod ";
    if src.starts_with(M) {
        return Some(0);
    }
    src.find(&format!("\n{M}")).map(|i| i + 1)
}

/// The new file with the old file's inline tests put back, so a reply cannot edit them.
fn keep_tests(old: &str, new: &str) -> String {
    let Some(o) = tests_at(old) else {
        return new.to_string();
    };
    let code = &new[..tests_at(new).unwrap_or(new.len())];
    let gap = if code.is_empty() || code.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    format!("{code}{gap}{}", &old[o..])
}

// ---------------------------------------------------------------- the log

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    /// The harness could not judge this attempt (no network, tool missing, model
    /// command broken). Not a score: leave it out of any pass rate.
    Error,
}

/// One attempt, one JSONL line.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    /// Unique per attempt.
    pub run_id: String,
    pub unix_ms: u128,
    pub set_version: u32,
    pub set_sha256: String,
    pub task: String,
    pub split: Split,
    pub model: String,
    pub edit_format: &'static str,
    pub outcome: Outcome,
    pub reason: String,
    /// Whole attempt, then the model's share and the scoring test run's share.
    pub seconds: f64,
    pub model_seconds: f64,
    pub test_seconds: f64,
    /// Null when the model command did not report them.
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
}

/// What a model command prints on stdout.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Reply {
    pub reply: String,
    #[serde(default)]
    pub prompt_tokens: Option<u64>,
    #[serde(default)]
    pub completion_tokens: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen() {
        assert_eq!(
            set_sha256(),
            SET_SHA256,
            "the set changed: bump version in tasks.toml, then this hash"
        );
    }

    #[test]
    fn the_set_is_well_formed() {
        let s = load().unwrap();
        assert_eq!((s.version, s.tasks.len(), BREAKS.len()), (2, 20, 20));
        assert_eq!(
            s.tasks.iter().filter(|t| t.split == Split::Heldout).count(),
            5
        );
        for repo in ["DUCTEI", "LIMEN", "Qallow"] {
            assert!(
                s.tasks
                    .iter()
                    .any(|t| t.repo == repo && t.split == Split::Heldout),
                "{repo}"
            );
            assert!(
                s.tasks
                    .iter()
                    .any(|t| t.repo == repo && t.split == Split::Dev),
                "{repo}"
            );
        }
        for t in &s.tasks {
            assert_eq!(
                s.tasks.iter().filter(|u| u.id == t.id).count(),
                1,
                "{}",
                t.id
            );
            assert!(
                t.commit.len() == 40 && t.fix.len() == 40,
                "{}: full commit ids only",
                t.id
            );
            assert!(!t.proves.is_empty() && !t.cmd.is_empty(), "{}", t.id);
            assert!(["upstream", "added"].contains(&t.test.as_str()), "{}", t.id);
            let p = t.break_patch().unwrap();
            assert!(
                p.contains(&format!("+++ b/{}\n", t.target)),
                "{}: patch must touch the target",
                t.id
            );
        }
    }

    /// Two held-out bugs must not be readable from another task's file.
    #[test]
    fn a_heldout_task_shares_no_start_file_with_another_task() {
        let s = load().unwrap();
        for h in s.tasks.iter().filter(|t| t.split == Split::Heldout) {
            for t in s.tasks.iter().filter(|t| t.id != h.id) {
                assert!(
                    (&t.commit, &t.target) != (&h.commit, &h.target),
                    "{} and {}",
                    h.id,
                    t.id
                );
            }
        }
    }

    fn task(kind: Kind, proves: &str) -> Task {
        let mut t = load().unwrap().tasks.remove(0);
        (t.kind, t.proves) = (kind, vec![proves.into()]);
        t
    }

    #[test]
    fn results_need_the_named_test_and_the_exit_code() {
        let t = task(Kind::Cargo, "a::b");
        assert_eq!(read_tests(&t, Some(0), "test a::b ... ok\n"), Tests::Pass);
        assert_eq!(read_tests(&t, Some(0), "test a::bc ... ok\n"), Tests::Other);
        assert_eq!(
            read_tests(&t, Some(101), "test a::b ... ok\ntest c ... FAILED\n"),
            Tests::Other
        );
        assert_eq!(
            read_tests(&t, Some(101), "test a::b ... FAILED\n"),
            Tests::ProvenFail
        );
        assert_eq!(
            read_tests(&t, Some(101), "error[E0308]: mismatched types\n"),
            Tests::Other
        );
        assert_eq!(read_tests(&t, None, "test a::b ... ok\n"), Tests::Other);
        let t = task(Kind::Pytest, "t.py::x");
        assert_eq!(read_tests(&t, Some(0), "PASSED t.py::x\n"), Tests::Pass);
        assert_eq!(
            read_tests(&t, Some(1), "FAILED t.py::x - assert 1 == 2\n"),
            Tests::ProvenFail
        );
        assert_eq!(read_tests(&t, Some(1), "FAILED t.py::xy\n"), Tests::Other);
        let t = task(Kind::Text, "all ok");
        assert_eq!(read_tests(&t, Some(0), "all ok (3)\n"), Tests::Pass);
        assert_eq!(
            read_tests(&t, Some(2), "Assertion `x' failed.\n"),
            Tests::ProvenFail
        );
        assert_eq!(read_tests(&t, Some(127), "make: not found\n"), Tests::Other);
    }

    #[test]
    fn a_test_outside_the_target_is_shown_whole() {
        let mut t = task(Kind::Cargo, "m::b");
        t.test_file = "tests/x.rs".into();
        let src = "#[test]\nfn a() {\n    1;\n}\n\n#[test]\nfn b() {\n    if x {\n    }\n\n    2;\n}\nfn c() {}\n";
        assert_eq!(
            test_source(&t, src).unwrap(),
            "fn b() {\n    if x {\n    }\n\n    2;\n}"
        );
        t.proves = vec!["c".into()];
        assert_eq!(test_source(&t, src).unwrap(), "fn c() {}");
        t.proves = vec!["gone".into()];
        assert!(test_source(&t, src).is_err());
        t.kind = Kind::Pytest;
        t.proves = vec!["t.py::T::b".into()];
        let py = "class T:\n    def a(self):\n        1\n\n    def b(self):\n        2\n\n        3\n\n    def c(self):\n        4\n";
        assert_eq!(
            test_source(&t, py).unwrap(),
            "    def b(self):\n        2\n\n        3"
        );
        assert!(prompt(&t, "s\n", "THE TEST", "boom", EditFormat::Whole).contains("THE TEST"));
    }

    #[test]
    fn whole_file_replies() {
        let w = |r: &str| apply_reply(EditFormat::Whole, "old\n", r);
        assert_eq!(
            w("Here:\n```rust\n/// ```\n/// x\n/// ```\nfn a() {}\n```\nDone.").unwrap(),
            "/// ```\n/// x\n/// ```\nfn a() {}\n"
        );
        assert_eq!(w("```\r\na\r\n```\r\n").unwrap(), "a\n");
        for bad in [
            "fn a() {}",
            "```\ncut off",
            "```\na\n```\nor\n```\nb\n```",
            "```\nold\n```",
            "```\na\n```rust",
        ] {
            assert!(w(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn search_replace_replies() {
        let b = |r: &str| apply_reply(EditFormat::Blocks, "a\nb\nc\nb2\n", r);
        let e = |s: &str, r: &str| format!("{SEARCH}\n{s}{DIVIDER}\n{r}{REPLACE}\n");
        assert_eq!(
            b(&format!("x\n{}{}", e("a\n", "A\n"), e("c\n", ""))).unwrap(),
            "A\nb\nb2\n"
        );
        for bad in [
            e("zz\n", "y\n"),
            e("", "y\n"),
            e("a\n", "a\n"),
            "no edits".into(),
            format!("{SEARCH}\na\n"),
            format!("{SEARCH}\na\n{DIVIDER}\nA\n"),
        ] {
            assert!(b(&bad).is_err(), "{bad:?}");
        }
        let twice = apply_reply(EditFormat::Blocks, "x\nx\n", &e("x\n", "y\n")).unwrap_err();
        assert!(twice.contains("2 times"), "{twice}");
    }

    #[test]
    fn a_reply_cannot_change_the_inline_tests() {
        let old = "fn f() -> u8 { 1 }\n\n#[cfg(test)]\nmod tests {\n    // real\n}\n";
        let r = "```\nfn f() -> u8 { 2 }\n\n#[cfg(test)]\nmod tests {\n    // gutted\n}\n```";
        assert_eq!(
            apply_reply(EditFormat::Whole, old, r).unwrap(),
            old.replace("{ 1 }", "{ 2 }")
        );
        let r = "```\nfn f() -> u8 { 2 }\n```";
        assert!(apply_reply(EditFormat::Whole, old, r)
            .unwrap()
            .ends_with("// real\n}\n"));
        let only_tests = old.replace("real", "gutted");
        assert!(apply_reply(EditFormat::Whole, old, &format!("```\n{only_tests}```")).is_err());
    }

    #[test]
    fn the_prompt_gives_nothing_away() {
        for t in load().unwrap().tasks {
            for f in [EditFormat::Whole, EditFormat::Blocks] {
                let p = prompt(&t, "src\n", "", "boom", f);
                assert!(p.contains("boom") && p.contains(&t.target));
                assert!(
                    !p.contains(&t.id) && !p.contains(&t.note) && !p.contains("heldout"),
                    "{}",
                    t.id
                );
            }
        }
    }
}
