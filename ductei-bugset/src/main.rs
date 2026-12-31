//! bugset: score a model on fixing real past bugs. See README.md.

use ductei_bugset::exec::{self, Cmd, Out};
use ductei_bugset::*;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage:
  bugset list
  bugset check --work DIR [options]     every bug fails its test, and passes once the old fix is back
  bugset run --work DIR --model NAME (--fake fix|unchanged | -- PROGRAM ARGS...) [options]
      --work DIR      where clones, builds and runs.jsonl go (several GB)
      --model NAME    name written to the log
      --fake KIND     no model: fix gives the known fix, unchanged gives the file back
      -- PROGRAM ...  model command: gets the request on stdin, prints one JSON object
                      {\"reply\": \"...\", \"prompt_tokens\": 1, \"completion_tokens\": 1}
      --format F      whole (default) or blocks
      --split S       dev (default) or heldout
      --task ID       only this task
      --log FILE      default DIR/runs.jsonl, always appended to
      --python EXE    python with pytest, for the LIMEN tasks (default python3, on Windows python)
      --timeout SECS  limit for each test run and each model call (default 900)
exit codes: 0 done (run: whatever the score), 1 something could not be judged or check failed, 2 usage or set error
run and check execute old code on this machine, and run executes what the model wrote.";

const HOST: &str = "https://github.com/xingxerx";
/// Old DUCTEI commits name a private repo for an optional dependency these tests never build.
const PRIVATE_DEP: &str = "https://github.com/xingxerx/QFLTL\"";
const PUBLIC_DEP: &str = "https://github.com/xingxerx/qfltl-crypto\", rev = \"5e8b181a47afb4a6205598ad4aefe3f8cdf81071\"";

enum Model {
    FakeFix,
    FakeUnchanged,
    Command(Vec<String>),
}

struct Opts {
    work: PathBuf,
    log: PathBuf,
    python: String,
    timeout: Duration,
    format: EditFormat,
    tasks: Vec<Task>,
}

/// Flags before `--`, and the model command after it.
fn split_args(args: &[String]) -> (&[String], &[String]) {
    match args.iter().position(|a| a == "--") {
        Some(i) => (&args[..i], &args[i + 1..]),
        None => (args, &[]),
    }
}

fn flags(args: &[String], known: &[&str]) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in args.chunks(2) {
        let [k, v] = pair else {
            return Err(format!("{} needs a value", pair[0]));
        };
        if !known.contains(&k.as_str()) {
            return Err(format!("unknown option {k}"));
        }
        if out.iter().any(|(seen, _)| seen == k) {
            return Err(format!("{k} given twice"));
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

fn opts(f: &[(String, String)], set: Set, all_splits: bool) -> Result<Opts, String> {
    let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let split = match get("--split") {
        None if all_splits => None,
        None | Some("dev") => Some(Split::Dev),
        Some("heldout") => Some(Split::Heldout),
        Some(s) => return Err(format!("--split {s:?}: expected dev or heldout")),
    };
    let only = get("--task");
    let mut tasks = set.tasks;
    if let Some(id) = only {
        tasks.retain(|t| t.id == id);
        if tasks.is_empty() {
            return Err(format!("--task {id:?}: no such task, see bugset list"));
        }
    }
    tasks.retain(|t| split.is_none_or(|s| t.split == s));
    if tasks.is_empty() {
        return Err("that task is in the heldout split: add --split heldout".into());
    }
    let work = PathBuf::from(get("--work").ok_or("--work DIR is required")?);
    std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let work = std::path::absolute(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let secs = get("--timeout").unwrap_or("900");
    Ok(Opts {
        log: get("--log")
            .map(PathBuf::from)
            .unwrap_or_else(|| work.join("runs.jsonl")),
        work,
        python: program_path(get("--python").unwrap_or(if cfg!(windows) {
            "python"
        } else {
            "python3"
        }))?,
        timeout: Duration::from_secs(
            secs.parse()
                .map_err(|e| format!("--timeout {secs:?}: {e}"))?,
        ),
        format: EditFormat::parse(get("--format").unwrap_or("whole"))?,
        tasks,
    })
}

/// The tests run in a scratch folder, so a relative path to a program must be made absolute.
fn program_path(p: &str) -> Result<String, String> {
    if !p.contains(['/', '\\']) {
        return Ok(p.into());
    }
    let full = std::path::absolute(p).map_err(|e| format!("{p}: {e}"))?;
    Ok(full.to_string_lossy().into_owned())
}

/// Held until exit. Two runs in one work folder would share cargo's build folder, and one
/// could be scored on the other's binary.
fn lock(work: &Path) -> Result<std::fs::File, String> {
    let p = work.join("lock");
    let f = std::fs::File::create(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.try_lock().map_err(|e| {
        format!(
            "{} is in use by another bugset ({e}): wait for it or give another --work",
            work.display()
        )
    })?;
    Ok(f)
}

fn git(cwd: &Path, args: &[&str], stdin: &str) -> Result<String, String> {
    let mut argv = vec![
        "git".to_string(),
        "-c".into(),
        "core.autocrlf=false".into(),
        "-c".into(),
        "core.longpaths=true".into(),
    ];
    argv.extend(args.iter().map(|s| s.to_string()));
    let env = [("GIT_TERMINAL_PROMPT", "0".to_string())];
    let o = exec::run(&Cmd {
        argv: &argv,
        cwd,
        clean_env: false,
        env: &env,
        stdin,
        timeout: Duration::from_secs(600),
    })?;
    if o.code != Some(0) {
        return Err(format!("git {}: {}", args.join(" "), o.stderr.trim()));
    }
    Ok(o.stdout)
}

/// One task's scratch tree with the bug in it.
struct Tree {
    dir: PathBuf,
    /// The target file with the bug, and as the fix left it, both with plain \n line ends:
    /// models answer with \n, so a SEARCH part would never match a \r\n file.
    buggy: String,
    fixed: String,
}

fn read(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write(p: &Path, s: &str) -> Result<(), String> {
    std::fs::write(p, s).map_err(|e| format!("{}: {e}", p.display()))
}

fn prepare(o: &Opts, t: &Task, run_id: &str) -> Result<Tree, String> {
    let repo = o.work.join("repos").join(&t.repo);
    if !repo.join("HEAD").exists() {
        std::fs::create_dir_all(o.work.join("repos")).map_err(|e| e.to_string())?;
        git(
            &o.work,
            &[
                "clone",
                "--quiet",
                "--mirror",
                &format!("{HOST}/{}", t.repo),
                &repo.to_string_lossy(),
            ],
            "",
        )?;
    }
    let commit = format!("{}^{{commit}}", t.commit);
    if git(&repo, &["cat-file", "-e", &commit], "").is_err() {
        git(&repo, &["fetch", "--quiet", "origin"], "")?;
    }
    let dir = o.work.join("trees").join(run_id);
    git(
        &o.work,
        &[
            "clone",
            "--quiet",
            "--no-checkout",
            &repo.to_string_lossy(),
            &dir.to_string_lossy(),
        ],
        "",
    )?;
    git(&dir, &["checkout", "--quiet", "--detach", &t.commit], "")?;
    let target = dir.join(&t.target);
    let fixed = read(&target)?.replace("\r\n", "\n");
    git(
        &dir,
        &["apply", "--whitespace=nowarn", "--ignore-whitespace", "-"],
        t.break_patch()?,
    )?;
    if t.kind == Kind::Cargo {
        narrow(&dir, &t.members)?;
    }
    Ok(Tree {
        buggy: read(&target)?.replace("\r\n", "\n"),
        fixed,
        dir,
    })
}

/// Build only the crate under test, without the private repo.
fn narrow(dir: &Path, members: &[String]) -> Result<(), String> {
    if members.is_empty() {
        return Ok(());
    }
    let p = dir.join("Cargo.toml");
    let s = read(&p)?;
    let a = s
        .find("members = [")
        .ok_or("Cargo.toml has no members list")?;
    let b = a
        + s[a..]
            .find(']')
            .ok_or("Cargo.toml members list is not closed")?
        + 1;
    write(&p, &format!("{}members = {members:?}{}", &s[..a], &s[b..]))?;
    let sync = dir.join("ductei-sync").join("Cargo.toml");
    if sync.exists() {
        let s = read(&sync)?;
        let public = s.lines().map(|l| public_dep(l) + "\n").collect::<String>();
        write(&sync, &public)?;
    }
    Ok(())
}

/// `x = { git = "<private>", rev = "...", optional = true }` with the public repo and revision.
fn public_dep(line: &str) -> String {
    let Some((head, tail)) = line.split_once(PRIVATE_DEP) else {
        return line.to_string();
    };
    let rest = tail
        .split_once("rev = \"")
        .and_then(|(_, r)| r.split_once('"'))
        .map_or(tail, |(_, r)| r);
    format!("{head}{PUBLIC_DEP}{rest}")
}

fn test(o: &Opts, t: &Task, dir: &Path) -> Result<Out, String> {
    let argv: Vec<String> = t
        .cmd
        .iter()
        .map(|a| {
            if a == "{python}" {
                o.python.clone()
            } else {
                a.clone()
            }
        })
        .collect();
    let env = [
        ("CARGO_TERM_COLOR", "never".to_string()),
        (
            "CARGO_TARGET_DIR",
            o.work
                .join("target")
                .join(&t.repo)
                .to_string_lossy()
                .into_owned(),
        ),
        ("PYTHONDONTWRITEBYTECODE", "1".to_string()),
    ];
    exec::run(&Cmd {
        argv: &argv,
        cwd: dir,
        clean_env: true,
        env: &env,
        stdin: "",
        timeout: o.timeout,
    })
}

fn last_lines(s: &str) -> String {
    let l: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    l[l.len().saturating_sub(4)..]
        .join(" | ")
        .chars()
        .take(600)
        .collect()
}

/// Run the tests with the bug in place. Anything but the expected failure means this machine cannot judge the task.
fn baseline(o: &Opts, t: &Task, tree: &Tree) -> Result<Out, String> {
    let out = test(o, t, &tree.dir)?;
    match read_tests(t, out.code, &out.both()) {
        Tests::ProvenFail => Ok(out),
        Tests::Pass => Err(
            "the test passes with the bug in place, so it proves nothing on this machine".into(),
        ),
        Tests::Other => Err(format!(
            "the test did not run as expected (exit {:?}, timed out {}): {}",
            out.code,
            out.timed_out,
            last_lines(&out.both())
        )),
    }
}

/// Ok(None) = the model ran out of time, which counts as a failed attempt.
fn ask(o: &Opts, t: &Task, m: &Model, tree: &Tree, request: &str) -> Result<Option<Reply>, String> {
    let fake = |file: &str| {
        let nl = if file.ends_with('\n') { "" } else { "\n" };
        let reply = match o.format {
            EditFormat::Whole => format!("```\n{file}{nl}```\n"),
            EditFormat::Blocks => format!(
                "<<<<<<< SEARCH\n{}=======\n{file}{nl}>>>>>>> REPLACE\n",
                tree.buggy
            ),
        };
        // Not real tokens: word counts, so the log fields can be tested.
        let words = |s: &str| Some(s.split_whitespace().count() as u64);
        Ok(Some(Reply {
            prompt_tokens: words(request),
            completion_tokens: words(&reply),
            reply,
        }))
    };
    match m {
        Model::FakeFix => fake(&tree.fixed),
        Model::FakeUnchanged => fake(&tree.buggy),
        Model::Command(argv) => {
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let out = exec::run(&Cmd {
                argv,
                cwd: &cwd,
                clean_env: false,
                env: &[],
                stdin: request,
                timeout: o.timeout,
            })?;
            if out.timed_out {
                return Ok(None);
            }
            if out.code != Some(0) {
                return Err(format!(
                    "model command for {}: exit {:?}: {}",
                    t.id,
                    out.code,
                    last_lines(&out.stderr)
                ));
            }
            let json = out.stdout.trim_start_matches('\u{feff}').trim();
            serde_json::from_str(json)
                .map(Some)
                .map_err(|e| format!("model command did not print the expected JSON: {e}"))
        }
    }
}

#[derive(Default)]
struct Score {
    model_seconds: f64,
    test_seconds: f64,
    tokens: (Option<u64>, Option<u64>),
}

/// Ok(None) = fixed, Ok(Some(why)) = not fixed, Err = could not be judged.
fn attempt(
    o: &Opts,
    t: &Task,
    m: &Model,
    run_id: &str,
    s: &mut Score,
) -> Result<Option<String>, String> {
    let tree = prepare(o, t, run_id)?;
    let before = baseline(o, t, &tree)?
        .both()
        .replace(&*tree.dir.to_string_lossy(), ".");
    let tests = match t.test_file.as_str() {
        "" => String::new(),
        f => test_source(t, &read(&tree.dir.join(f))?)?,
    };
    let request = prompt(
        t,
        &tree.buggy,
        &tests,
        &failure_excerpt(t, &before),
        o.format,
    );
    let asked = Instant::now();
    let reply = ask(o, t, m, &tree, &request);
    s.model_seconds = asked.elapsed().as_secs_f64();
    let Some(reply) = reply? else {
        return Ok(Some("the model timed out".into()));
    };
    s.tokens = (reply.prompt_tokens, reply.completion_tokens);
    let new = match apply_reply(o.format, &tree.buggy, &reply.reply) {
        Ok(n) => n,
        Err(why) => return Ok(Some(why)),
    };
    write(&tree.dir.join(&t.target), &new)?;
    let out = test(o, t, &tree.dir)?;
    s.test_seconds = out.seconds;
    Ok(match read_tests(t, out.code, &out.both()) {
        Tests::Pass => None,
        _ if out.timed_out => Some("the tests timed out".into()),
        _ => Some(format!(
            "tests still fail (exit {:?}): {}",
            out.code,
            last_lines(&out.both())
        )),
    })
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// Opened before the first attempt, so a bad path costs nothing. A half-written last line
/// from a killed run is ended first, or the next result would be glued onto it.
fn open_log(log: &Path) -> Result<std::fs::File, String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let go = || {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(log)?;
        if f.metadata()?.len() > 0 {
            f.seek(SeekFrom::End(-1))?;
            let mut last = [0u8];
            f.read_exact(&mut last)?;
            if last != *b"\n" {
                f.write_all(b"\n")?;
            }
        }
        Ok(f)
    };
    go().map_err(|e: std::io::Error| format!("{}: {e}", log.display()))
}

/// One write call for the whole line.
fn append(f: &mut std::fs::File, r: &Record) -> Result<(), String> {
    use std::io::Write;
    let line = serde_json::to_string(r).map_err(|e| e.to_string())? + "\n";
    f.write_all(line.as_bytes())
        .and_then(|()| f.sync_data())
        .map_err(|e| format!("log: {e}"))
}

fn remove_tree(o: &Opts, run_id: &str) {
    let _ = std::fs::remove_dir_all(o.work.join("trees").join(run_id));
}

fn cmd_run(o: &Opts, set_version: u32, name: &str, m: &Model) -> Result<bool, String> {
    let _lock = lock(&o.work)?;
    let mut log = open_log(&o.log)?;
    let (mut pass, mut fail, mut error) = (0, 0, 0);
    for (i, t) in o.tasks.iter().enumerate() {
        if !t.runs_here() {
            println!(
                "{:<26} skipped: this bug only shows on Linux or macOS",
                t.id
            );
            continue;
        }
        let started = unix_ms();
        let run_id = format!("{started}-{}-{i}", std::process::id());
        let clock = Instant::now();
        let mut s = Score::default();
        let (outcome, reason) = match attempt(o, t, m, &run_id, &mut s) {
            Ok(None) => (Outcome::Pass, String::new()),
            Ok(Some(why)) => (Outcome::Fail, why),
            Err(e) => (Outcome::Error, e),
        };
        match outcome {
            Outcome::Pass => pass += 1,
            Outcome::Fail => fail += 1,
            Outcome::Error => error += 1,
        }
        let line = format!(
            "{:<26} {outcome:?} {:.1}s {reason}",
            t.id,
            clock.elapsed().as_secs_f64()
        );
        append(
            &mut log,
            &Record {
                run_id: run_id.clone(),
                unix_ms: started,
                set_version,
                set_sha256: SET_SHA256.into(),
                task: t.id.clone(),
                split: t.split,
                model: name.into(),
                edit_format: o.format.name(),
                outcome,
                reason,
                seconds: clock.elapsed().as_secs_f64(),
                model_seconds: s.model_seconds,
                test_seconds: s.test_seconds,
                prompt_tokens: s.tokens.0,
                completion_tokens: s.tokens.1,
            },
        )?;
        remove_tree(o, &run_id);
        println!("{line}");
    }
    println!(
        "{pass} passed, {fail} failed, {error} could not be judged. Log: {}",
        o.log.display()
    );
    Ok(error == 0)
}

fn check_one(o: &Opts, t: &Task, run_id: &str) -> Result<(), String> {
    let tree = prepare(o, t, run_id)?;
    baseline(o, t, &tree)?;
    write(&tree.dir.join(&t.target), &tree.fixed)?;
    let out = test(o, t, &tree.dir)?;
    match read_tests(t, out.code, &out.both()) {
        Tests::Pass => Ok(()),
        _ => Err(format!(
            "still failing with the known fix (exit {:?}): {}",
            out.code,
            last_lines(&out.both())
        )),
    }
}

fn cmd_check(o: &Opts) -> Result<bool, String> {
    let _lock = lock(&o.work)?;
    let (mut good, mut bad, mut skipped) = (0, 0, 0);
    for (i, t) in o.tasks.iter().enumerate() {
        if !t.runs_here() {
            skipped += 1;
            continue;
        }
        let run_id = format!("check-{}-{}-{i}", unix_ms(), std::process::id());
        match check_one(o, t, &run_id) {
            Ok(()) => {
                good += 1;
                println!("{:<26} ok", t.id);
            }
            Err(e) => {
                bad += 1;
                println!("{:<26} BAD: {e}", t.id);
            }
        }
        remove_tree(o, &run_id);
    }
    println!("{good} ok, {bad} bad, {skipped} skipped on this system");
    Ok(bad == 0)
}

fn run() -> Result<bool, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let set = load()?;
    let shared = ["--work", "--split", "--task", "--python", "--timeout"];
    match args.first().map(String::as_str) {
        Some("list") if args.len() == 1 => {
            for t in &set.tasks {
                println!(
                    "{:<26} {:<8} {:<7} {}",
                    t.id,
                    format!("{:?}", t.split).to_lowercase(),
                    t.repo,
                    t.note
                );
            }
            Ok(true)
        }
        Some("check") => cmd_check(&opts(&flags(&args[1..], &shared)?, set, true)?),
        Some("run") => {
            let (mine, command) = split_args(&args[1..]);
            let f = flags(
                mine,
                &[&shared[..], &["--model", "--fake", "--format", "--log"]].concat(),
            )?;
            let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            let model = match (get("--fake"), command) {
                (Some("fix"), []) => Model::FakeFix,
                (Some("unchanged"), []) => Model::FakeUnchanged,
                (None, c) if !c.is_empty() => Model::Command(c.to_vec()),
                _ => {
                    return Err(
                        "give either --fake fix, --fake unchanged, or -- PROGRAM ARGS".into(),
                    )
                }
            };
            let name = get("--model")
                .ok_or("--model NAME is required")?
                .to_string();
            let version = set.version;
            cmd_run(&opts(&f, set, false)?, version, &name, &model)
        }
        _ => Err("expected list, check or run".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_private_dependency_line_becomes_public() {
        let l = r#"qfltl-crypto = { git = "https://github.com/xingxerx/QFLTL", rev = "81bcd1d", optional = true }"#;
        let want = r#"qfltl-crypto = { git = "https://github.com/xingxerx/qfltl-crypto", rev = "5e8b181a47afb4a6205598ad4aefe3f8cdf81071", optional = true }"#;
        assert_eq!(public_dep(l), want);
        assert_eq!(public_dep("# QFLTL transport"), "# QFLTL transport");
    }

    #[test]
    fn a_half_written_log_line_is_ended_and_a_work_folder_is_used_once() {
        let d = std::env::temp_dir().join(format!("bugset-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("log.jsonl");
        for (before, after) in [("", ""), ("{}\n", "{}\n"), ("{\"half", "{\"half\n")] {
            write(&p, before).unwrap();
            open_log(&p).unwrap();
            assert_eq!(read(&p).unwrap(), after);
        }
        assert!(open_log(&d.join("no").join("log")).is_err());
        let held = lock(&d).unwrap();
        assert!(lock(&d).is_err());
        drop(held);
        assert!(lock(&d).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn bad_flags_are_refused() {
        let f = |a: &[&str]| {
            flags(
                &a.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &["--work", "--task"],
            )
        };
        assert!(f(&["--work", "x", "--task", "y"]).is_ok());
        for bad in [
            &["--work"][..],
            &["--wrok", "x"],
            &["--work", "x", "--work", "y"],
        ] {
            assert!(f(bad).is_err(), "{bad:?}");
        }
    }
}
