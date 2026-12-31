//! Running one command with a hard time limit that ends the whole process tree.
//!
//! The test commands run code a model wrote. They get a cleaned environment, so a key in
//! an environment variable is not handed to that code. That is all: the code can still
//! read and write files as this user and use the network.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// What git, cargo, python and a C compiler need. Everything else is dropped.
pub const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    // Windows: process start-up, and what rustc uses to find the MSVC linker.
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

const MAX_CAPTURE: usize = 8 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct Out {
    /// None when it timed out or was killed.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub seconds: f64,
}

impl Out {
    pub fn both(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

pub struct Cmd<'a> {
    pub argv: &'a [String],
    pub cwd: &'a Path,
    /// Clean the environment (for code a model wrote).
    pub clean_env: bool,
    pub env: &'a [(&'a str, String)],
    pub stdin: &'a str,
    pub timeout: Duration,
}

/// Collects a pipe in the background. The receiver fires when the pipe closes; until then
/// what was read so far is already in the buffer.
fn drain<R: Read + Send + 'static>(r: Option<R>) -> (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>) {
    let (tx, rx) = mpsc::channel();
    let buf = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut r) = r {
        let buf = buf.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 16 * 1024];
            // Past the cap, keep reading: closing the pipe would kill a noisy child mid-work.
            while let Ok(n @ 1..) = r.read(&mut chunk) {
                let mut b = buf.lock().unwrap_or_else(|p| p.into_inner());
                let room = MAX_CAPTURE.saturating_sub(b.len());
                b.extend_from_slice(&chunk[..n.min(room)]);
            }
            let _ = tx.send(());
        });
    }
    (buf, rx)
}

fn quiet(prog: &str, args: &[&str]) {
    let _ = command(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A command that never opens a console window.
fn command(prog: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(prog);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // CREATE_NO_WINDOW
    c
}

fn kill_tree(child: &mut Child) {
    let pid = child.id();
    if cfg!(windows) {
        quiet("taskkill", &["/PID", &pid.to_string(), "/T", "/F"]);
    } else {
        // The shell has its own kill; small images often lack the separate program.
        quiet("sh", &["-c", &format!("kill -KILL -{pid}")]);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Err only when the program could not be started.
pub fn run(c: &Cmd) -> Result<Out, String> {
    let (prog, args) = c.argv.split_first().ok_or("empty command")?;
    let mut cmd = command(prog);
    cmd.args(args)
        .current_dir(c.cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if c.clean_env {
        cmd.env_clear();
        for name in ENV_ALLOWLIST {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
    }
    cmd.envs(c.env.iter().map(|(k, v)| (k, v)));
    // Its own process group, so a timeout can end cargo and the test it started.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start {prog}: {e}"))?;
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    if let Some(mut w) = child.stdin.take() {
        let text = c.stdin.to_string();
        std::thread::spawn(move || w.write_all(text.as_bytes()));
    }
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code(),
            Ok(None) if start.elapsed() < c.timeout => {
                std::thread::sleep(Duration::from_millis(20))
            }
            other => {
                kill_tree(&mut child);
                timed_out = matches!(other, Ok(None));
                break None;
            }
        }
    };
    let seconds = start.elapsed().as_secs_f64();
    // A leftover background process can hold the pipe open; take what has arrived.
    let get = |(buf, closed): (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>)| {
        let _ = closed.recv_timeout(Duration::from_secs(2));
        let b = buf.lock().unwrap_or_else(|p| p.into_inner());
        String::from_utf8_lossy(&b).into_owned()
    };
    Ok(Out {
        code,
        stdout: get(out),
        stderr: get(err),
        timed_out,
        seconds,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str, clean_env: bool, stdin: &str, ms: u64) -> Out {
        let argv = ["sh", "-c", script].map(String::from);
        let c = Cmd {
            argv: &argv,
            cwd: Path::new("."),
            clean_env,
            env: &[],
            stdin,
            timeout: Duration::from_millis(ms),
        };
        run(&c).unwrap()
    }

    #[test]
    fn stdin_output_and_exit_code() {
        let o = sh("cat; echo err >&2; exit 3", true, "hi", 5000);
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (Some(3), "hi", "err\n")
        );
    }

    #[test]
    fn a_secret_in_the_environment_is_not_passed_on() {
        std::env::set_var("BUGSET_FAKE_SECRET", "fake-secret-123");
        assert!(!sh("env", true, "", 5000).stdout.contains("fake-secret-123"));
        assert!(sh("env", false, "", 5000)
            .stdout
            .contains("fake-secret-123"));
    }

    #[test]
    fn a_timeout_ends_grandchildren_too() {
        let t = Instant::now();
        let o = sh("sleep 30 & sleep 30; echo done", true, "", 300);
        assert!(
            o.timed_out && o.code.is_none() && t.elapsed() < Duration::from_secs(8),
            "{o:?}"
        );
    }

    #[test]
    fn output_survives_a_background_child_that_keeps_the_pipe() {
        let o = sh("sleep 20 & echo answer", true, "", 5000);
        assert_eq!((o.code, o.stdout.as_str()), (Some(0), "answer\n"));
    }

    #[test]
    fn a_missing_program_is_an_error() {
        let argv = ["no-such-program-xyz".to_string()];
        let c = Cmd {
            argv: &argv,
            cwd: Path::new("."),
            clean_env: true,
            env: &[],
            stdin: "",
            timeout: Duration::from_secs(1),
        };
        assert!(run(&c).unwrap_err().contains("no-such-program-xyz"));
    }
}
