//! Running build gates: hidden window, stdin closed, hard timeout that kills
//! the whole process tree (cargo plus its rustc children).
//!
//! The gates run code a model wrote. `SystemRunner` only keeps the environment
//! from being handed to it. That code can still read and write files as this
//! user (credential files in the home folder; on Linux also `/proc/<pid>/environ`
//! of this user's other processes) and use the network. `ContainerRunner` is
//! the one that closes those.

use crate::policy::Container;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RunOut {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

pub trait Runner {
    fn run(&mut self, argv: &[String], cwd: &Path, timeout: Duration) -> RunOut;
}

/// Variables cargo, rustc and the linker need. Everything else is dropped.
/// Names are looked up ignoring case on Windows, as Windows itself does.
pub const ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP",
    "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN",
    // Windows: process start-up, and what rustc uses to find the MSVC linker.
    "SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
];

/// Runs a gate on this machine with a cleared environment. No other isolation.
#[derive(Debug, Clone, Default)]
pub struct SystemRunner {
    /// Extra variable names to let through (`gates.pass_env`).
    pub pass_env: Vec<String>,
}

const MAX_CAPTURE: u64 = 8 * 1024 * 1024;

/// A command that never opens a console window.
pub fn hidden(prog: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(prog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

fn drain<R: Read + Send + 'static>(r: R) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let mut r = r.take(MAX_CAPTURE);
        let _ = r.read_to_end(&mut b);
        // Keep reading: closing the pipe would kill a noisy child in the middle of its work.
        let _ = std::io::copy(&mut r.into_inner(), &mut std::io::sink());
        String::from_utf8_lossy(&b).into_owned()
    })
}

fn fail(e: String) -> RunOut {
    RunOut { status: None, stdout: String::new(), stderr: e, timed_out: false }
}

/// Kill the child and everything it started.
fn kill_tree(child: &mut Child) {
    #[cfg(windows)]
    {
        let _ = hidden("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

impl Runner for SystemRunner {
    fn run(&mut self, argv: &[String], cwd: &Path, timeout: Duration) -> RunOut {
        let Some((prog, args)) = argv.split_first() else {
            return fail("empty argv".into());
        };
        let mut cmd = hidden(prog);
        cmd.args(args).current_dir(cwd).env_clear().env("CARGO_TERM_COLOR", "never");
        for name in ENV_ALLOWLIST.iter().copied().chain(self.pass_env.iter().map(String::as_str)) {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        execute(cmd, prog, timeout)
    }
}

/// Runs a gate in a throwaway container: no network, no capabilities, and the
/// scratch worktree as the only mount, read-only. Dependencies must already be
/// in the image. There is no fallback: if the tool or the image is missing the
/// gate fails, so the candidate is rejected. It is a Linux build: code behind
/// `#[cfg(windows)]` is not compiled there, so it is not checked either.
pub struct ContainerRunner {
    cfg: Container,
    runs: u32,
}

/// Work on a copy inside the container, so nothing the candidate runs can edit
/// the worktree a patch is later made from. `$1` is a time limit in seconds that
/// still holds when this process is killed and cannot remove the container.
const COPY_AND_RUN: &str = "set -e; mkdir -p /work; cd /scratch; \
    tar --anchored --exclude=./.git -cf /tmp/w.tar .; \
    tar --no-same-owner -xf /tmp/w.tar -C /work; rm /tmp/w.tar; cd /work; \
    limit=$1; shift; exec timeout -k 5 \"$limit\" \"$@\"";

impl ContainerRunner {
    pub fn new(cfg: Container) -> Self {
        ContainerRunner { cfg, runs: 0 }
    }

    /// Arguments for the container tool.
    fn args(&self, name: &str, argv: &[String], cwd: &Path, timeout: Duration) -> Result<Vec<String>, String> {
        let dir = cwd.to_str().ok_or("worktree path is not UTF-8")?;
        if !cwd.is_absolute() || dir.contains([',', '"']) {
            return Err(format!("worktree path cannot be mounted: {dir}"));
        }
        let mount = format!("type=bind,source={dir},target=/scratch,readonly");
        let mut a: Vec<String> = [
            "run", "--rm", "--name", name, "--pull", "never", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--mount", &mount,
            "--entrypoint", "sh", "-e", "CARGO_NET_OFFLINE=true", "-e", "CARGO_TERM_COLOR=never",
            "-e", "CARGO_TARGET_DIR=/tmp/target",
        ]
        .map(String::from)
        .to_vec();
        // The docker client copies the proxy settings of its own config file into every container.
        for v in ["HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY"] {
            a.extend(["-e".into(), format!("{v}="), "-e".into(), format!("{}=", v.to_ascii_lowercase())]);
        }
        // A linked worktree has a small .git file. A full clone has a folder whose config can hold a token.
        if cwd.join(".git").is_dir() {
            a.extend(["--tmpfs".into(), "/scratch/.git".into()]);
        }
        let limit = timeout.as_secs().saturating_add(30).to_string();
        a.extend([self.cfg.image.clone(), "-c".into(), COPY_AND_RUN.into(), "sh".into(), limit]);
        a.extend_from_slice(argv);
        Ok(a)
    }
}

impl Runner for ContainerRunner {
    fn run(&mut self, argv: &[String], cwd: &Path, timeout: Duration) -> RunOut {
        if argv.is_empty() {
            return fail("empty argv".into());
        }
        self.runs += 1;
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let name = format!("ductei-verify-{}-{}-{t}", std::process::id(), self.runs);
        let args = match self.args(&name, argv, cwd, timeout) {
            Ok(a) => a,
            Err(e) => return fail(e),
        };
        // The tool itself is trusted and needs its own settings, so it keeps the environment.
        let mut cmd = hidden(&self.cfg.tool);
        cmd.args(args);
        let mut out = execute(cmd, &self.cfg.tool, timeout);
        // Always: a client that was killed or crashed leaves the container running. After a
        // normal exit it is gone already, and "no such container" is the expected answer.
        let mut rm = hidden(&self.cfg.tool);
        rm.args(["rm", "-f", &name]);
        let r = execute(rm, &self.cfg.tool, Duration::from_secs(60));
        if out.timed_out && r.status != Some(0) {
            out.stderr.push_str(&format!("\ncontainer {name} may still be running: {}", r.stderr.trim()));
        }
        out
    }
}

/// Start `cmd` with stdin closed, capture its output, and kill its tree at the timeout.
fn execute(mut cmd: Command, prog: &str, timeout: Duration) -> RunOut {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("spawn {prog}: {e}")),
    };
    let out_h = child.stdout.take().map(drain);
    let err_h = child.stderr.take().map(drain);
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code(),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_tree(&mut child);
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                kill_tree(&mut child);
                return fail(format!("wait {prog}: {e}"));
            }
        }
    };
    let join = |h: Option<JoinHandle<String>>| h.and_then(|h| h.join().ok()).unwrap_or_default();
    RunOut { status, stdout: join(out_h), stderr: join(err_h), timed_out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_gets_one_read_only_mount_and_no_network() {
        let r = ContainerRunner::new(Container { tool: "docker".into(), image: "img".into() });
        let cwd = std::env::temp_dir();
        let a = r.args("n", &["cargo".into(), "test".into()], &cwd, Duration::from_secs(9)).unwrap();
        let after = |flag: &str| a.iter().zip(&a[1..]).filter(|(f, _)| *f == flag).map(|(_, v)| v.as_str()).collect::<Vec<_>>();
        assert_eq!(after("--network"), ["none"]);
        assert_eq!(after("--pull"), ["never"]);
        assert_eq!(after("--mount"), [format!("type=bind,source={},target=/scratch,readonly", cwd.display())]);
        assert!(!a.iter().any(|x| x == "-v" || x == "--volume" || x == "--privileged"), "{a:?}");
        // Every variable is set to a fixed value here; none is copied from the host.
        assert!(after("-e").iter().all(|v| v.contains('=')), "{a:?}");
        assert_eq!(a[a.len() - 2..], ["cargo", "test"]);
        assert!(r.args("n", &["x".into()], Path::new("relative"), Duration::ZERO).is_err());
        assert!(r.args("n", &["x".into()], &cwd.join("a,source=b"), Duration::ZERO).is_err(), "no extra mount options through the path");
    }

    #[test]
    fn a_missing_container_tool_fails_the_gate() {
        let mut r = ContainerRunner::new(Container { tool: "no-such-container-tool".into(), image: "img".into() });
        let out = r.run(&["cargo".into()], &std::env::temp_dir(), Duration::from_secs(5));
        assert_eq!(out.status, None);
        assert!(out.stderr.contains("spawn no-such-container-tool"), "{}", out.stderr);
    }

    #[cfg(windows)]
    #[test]
    fn timeout_kills_the_child() {
        let argv: Vec<String> = ["powershell", "-NoProfile", "-Command", "Start-Sleep -Seconds 30"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let t = Instant::now();
        let out = SystemRunner::default().run(&argv, Path::new("."), Duration::from_secs(1));
        assert!(out.timed_out);
        assert!(t.elapsed() < Duration::from_secs(15));
    }
}
