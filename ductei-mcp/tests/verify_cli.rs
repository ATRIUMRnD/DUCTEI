//! Exit codes of `ductei-mcp-gate verify`: 0 only for a signed, anchored, intact log.
use ductei_mcp::{Config, Gate};
use std::path::{Path, PathBuf};
use std::process::Command;

fn log_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ductei-verify-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Three finished calls; returns the head of the last receipt.
fn write_log(dir: &Path, sign: &str) -> String {
    let cfg: Config = toml::from_str(&format!("[server]\nname = \"t\"\ncommand = \"true\"\n[policy]\nallow = [\"echo\"]\nmax_calls_per_session = 9\n{sign}")).unwrap();
    let mut g = Gate::open(&cfg, dir).unwrap();
    for id in 1..=3 {
        g.on_client_line(&format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"echo","arguments":{{}}}}}}"#));
        g.on_server_line(&format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[]}}}}"#)).unwrap();
    }
    g.receipts.head.clone()
}

fn verify(dir: &Path, flags: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ductei-mcp-gate")).arg("verify").arg(dir).args(flags).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn unsigned_or_unanchored_is_not_a_full_pass() {
    let d = log_dir("unsigned");
    let anchor = format!("2:{}", write_log(&d, ""));
    let (code, err) = verify(&d, &[]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("--allow-unanchored") && err.contains("--allow-unsigned"), "{err}");
    assert_eq!(verify(&d, &["--allow-unsigned"]).0, 3);
    assert_eq!(verify(&d, &["--allow-unanchored"]).0, 3);
    assert_eq!(verify(&d, &["--anchor", &anchor]).0, 3);
    assert_eq!(verify(&d, &["--allow-unsigned", "--allow-unanchored"]).0, 0);
    assert_eq!(verify(&d, &["--allow-unsigned", "--anchor", &anchor]).0, 0);
}

#[test]
fn a_truncated_log_fails() {
    let d = log_dir("cut");
    let anchor = format!("2:{}", write_log(&d, ""));
    let path = d.join("receipts.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let cut: String = text.lines().take(1).map(|l| format!("{l}\n")).collect();
    std::fs::write(&path, cut).unwrap();
    assert_eq!(verify(&d, &["--allow-unsigned"]).0, 3, "no anchor: a cut tail cannot be ruled out");
    // The allow flags never excuse a proven problem.
    assert_eq!(verify(&d, &["--allow-unsigned", "--allow-unanchored", "--anchor", &anchor]).0, 1);
    // Cut down to nothing is still not a pass.
    std::fs::write(&path, "").unwrap();
    assert_eq!(verify(&d, &["--allow-unsigned", "--allow-unanchored"]).0, 1);
}

#[test]
fn an_anchor_file_that_proves_nothing_is_not_excused() {
    let d = log_dir("anchor-file");
    write_log(&d, "");
    let allow = ["--allow-unsigned", "--allow-unanchored", "--anchor-file"];
    let missing = d.join("nope.jsonl");
    assert_eq!(verify(&d, &[allow[0], allow[1], allow[2], missing.to_str().unwrap()]).0, 2);
    assert!(!missing.exists(), "verify must not create the file it was asked to read");
    // A real log, but with no anchor in it.
    let empty = d.join("channel.jsonl");
    assert_eq!(verify(&d, &[allow[0], allow[1], allow[2], empty.to_str().unwrap()]).0, 3);
}

#[cfg(all(feature = "sign", not(windows)))]
#[test]
fn a_signed_pinned_anchored_log_passes_with_no_allow_flag() {
    let d = log_dir("signed");
    let anchor = format!("2:{}", write_log(&d, "[sign]\nscheme = \"ml-dsa-65\"\nkey_store = \"plaintext\"\ninsecure_plaintext_key = true\n"));
    let pk = d.join("gate-ml-dsa-65.pk");
    let pk = pk.to_str().unwrap();
    assert_eq!(verify(&d, &["--pubkey", pk, "--anchor", &anchor]).0, 0);
    assert_eq!(verify(&d, &["--pubkey", pk]).0, 3);
}
