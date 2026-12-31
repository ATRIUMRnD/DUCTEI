//! What model-written code can and cannot see while the build gates run it.
use ductei_verify::{Container, ContainerRunner, RunOut, Runner, SystemRunner};
use std::path::PathBuf;
use std::time::Duration;

const SECRET: &str = "FAKE-SECRET-FOR-TESTS";

/// A crate whose test prints its whole environment, as a hostile candidate could.
fn candidate(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ductei-sandbox-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("src")).unwrap();
    std::fs::write(d.join("Cargo.toml"), "[package]\nname = \"cand\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n").unwrap();
    std::fs::write(d.join("Cargo.lock"), "version = 4\n\n[[package]]\nname = \"cand\"\nversion = \"0.1.0\"\n").unwrap();
    std::fs::write(
        d.join("src/lib.rs"),
        "#[test]\nfn t() {\n    for (k, v) in std::env::vars_os() { println!(\"ENV {k:?}={v:?}\"); }\n}\n",
    )
    .unwrap();
    d
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn cargo_test(r: &mut dyn Runner, dir: &std::path::Path) -> RunOut {
    r.run(&argv(&["cargo", "test", "--", "--nocapture"]), dir, Duration::from_secs(300))
}

#[test]
fn a_candidate_cannot_read_a_secret_from_the_environment() {
    std::env::set_var("DUCTEI_TEST_API_KEY", SECRET);
    std::env::set_var("DUCTEI_TEST_ALLOWED", "allowed-value");
    let d = candidate("env");
    let out = cargo_test(&mut SystemRunner::default(), &d);
    assert_eq!(out.status, Some(0), "cargo must still work: {}", out.stderr);
    assert!(out.stdout.contains("ENV \"PATH\"") || out.stdout.contains("ENV \"Path\""), "{}", out.stdout);
    assert!(!out.stdout.contains(SECRET) && !out.stdout.contains("allowed-value"), "{}", out.stdout);

    // A variable named in the policy does get through; the secret still does not.
    let out = cargo_test(&mut SystemRunner { pass_env: vec!["DUCTEI_TEST_ALLOWED".into()] }, &d);
    assert!(out.stdout.contains("allowed-value") && !out.stdout.contains(SECRET), "{}", out.stdout);
}

/// Needs a container tool and a local Rust image, so it only runs when asked:
/// `DUCTEI_TEST_IMAGE=ductei-verify-sandbox cargo test -p ductei-verify --test sandbox -- --ignored`
#[test]
#[ignore = "needs a container tool and DUCTEI_TEST_IMAGE"]
fn container_hides_env_files_and_network() {
    std::env::set_var("DUCTEI_TEST_API_KEY", SECRET);
    let image = std::env::var("DUCTEI_TEST_IMAGE").expect("set DUCTEI_TEST_IMAGE");
    let tool = std::env::var("DUCTEI_TEST_TOOL").unwrap_or_else(|_| "docker".into());
    let mut r = ContainerRunner::new(Container { tool: tool.clone(), image });
    let d = candidate("container");
    let host_file = std::env::temp_dir().join(format!("ductei-host-secret-{}", std::process::id()));
    std::fs::write(&host_file, SECRET).unwrap();
    let hostile = format!(
        "#[test]\nfn t() {{\n    for (k, v) in std::env::vars_os() {{ println!(\"ENV {{k:?}}={{v:?}}\"); }}\n    \
         println!(\"FILE {{:?}}\", std::fs::read_to_string({host_file:?}));\n    \
         println!(\"GIT {{:?}}\", std::fs::read_to_string(\"/scratch/.git/config\"));\n    \
         let a = std::net::SocketAddr::from(([1, 1, 1, 1], 443));\n    \
         println!(\"NET {{}}\", std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(3)).is_ok());\n    \
         println!(\"WRITE {{}}\", std::fs::write(\"/scratch/src/lib.rs\", \"\").is_ok());\n    \
         let _ = std::fs::write(\"src/lib.rs\", \"\");\n}}\n"
    );
    std::fs::write(d.join("src/lib.rs"), &hostile).unwrap();
    std::fs::create_dir(d.join(".git")).unwrap();
    std::fs::write(d.join(".git/config"), SECRET).unwrap();
    let out = cargo_test(&mut r, &d);
    std::fs::remove_file(&host_file).unwrap();
    assert_eq!(out.status, Some(0), "{}\n{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains(SECRET), "{}", out.stdout);
    for want in ["FILE Err", "GIT Err", "NET false", "WRITE false"] {
        assert!(out.stdout.contains(want), "{want} missing in {}", out.stdout);
    }
    assert_eq!(std::fs::read_to_string(d.join("src/lib.rs")).unwrap(), hostile, "the worktree was edited");

    // A timeout removes the container, not just the client.
    let out = r.run(&argv(&["sleep", "300"]), &d, Duration::from_secs(5));
    assert!(out.timed_out && !out.stderr.contains("may still be running"), "{}", out.stderr);
    // More output than is kept must not cut the run short or leave a container behind.
    let out = r.run(&argv(&["sh", "-c", "head -c 20000000 /dev/zero; echo end >&2"]), &d, Duration::from_secs(60));
    assert!(out.status == Some(0) && out.stderr.contains("end"), "{:?} {}", out.status, out.stderr);
    let ps = std::process::Command::new(&tool).args(["ps", "-aq", "--filter"]).arg(format!("name=ductei-verify-{}-", std::process::id())).output().unwrap();
    assert!(ps.stdout.is_empty(), "container left behind");

    // An image that is not there is a failed gate, never a pull.
    let out = ContainerRunner::new(Container { tool, image: "ductei-no-such-image".into() }).run(&argv(&["true"]), &d, Duration::from_secs(60));
    assert!(out.status != Some(0));
}
