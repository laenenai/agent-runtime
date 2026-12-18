//! Feature-gating guards for the optional client and server layers.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn features_off_pulls_no_prost() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut child = Command::new(cargo)
        .args([
            "tree",
            "-e",
            "normal",
            "-p",
            "agent-runtime-sdk",
            "--no-default-features",
            "--features",
            "ring",
            "--prefix",
            "none",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cargo tree starts");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("cargo tree wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("cargo tree timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut tree = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout
            .read_to_string(&mut tree)
            .expect("read cargo tree stdout");
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    assert!(status.success(), "cargo tree failed: {stderr}");
    for banned in ["prost", "tokio", "hyper", "reqwest", "openssl"] {
        assert!(
            !tree.lines().any(|line| {
                line.split_whitespace()
                    .next()
                    .is_some_and(|name| name.starts_with(banned))
            }),
            "features off pulled {banned}:\n{tree}"
        );
    }
}
