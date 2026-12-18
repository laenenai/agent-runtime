//! The crate must build when vendored outside this repository.
#![cfg(all(feature = "client", feature = "server"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "agent-runtime-sdk-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn copy_dir(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create destination dir");
    for entry in fs::read_dir(source).expect("read source dir") {
        let entry = entry.expect("read source entry");
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let from = entry.path();
        let to = destination.join(&name);
        let file_type = entry.file_type().expect("read source file type");
        if file_type.is_dir() {
            copy_dir(&from, &to);
        } else if file_type.is_file() {
            fs::copy(&from, &to).expect("copy source file");
        }
    }
}

#[test]
fn vendored_copy_builds() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let temp = TempDir::new("vendored");
    let canonical_temp = fs::canonicalize(&temp.path).expect("canonicalize temp dir");
    let canonical_manifest = fs::canonicalize(&manifest).expect("canonicalize manifest dir");
    assert!(
        !canonical_temp.starts_with(&canonical_manifest),
        "temp dir {} is inside the repository",
        canonical_temp.display()
    );

    let copy = temp.path.join("sdk-rust");
    copy_dir(&manifest, &copy);

    let stdout_path = temp.path.join("build.stdout");
    let stderr_path = temp.path.join("build.stderr");
    let stdout = fs::File::create(&stdout_path).expect("create build stdout");
    let stderr = fs::File::create(&stderr_path).expect("create build stderr");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut child = Command::new(cargo)
        .args(["build", "--offline", "--all-features"])
        .current_dir(&copy)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("cargo build starts");
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().expect("cargo build wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("vendored cargo build timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "vendored cargo build failed:\nstdout:\n{}\nstderr:\n{}",
        fs::read_to_string(&stdout_path).unwrap_or_default(),
        fs::read_to_string(&stderr_path).unwrap_or_default()
    );
}
