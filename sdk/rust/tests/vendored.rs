//! The packaged file set must build when copied outside this repository.
#![cfg(all(feature = "client", feature = "server"))]

use std::fs;
use std::path::{Component, Path, PathBuf};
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

fn run_cargo(
    cargo: &str,
    args: &[&str],
    cwd: &Path,
    temp: &TempDir,
    label: &str,
    timeout: Duration,
) -> (std::process::ExitStatus, String, String) {
    let stdout_path = temp.path.join(format!("{label}.stdout"));
    let stderr_path = temp.path.join(format!("{label}.stderr"));
    let stdout = fs::File::create(&stdout_path).expect("create stdout file");
    let stderr = fs::File::create(&stderr_path).expect("create stderr file");
    let mut child = Command::new(cargo)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .unwrap_or_else(|error| panic!("cargo {label} starts: {error}"));
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().expect("cargo wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("cargo {label} timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
    let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    (status, stdout, stderr)
}

fn copy_packaged_file(source_root: &Path, destination_root: &Path, relative: &Path) {
    assert!(
        relative.is_relative()
            && relative
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "unexpected packaged path: {}",
        relative.display()
    );
    let from = source_root.join(relative);
    let to = destination_root.join(relative);
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).expect("create destination parent");
    }
    if from.is_file() {
        fs::copy(&from, &to).expect("copy packaged file");
    } else if relative == Path::new("Cargo.toml.orig") {
        fs::copy(source_root.join("Cargo.toml"), &to).expect("copy Cargo.toml.orig");
    } else if relative == Path::new(".cargo_vcs_info.json") {
        fs::write(&to, "{}").expect("write .cargo_vcs_info.json");
    } else {
        panic!("packaged file is missing from source: {}", from.display());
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

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let (status, files, stderr) = run_cargo(
        &cargo,
        &["package", "--list", "--allow-dirty", "--offline"],
        &manifest,
        &temp,
        "package-list",
        Duration::from_secs(120),
    );
    assert!(status.success(), "cargo package --list failed:\n{stderr}");

    let copy = temp.path.join("sdk-rust");
    fs::create_dir_all(&copy).expect("create vendored dir");
    let listed: Vec<&str> = files.lines().filter(|line| !line.is_empty()).collect();
    assert!(
        listed.contains(&"Cargo.toml"),
        "package list lacks Cargo.toml:\n{files}"
    );
    assert!(
        listed.contains(&"src/lib.rs"),
        "package list lacks src/lib.rs:\n{files}"
    );
    assert!(
        listed.contains(&"tools/generate.rs"),
        "package list lacks the generate test target:\n{files}"
    );
    for relative in listed {
        copy_packaged_file(&manifest, &copy, Path::new(relative));
    }

    let (status, stdout, stderr) = run_cargo(
        &cargo,
        &["build", "--offline", "--all-features"],
        &copy,
        &temp,
        "build",
        Duration::from_secs(120),
    );
    assert!(
        status.success(),
        "vendored cargo build failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
