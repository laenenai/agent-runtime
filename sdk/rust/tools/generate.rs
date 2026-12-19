//! Dev-only generator for `src/gen/`; excluded from the published crate.
//!
//! Run with `mise run sdk:rust:generate`. The `generated_matches_contract`
//! test regenerates into a temporary directory and diffs the result against
//! the committed files.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agent_runtime_sdk::CONTRACT_COMMIT;

const PROTOS: &[&str] = &[
    "app/agents/v1/agents.proto",
    "app/connections/v1/connections.proto",
    "app/files/v1/files.proto",
    "app/memory/v1/memory.proto",
    "app/skills/v1/skills.proto",
    "app/threads/v1/command_log.proto",
    "app/threads/v1/signed_documents.proto",
    "app/threads/v1/thread_settings.proto",
    "app/v1/errors.proto",
    "laenenai/agentruntime/connections/v1/connections.proto",
    "laenenai/agentruntime/jobs/v1/jobs.proto",
    "laenenai/agentruntime/threads/v1/threads.proto",
    "laenenai/agentruntime/v1/runtime.proto",
];

const MOD_RS: &str = r#"pub mod app {
    pub mod agents {
        pub mod v1 {
            include!("app.agents.v1.rs");
        }
    }
    pub mod connections {
        pub mod v1 {
            include!("app.connections.v1.rs");
        }
    }
    pub mod files {
        pub mod v1 {
            include!("app.files.v1.rs");
        }
    }
    pub mod memory {
        pub mod v1 {
            include!("app.memory.v1.rs");
        }
    }
    pub mod skills {
        pub mod v1 {
            include!("app.skills.v1.rs");
        }
    }
    pub mod threads {
        pub mod v1 {
            include!("app.threads.v1.rs");
        }
    }
    pub mod v1 {
        include!("app.v1.rs");
    }
}
pub mod laenenai {
    pub mod agentruntime {
        pub mod connections {
            pub mod v1 {
                include!("laenenai.agentruntime.connections.v1.rs");
            }
        }
        pub mod jobs {
            pub mod v1 {
                include!("laenenai.agentruntime.jobs.v1.rs");
            }
        }
        pub mod threads {
            pub mod v1 {
                include!("laenenai.agentruntime.threads.v1.rs");
            }
        }
        pub mod v1 {
            include!("laenenai.agentruntime.v1.rs");
        }
    }
}
"#;

fn header() -> String {
    format!(
        "// Code generated from the app-runtime-v1 contract commit {CONTRACT_COMMIT}; must not be edited.\n"
    )
}

fn contract_dir(manifest: &Path) -> PathBuf {
    manifest.join("../../docs/contracts/app-runtime-v1")
}

fn generate(protos_dir: &Path, out_dir: &Path) -> Result<(), String> {
    if !protos_dir.is_dir() {
        return Err(format!(
            "contract proto directory not found: {}",
            protos_dir.display()
        ));
    }
    fs::create_dir_all(out_dir)
        .map_err(|error| format!("create {}: {error}", out_dir.display()))?;
    if let Ok(entries) = fs::read_dir(out_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                fs::remove_file(&path)
                    .map_err(|error| format!("remove {}: {error}", path.display()))?;
            }
        }
    }

    let protos: Vec<PathBuf> = PROTOS.iter().map(|proto| protos_dir.join(proto)).collect();
    prost_build::Config::new()
        .out_dir(out_dir)
        .compile_protos(&protos, &[protos_dir])
        .map_err(|error| format!("generate contract protos: {error}"))?;

    for skipped in ["buf.validate.rs", "kin.rs"] {
        let path = out_dir.join(skipped);
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|error| format!("remove {}: {error}", path.display()))?;
        }
    }
    let generator_header = header();
    fs::write(
        out_dir.join("mod.rs"),
        format!("{generator_header}{MOD_RS}"),
    )
    .map_err(|error| format!("write mod.rs: {error}"))?;

    let entries =
        fs::read_dir(out_dir).map_err(|error| format!("read {}: {error}", out_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("read dir entry: {error}"))?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs")
            || path.file_name().and_then(|name| name.to_str()) == Some("mod.rs")
        {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        fs::write(&path, format!("{generator_header}{content}"))
            .map_err(|error| format!("write {}: {error}", path.display()))?;
    }
    Ok(())
}

fn protoc_available() -> bool {
    let mut child = match Command::new("protoc")
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => panic!("could not start protoc: {error}"),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("wait for protoc") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    if let Some(mut stdout) = child.stdout.take() {
        let mut sink = String::new();
        let _ = stdout.read_to_string(&mut sink);
    }
    if let Some(mut stderr) = child.stderr.take() {
        let mut sink = String::new();
        let _ = stderr.read_to_string(&mut sink);
    }
    status.success()
}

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

fn assert_dirs_equal(expected: &Path, generated: &Path) {
    let expected_files = list_files(expected);
    let generated_files = list_files(generated);
    assert_eq!(
        generated_files, expected_files,
        "generated file set differs from src/gen"
    );
    for name in &expected_files {
        let want = fs::read(expected.join(name)).expect("read committed generated file");
        let got = fs::read(generated.join(name)).expect("read fresh generated file");
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&want),
            "generated file {name} differs; run `mise run sdk:rust:generate`"
        );
    }
}

fn list_files(dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            let entry = entry.expect("dir entry");
            assert!(
                entry.file_type().expect("file type").is_file(),
                "unexpected non-file in src/gen: {}",
                entry.path().display()
            );
            entry.file_name().to_string_lossy().into_owned()
        })
        .collect();
    files.sort();
    files
}

#[test]
fn generated_matches_contract() {
    if !protoc_available() {
        eprintln!(
            "skipping generated_matches_contract: protoc is not available on PATH (the gate provides protoc via mise)"
        );
        return;
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let protos = contract_dir(&manifest);
    assert!(
        protos.is_dir(),
        "contract proto directory not found at {}",
        protos.display()
    );
    let temp = TempDir::new("gen-check");
    let generated = temp.path.join("gen");
    generate(&protos, &generated).expect("generate contract protos");
    assert_dirs_equal(&manifest.join("src/gen"), &generated);
    let header = header();
    for name in list_files(&generated) {
        let content = fs::read_to_string(generated.join(&name)).expect("read generated");
        assert!(
            content.starts_with(&header),
            "{name} lacks the generated header naming CONTRACT_COMMIT and forbidding edits"
        );
    }
}

#[test]
#[ignore = "writes src/gen; run with `mise run sdk:rust:generate`"]
fn write_generated() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let protos = contract_dir(&manifest);
    generate(&protos, &manifest.join("src/gen")).expect("generate contract protos");
}
