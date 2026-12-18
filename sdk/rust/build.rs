//! Generates the contract's prost types when `client` or `server` is enabled.

use std::env;
use std::path::PathBuf;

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

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let contract = manifest.join("../../docs/contracts/app-runtime-v1");

    for proto in PROTOS {
        println!("cargo:rerun-if-changed={}", contract.join(proto).display());
    }

    let protos_enabled = env::var_os("CARGO_FEATURE_CLIENT").is_some()
        || env::var_os("CARGO_FEATURE_SERVER").is_some();
    if !protos_enabled {
        return;
    }

    #[cfg(any(feature = "client", feature = "server"))]
    {
        let protos: Vec<PathBuf> = PROTOS.iter().map(|proto| contract.join(proto)).collect();
        prost_build::Config::new()
            .include_file("_includes.rs")
            .compile_protos(&protos, std::slice::from_ref(&contract))
            .expect("compile contract protos");
    }
}
