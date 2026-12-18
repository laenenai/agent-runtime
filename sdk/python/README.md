# agent-runtime-sdk (Python)

Python SDK for the app-runtime-v1 contract: a pure signing core
(`agent_runtime_sdk.core`) and a typed Connect client (`agent_runtime_sdk.client`).

## Dependencies

- Minimum Python: **3.11** (toolchain pinned to 3.13.18 in `mise.toml`).
- Core: `cryptography`. The `client`/`server` extras add `connectrpc` and
  `protobuf`; `connectrpc` 0.14 uses `protobuf-py` for generated messages.
- **Connect library:** `connectrpc` **0.14.0**, pinned exactly (with its
  `protoc-gen-connectrpc` 0.14.0 and `protoc-gen-py` 0.7.0 generators) in
  `mise.toml` and `uv.lock`. Version and compatibility checked on **2026-12-18**.
  Generated code is committed under `src/agent_runtime_sdk/gen`.
