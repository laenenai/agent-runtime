# Spike: `protoc-gen-go-mcp` for toolsd (2026-12-09 pin)

**Question.** Can `github.com/redpanda-data/protoc-gen-go-mcp` turn a proto
service into both a Connect API and an MCP tool with schemas good enough for
the model, without hand-maintaining the tool list?

**Pin.** `v0.0.0-20261209153838-dd4986c2dab6` (exact pseudo-version; the
project has no tagged releases). Installed through mise and used as a local
`buf` plugin, so `mise run generate` is reproducible offline once the tool is
installed.

## What was generated

`proto/laenenai/tools/v1/fx.proto` produced:

- `gen/go/laenenai/tools/v1/fx.pb.go` — messages;
- `gen/go/laenenai/tools/v1/toolsv1connect/fx.connect.go` — Connect client and
  `FxServiceHandler`;
- `gen/go/laenenai/tools/v1/toolsv1mcp/fx.pb.mcp.go` — one `runtime.Tool` per
  RPC, the generated `FxServiceServer` interface, and
  `RegisterFxServiceHandler`.

`(mcp.v1.tool_name) = "fx_convert"` and `"fx_rates"` came through unchanged.
`(mcp.v1.tool_annotations) = { read_only: true, open_world: true }` produced
`ReadOnlyHint: true` and `OpenWorldHint: true` in the tool definition.

## Schema inspection

| Proto field | Generated input schema | Usable by the model |
|---|---|---|
| `double amount` | `{"type":"number"}` | yes |
| `string from` / `string to` | `{"type":"string"}` | yes |
| `repeated string symbols` | `{"type":"array","items":{"type":"string"}}` | yes |
| `google.protobuf.Timestamp` | `{"type":["string","null"],"format":"date-time"}` | yes, as an RFC 3339 string |
| enum | `{"type":"string","enum":[...]}` | yes, by value name |
| `int64` | `{"type":"string"}` | yes, but it arrives as a JSON string |

Every field comment became the schema's `description`; every RPC comment became
the tool's `description`. Output schemas are generated from the response
message, so MCP results carry structured content as well as text.

## Decision

**Proceed.** No proto type has to be banned. The tools still use `double` for
amounts and ISO 8601 `string` dates rather than `int64`/`Timestamp`, because
that is the shape the upstream APIs and the model already speak, not because
the generator cannot encode the alternatives.

The one operational note: an `int64` field is advertised as a JSON string, so a
future tool that takes a count should prefer `int32` (advertised as an integer)
or state the string form in its comment.

## Not run here

The spike's live-model check (`fx_convert` through `mise run chat` three times)
was not run in this worktree: the running dev stack is the merged main stack and
does not include this process, and restarting it was out of bounds. The schema
inspection above is the deciding evidence; the live check remains the
`TOOLSD_LIVE=1` test once the stack includes toolsd.
