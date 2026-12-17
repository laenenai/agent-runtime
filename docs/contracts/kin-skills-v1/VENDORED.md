# Vendored files

Copied verbatim; do not edit. To update, copy the same path at a newer pinned
version, check the checksum and record it here.

| File | Source | SHA-256 |
|---|---|---|
| `buf/validate/validate.proto` | `bufbuild/protovalidate` v1.3.0 (Apache-2.0, header kept), via Kin `crates/kin-build/proto/buf/validate/` | `27e32fd4f04c45c6f7d7f5b4fc2d8a480d2023558258a6b569bd3e687808c02a` |
| `kin/options.proto` | Kin (rust-actor) `crates/kin-build/proto/kin/options.proto` @ `4adc2da65b2f` | `d6daa7d43a3b4629b683d18481e69d7306fb8c5a10f6f049d84b758cf4e2e791` |
| `kin/v1/errors.proto` | Kin (rust-actor) `crates/kin-build/proto/kin/v1/errors.proto` @ `4adc2da65b2f` | `4aeea8b3de16afb2b4c3ded1f9d29e69e8ed8fe1f9cfcc6828a4aa0936105fe6` |
| `laenenai/agentruntime/v1/runtime.proto` | agent-runtime `proto/laenenai/agentruntime/v1/runtime.proto`: the runtime's own Connect API; Kin pins it from here; kept identical by `internal/conformance/vendored_test.go` | `c6168c0e9ebd002ae47c3f25abda4c273b64e1803ec50d161c77a95f21f9e479` |
| `reference/ucd/CaseFolding-16.0.0.txt` | <https://www.unicode.org/Public/16.0.0/ucd/CaseFolding.txt>, downloaded 2026-12-16 (header: `CaseFolding-16.0.0.txt`, 2024-04-30) | `6f1f9c588eb4a5c718d9e8f93b782685e5c7fec872cf05e8e6878053599e09bb` |
| `reference/ucd/DerivedGeneralCategory-16.0.0.txt` | <https://www.unicode.org/Public/16.0.0/ucd/extracted/DerivedGeneralCategory.txt>, downloaded 2026-12-16 (header: `DerivedGeneralCategory-16.0.0.txt`, 2024-04-30) | `7676ab755a41ef82108460238569e60ad65c191ddafe61b36c6765ec1353f293` |
| `reference/ucd/LICENSE-Unicode-v3.txt` | <https://www.unicode.org/license.txt>, downloaded 2026-12-16 | `e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96` |

- **Unicode data licence:** the Unicode License v3 (in `reference/ucd/`) permits
  copying and redistribution with its copyright and permission notice, which
  the licence file and the data file's own header carry.
- **Cross-check of the UCD copy:** for every code point, the file's C+F
  mapping equals `str.casefold()` of Python 3.14.10, whose `unicodedata` reports
  16.0.0. So the download is the data Python itself was built from.
- **Kin protos:** `kin/options.proto` gives the `(kin.field)`, `(kin.method)`,
  `(kin.errors)` and `(kin.error)` options; `kin/v1/errors.proto` gives the
  `kin.v1.DomainError` and `kin.v1.ValidationError` error details. Kin keeps
  the masters; a drift is fixed by copying Kin's current file.
