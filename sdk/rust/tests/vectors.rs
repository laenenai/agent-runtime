use agent_runtime_sdk::{digest, jcs, keys};
use serde_json::Value;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_digest(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    format!("sha256:{}", hex(&h.finalize()))
}

#[test]
fn jcs_vectors() {
    let doc: Value = serde_json::from_str(include_str!("vectors/jcs-vectors.json")).unwrap();
    for v in doc["canonical"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let input = v["input"].as_str().unwrap().as_bytes();
        let expect = &v["expect"];
        let got = jcs::canonicalize(input);
        if let Some(code) = expect["refused"].as_str() {
            let err = got.expect_err(name);
            assert_eq!(err.code(), code, "{name}");
        } else {
            let canonical =
                String::from_utf8(got.unwrap_or_else(|e| panic!("{name}: {e}"))).unwrap();
            assert_eq!(canonical, expect["canonical"].as_str().unwrap(), "{name}");
            assert_eq!(
                sha256_digest(canonical.as_bytes()),
                expect["sha256"].as_str().unwrap(),
                "{name}"
            );
        }
    }

    // The profile accepts 2^53 itself but no written magnitude above it.
    assert_eq!(
        jcs::canonicalize(b"9007199254740992").unwrap(),
        b"9007199254740992"
    );
    assert_eq!(
        jcs::canonicalize(b"9007199254740992.0").unwrap(),
        b"9007199254740992"
    );
    for input in [
        "9007199254740993",
        "9007199254740994",
        "9007199254740992.5",
        "-9007199254740993",
        "1e21",
    ] {
        let err = jcs::canonicalize(input.as_bytes()).expect_err(input);
        assert_eq!(err.code(), "unsafe_number", "{input}");
        // A Value parsed without `arbitrary_precision` has already rounded
        // `9007199254740992.5` to 2^53; only the byte API can see its written
        // form, so check the remaining values through `canonicalize_value`.
        if input != "9007199254740992.5" {
            let value: Value = serde_json::from_str(input).unwrap();
            let err = jcs::canonicalize_value(&value).expect_err(input);
            assert_eq!(err.code(), "unsafe_number", "{input}");
        }
    }
    let err = jcs::canonicalize_value(&Value::from(9_007_199_254_740_994u64)).unwrap_err();
    assert_eq!(err.code(), "unsafe_number");

    for v in doc["action_hash"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let tool = v["tool"].as_str().unwrap();
        let args = v["arguments"].as_str().unwrap();
        let expect = &v["expect"];
        let got = digest::action_hash(tool, args.as_bytes());
        if let Some(code) = expect["refused"].as_str() {
            let err = got.expect_err(name);
            assert_eq!(err.code(), code, "{name}");
            continue;
        }
        let hash = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        let args_value: Value = serde_json::from_str(args).unwrap();
        let body = serde_json::json!({"v": 1, "tool": tool, "arguments": args_value});
        let canonical = jcs::canonicalize_value(&body).unwrap();
        assert_eq!(
            String::from_utf8(canonical).unwrap(),
            expect["canonical"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(hash, expect["action_hash"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn messages_vectors() {
    let doc: Value = serde_json::from_str(include_str!("vectors/messages-vectors.json")).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let messages: Vec<digest::DigestMessage> =
            serde_json::from_value(v["messages"].clone()).unwrap();
        let got = digest::messages_digest(&messages).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got, v["digest"].as_str().unwrap(), "{name}");
        let body = serde_json::json!({"v": 1, "messages": messages});
        let canonical = jcs::canonicalize_value(&body).unwrap();
        assert_eq!(
            String::from_utf8(canonical).unwrap(),
            v["canonical"].as_str().unwrap(),
            "{name}"
        );
    }

    for v in doc["output_grant_vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let grant: digest::DigestOutputGrant = serde_json::from_value(v["grant"].clone()).unwrap();
        let got = digest::outputs_digest(&grant).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got, v["digest"].as_str().unwrap(), "{name}");
        let mut body = serde_json::to_value(&grant).unwrap();
        body.as_object_mut()
            .unwrap()
            .insert("v".into(), Value::from(1));
        let canonical = jcs::canonicalize_value(&body).unwrap();
        assert_eq!(
            String::from_utf8(canonical).unwrap(),
            v["canonical"].as_str().unwrap(),
            "{name}"
        );
    }

    // Fields stay in request order rather than being sorted by name.
    let grant = digest::DigestOutputGrant {
        url: "https://s3.example/app".into(),
        fields: vec![
            digest::DigestFormField {
                name: "z".into(),
                value: "1".into(),
            },
            digest::DigestFormField {
                name: "a".into(),
                value: "2".into(),
            },
        ],
        max_bytes: 10,
        expires_unix: 1797508800,
        recipient: String::new(),
    };
    let got = digest::outputs_digest(&grant).unwrap();
    let body = serde_json::json!({
        "v": 1,
        "url": "https://s3.example/app",
        "fields": [{"name": "z", "value": "1"}, {"name": "a", "value": "2"}],
        "max_bytes": 10,
        "expires_unix": 1797508800i64,
        "recipient": ""
    });
    let canonical = String::from_utf8(jcs::canonicalize_value(&body).unwrap()).unwrap();
    assert_eq!(
        canonical,
        r#"{"expires_unix":1797508800,"fields":[{"name":"z","value":"1"},{"name":"a","value":"2"}],"max_bytes":10,"recipient":"","url":"https://s3.example/app","v":1}"#
    );
    assert_eq!(got, sha256_digest(canonical.as_bytes()));
}

#[test]
fn key_vectors() {
    let doc: Value = serde_json::from_str(include_str!("vectors/key-vectors.json")).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let iss = v["iss"].as_str().unwrap();
        let tenant = v["tenant"].as_str().unwrap();
        let sub = v["sub"].as_str().unwrap();
        assert_eq!(keys::app_key(iss), v["ak"].as_str().unwrap());
        let tk = keys::tenancy_key(iss, tenant);
        assert_eq!(tk, v["tk"].as_str().unwrap());
        assert_eq!(keys::person_key(&tk, sub), v["pk"].as_str().unwrap());
    }
}

#[test]
fn inputs_vector() {
    let brief = sha256_digest(b"brief");
    let salaries = sha256_digest(b"salaries");
    assert_eq!(
        brief.trim_start_matches("sha256:"),
        "29a8825bd242f14386ee528d76e0e8f1e38f3c8c4047d7b2d6df7493368a17d0"
    );
    assert_eq!(
        salaries.trim_start_matches("sha256:"),
        "e54207260c3c9f22df95e55553a1cd8174d778d3570866fa92aff4a20edf2181"
    );
    let brief = brief.trim_start_matches("sha256:").to_string();
    let salaries = salaries.trim_start_matches("sha256:").to_string();
    let entries = vec![
        digest::InputEntry {
            set: "input".into(),
            name: "brief.pdf".into(),
            sha256: brief,
            label: digest::InputLabel {
                level: "internal".into(),
                compartments: vec![],
            },
        },
        digest::InputEntry {
            set: "input".into(),
            name: "salaries.xlsx".into(),
            sha256: salaries,
            label: digest::InputLabel {
                level: "confidential".into(),
                compartments: vec!["hr".into()],
            },
        },
    ];
    let got = digest::inputs_digest(&entries).unwrap();
    assert_eq!(
        got,
        "sha256:dcf5ceff46d42a0b57f5f7c6631f5c0024b65f93ba772e68342381b95d9e71a5"
    );

    // Entries sort by set then name, and duplicates/unsorted compartments refuse.
    let mut reversed = entries.clone();
    reversed.reverse();
    assert_eq!(digest::inputs_digest(&reversed).unwrap(), got);
    let mut unsorted = entries.clone();
    unsorted[1].label.compartments = vec!["b".into(), "a".into()];
    assert!(digest::inputs_digest(&unsorted).is_err());
    let mut duplicate = entries.clone();
    duplicate.push(entries[0].clone());
    assert!(digest::inputs_digest(&duplicate).is_err());
}

#[test]
fn jcs_refusal_matrix() {
    use jcs::JcsError;
    let cases: &[(&str, &[u8], JcsError, &str)] = &[
        ("empty", b"", JcsError::InvalidJson, "invalid_json"),
        ("nan", b"NaN", JcsError::InvalidJson, "invalid_json"),
        ("trailing", b"1 2", JcsError::InvalidJson, "invalid_json"),
        ("leading zero", b"01", JcsError::InvalidJson, "invalid_json"),
        (
            "bad escape",
            br#""\x""#,
            JcsError::InvalidJson,
            "invalid_json",
        ),
        (
            "bad utf8",
            b"\"\xff\"",
            JcsError::InvalidJson,
            "invalid_json",
        ),
        (
            "duplicate nested",
            br#"{"a":{"x":1,"x":2}}"#,
            JcsError::DuplicateKey,
            "duplicate_key",
        ),
        (
            "lone high surrogate",
            br#""\ud800""#,
            JcsError::LoneSurrogate,
            "lone_surrogate",
        ),
        (
            "lone low surrogate",
            br#""\udc00""#,
            JcsError::LoneSurrogate,
            "lone_surrogate",
        ),
        (
            "bad surrogate pair",
            br#""\ud800\u0041""#,
            JcsError::LoneSurrogate,
            "lone_surrogate",
        ),
        (
            "unsafe positive",
            b"9007199254740993",
            JcsError::UnsafeNumber,
            "unsafe_number",
        ),
        (
            "unsafe negative",
            b"-9007199254740993",
            JcsError::UnsafeNumber,
            "unsafe_number",
        ),
        (
            "unsafe exponent",
            b"1e21",
            JcsError::UnsafeNumber,
            "unsafe_number",
        ),
        (
            "unsafe fraction",
            b"9007199254740992.5",
            JcsError::UnsafeNumber,
            "unsafe_number",
        ),
        (
            "overflow infinity",
            b"1e400",
            JcsError::UnsafeNumber,
            "unsafe_number",
        ),
    ];
    for (name, input, want, code) in cases {
        let err = jcs::canonicalize(input).expect_err(name);
        assert_eq!(err, *want, "{name}");
        assert_eq!(err.code(), *code, "{name}");
        assert_eq!(err.to_string(), *code, "{name}");
    }
    assert_eq!(
        jcs::canonicalize(br#""\ud83d\ude00""#).unwrap(),
        "\"😀\"".as_bytes()
    );
    assert_eq!(jcs::canonicalize(b"-0").unwrap(), b"0");
    assert_eq!(jcs::canonicalize(b"1e-7").unwrap(), b"1e-7");
    assert_eq!(
        jcs::canonicalize(b"-9007199254740992").unwrap(),
        b"-9007199254740992"
    );
}

#[test]
fn jcs_extreme_exponents() {
    // reference/jcs.py's Decimal constructor raises InvalidOperation (mapped
    // to invalid_json) when the written exponent is outside decimal.MAX_EMAX
    // (999999999999999999). The crate matches the reference exactly, and the
    // exponent arithmetic stays checked/saturating so nothing panics or wraps.
    for input in [
        "1e99999999999999999999",
        "-1e99999999999999999999",
        "1.5e-9223372036854775808",
        "1e-9223372036854775808",
        "1e9999999999999999999",
        "1e-9999999999999999999",
    ] {
        assert_eq!(
            jcs::canonicalize(input.as_bytes()).unwrap_err(),
            jcs::JcsError::InvalidJson,
            "{input}"
        );
    }
    // The boundary exponent is accepted by the reference and stays finite.
    assert_eq!(jcs::canonicalize(b"1.5e-999999999999999999").unwrap(), b"0");
}

#[test]
fn digest_refusals() {
    use digest::DigestError;
    let hex64 = "a".repeat(64);

    assert_eq!(
        digest::action_hash("t", br#"{"a":1,"a":2}"#).unwrap_err(),
        DigestError::Jcs(jcs::JcsError::DuplicateKey)
    );
    assert_eq!(
        digest::action_hash("t", br#"{"a":"\ud800"}"#).unwrap_err(),
        DigestError::Jcs(jcs::JcsError::LoneSurrogate)
    );
    assert_eq!(
        digest::action_hash("t", b"{").unwrap_err(),
        DigestError::Jcs(jcs::JcsError::InvalidJson)
    );
    assert_eq!(
        digest::action_hash("t", br#"{"a":9007199254740993}"#).unwrap_err(),
        DigestError::Jcs(jcs::JcsError::UnsafeNumber)
    );
    assert_eq!(
        digest::action_hash("t", b"[1]").unwrap_err(),
        DigestError::Jcs(jcs::JcsError::InvalidJson)
    );
    assert_eq!(
        digest::action_hash_value("t", &Value::from(1)).unwrap_err(),
        DigestError::Jcs(jcs::JcsError::InvalidJson)
    );

    let valid = digest::InputEntry {
        set: "input".into(),
        name: "a.pdf".into(),
        sha256: hex64.clone(),
        label: digest::InputLabel {
            level: "internal".into(),
            compartments: vec![],
        },
    };
    let bad_inputs: Vec<(&str, Vec<digest::InputEntry>)> = vec![
        (
            "unknown set",
            vec![digest::InputEntry {
                set: "other".into(),
                ..valid.clone()
            }],
        ),
        (
            "uppercase sha",
            vec![digest::InputEntry {
                sha256: "A".repeat(64),
                ..valid.clone()
            }],
        ),
        (
            "short sha",
            vec![digest::InputEntry {
                sha256: "a".repeat(63),
                ..valid.clone()
            }],
        ),
        (
            "empty name",
            vec![digest::InputEntry {
                name: String::new(),
                ..valid.clone()
            }],
        ),
        (
            "unknown level",
            vec![digest::InputEntry {
                label: digest::InputLabel {
                    level: "secret".into(),
                    compartments: vec![],
                },
                ..valid.clone()
            }],
        ),
        (
            "too many compartments",
            vec![digest::InputEntry {
                label: digest::InputLabel {
                    level: "confidential".into(),
                    compartments: (0..33).map(|i| format!("c{i}")).collect(),
                },
                ..valid.clone()
            }],
        ),
        (
            "invalid compartment",
            vec![digest::InputEntry {
                label: digest::InputLabel {
                    level: "confidential".into(),
                    compartments: vec!["Bad".into()],
                },
                ..valid.clone()
            }],
        ),
        (
            "unsorted compartments",
            vec![digest::InputEntry {
                label: digest::InputLabel {
                    level: "confidential".into(),
                    compartments: vec!["b".into(), "a".into()],
                },
                ..valid.clone()
            }],
        ),
        (
            "duplicate compartments",
            vec![digest::InputEntry {
                label: digest::InputLabel {
                    level: "confidential".into(),
                    compartments: vec!["a".into(), "a".into()],
                },
                ..valid.clone()
            }],
        ),
        ("duplicate name in set", vec![valid.clone(), valid.clone()]),
    ];
    for (name, entries) in bad_inputs {
        assert!(digest::inputs_digest(&entries).is_err(), "{name}");
    }
    // The same name in the two different sets is allowed and sorted by set.
    let cross_set = vec![
        digest::InputEntry {
            set: "dev".into(),
            name: "a.pdf".into(),
            sha256: hex64.clone(),
            label: digest::InputLabel {
                level: "public".into(),
                compartments: vec![],
            },
        },
        digest::InputEntry {
            set: "input".into(),
            ..valid.clone()
        },
    ];
    assert!(digest::inputs_digest(&cross_set).is_ok());

    let grant = digest::DigestOutputGrant {
        url: "https://s3.example/app".into(),
        fields: vec![],
        max_bytes: 0,
        expires_unix: 1,
        recipient: String::new(),
    };
    assert_eq!(
        digest::outputs_digest(&grant).unwrap_err(),
        DigestError::InvalidOutputGrant
    );
    assert!(digest::messages_digest(&[]).is_ok());
}

#[cfg(feature = "ring")]
mod ring_tests {
    use super::*;
    use agent_runtime_sdk::jws::{Algorithm, Jwk, JwkSet, JwsError, verify_compact};
    use agent_runtime_sdk::objects::{
        ApprovalCommand, ControlCommand, ControlTarget, Label, Limits, MessageToken, ModelPolicy,
        ObjectError, TYP_APPROVAL, TYP_CONTROL, TYP_MESSAGE, TYP_THREAD_SETTINGS, TYP_WATCH,
        ThreadSettings, WatchToken,
    };
    use agent_runtime_sdk::secret::{KeyError, SigningKey};
    use agent_runtime_sdk::verify::{
        CallExpect, ConnectCallExpect, JobCallExpect, SyncCallExpect, TYP_RUNTIME_CONNECT_CALL,
        TYP_RUNTIME_JOB_CALL, TYP_RUNTIME_SYNC_CALL, TYP_RUNTIME_TOOL, TYP_RUNTIME_TOOL_LIST,
        ToolCallExpect, ToolListExpect, VerifyError, verify_call_token, verify_connect_call_token,
        verify_job_call_token, verify_sync_call_token, verify_tool_list_token, verify_tool_token,
    };
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn tamper_sig(raw: &str) -> String {
        let parts: Vec<&str> = raw.split('.').collect();
        assert_eq!(parts.len(), 3);
        let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig[0] ^= 1;
        format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(sig))
    }

    struct EsFixture {
        pair: EcdsaKeyPair,
        pkcs8: Vec<u8>,
        jwk: Jwk,
        signer: SigningKey,
    }

    impl EsFixture {
        fn new(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("generate pkcs8");
            let pkcs8 = doc.as_ref().to_vec();
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                .expect("parse pkcs8");
            let public = pair.public_key().as_ref().to_vec();
            assert_eq!(public.len(), 65, "uncompressed P-256 point");
            let jwk = Jwk {
                kty: "EC".into(),
                crv: Some("P-256".into()),
                kid: Some(kid.into()),
                alg: Some("ES256".into()),
                x: Some(URL_SAFE_NO_PAD.encode(&public[1..33])),
                y: Some(URL_SAFE_NO_PAD.encode(&public[33..65])),
            };
            let signer = SigningKey::from_pkcs8_der(kid, &pkcs8).expect("signing key");
            Self {
                pair,
                pkcs8,
                jwk,
                signer,
            }
        }

        fn keys(&self) -> JwkSet {
            JwkSet {
                keys: vec![self.jwk.clone()],
            }
        }

        fn sign_raw(&self, header: &str, payload: &str) -> String {
            let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
            let p = URL_SAFE_NO_PAD.encode(payload.as_bytes());
            let input = format!("{h}.{p}");
            let rng = SystemRandom::new();
            let sig = self.pair.sign(&rng, input.as_bytes()).expect("sign");
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    struct EdFixture {
        pair: Ed25519KeyPair,
        jwk: Jwk,
    }

    impl EdFixture {
        fn new(kid: &str) -> Self {
            Self::with_seed(kid, [7u8; 32])
        }

        fn with_seed(kid: &str, seed: [u8; 32]) -> Self {
            let pair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("ed25519 key");
            let public = pair.public_key().as_ref().to_vec();
            let jwk = Jwk {
                kty: "OKP".into(),
                crv: Some("Ed25519".into()),
                kid: Some(kid.into()),
                alg: Some("EdDSA".into()),
                x: Some(URL_SAFE_NO_PAD.encode(&public)),
                y: None,
            };
            Self { pair, jwk }
        }

        fn keys(&self) -> JwkSet {
            JwkSet {
                keys: vec![self.jwk.clone()],
            }
        }

        fn sign_raw(&self, header: &str, payload: &str) -> String {
            let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
            let p = URL_SAFE_NO_PAD.encode(payload.as_bytes());
            let input = format!("{h}.{p}");
            let sig = self.pair.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    #[test]
    fn verify_header_rules() {
        let legit = EsFixture::new("kid");
        let attacker = EsFixture::new("attacker");
        let ed = EdFixture::new("ed-kid");
        let attacker_jwk = serde_json::to_string(&attacker.jwk).unwrap();
        let payload = r#"{"iss":"https://app.example","aud":"agent-runtime:test","iat":1700000000,"exp":1700000900}"#;
        let keys = legit.keys();

        let h = |extra: &str| {
            format!(r#"{{"alg":"ES256","kid":"kid","typ":"app-message+jwt"{extra}}}"#)
        };
        let valid = legit.sign_raw(&h(""), payload);
        let got = verify_compact(&valid, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap();
        assert_eq!(got.payload, payload.as_bytes());
        assert_eq!(got.header.kid, "kid");

        // Each ignored header member is allowed and ignored when the signature
        // verifies against the pinned key set.
        for extra in [
            r#","jku":"https://attacker.invalid/jwks.json""#.to_string(),
            r#","x5u":"https://attacker.invalid/cert.der""#.to_string(),
            r#","x5c":["MIIB"]"#.to_string(),
            format!(r#","jwk":{attacker_jwk}"#),
        ] {
            let raw = legit.sign_raw(&h(&extra), payload);
            assert!(
                verify_compact(&raw, Algorithm::Es256, TYP_MESSAGE, &keys).is_ok(),
                "ignored header member {extra}"
            );
        }

        // A header-supplied jwk or jku is never used as a key source.
        let with_jwk = format!(
            r#"{{"alg":"ES256","kid":"attacker","typ":"app-message+jwt","jwk":{attacker_jwk}}}"#
        );
        assert_eq!(
            verify_compact(
                &attacker.sign_raw(&with_jwk, payload),
                Algorithm::Es256,
                TYP_MESSAGE,
                &keys
            )
            .unwrap_err(),
            agent_runtime_sdk::jws::JwsError::Kid
        );
        let with_jku = h(r#","jku":"https://attacker.invalid/jwks.json""#);
        assert_eq!(
            verify_compact(
                &attacker.sign_raw(&with_jku, payload),
                Algorithm::Es256,
                TYP_MESSAGE,
                &keys
            )
            .unwrap_err(),
            agent_runtime_sdk::jws::JwsError::Signature
        );

        let refuse = |raw: String,
                      alg: Algorithm,
                      expected: &str,
                      want: agent_runtime_sdk::jws::JwsError| {
            assert_eq!(
                verify_compact(&raw, alg, expected, &keys).unwrap_err(),
                want
            );
        };
        refuse(
            legit.sign_raw(
                r#"{"alg":"none","kid":"kid","typ":"app-message+jwt"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Alg,
        );
        refuse(
            legit.sign_raw(
                r#"{"alg":"HS256","kid":"kid","typ":"app-message+jwt"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Alg,
        );
        refuse(
            ed.sign_raw(
                r#"{"alg":"EdDSA","kid":"ed-kid","typ":"app-message+jwt"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Alg,
        );
        refuse(
            legit.sign_raw(
                r#"{"alg":"ES256","kid":"kid","typ":"app-thread-settings+jwt"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Typ,
        );
        refuse(
            legit.sign_raw(
                r#"{"alg":"ES256","kid":"kid","typ":"app-message+jwt","crit":["exp"]}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Header,
        );
        refuse(
            legit.sign_raw(
                r#"{"alg":"ES256","kid":"kid","typ":"app-message+jwt","foo":"bar"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Header,
        );
        refuse(
            legit.sign_raw(r#"{"alg":"ES256","typ":"app-message+jwt"}"#, payload),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Header,
        );
        refuse(
            legit.sign_raw(
                r#"{"alg":"ES256","kid":"other","typ":"app-message+jwt"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Kid,
        );
        refuse(
            legit.sign_raw(
                r#"{"alg":"ES256","kid":"kid","kid":"kid","typ":"app-message+jwt"}"#,
                payload,
            ),
            Algorithm::Es256,
            TYP_MESSAGE,
            agent_runtime_sdk::jws::JwsError::Header,
        );
    }

    fn call_claims(now: i64) -> Value {
        serde_json::json!({
            "iss": "agent-runtime:test",
            "app": keys::app_key("https://app.example"),
            "aud": "kin-skills",
            "sub": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "space": "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "thread": "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "mjti": "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
            "scope": "threads.settings",
            "jti": "call_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        })
    }

    fn call_expect() -> CallExpect {
        CallExpect::new(
            "agent-runtime:test",
            "https://app.example",
            "kin-skills",
            "threads.settings",
        )
    }

    fn ed_call(ed: &EdFixture, claims: &Value) -> String {
        ed.sign_raw(
            r#"{"alg":"EdDSA","kid":"ed-kid","typ":"runtime-call+jwt"}"#,
            &serde_json::to_string(claims).unwrap(),
        )
    }

    #[test]
    fn verify_call_token_signal_binding() {
        // run.signal tokens carry sig and sseq; other scopes carry neither
        // (contract §2.5, §17; change P-1).
        let ed = EdFixture::new("ed-kid");
        let keys = ed.keys();
        let now = 1_700_000_000i64;
        let sig = format!("sg_{}", "a".repeat(32));
        let expect = CallExpect::new(
            "agent-runtime:test",
            "https://app.example",
            "kin-agents",
            "run.signal",
        );
        let signal = |f: &dyn Fn(&mut Value)| {
            let mut c = call_claims(now);
            c["aud"] = Value::from("kin-agents");
            c["scope"] = Value::from("run.signal");
            c["sig"] = Value::from(sig.clone());
            c["sseq"] = Value::from(7);
            f(&mut c);
            ed_call(&ed, &c)
        };
        let claims = verify_call_token(&signal(&|_| {}), &keys, &expect, now).unwrap();
        assert_eq!(claims.sig.as_deref(), Some(sig.as_str()));
        assert_eq!(claims.sseq, Some(7));
        let top = signal(&|v| v["sseq"] = Value::from((1i64 << 53) - 1));
        assert_eq!(
            verify_call_token(&top, &keys, &expect, now).unwrap().sseq,
            Some((1i64 << 53) - 1)
        );

        type Patch = Box<dyn Fn(&mut Value)>;
        let refused: Vec<(&str, Patch)> = vec![
            (
                "missing sig",
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("sig");
                }),
            ),
            (
                "missing sseq",
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("sseq");
                }),
            ),
            ("null sig", Box::new(|v| v["sig"] = Value::Null)),
            (
                "bad sig",
                Box::new(|v| v["sig"] = Value::from(format!("sg_{}", "A".repeat(32)))),
            ),
            ("zero sseq", Box::new(|v| v["sseq"] = Value::from(0))),
            (
                "sseq over the bound",
                Box::new(|v| v["sseq"] = Value::from(1i64 << 53)),
            ),
            ("fraction sseq", Box::new(|v| v["sseq"] = Value::from(1.5))),
        ];
        for (name, patch) in refused {
            let err = verify_call_token(&signal(&*patch), &keys, &expect, now).unwrap_err();
            assert_eq!(format!("{err:?}"), "Claims", "{name}");
        }

        let mut other = call_claims(now);
        other["sig"] = Value::from(sig.clone());
        other["sseq"] = Value::from(7);
        let err = verify_call_token(&ed_call(&ed, &other), &keys, &call_expect(), now).unwrap_err();
        assert_eq!(format!("{err:?}"), "Claims");
    }

    #[test]
    fn verify_call_token_rules() {
        let ed = EdFixture::new("ed-kid");
        let keys = ed.keys();
        let now = 1_700_000_000i64;
        let expect = call_expect();
        let raw = ed_call(&ed, &call_claims(now));
        let claims = verify_call_token(&raw, &keys, &expect, now).unwrap();
        assert_eq!(claims.iss, "agent-runtime:test");
        assert_eq!(claims.app, keys::app_key("https://app.example"));
        assert_eq!(claims.thread, "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
        assert_eq!(claims.act.kind, "runtime");

        let mutate = |f: &dyn Fn(&mut Value)| {
            let mut c = call_claims(now);
            f(&mut c);
            ed_call(&ed, &c)
        };
        let cases: Vec<(&str, Value, &str)> = vec![
            (
                "iss",
                serde_json::json!({"iss":"agent-runtime:other"}),
                "Iss",
            ),
            ("aud", serde_json::json!({"aud":"other-aud"}), "Aud"),
            (
                "scope",
                serde_json::json!({"scope":"skills.fetch"}),
                "Scope",
            ),
            (
                "app is an iss URL",
                serde_json::json!({"app":"https://app.example"}),
                "App",
            ),
            (
                "act",
                serde_json::json!({"act":{"kind":"runtime","name":"not-runtime","hash":""}}),
                "Act",
            ),
            (
                "skill act on runtime scope",
                serde_json::json!({"act":{"kind":"skill","name":"space/spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3/pdf-extractor","hash":format!("sha256:{}", "b".repeat(64))}}),
                "Act",
            ),
        ];
        for (name, patch, want) in cases {
            let c = mutate(&|v| {
                for (k, val) in patch.as_object().unwrap() {
                    v[k] = val.clone();
                }
            });
            let err = verify_call_token(&c, &keys, &expect, now).unwrap_err();
            assert_eq!(format!("{err:?}"), want, "{name}");
        }

        // Lifetime and leeway: exp - iat <= 60 s, iat <= now + 60,
        // exp <= now + 120, now <= exp + 60.
        let long_life = mutate(&|v| v["exp"] = Value::from(now - 10 + 61));
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&long_life, &keys, &expect, now).unwrap_err()
            ),
            "Exp"
        );
        let expired = mutate(&|v| {
            v["iat"] = Value::from(now - 150);
            v["exp"] = Value::from(now - 90);
        });
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&expired, &keys, &expect, now).unwrap_err()
            ),
            "Exp"
        );
        let future_iat = mutate(&|v| {
            v["iat"] = Value::from(now + 61);
            v["exp"] = Value::from(now + 121);
        });
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&future_iat, &keys, &expect, now).unwrap_err()
            ),
            "Iat"
        );

        let unknown = mutate(&|v| v["nbf"] = Value::from(now));
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&unknown, &keys, &expect, now).unwrap_err()
            ),
            "Claims"
        );
        let missing_space = mutate(&|v| {
            v.as_object_mut().unwrap().remove("space");
        });
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&missing_space, &keys, &expect, now).unwrap_err()
            ),
            "Claims"
        );
        let grant_without_agent = mutate(&|v| {
            v["grant"] = Value::from("grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
        });
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&grant_without_agent, &keys, &expect, now).unwrap_err()
            ),
            "Claims"
        );

        // Header rules apply to call tokens too.
        let wrong_typ = ed.sign_raw(
            r#"{"alg":"EdDSA","kid":"ed-kid","typ":"app-message+jwt"}"#,
            &serde_json::to_string(&call_claims(now)).unwrap(),
        );
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&wrong_typ, &keys, &expect, now).unwrap_err()
            ),
            "Typ"
        );
        let hs = ed.sign_raw(
            r#"{"alg":"HS256","kid":"ed-kid","typ":"runtime-call+jwt"}"#,
            &serde_json::to_string(&call_claims(now)).unwrap(),
        );
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&hs, &keys, &expect, now).unwrap_err()
            ),
            "Alg"
        );
        let unknown_kid = ed.sign_raw(
            r#"{"alg":"EdDSA","kid":"other","typ":"runtime-call+jwt"}"#,
            &serde_json::to_string(&call_claims(now)).unwrap(),
        );
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&unknown_kid, &keys, &expect, now).unwrap_err()
            ),
            "Kid"
        );
        let es_caller = EsFixture::new("kid");
        let es_token = es_caller.sign_raw(
            r#"{"alg":"ES256","kid":"kid","typ":"runtime-call+jwt"}"#,
            &serde_json::to_string(&call_claims(now)).unwrap(),
        );
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&es_token, &keys, &expect, now).unwrap_err()
            ),
            "Alg"
        );
        let tampered = tamper_sig(&raw);
        assert_eq!(
            format!(
                "{:?}",
                verify_call_token(&tampered, &keys, &expect, now).unwrap_err()
            ),
            "Signature"
        );

        // A skill actor is accepted for a memory scope and its hash is returned.
        let mut skill_claims = call_claims(now);
        skill_claims["scope"] = Value::from("memory.search");
        skill_claims["act"] = serde_json::json!({
            "kind": "skill",
            "name": "space/spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3/pdf-extractor",
            "hash": format!("sha256:{}", "b".repeat(64))
        });
        let mut skill_expect = call_expect();
        skill_expect.scope = "memory.search".into();
        let got =
            verify_call_token(&ed_call(&ed, &skill_claims), &keys, &skill_expect, now).unwrap();
        assert_eq!(got.act.kind, "skill");
        assert_eq!(got.scope, "memory.search");
    }

    #[test]
    fn verify_call_token_app_claim() {
        let ed = EdFixture::new("ed-kid");
        let keys = ed.keys();
        let now = 1_700_000_000i64;
        let expect = call_expect();
        let own_key = keys::app_key("https://app.example");
        assert_eq!(expect.app, own_key);

        // Valid case: the token carries the verifying app's own ap_ key.
        let valid = ed_call(&ed, &call_claims(now));
        let got = verify_call_token(&valid, &keys, &expect, now).unwrap();
        assert_eq!(got.app, own_key);

        // APP-1: missing app.
        let mut missing = call_claims(now);
        missing.as_object_mut().unwrap().remove("app");
        assert_eq!(
            verify_call_token(&ed_call(&ed, &missing), &keys, &expect, now).unwrap_err(),
            VerifyError::App
        );

        // APP-2: another issuer's ap_ key.
        let mut other = call_claims(now);
        other["app"] = Value::from(keys::app_key("https://other.example"));
        assert_eq!(
            verify_call_token(&ed_call(&ed, &other), &keys, &expect, now).unwrap_err(),
            VerifyError::App
        );
        let wrong_app_expect = CallExpect::new(
            "agent-runtime:test",
            "https://other.example",
            "kin-skills",
            "threads.settings",
        );
        assert_eq!(
            verify_call_token(&valid, &keys, &wrong_app_expect, now).unwrap_err(),
            VerifyError::App
        );

        // APP-3: an iss URL in place of the key (the pre-A-1 form).
        let mut iss_url = call_claims(now);
        iss_url["app"] = Value::from("https://app.example");
        assert_eq!(
            verify_call_token(&ed_call(&ed, &iss_url), &keys, &expect, now).unwrap_err(),
            VerifyError::App
        );
    }

    #[test]
    fn verify_compact_refusals() {
        let legit = EsFixture::new("kid");
        let attacker = EsFixture::new("attacker");
        let ed = EdFixture::new("ed-kid");
        let keys = legit.keys();
        let payload = r#"{"iss":"https://app.example","aud":"agent-runtime:test"}"#;
        let header_es = |extra: &str| {
            format!(r#"{{"alg":"ES256","kid":"kid","typ":"app-message+jwt"{extra}}}"#)
        };

        // EdDSA verifies when expected and is refused when ES256 is expected.
        let ed_header = r#"{"alg":"EdDSA","kid":"ed-kid","typ":"app-message+jwt"}"#;
        let ed_token = ed.sign_raw(ed_header, payload);
        assert!(verify_compact(&ed_token, Algorithm::EdDsa, TYP_MESSAGE, &ed.keys()).is_ok());
        assert_eq!(
            verify_compact(&ed_token, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
            JwsError::Alg
        );

        for raw in [
            "",
            "abc",
            "a.b",
            "a.b.c.d",
            "e30.e30.",
            ".e30.AA",
            "!!!.e30.AA",
            "e30.!!!.AA",
            "e30.e30.!!!",
        ] {
            assert_eq!(
                verify_compact(raw, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
                JwsError::Format,
                "format {raw:?}"
            );
        }

        for header in [
            r#"[]"#,
            r#"{"alg":"ES256","typ":"app-message+jwt"}"#,
            r#"{"alg":"ES256","kid":"","typ":"app-message+jwt"}"#,
            r#"{"alg":"ES256","kid":1,"typ":"app-message+jwt"}"#,
            r#"{"alg":"ES256","kid":"kid"}"#,
            r#"{"kid":"kid","typ":"app-message+jwt"}"#,
            r#"{"alg":"ES256","kid":"kid","typ":"app-message+jwt","crit":["exp"]}"#,
            r#"{"alg":"ES256","kid":"kid","typ":"app-message+jwt","unknown":true}"#,
            r#"{"alg":"ES256","kid":"kid","kid":"kid","typ":"app-message+jwt"}"#,
        ] {
            let raw = legit.sign_raw(header, payload);
            assert_eq!(
                verify_compact(&raw, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
                JwsError::Header,
                "header {header}"
            );
        }

        for header in [
            r#"{"alg":"none","kid":"kid","typ":"app-message+jwt"}"#,
            r#"{"alg":"HS256","kid":"kid","typ":"app-message+jwt"}"#,
            r#"{"alg":"RS256","kid":"kid","typ":"app-message+jwt"}"#,
        ] {
            let raw = legit.sign_raw(header, payload);
            assert_eq!(
                verify_compact(&raw, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
                JwsError::Alg,
                "alg {header}"
            );
        }

        let wrong_typ = legit.sign_raw(
            r#"{"alg":"ES256","kid":"kid","typ":"app-thread-settings+jwt"}"#,
            payload,
        );
        assert_eq!(
            verify_compact(&wrong_typ, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
            JwsError::Typ
        );

        let unknown_kid = legit.sign_raw(
            r#"{"alg":"ES256","kid":"other","typ":"app-message+jwt"}"#,
            payload,
        );
        assert_eq!(
            verify_compact(&unknown_kid, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
            JwsError::Kid
        );

        let wrong_key = attacker.sign_raw(&header_es(""), payload);
        assert_eq!(
            verify_compact(&wrong_key, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
            JwsError::Signature
        );
        let good = legit.sign_raw(&header_es(""), payload);
        let tampered = tamper_sig(&good);
        assert_eq!(
            verify_compact(&tampered, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap_err(),
            JwsError::Signature
        );

        let bad_keys = JwkSet {
            keys: vec![Jwk {
                kty: "RSA".into(),
                crv: None,
                kid: Some("kid".into()),
                alg: Some("ES256".into()),
                x: Some("AAAA".into()),
                y: None,
            }],
        };
        assert_eq!(
            verify_compact(&good, Algorithm::Es256, TYP_MESSAGE, &bad_keys).unwrap_err(),
            JwsError::Key
        );
        let bad_curve = JwkSet {
            keys: vec![Jwk {
                crv: Some("P-384".into()),
                ..legit.jwk.clone()
            }],
        };
        assert_eq!(
            verify_compact(&good, Algorithm::Es256, TYP_MESSAGE, &bad_curve).unwrap_err(),
            JwsError::Key
        );
        let missing_y = JwkSet {
            keys: vec![Jwk {
                y: None,
                ..legit.jwk.clone()
            }],
        };
        assert_eq!(
            verify_compact(&good, Algorithm::Es256, TYP_MESSAGE, &missing_y).unwrap_err(),
            JwsError::Key
        );
        let alg_mismatch = JwkSet {
            keys: vec![Jwk {
                alg: Some("EdDSA".into()),
                ..legit.jwk.clone()
            }],
        };
        assert_eq!(
            verify_compact(&good, Algorithm::Es256, TYP_MESSAGE, &alg_mismatch).unwrap_err(),
            JwsError::Signature
        );
    }

    #[test]
    fn verify_call_token_refusals() {
        let ed = EdFixture::new("ed-kid");
        let other = EdFixture::with_seed("ed-kid", [9u8; 32]);
        let keys = ed.keys();
        let now = 1_700_000_000i64;
        let expect = call_expect();
        let header = r#"{"alg":"EdDSA","kid":"ed-kid","typ":"runtime-call+jwt"}"#;
        let good_payload = serde_json::to_string(&call_claims(now)).unwrap();
        let good = ed.sign_raw(header, &good_payload);
        assert!(verify_call_token(&good, &keys, &expect, now).is_ok());

        let assert_err = |raw: &str, want: VerifyError, name: &str| {
            assert_eq!(
                verify_call_token(raw, &keys, &expect, now).unwrap_err(),
                want,
                "{name}"
            );
        };
        let mutate = |f: &dyn Fn(&mut Value)| {
            let mut c = call_claims(now);
            f(&mut c);
            ed.sign_raw(header, &serde_json::to_string(&c).unwrap())
        };

        // Format and token size.
        assert_err("", VerifyError::Format, "empty");
        assert_err("a.b", VerifyError::Format, "two parts");
        assert_err("a.b.c.d", VerifyError::Format, "four parts");
        assert_err(&"a".repeat(2049), VerifyError::Format, "over 2 KiB");
        let overlong_signed = mutate(&|v| {
            v["pad"] = Value::from("a".repeat(1500));
        });
        assert_eq!(
            verify_call_token(&overlong_signed, &keys, &expect, now).unwrap_err(),
            VerifyError::Format,
            "signed token over 2 KiB"
        );

        // Header refusals.
        let assert_header_err = |h: &str, want: VerifyError, name: &str| {
            assert_eq!(
                verify_call_token(&ed.sign_raw(h, &good_payload), &keys, &expect, now).unwrap_err(),
                want,
                "{name}"
            );
        };
        assert_header_err(
            r#"{"alg":"EdDSA","kid":"ed-kid","typ":"runtime-call+jwt","crit":["exp"]}"#,
            VerifyError::Header,
            "crit",
        );
        assert_header_err(
            r#"{"alg":"EdDSA","kid":"ed-kid","typ":"runtime-call+jwt","x":1}"#,
            VerifyError::Header,
            "unknown header member",
        );
        assert_header_err(
            r#"{"alg":"EdDSA","kid":"ed-kid","kid":"ed-kid","typ":"runtime-call+jwt"}"#,
            VerifyError::Header,
            "duplicate header member",
        );
        assert_header_err(
            r#"{"alg":"EdDSA","typ":"runtime-call+jwt"}"#,
            VerifyError::Header,
            "missing kid",
        );
        assert_header_err(
            r#"{"alg":"none","kid":"ed-kid","typ":"runtime-call+jwt"}"#,
            VerifyError::Alg,
            "alg none",
        );
        assert_header_err(
            r#"{"alg":"HS256","kid":"ed-kid","typ":"runtime-call+jwt"}"#,
            VerifyError::Alg,
            "alg HS256",
        );
        let es = EsFixture::new("es-kid");
        let es_header = r#"{"alg":"ES256","kid":"es-kid","typ":"runtime-call+jwt"}"#;
        assert_eq!(
            verify_call_token(&es.sign_raw(es_header, &good_payload), &keys, &expect, now)
                .unwrap_err(),
            VerifyError::Alg,
            "alg ES256"
        );
        assert_header_err(
            r#"{"alg":"EdDSA","kid":"ed-kid","typ":"app-message+jwt"}"#,
            VerifyError::Typ,
            "wrong typ",
        );
        assert_header_err(
            r#"{"alg":"EdDSA","kid":"other","typ":"runtime-call+jwt"}"#,
            VerifyError::Kid,
            "unknown kid",
        );

        // Signature: tampered and signed with another key sharing the kid.
        let tampered = tamper_sig(&good);
        assert_err(&tampered, VerifyError::Signature, "tampered signature");
        let wrong_key = other.sign_raw(header, &good_payload);
        assert_err(&wrong_key, VerifyError::Signature, "wrong signing key");

        // iss/aud/scope must match the endpoint expectation.
        assert_err(
            &mutate(&|v| v["iss"] = Value::from("agent-runtime:other")),
            VerifyError::Iss,
            "wrong iss",
        );
        assert_err(
            &mutate(&|v| v["aud"] = Value::from("other-audience")),
            VerifyError::Aud,
            "wrong aud",
        );
        assert_err(
            &mutate(&|v| v["scope"] = Value::from("skills.fetch")),
            VerifyError::Scope,
            "wrong scope",
        );

        // Actor rules per scope.
        assert_err(
            &mutate(
                &|v| v["act"] = serde_json::json!({"kind":"skill","name":"space/spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3/pdf-extractor","hash":format!("sha256:{}", "b".repeat(64))}),
            ),
            VerifyError::Act,
            "skill act on runtime scope",
        );
        assert_err(
            &mutate(&|v| {
                v["act"] = serde_json::json!({"kind":"runtime","name":"not-runtime","hash":""})
            }),
            VerifyError::Act,
            "runtime act wrong name",
        );
        assert_err(
            &mutate(
                &|v| v["act"] = serde_json::json!({"kind":"runtime","name":"agent-runtime","hash":format!("sha256:{}", "b".repeat(64))}),
            ),
            VerifyError::Act,
            "runtime act with hash",
        );
        assert_err(
            &mutate(&|v| v["scope"] = Value::from("not.a.scope")),
            VerifyError::Scope,
            "unknown scope against expectation",
        );
        let mut unknown_scope = call_claims(now);
        unknown_scope["scope"] = Value::from("not.a.scope");
        let mut unknown_expect = call_expect();
        unknown_expect.scope = "not.a.scope".into();
        assert_eq!(
            verify_call_token(
                &ed.sign_raw(header, &serde_json::to_string(&unknown_scope).unwrap()),
                &keys,
                &unknown_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Act,
            "unknown scope"
        );

        // Time rules: exp - iat <= 60, iat <= now + 60, exp <= now + 120,
        // now <= exp + 60.
        assert_err(
            &mutate(&|v| v["exp"] = Value::from(now - 10 + 61)),
            VerifyError::Exp,
            "lifetime over 60 s",
        );
        assert_err(
            &mutate(&|v| {
                v["iat"] = Value::from(now - 150);
                v["exp"] = Value::from(now - 90);
            }),
            VerifyError::Exp,
            "expired beyond leeway",
        );
        assert_err(
            &mutate(&|v| {
                v["iat"] = Value::from(now - 91);
                v["exp"] = Value::from(now - 61);
            }),
            VerifyError::Exp,
            "expired beyond leeway by 1 s",
        );
        assert_err(
            &mutate(&|v| {
                v["iat"] = Value::from(now + 61);
                v["exp"] = Value::from(now + 121);
            }),
            VerifyError::Iat,
            "iat too far in future",
        );
        assert_err(
            &mutate(&|v| {
                v["iat"] = Value::from(0);
            }),
            VerifyError::Iat,
            "zero iat",
        );
        assert_err(
            &mutate(&|v| v["exp"] = Value::from(now - 10)),
            VerifyError::Exp,
            "exp not after iat",
        );
        // Exact boundary token is accepted: iat = now + 60, exp = now + 120.
        let mut boundary = call_claims(now);
        boundary["iat"] = Value::from(now + 60);
        boundary["exp"] = Value::from(now + 120);
        assert!(
            verify_call_token(
                &ed.sign_raw(header, &serde_json::to_string(&boundary).unwrap()),
                &keys,
                &expect,
                now
            )
            .is_ok()
        );
        // Accepted until exp + 60 s.
        let mut at_edge = call_claims(now);
        at_edge["iat"] = Value::from(now - 120);
        at_edge["exp"] = Value::from(now - 60);
        assert!(
            verify_call_token(
                &ed.sign_raw(header, &serde_json::to_string(&at_edge).unwrap()),
                &keys,
                &expect,
                now
            )
            .is_ok()
        );

        // Claims: no nbf, no unknown members, no app claim; fields and shapes.
        assert_err(
            &mutate(&|v| v["nbf"] = Value::from(now - 10)),
            VerifyError::Claims,
            "nbf present",
        );
        assert_err(
            &mutate(&|v| v["app"] = Value::from("https://app.example")),
            VerifyError::App,
            "app is an iss URL",
        );
        assert_err(
            &mutate(&|v| v["unknown"] = Value::from(true)),
            VerifyError::Claims,
            "unknown claim",
        );
        assert_err(
            &mutate(&|v| {
                v.as_object_mut().unwrap().remove("space");
            }),
            VerifyError::Claims,
            "missing space",
        );
        assert_err(
            &mutate(&|v| v["tenant"] = Value::from("bad tenant")),
            VerifyError::Claims,
            "invalid contract id",
        );
        assert_err(
            &mutate(&|v| v["space"] = Value::from("bad space")),
            VerifyError::Claims,
            "invalid space",
        );
        assert_err(
            &mutate(&|v| v["agent"] = Value::from("bad-agent")),
            VerifyError::Claims,
            "bad agent id",
        );
        assert_err(
            &mutate(&|v| {
                v["grant"] = Value::from("grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
            }),
            VerifyError::Claims,
            "grant without agent",
        );
        assert_err(
            &mutate(&|v| {
                v["agent"] = Value::from("agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
                v["grant"] = Value::from("bad-grant");
            }),
            VerifyError::Claims,
            "bad grant id",
        );

        // Non-canonical payloads: duplicate members and lone surrogates are
        // refused before claim decoding.
        let dup_top =
            good_payload.replacen("\"iss\":", "\"iss\":\"agent-runtime:test\",\"iss\":", 1);
        assert_eq!(dup_top.matches("\"iss\"").count(), 2);
        assert_err(
            &ed.sign_raw(header, &dup_top),
            VerifyError::Claims,
            "duplicate top-level member",
        );
        let dup_act = good_payload.replacen(
            "\"kind\":\"runtime\"",
            "\"kind\":\"runtime\",\"kind\":\"runtime\"",
            1,
        );
        assert_err(
            &ed.sign_raw(header, &dup_act),
            VerifyError::Claims,
            "duplicate nested member",
        );
        let lone = good_payload.replacen("agent-runtime:test", "agent-runtime\\ud800:test", 1);
        assert_err(
            &ed.sign_raw(header, &lone),
            VerifyError::Claims,
            "lone surrogate",
        );
        assert_err(
            &ed.sign_raw(header, "[]"),
            VerifyError::Claims,
            "payload not an object",
        );
        assert_err(
            &ed.sign_raw(header, "not json"),
            VerifyError::Claims,
            "payload not json",
        );
        let unsafe_payload = good_payload.replacen(
            &format!("\"iat\":{}", now - 10),
            "\"iat\":9007199254740993",
            1,
        );
        assert_err(
            &ed.sign_raw(header, &unsafe_payload),
            VerifyError::Claims,
            "unsafe number payload",
        );
    }

    #[test]
    fn signed_objects_have_no_nbf_and_enforce_lifetimes() {
        use std::collections::BTreeMap;
        let key = SigningKey::generate("nbf-kid").unwrap();
        let keys = JwkSet {
            keys: vec![key.public_jwk().unwrap()],
        };
        let iss = "https://app.example";
        let aud = "agent-runtime:test";
        let tenant = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let owner = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let thread = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let run = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let now = 1_790_000_000i64;
        let messages = vec![digest::DigestMessage {
            id: "m1".into(),
            role: "user".into(),
            content: "hello".into(),
            tool_calls: vec![],
            tool_call_id: String::new(),
            label: String::new(),
        }];

        let settings = ThreadSettings::new(
            iss,
            aud,
            now,
            thread,
            tenant,
            owner,
            1,
            Label {
                level: "internal".into(),
                compartments: vec![],
            },
            Limits {
                model_calls: 1,
                seconds: 1,
                max_approvals_per_run: 0,
                max_run_seconds: 60,
            },
            0,
            0,
            ModelPolicy {
                allowed_classes: vec!["MODEL_CLASS_LOCAL".into()],
                allowed_models: vec![],
            },
        );
        let message = MessageToken::new(
            iss, aud, owner, tenant, thread, 1, "msg_nbf", now, &messages,
        )
        .unwrap();
        let approval = ApprovalCommand::new(
            iss,
            aud,
            tenant,
            thread,
            "msg_nbf",
            run,
            "apv_nbf",
            format!("sha256:{}", "a".repeat(64)),
            owner,
            "approve",
            "apv_nbf_jti",
            now,
        )
        .with_confirmation("");
        let control = ControlCommand::new(
            iss,
            aud,
            tenant,
            "end_thread",
            ControlTarget {
                kind: "thread".into(),
                id: thread.into(),
                ..Default::default()
            },
            "",
            1,
            now,
            "ctl_nbf_jti",
            now,
        );
        let watch = WatchToken::new(iss, aud, tenant, run, "watch_nbf_jti", now);

        let cases: Vec<(&str, String, &str)> = vec![
            (
                "settings",
                settings.sign(&key).unwrap(),
                TYP_THREAD_SETTINGS,
            ),
            ("message", message.sign(&key).unwrap(), TYP_MESSAGE),
            ("approval", approval.sign(&key).unwrap(), TYP_APPROVAL),
            ("control", control.sign(&key).unwrap(), TYP_CONTROL),
            ("watch", watch.sign(&key).unwrap(), TYP_WATCH),
        ];
        for (name, raw, typ) in &cases {
            let verified = verify_compact(raw, Algorithm::Es256, typ, &keys).unwrap();
            let claims: Value = serde_json::from_slice(&verified.payload).unwrap();
            assert!(claims.get("nbf").is_none(), "{name} must not carry nbf");
            assert_eq!(claims["iss"], iss, "{name}");
            assert_eq!(claims["aud"], aud, "{name}");
            if *name == "settings" {
                assert!(claims.get("exp").is_none(), "settings carry no exp");
            } else {
                let iat = claims["iat"].as_i64().unwrap();
                let exp = claims["exp"].as_i64().unwrap();
                assert_eq!(iat, now, "{name}");
                let max = match *name {
                    "message" => 900,
                    "approval" | "control" => 300,
                    "watch" => 60,
                    _ => unreachable!(),
                };
                assert_eq!(exp, now + max, "{name}");
            }
        }

        let mut too_long = message.clone();
        too_long.exp = too_long.iat + 901;
        assert_eq!(too_long.sign(&key).unwrap_err(), ObjectError::Lifetime);
        let mut no_life = message.clone();
        no_life.exp = no_life.iat;
        assert_eq!(no_life.sign(&key).unwrap_err(), ObjectError::Lifetime);
        let mut too_long = approval.clone();
        too_long.exp = too_long.iat + 301;
        assert_eq!(too_long.sign(&key).unwrap_err(), ObjectError::Lifetime);
        let mut too_long = control.clone();
        too_long.exp = too_long.iat + 301;
        assert_eq!(too_long.sign(&key).unwrap_err(), ObjectError::Lifetime);
        let mut too_long = watch.clone();
        too_long.exp = too_long.iat + 61;
        assert_eq!(too_long.sign(&key).unwrap_err(), ObjectError::Lifetime);

        let mut oversized = message;
        oversized.ctx = Some(BTreeMap::from([("k".into(), "a".repeat(3000))]));
        assert_eq!(oversized.sign(&key).unwrap_err(), ObjectError::TooLarge);
    }

    #[test]
    fn objects_builders_and_limits() {
        let key = SigningKey::generate("builder-kid").unwrap();
        let keys = JwkSet {
            keys: vec![key.public_jwk().unwrap()],
        };
        let iss = "https://app.example";
        let aud = "agent-runtime:test";
        let tenant = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let owner = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let thread = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let run = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3";
        let now = 1_790_000_000i64;

        let messages = vec![digest::DigestMessage {
            id: "m1".into(),
            role: "user".into(),
            content: "hello".into(),
            tool_calls: vec![],
            tool_call_id: String::new(),
            label: String::new(),
        }];
        let expected_messages = digest::messages_digest(&messages).unwrap();
        let grant = digest::DigestOutputGrant {
            url: "https://s3.example/app".into(),
            fields: vec![digest::DigestFormField {
                name: "key".into(),
                value: "runs/r1/${filename}".into(),
            }],
            max_bytes: 10,
            expires_unix: 1_797_508_800,
            recipient: String::new(),
        };
        let token = MessageToken::new(iss, aud, owner, tenant, thread, 1, "msg_b", now, &messages)
            .unwrap()
            .with_outputs(&grant)
            .unwrap()
            .with_agent("agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3", None);
        assert_eq!(token.messages, expected_messages);
        assert_eq!(token.exp, now + 900);
        let raw = token.sign(&key).unwrap();
        assert!(raw.len() <= 2048);
        let verified = verify_compact(&raw, Algorithm::Es256, TYP_MESSAGE, &keys).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&verified.payload).unwrap(),
            serde_json::to_value(&token).unwrap()
        );

        let mut too_long = token.clone();
        too_long.exp = too_long.iat + 901;
        assert_eq!(too_long.sign(&key).unwrap_err(), ObjectError::Lifetime);

        let settings = ThreadSettings::new(
            iss,
            aud,
            now,
            thread,
            tenant,
            owner,
            1,
            Label {
                level: "internal".into(),
                compartments: vec![],
            },
            Limits {
                model_calls: 1,
                seconds: 1,
                max_approvals_per_run: 0,
                max_run_seconds: 60,
            },
            0,
            0,
            ModelPolicy {
                allowed_classes: vec!["MODEL_CLASS_LOCAL".into()],
                allowed_models: vec![],
            },
        );
        let raw = settings.sign(&key).unwrap();
        assert!(raw.len() <= 8192);
        verify_compact(&raw, Algorithm::Es256, TYP_THREAD_SETTINGS, &keys).unwrap();

        let approval = ApprovalCommand::new(
            iss,
            aud,
            tenant,
            thread,
            "msg_b",
            run,
            "apv_b",
            expected_messages,
            owner,
            "reject",
            "apv_b_jti",
            now,
        );
        let raw = approval.sign(&key).unwrap();
        verify_compact(&raw, Algorithm::Es256, TYP_APPROVAL, &keys).unwrap();

        let control = ControlCommand::new(
            iss,
            aud,
            tenant,
            "end_thread",
            ControlTarget {
                kind: "thread".into(),
                id: thread.into(),
                ..Default::default()
            },
            "",
            1,
            now,
            "ctl_b_jti",
            now,
        );
        let raw = control.sign(&key).unwrap();
        verify_compact(&raw, Algorithm::Es256, TYP_CONTROL, &keys).unwrap();

        let watch = WatchToken::new(iss, aud, tenant, run, "watch_b_jti", now);
        let raw = watch.sign(&key).unwrap();
        verify_compact(&raw, Algorithm::Es256, TYP_WATCH, &keys).unwrap();
    }

    fn pem_encode(der: &[u8], label: &str) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        let encoded = STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    #[test]
    fn pem_loader_p256_and_ed25519() {
        // EC P-256 PKCS#8 PEM.
        let rng = SystemRandom::new();
        let p256_der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap()
            .as_ref()
            .to_vec();
        let key = SigningKey::from_pem("pem-p256", &pem_encode(&p256_der, "PRIVATE KEY")).unwrap();
        assert_eq!(key.algorithm(), Algorithm::Es256);
        let jwk = key.public_jwk().unwrap();
        assert_eq!(
            (jwk.kty.as_str(), jwk.crv.as_deref(), jwk.alg.as_deref()),
            ("EC", Some("P-256"), Some("ES256"))
        );
        let keys = JwkSet { keys: vec![jwk] };
        let token = key.sign_raw(TYP_MESSAGE, b"{\"ok\":true}").unwrap();
        assert!(verify_compact(&token, Algorithm::Es256, TYP_MESSAGE, &keys).is_ok());
        // A second signature also works with the stored parsed key pair.
        let token2 = key.sign_raw(TYP_MESSAGE, b"{\"ok\":true}").unwrap();
        assert!(verify_compact(&token2, Algorithm::Es256, TYP_MESSAGE, &keys).is_ok());

        // Ed25519 PKCS#8 PEM.
        let ed_der = Ed25519KeyPair::generate_pkcs8(&rng)
            .unwrap()
            .as_ref()
            .to_vec();
        let key = SigningKey::from_pem("pem-ed", &pem_encode(&ed_der, "PRIVATE KEY")).unwrap();
        assert_eq!(key.algorithm(), Algorithm::EdDsa);
        let jwk = key.public_jwk().unwrap();
        assert_eq!(
            (jwk.kty.as_str(), jwk.crv.as_deref(), jwk.alg.as_deref()),
            ("OKP", Some("Ed25519"), Some("EdDSA"))
        );
        assert!(jwk.y.is_none());
        let keys = JwkSet { keys: vec![jwk] };
        let token = key.sign_raw(TYP_RUNTIME_TOOL, b"{\"ok\":true}").unwrap();
        assert!(verify_compact(&token, Algorithm::EdDsa, TYP_RUNTIME_TOOL, &keys).is_ok());

        // Malformed PEMs and wrong labels are refused.
        for bad in [
            "",
            "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
            "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n",
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END OTHER-----\n",
        ] {
            assert_eq!(
                SigningKey::from_pem("kid", bad).unwrap_err(),
                KeyError::InvalidKey,
                "{bad:?}"
            );
        }
        assert_eq!(
            SigningKey::from_pem("", &pem_encode(&p256_der, "PRIVATE KEY")).unwrap_err(),
            KeyError::EmptyKid
        );
    }

    fn tool_app_key() -> String {
        keys::app_key("https://app.example")
    }

    fn tool_call_claims(now: i64) -> Value {
        let args = br#"{"city":"Ghent"}"#;
        serde_json::json!({
            "iss": "agent-runtime:test",
            "aud": "tools-aud",
            "app": tool_app_key(),
            "sub": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "space": "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "thread": "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "mjti": "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "tool", "name": "app/weather", "hash": ""},
            "scope": "weather",
            "args": digest::action_hash("app/weather", args).unwrap(),
            "label": {"level": "internal", "compartments": ["hr"]},
            "jti": "tool_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        })
    }

    fn tool_call_expect() -> ToolCallExpect {
        ToolCallExpect::new(
            "agent-runtime:test",
            "https://app.example",
            "tools-aud",
            "weather",
            br#"{"city":"Ghent"}"#.to_vec(),
        )
    }

    fn ed_typed(ed: &EdFixture, typ: &str, claims: &Value) -> String {
        let header = format!(r#"{{"alg":"EdDSA","kid":"ed-kid","typ":"{typ}"}}"#);
        ed.sign_raw(&header, &serde_json::to_string(claims).unwrap())
    }

    #[test]
    fn verify_tool_token_rules() {
        let ed = EdFixture::new("ed-kid");
        let keys = ed.keys();
        let now = 1_700_000_000i64;
        let expect = tool_call_expect();
        let raw = ed_typed(&ed, TYP_RUNTIME_TOOL, &tool_call_claims(now));
        let claims = verify_tool_token(&raw, &keys, &expect, now).unwrap();
        assert_eq!(claims.act.kind, "tool");
        assert_eq!(claims.act.name, "app/weather");
        assert_eq!(claims.scope, "weather");
        assert_eq!(claims.app, tool_app_key());
        assert_eq!(claims.label.level, "internal");
        assert_eq!(claims.label.compartments, vec!["hr".to_string()]);

        // Provider-prefixed tool names (contract §12c).
        let mut provider = tool_call_claims(now);
        provider["act"] = serde_json::json!({"kind": "tool", "name": "acme/weather", "hash": ""});
        provider["args"] =
            Value::from(digest::action_hash("acme/weather", br#"{"city":"Ghent"}"#).unwrap());
        assert!(
            verify_tool_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL, &provider),
                &keys,
                &expect,
                now
            )
            .is_ok()
        );
        let mut mcp = tool_call_claims(now);
        mcp["act"] = serde_json::json!({"kind": "tool", "name": "mcp/con_01JFQ7Z8K3M9X2C4V6B8N0P1R3/weather", "hash": ""});
        mcp["args"] = Value::from(
            digest::action_hash(
                "mcp/con_01JFQ7Z8K3M9X2C4V6B8N0P1R3/weather",
                br#"{"city":"Ghent"}"#,
            )
            .unwrap(),
        );
        assert!(
            verify_tool_token(&ed_typed(&ed, TYP_RUNTIME_TOOL, &mcp), &keys, &expect, now).is_ok()
        );
        // Provider names reserved for built-ins and malformed provider names
        // are refused. `app/weather` and `builtin/weather` are valid in their
        // own categories and are checked separately.
        for bad_name in ["local/weather", "mcp/weather", "x/weather", "1acme/weather"] {
            let mut bad = tool_call_claims(now);
            bad["act"] = serde_json::json!({"kind": "tool", "name": bad_name, "hash": ""});
            bad["args"] =
                Value::from(digest::action_hash(bad_name, br#"{"city":"Ghent"}"#).unwrap());
            let err =
                verify_tool_token(&ed_typed(&ed, TYP_RUNTIME_TOOL, &bad), &keys, &expect, now)
                    .unwrap_err();
            assert!(matches!(err, VerifyError::Act), "{bad_name}: got {err:?}");
        }
        let mut builtin = tool_call_claims(now);
        builtin["act"] = serde_json::json!({"kind": "tool", "name": "builtin/weather", "hash": ""});
        builtin["args"] =
            Value::from(digest::action_hash("builtin/weather", br#"{"city":"Ghent"}"#).unwrap());
        assert!(
            verify_tool_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL, &builtin),
                &keys,
                &expect,
                now
            )
            .is_ok()
        );

        // Approval and agent/grant.
        let mut approved = tool_call_claims(now);
        approved["approval"] = Value::from("apv_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
        let got = verify_tool_token(
            &ed_typed(&ed, TYP_RUNTIME_TOOL, &approved),
            &keys,
            &expect,
            now,
        )
        .unwrap();
        assert_eq!(
            got.approval.as_deref(),
            Some("apv_01JFQ7Z8K3M9X2C4V6B8N0P1R3")
        );
        let mut with_agent = tool_call_claims(now);
        with_agent["agent"] = Value::from("agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
        with_agent["grant"] = Value::from("grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
        let got = verify_tool_token(
            &ed_typed(&ed, TYP_RUNTIME_TOOL, &with_agent),
            &keys,
            &expect,
            now,
        )
        .unwrap();
        assert_eq!(got.agent.as_deref(), Some("agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"));
        assert_eq!(got.grant.as_deref(), Some("grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"));

        // Method/typ binding: a list token or call token is refused at tools/call.
        let list_payload = serde_json::json!({
            "iss": "agent-runtime:test",
            "aud": "tools-aud",
            "app": tool_app_key(),
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "runtime", "name": "toolgw", "hash": ""},
            "scope": "tools/list",
            "jti": "list_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        });
        assert_eq!(
            verify_tool_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL_LIST, &list_payload),
                &keys,
                &expect,
                now
            )
            .unwrap_err(),
            VerifyError::Typ
        );
        assert_eq!(
            verify_tool_token(
                &ed_typed(&ed, "runtime-call+jwt", &tool_call_claims(now)),
                &keys,
                &expect,
                now
            )
            .unwrap_err(),
            VerifyError::Typ
        );

        // Claim refusal paths for tools/call.
        let assert_err = |claims: &Value, want: VerifyError, name: &str| {
            assert_eq!(
                verify_tool_token(
                    &ed_typed(&ed, TYP_RUNTIME_TOOL, claims),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                want,
                "{name}"
            );
        };
        let mut bad = tool_call_claims(now);
        bad["iss"] = Value::from("agent-runtime:other");
        assert_err(&bad, VerifyError::Iss, "iss");
        let mut bad = tool_call_claims(now);
        bad["aud"] = Value::from("other-aud");
        assert_err(&bad, VerifyError::Aud, "aud");
        let mut bad = tool_call_claims(now);
        bad["app"] = Value::from("ap_00000000000000000000000000000000");
        assert_err(&bad, VerifyError::App, "APP-2 another app key");
        let mut missing_app = tool_call_claims(now);
        missing_app.as_object_mut().unwrap().remove("app");
        assert_err(&missing_app, VerifyError::App, "APP-1 missing app");
        let mut iss_url = tool_call_claims(now);
        iss_url["app"] = Value::from("https://app.example");
        assert_err(&iss_url, VerifyError::App, "APP-3 iss URL");
        // The app claim's own format is checked too, even when it matches the
        // expected value.
        let mut bad_app = tool_call_claims(now);
        bad_app["app"] = Value::from("not-an-app-key");
        let mut bad_app_expect = tool_call_expect();
        bad_app_expect.app = "not-an-app-key".into();
        assert_eq!(
            verify_tool_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL, &bad_app),
                &keys,
                &bad_app_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        // The scope must be the bare leaf of the qualified act name.
        let mut bad_scope = tool_call_claims(now);
        bad_scope["scope"] = Value::from("forecast");
        let mut forecast_expect = tool_call_expect();
        forecast_expect.scope = "forecast".into();
        assert_eq!(
            verify_tool_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL, &bad_scope),
                &keys,
                &forecast_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Act
        );
        let mut bad = tool_call_claims(now);
        bad["scope"] = Value::from("search");
        assert_err(&bad, VerifyError::Scope, "scope");
        let mut bad = tool_call_claims(now);
        bad["args"] =
            Value::from(digest::action_hash("app/weather", br#"{"city":"Paris"}"#).unwrap());
        assert_err(&bad, VerifyError::Args, "tampered args");
        let mut bad = tool_call_claims(now);
        bad["args"] = Value::from("not-a-digest");
        assert_err(&bad, VerifyError::Args, "malformed args claim");
        let mut bad = tool_call_claims(now);
        bad.as_object_mut().unwrap().remove("args");
        assert_err(&bad, VerifyError::Claims, "missing args");
        let mut bad = tool_call_claims(now);
        bad["act"] = serde_json::json!({"kind": "runtime", "name": "agent-runtime", "hash": ""});
        assert_err(&bad, VerifyError::Act, "runtime act");
        let mut bad = tool_call_claims(now);
        bad["act"] = serde_json::json!({"kind": "skill", "name": "app/weather", "hash": format!("sha256:{}", "b".repeat(64))});
        assert_err(&bad, VerifyError::Act, "skill act");
        let mut bad = tool_call_claims(now);
        bad["label"] = serde_json::json!({"level": "secret", "compartments": []});
        assert_err(&bad, VerifyError::Claims, "bad label");
        let mut bad = tool_call_claims(now);
        bad["nbf"] = Value::from(now);
        assert_err(&bad, VerifyError::Claims, "nbf");
        let mut bad = tool_call_claims(now);
        bad["approval"] = Value::from("");
        assert_err(&bad, VerifyError::Claims, "empty approval");
        let mut bad = tool_call_claims(now);
        bad["exp"] = Value::from(now - 10);
        assert_err(&bad, VerifyError::Exp, "expired");
        // Changed arguments bytes fail the action-hash check.
        let mut expect_changed = tool_call_expect();
        expect_changed.arguments_json = br#"{"city":"Paris"}"#.to_vec();
        assert_eq!(
            verify_tool_token(&raw, &keys, &expect_changed, now).unwrap_err(),
            VerifyError::Args
        );
    }

    #[test]
    fn verify_tool_list_token_rules() {
        let ed = EdFixture::new("ed-kid");
        let keys = ed.keys();
        let now = 1_700_000_000i64;
        let expect = ToolListExpect::new(
            "agent-runtime:test",
            "https://app.example",
            "tools-aud",
            "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        );
        let claims = serde_json::json!({
            "iss": "agent-runtime:test",
            "aud": "tools-aud",
            "app": tool_app_key(),
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "runtime", "name": "toolgw", "hash": ""},
            "scope": "tools/list",
            "jti": "list_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        });
        let got = verify_tool_list_token(
            &ed_typed(&ed, TYP_RUNTIME_TOOL_LIST, &claims),
            &keys,
            &expect,
            now,
        )
        .unwrap();
        assert_eq!(got.act.name, "toolgw");
        assert_eq!(got.scope, "tools/list");

        // A call token is refused at tools/list.
        assert_eq!(
            verify_tool_list_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL, &claims),
                &keys,
                &expect,
                now
            )
            .unwrap_err(),
            VerifyError::Typ
        );
        let assert_err = |patch: &Value, want: VerifyError, name: &str| {
            let mut c = claims.clone();
            for (k, v) in patch.as_object().unwrap() {
                if v.is_null() {
                    c.as_object_mut().unwrap().remove(k);
                } else {
                    c[k] = v.clone();
                }
            }
            assert_eq!(
                verify_tool_list_token(
                    &ed_typed(&ed, TYP_RUNTIME_TOOL_LIST, &c),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                want,
                "{name}"
            );
        };
        assert_err(
            &serde_json::json!({"scope":"tools/call"}),
            VerifyError::Scope,
            "scope",
        );
        assert_err(
            &serde_json::json!({"act":{"kind":"runtime","name":"agent-runtime","hash":""}}),
            VerifyError::Act,
            "act",
        );
        assert_err(
            &serde_json::json!({"sub":"idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}),
            VerifyError::Claims,
            "sub",
        );
        assert_err(
            &serde_json::json!({"mjti":"jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}),
            VerifyError::Claims,
            "mjti",
        );
        assert_err(
            &serde_json::json!({"label":{"level":"internal","compartments":[]}}),
            VerifyError::Claims,
            "label",
        );
        assert_err(
            &serde_json::json!({"args":format!("sha256:{}", "a".repeat(64))}),
            VerifyError::Claims,
            "args",
        );
        assert_err(
            &serde_json::json!({"approval":"apv_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}),
            VerifyError::Claims,
            "approval",
        );
        assert_err(&serde_json::json!({"nbf":now}), VerifyError::Claims, "nbf");
        assert_err(
            &serde_json::json!({"iss":"agent-runtime:other"}),
            VerifyError::Iss,
            "iss",
        );
        assert_err(
            &serde_json::json!({"aud":"other-aud"}),
            VerifyError::Aud,
            "aud",
        );
        assert_err(
            &serde_json::json!({"tenant":"org_other"}),
            VerifyError::Claims,
            "tenant",
        );
        assert_err(
            &serde_json::json!({"app":"ap_00000000000000000000000000000000"}),
            VerifyError::App,
            "APP-2 another app key",
        );
        assert_err(
            &serde_json::json!({"app":null}),
            VerifyError::App,
            "APP-1 missing app",
        );
        assert_err(
            &serde_json::json!({"app":"https://app.example"}),
            VerifyError::App,
            "APP-3 iss URL",
        );
        let mut expired = claims.clone();
        expired["exp"] = Value::from(now - 10);
        assert_eq!(
            verify_tool_list_token(
                &ed_typed(&ed, TYP_RUNTIME_TOOL_LIST, &expired),
                &keys,
                &expect,
                now
            )
            .unwrap_err(),
            VerifyError::Exp
        );
    }

    #[test]
    fn verify_runless_call_tokens() {
        let ed = EdFixture::new("ed-kid");
        let keys = ed.keys();
        let now = 1_700_000_000i64;

        // Job call token (§2.5, §12b).
        let job_expect = JobCallExpect::new(
            "agent-runtime:test",
            "https://app.example",
            "kin-files",
            "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "job_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        );
        let job_claims = serde_json::json!({
            "iss": "agent-runtime:test",
            "app": keys::app_key("https://app.example"),
            "aud": "kin-files",
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "job": "job_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
            "scope": "jobs.report",
            "jti": "job_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        });
        let raw = ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &job_claims);
        let got = verify_job_call_token(&raw, &keys, &job_expect, now).unwrap();
        assert_eq!(got.job, job_expect.job);
        assert_eq!(got.scope, "jobs.report");
        assert_eq!(got.app, keys::app_key("https://app.example"));
        let mut missing = job_claims.clone();
        missing.as_object_mut().unwrap().remove("app");
        assert_eq!(
            verify_job_call_token(
                &ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &missing),
                &keys,
                &job_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        let mut other = job_claims.clone();
        other["app"] = Value::from(keys::app_key("https://other.example"));
        assert_eq!(
            verify_job_call_token(
                &ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &other),
                &keys,
                &job_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        let mut iss_url = job_claims.clone();
        iss_url["app"] = Value::from("https://app.example");
        assert_eq!(
            verify_job_call_token(
                &ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &iss_url),
                &keys,
                &job_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        // A real job token has no sub/thread/mjti and is refused as a base call
        // token; the base typ is refused as a job token.
        assert_eq!(
            verify_call_token(
                &raw,
                &keys,
                &CallExpect::new(
                    "agent-runtime:test",
                    "https://app.example",
                    "kin-files",
                    "jobs.report",
                ),
                now
            )
            .unwrap_err(),
            VerifyError::Typ
        );
        assert_eq!(
            verify_job_call_token(
                &ed_typed(&ed, "runtime-call+jwt", &job_claims),
                &keys,
                &job_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Typ
        );
        // A base call token cannot carry a run-less scope.
        let base_claims = serde_json::json!({
            "iss": "agent-runtime:test",
            "app": keys::app_key("https://app.example"),
            "aud": "kin-files",
            "sub": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "space": "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "thread": "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "mjti": "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
            "scope": "jobs.report",
            "jti": "base_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        });
        assert_eq!(
            verify_call_token(
                &ed_typed(&ed, "runtime-call+jwt", &base_claims),
                &keys,
                &CallExpect::new(
                    "agent-runtime:test",
                    "https://app.example",
                    "kin-files",
                    "jobs.report",
                ),
                now,
            )
            .unwrap_err(),
            VerifyError::Act
        );
        let mut bad_job = job_claims.clone();
        bad_job["scope"] = Value::from("connect.report");
        assert_eq!(
            verify_job_call_token(
                &ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &bad_job),
                &keys,
                &job_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Scope
        );
        let mut bad_job = job_claims.clone();
        bad_job["sub"] = Value::from("idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
        assert_eq!(
            verify_job_call_token(
                &ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &bad_job),
                &keys,
                &job_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Claims
        );
        let mut bad_expect = job_expect.clone();
        bad_expect.job = "job_other".into();
        assert_eq!(
            verify_job_call_token(&raw, &keys, &bad_expect, now).unwrap_err(),
            VerifyError::Claims
        );

        // Connect call token (§2.5, §12d.4).
        let connect_expect = ConnectCallExpect::new(
            "agent-runtime:test",
            "https://app.example",
            "kin-files",
            "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "int_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        );
        let connect_claims = serde_json::json!({
            "iss": "agent-runtime:test",
            "app": keys::app_key("https://app.example"),
            "aud": "kin-files",
            "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "intent": "int_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
            "scope": "connect.report",
            "jti": "conn_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
            "iat": now - 10,
            "exp": now + 50
        });
        let raw = ed_typed(&ed, TYP_RUNTIME_CONNECT_CALL, &connect_claims);
        let got = verify_connect_call_token(&raw, &keys, &connect_expect, now).unwrap();
        assert_eq!(got.intent, connect_expect.intent);
        assert_eq!(got.app, keys::app_key("https://app.example"));
        let mut missing = connect_claims.clone();
        missing.as_object_mut().unwrap().remove("app");
        assert_eq!(
            verify_connect_call_token(
                &ed_typed(&ed, TYP_RUNTIME_CONNECT_CALL, &missing),
                &keys,
                &connect_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        let mut other = connect_claims.clone();
        other["app"] = Value::from(keys::app_key("https://other.example"));
        assert_eq!(
            verify_connect_call_token(
                &ed_typed(&ed, TYP_RUNTIME_CONNECT_CALL, &other),
                &keys,
                &connect_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        let mut iss_url = connect_claims.clone();
        iss_url["app"] = Value::from("https://app.example");
        assert_eq!(
            verify_connect_call_token(
                &ed_typed(&ed, TYP_RUNTIME_CONNECT_CALL, &iss_url),
                &keys,
                &connect_expect,
                now
            )
            .unwrap_err(),
            VerifyError::App
        );
        assert_eq!(
            verify_connect_call_token(
                &ed_typed(&ed, TYP_RUNTIME_JOB_CALL, &connect_claims),
                &keys,
                &connect_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Typ
        );
        let mut bad_connect = connect_claims.clone();
        bad_connect["scope"] = Value::from("jobs.report");
        assert_eq!(
            verify_connect_call_token(
                &ed_typed(&ed, TYP_RUNTIME_CONNECT_CALL, &bad_connect),
                &keys,
                &connect_expect,
                now
            )
            .unwrap_err(),
            VerifyError::Scope
        );

        // Sync call token (§2.5, §12d.6), both scopes.
        for scope in ["commands.sync", "connections.report"] {
            let expect = SyncCallExpect::new(
                "agent-runtime:test",
                "https://app.example",
                "kin-files",
                scope,
            );
            let claims = serde_json::json!({
                "iss": "agent-runtime:test",
                "app": keys::app_key("https://app.example"),
                "aud": "kin-files",
                "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
                "scope": scope,
                "jti": "sync_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
                "iat": now - 10,
                "exp": now + 50
            });
            let raw = ed_typed(&ed, TYP_RUNTIME_SYNC_CALL, &claims);
            let got = verify_sync_call_token(&raw, &keys, &expect, now).unwrap();
            assert_eq!(got.scope, scope);
            assert_eq!(got.app, keys::app_key("https://app.example"));
            let mut missing = claims.clone();
            missing.as_object_mut().unwrap().remove("app");
            assert_eq!(
                verify_sync_call_token(
                    &ed_typed(&ed, TYP_RUNTIME_SYNC_CALL, &missing),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                VerifyError::App
            );
            let mut other = claims.clone();
            other["app"] = Value::from(keys::app_key("https://other.example"));
            assert_eq!(
                verify_sync_call_token(
                    &ed_typed(&ed, TYP_RUNTIME_SYNC_CALL, &other),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                VerifyError::App
            );
            let mut iss_url = claims.clone();
            iss_url["app"] = Value::from("https://app.example");
            assert_eq!(
                verify_sync_call_token(
                    &ed_typed(&ed, TYP_RUNTIME_SYNC_CALL, &iss_url),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                VerifyError::App
            );
            let mut with_tenant = claims.clone();
            with_tenant["tenant"] = Value::from("org_01JFQ7Z8K3M9X2C4V6B8N0P1R3");
            assert_eq!(
                verify_sync_call_token(
                    &ed_typed(&ed, TYP_RUNTIME_SYNC_CALL, &with_tenant),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                VerifyError::Claims
            );
            let mut bad_scope = claims.clone();
            bad_scope["scope"] = Value::from("not.a.scope");
            assert_eq!(
                verify_sync_call_token(
                    &ed_typed(&ed, TYP_RUNTIME_SYNC_CALL, &bad_scope),
                    &keys,
                    &expect,
                    now
                )
                .unwrap_err(),
                VerifyError::Scope
            );
        }
    }

    #[test]
    fn go_minted_call_token_verifies() {
        // The fixture is minted by the Go runtime's appauth.MintCall (and the
        // iss-URL form by the same Go signer); the Go conformance test passes a
        // fresh copy through AR_GO_CALL_TOKEN_FIXTURE.
        let fixture: Value = match std::env::var("AR_GO_CALL_TOKEN_FIXTURE") {
            Ok(path) => {
                let text = std::fs::read_to_string(path).expect("read Go call-token fixture");
                serde_json::from_str(&text).expect("decode Go call-token fixture")
            }
            Err(_) => serde_json::from_str(include_str!("fixtures/go-call-token.json"))
                .expect("decode checked-in Go call-token fixture"),
        };
        let keys: JwkSet = serde_json::from_value(fixture["jwks"].clone()).unwrap();
        let now = fixture["now"].as_i64().unwrap();
        let deployment = fixture["deployment_id"].as_str().unwrap();
        let issuer = fixture["issuer"].as_str().unwrap();
        let aud = fixture["aud"].as_str().unwrap();
        let scope = fixture["scope"].as_str().unwrap();
        let expect = CallExpect::new(deployment, issuer, aud, scope);

        let got =
            verify_call_token(fixture["token"].as_str().unwrap(), &keys, &expect, now).unwrap();
        assert_eq!(got.iss, deployment);
        assert_eq!(got.app, keys::app_key(issuer));
        assert_eq!(got.aud, aud);
        assert_eq!(got.scope, scope);

        // The pre-A-1 iss-URL form is refused.
        assert_eq!(
            verify_call_token(
                fixture["iss_url_token"].as_str().unwrap(),
                &keys,
                &expect,
                now,
            )
            .unwrap_err(),
            VerifyError::App
        );
    }

    #[test]
    fn signed_objects_verify_in_runtime() {
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/rust-signed-objects.json")).unwrap();
        let keys: JwkSet = serde_json::from_value(fixture["jwks"].clone()).unwrap();
        let now = fixture["now"].as_i64().unwrap();
        let issuer = fixture["issuer"].as_str().unwrap();
        let deployment = fixture["deployment_id"].as_str().unwrap();
        let objects = fixture["objects"].as_object().unwrap();

        for (name, typ) in [
            ("settings", TYP_THREAD_SETTINGS),
            ("message", TYP_MESSAGE),
            ("approval", TYP_APPROVAL),
            ("control", TYP_CONTROL),
            ("watch", TYP_WATCH),
        ] {
            let raw = objects[name].as_str().unwrap();
            let verified = verify_compact(raw, Algorithm::Es256, typ, &keys)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(verified.header.typ, typ, "{name}");
            let claims: Value = serde_json::from_slice(&verified.payload).unwrap();
            assert_eq!(claims["iss"], issuer, "{name}");
            assert_eq!(claims["aud"], deployment, "{name}");
            assert_eq!(claims["iat"], now, "{name}");
            assert!(
                matches!(name, "watch" | "control") || claims["thread"].is_string(),
                "{name}"
            );
        }
        assert_eq!(
            agent_runtime_sdk::CONTRACT_COMMIT,
            "04ffc0cd337f909d2259ddaddc5525c1dd38c610"
        );
    }

    #[test]
    fn no_secret_in_debug_or_errors() {
        let f = EsFixture::new("canary-kid");
        let secret_hex = hex(&f.pkcs8);
        let secret_b64 = URL_SAFE_NO_PAD.encode(&f.pkcs8);
        let secret_decimal = f
            .pkcs8
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let token = f
            .signer
            .sign_raw(TYP_MESSAGE, b"{\"canary\":\"token\"}")
            .unwrap();

        assert_eq!(
            format!("{:?}", f.signer),
            "SigningKey { kid: \"canary-kid\" }"
        );
        assert_eq!(
            format!("{:#?}", f.signer),
            "SigningKey {\n    kid: \"canary-kid\",\n}"
        );
        let renderings = [
            format!("{:?}", f.signer),
            format!("{:#?}", f.signer),
            format!("{}", f.signer),
        ];
        for rendering in renderings {
            assert!(rendering.contains("canary-kid"));
            for secret in [&secret_hex, &secret_b64, &secret_decimal] {
                assert!(!rendering.contains(secret), "leaked secret in {rendering}");
            }
            assert!(!rendering.contains("pkcs8"));
        }

        let jwk =
            verify_compact(&token, Algorithm::Es256, TYP_THREAD_SETTINGS, &f.keys()).unwrap_err();
        let call_err =
            verify_call_token(&token, &f.keys(), &call_expect(), 1_700_000_000).unwrap_err();
        let key_err = SigningKey::from_pkcs8_der("bad", &f.pkcs8[..10]).unwrap_err();
        for err in [
            jwk.to_string(),
            format!("{jwk:?}"),
            call_err.to_string(),
            format!("{call_err:?}"),
            key_err.to_string(),
        ] {
            assert!(!err.contains(&token));
            assert!(!err.contains(&secret_hex));
            assert!(!err.contains(&secret_b64));
        }
    }

    #[test]
    fn core_has_no_io() {
        let manifest = include_str!("../Cargo.toml");
        assert!(!manifest.contains("openssl"), "Cargo.toml mentions openssl");
        let mut section = "";
        for line in manifest.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                section = trimmed;
                continue;
            }
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if section == "[dev-dependencies]" {
                continue;
            }
            for banned in ["tokio", "hyper", "reqwest", "prost"] {
                if trimmed.starts_with(banned) {
                    assert!(
                        trimmed.contains("optional = true"),
                        "non-optional dependency {banned} in {section}"
                    );
                }
            }
        }
        let lib = include_str!("../src/lib.rs");
        for (gated, declaration) in [
            ("connect", "pub mod connect;"),
            ("client", "pub mod client;"),
            ("server", "pub mod server;"),
            ("proto", "pub mod proto;"),
        ] {
            assert!(
                lib.contains(&format!("#[cfg(feature = \"{gated}\")]\n{declaration}"))
                    || lib.contains(&format!(
                        "#[cfg(any(feature = \"client\", feature = \"server\"))]\n{declaration}"
                    )),
                "lib.rs does not gate {gated}"
            );
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            if matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("client.rs" | "server.rs")
            ) {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for banned in [
                "tokio",
                "hyper",
                "reqwest",
                "prost",
                "openssl",
                "std::net",
                "std::process",
                "TcpStream",
                "UdpSocket",
            ] {
                assert!(
                    !text.contains(banned),
                    "{} mentions {banned}",
                    path.display()
                );
            }
        }
    }
}
