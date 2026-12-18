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
        let value: Value = serde_json::from_str(input).unwrap();
        let err = jcs::canonicalize_value(&value).expect_err(input);
        assert_eq!(err.code(), "unsafe_number", "{input}");
    }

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

#[cfg(feature = "ring")]
mod ring_tests {
    use super::*;
    use agent_runtime_sdk::jws::{Algorithm, Jwk, JwkSet, verify_compact};
    use agent_runtime_sdk::objects::{
        ApprovalCommand, ControlCommand, ControlTarget, Label, Limits, MessageToken, ModelPolicy,
        ObjectError, TYP_APPROVAL, TYP_CONTROL, TYP_MESSAGE, TYP_THREAD_SETTINGS, TYP_WATCH,
        ThreadSettings, WatchToken,
    };
    use agent_runtime_sdk::secret::SigningKey;
    use agent_runtime_sdk::verify::{CallExpect, verify_call_token};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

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
            let seed = [7u8; 32];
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
            "aud": "kin-skills",
            "app": "https://app.example",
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
        CallExpect {
            iss: "agent-runtime:test".into(),
            aud: "kin-skills".into(),
            app: "https://app.example".into(),
            scope: "threads.settings".into(),
        }
    }

    fn ed_call(ed: &EdFixture, claims: &Value) -> String {
        ed.sign_raw(
            r#"{"alg":"EdDSA","kid":"ed-kid","typ":"runtime-call+jwt"}"#,
            &serde_json::to_string(claims).unwrap(),
        )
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
                "app",
                serde_json::json!({"app":"https://other.example"}),
                "App",
            ),
            (
                "scope",
                serde_json::json!({"scope":"skills.fetch"}),
                "Scope",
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
        let mut tampered = raw.clone().into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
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
            "b3f9fd4df80891a22bb2253a06c1cb27cd460115"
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
        for banned in ["tokio", "hyper", "reqwest", "prost", "openssl"] {
            assert!(!manifest.contains(banned), "Cargo.toml mentions {banned}");
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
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
