//! ML-DSA in `tenuo::aat::verify_chain`: chains that use ML-DSA keys of each
//! parameter set, alone and beside Ed25519 keys, the algorithm allowlist,
//! and the step each failure is reported at.
//!
//! The draft's vector suite uses Ed25519 only, so these chains are minted
//! here. The suite itself runs unchanged in `aat_jws_vectors.rs`. The JOSE
//! examples of RFC 9964 are checked in the unit tests of `aat::jose`.

use base64::Engine;
use ml_dsa::{KeyExport, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tenuo::aat::{
    verify_chain, Algorithm, Denied, Limits, MlDsaPublicKey, TrustAnchor, Verified, VerifyOptions,
    VerifyingKey,
};
use tenuo::SigningKey;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "https://tools.example.com";
const TOOL: &str = "read_file";
const NOW: i64 = 1_704_067_500;
const AAT: &str = "aat+jwt";
const POP: &str = "aat-pop+jwt";
const ED25519: &[Algorithm] = &[Algorithm::Ed25519];
const SETS: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];
const ALL: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::MlDsa44,
    Algorithm::MlDsa65,
    Algorithm::MlDsa87,
];

fn b64u(bytes: impl AsRef<[u8]>) -> String {
    B64.encode(bytes)
}

fn sha256_b64u(text: &str) -> String {
    b64u(Sha256::digest(text.as_bytes()))
}

/// `par_hash` and `aat_hash`: the digest of a token's JWS Signing Input.
fn token_hash(compact: &str) -> String {
    sha256_b64u(compact.rsplit_once('.').expect("compact JWS").0)
}

fn claims_of(compact: &str) -> Value {
    let payload = compact.split('.').nth(1).expect("payload");
    serde_json::from_slice(&B64.decode(payload).expect("base64url")).expect("JSON")
}

/// An ML-DSA key pair of one parameter set, from a seed.
fn ml_dsa_pair<P: MlDsaParams>(seed: u8) -> (ml_dsa::SigningKey<P>, Vec<u8>) {
    let key = ml_dsa::SigningKey::<P>::from_seed(&[seed; 32].into());
    let public = key.verifying_key().to_bytes().to_vec();
    (key, public)
}

/// A signing key of either kind, from a fixed seed.
enum Key {
    Ed25519(SigningKey),
    MlDsa {
        algorithm: Algorithm,
        seed: u8,
        public: Vec<u8>,
    },
}

impl Key {
    fn ed25519(seed: u8) -> Self {
        Self::Ed25519(SigningKey::from_bytes(&[seed; 32]))
    }

    fn ml_dsa(algorithm: Algorithm, seed: u8) -> Self {
        let public = match algorithm {
            Algorithm::MlDsa44 => ml_dsa_pair::<MlDsa44>(seed).1,
            Algorithm::MlDsa65 => ml_dsa_pair::<MlDsa65>(seed).1,
            Algorithm::MlDsa87 => ml_dsa_pair::<MlDsa87>(seed).1,
            other => panic!("{other} is not an ML-DSA parameter set"),
        };
        Self::MlDsa {
            algorithm,
            seed,
            public,
        }
    }

    /// The `alg` value this key fixes.
    fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "Ed25519",
            Self::MlDsa { algorithm, .. } => algorithm.name(),
        }
    }

    fn public(&self) -> VerifyingKey {
        match self {
            Self::Ed25519(key) => key.public_key().into(),
            Self::MlDsa {
                algorithm, public, ..
            } => MlDsaPublicKey::from_bytes(*algorithm, public)
                .expect("a key of the set's length")
                .into(),
        }
    }

    fn jwk(&self) -> Value {
        match self {
            Self::Ed25519(key) => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": b64u(key.public_key().to_bytes())})
            }
            Self::MlDsa {
                algorithm, public, ..
            } => json!({"kty": "AKP", "alg": algorithm.name(), "pub": b64u(public)}),
        }
    }

    /// The RFC 7638 thumbprint as an RFC 9278 URI, computed here from the
    /// required members in lexicographic order (RFC 9964, Section 6).
    fn thumbprint(&self) -> String {
        let jwk = self.jwk();
        let member = |name: &str| jwk[name].as_str().unwrap().to_owned();
        let canonical = match self {
            Self::Ed25519(_) => {
                format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, member("x"))
            }
            Self::MlDsa { .. } => format!(
                r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
                member("alg"),
                member("pub")
            ),
        };
        format!(
            "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{}",
            sha256_b64u(&canonical)
        )
    }

    /// A signature over `input` with the context string `context`. A JWS
    /// uses the empty one.
    fn signature_with_context(&self, input: &str, context: &[u8]) -> Vec<u8> {
        fn sign<P: MlDsaParams>(seed: u8, input: &str, context: &[u8]) -> Vec<u8> {
            ml_dsa_pair::<P>(seed)
                .0
                .expanded_key()
                .sign_deterministic(input.as_bytes(), context)
                .expect("a context of at most 255 bytes")
                .encode()
                .to_vec()
        }
        match self {
            Self::Ed25519(key) => key.sign_raw(input.as_bytes()).to_bytes().to_vec(),
            Self::MlDsa {
                algorithm, seed, ..
            } => match algorithm {
                Algorithm::MlDsa44 => sign::<MlDsa44>(*seed, input, context),
                Algorithm::MlDsa65 => sign::<MlDsa65>(*seed, input, context),
                _ => sign::<MlDsa87>(*seed, input, context),
            },
        }
    }

    /// Sign `claims` under a header that names `alg`, whatever this key is.
    fn sign_as(&self, alg: &str, typ: &str, claims: &Value) -> String {
        let header = json!({"alg": alg, "typ": typ});
        let input = format!("{}.{}", b64u(header.to_string()), b64u(claims.to_string()));
        let signature = self.signature_with_context(&input, &[]);
        format!("{input}.{}", b64u(signature))
    }

    fn sign(&self, typ: &str, claims: &Value) -> String {
        self.sign_as(self.alg(), typ, claims)
    }

    fn anchor(&self) -> TrustAnchor {
        TrustAnchor {
            issuer: ISSUER.to_owned(),
            key: self.public(),
        }
    }
}

fn tools() -> Value {
    json!([{
        "type": "attenuating_agent_token",
        "tools": {TOOL: {"path": {"constraint_type": "exact", "value": "/data/q3.pdf"}}}
    }])
}

fn args() -> Value {
    json!({"path": "/data/q3.pdf"})
}

/// The claims of a root token bound to `holder`.
fn root_claims(holder: &Key) -> Value {
    json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": NOW - 100,
        "exp": NOW + 900,
        "jti": "root",
        "cnf": {"jwk": holder.jwk()},
        "del_depth": 0,
        "del_max_depth": 8,
        "authorization_details": tools(),
    })
}

/// The claims of a token that `signer`, the holder of `parent`, derives for
/// `holder`.
fn child_claims(parent: &str, signer: &Key, holder: &Key) -> Value {
    let depth = claims_of(parent)["del_depth"].as_i64().unwrap() + 1;
    json!({
        "iss": signer.thumbprint(),
        "aud": AUDIENCE,
        "iat": NOW - 50,
        "exp": NOW + 600,
        "jti": format!("derived-{depth}"),
        "cnf": {"jwk": holder.jwk()},
        "par_hash": token_hash(parent),
        "del_depth": depth,
        "del_max_depth": 8,
        "authorization_details": tools(),
    })
}

fn pop_claims(leaf: &str) -> Value {
    json!({
        "jti": "pop",
        "iat": NOW,
        "aat_id": claims_of(leaf)["jti"],
        "aat_hash": token_hash(leaf),
        "aat_tool": TOOL,
        "aat_aud": AUDIENCE,
        "hta": args(),
    })
}

fn root(issuer: &Key, holder: &Key) -> String {
    issuer.sign(AAT, &root_claims(holder))
}

fn child(parent: &str, signer: &Key, holder: &Key) -> String {
    signer.sign(AAT, &child_claims(parent, signer, holder))
}

fn pop(leaf: &str, holder: &Key) -> String {
    holder.sign(POP, &pop_claims(leaf))
}

fn present(
    chain: &[&str],
    pop: &str,
    anchors: &[TrustAnchor],
    algorithms: &[Algorithm],
) -> Result<Verified, Denied> {
    let mut opts = VerifyOptions::new(AUDIENCE, NOW);
    opts.algorithms = algorithms;
    opts.require_pop_aud = true;
    verify_chain(chain, pop, anchors, TOOL, &args().to_string(), &mut opts)
}

/// The step a presentation is denied at.
fn step(result: Result<Verified, Denied>) -> &'static str {
    match result {
        Err(denied) => denied.step,
        Ok(verified) => panic!("expected a denial, got {verified:?}"),
    }
}

/// Replace the signature of a compact JWS.
fn with_signature(compact: &str, signature: &[u8]) -> String {
    format!(
        "{}.{}",
        compact.rsplit_once('.').unwrap().0,
        b64u(signature)
    )
}

fn signature_of(compact: &str) -> Vec<u8> {
    B64.decode(compact.rsplit_once('.').unwrap().1).unwrap()
}

#[test]
fn the_default_options_do_not_permit_ml_dsa() {
    assert_eq!(VerifyOptions::new(AUDIENCE, NOW).algorithms, ED25519);
    let names = SETS.map(Algorithm::name);
    assert_eq!(names, ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
}

#[test]
fn a_public_key_has_the_length_of_its_parameter_set() {
    for (algorithm, len) in SETS.into_iter().zip([1312, 1952, 2592]) {
        let Key::MlDsa { public, .. } = Key::ml_dsa(algorithm, 1) else {
            unreachable!()
        };
        assert_eq!(public.len(), len);
        let key = MlDsaPublicKey::from_bytes(algorithm, &public).expect("a key");
        assert_eq!(key.algorithm(), algorithm);
        assert_eq!(key.as_bytes(), public);
        assert_eq!(VerifyingKey::from(key.clone()).algorithm(), algorithm);
        assert!(VerifyingKey::from(key).as_ed25519().is_none());

        assert!(MlDsaPublicKey::from_bytes(algorithm, &public[1..]).is_none());
        assert!(MlDsaPublicKey::from_bytes(Algorithm::Ed25519, &public).is_none());
        for other in SETS.into_iter().filter(|other| *other != algorithm) {
            assert!(MlDsaPublicKey::from_bytes(other, &public).is_none());
        }
    }
}

#[test]
fn an_ml_dsa_root_verifies_under_an_ml_dsa_anchor() {
    for algorithm in SETS {
        let issuer = Key::ml_dsa(algorithm, 1);
        let holder = Key::ed25519(2);
        let root = root(&issuer, &holder);
        let pop = pop(&root, &holder);
        let anchors = [issuer.anchor()];

        let both = [Algorithm::Ed25519, algorithm];
        let verified = present(&[&root], &pop, &anchors, &both).expect("permitted");
        assert_eq!(verified.issuer, ISSUER);
        assert_eq!(verified.token_ids, ["root"]);
        assert_eq!(verified.holder, holder.public());

        // An ML-DSA trust anchor does not add its algorithm to the allowlist.
        assert_eq!(step(present(&[&root], &pop, &anchors, ED25519)), "3a");
        assert_eq!(step(present(&[&root], &pop, &anchors, &[])), "3a");
        // The root's signature is permitted, and its holder's key type is not.
        assert_eq!(step(present(&[&root], &pop, &anchors, &[algorithm])), "3l");
    }
}

#[test]
fn ml_dsa_holders_derive_and_present() {
    for algorithm in SETS {
        let issuer = Key::ml_dsa(algorithm, 1);
        let first = Key::ml_dsa(algorithm, 2);
        let second = Key::ml_dsa(algorithm, 3);
        let root = root(&issuer, &first);
        let derived = child(&root, &first, &second);
        let pop = pop(&derived, &second);
        let anchors = [issuer.anchor()];

        // A chain of keys of one parameter set needs that set alone.
        let verified = present(&[&root, &derived], &pop, &anchors, &[algorithm])
            .expect("the parameter set is permitted");
        assert_eq!(verified.token_ids, ["root", "derived-1"]);
        assert_eq!(verified.holder, second.public());
        assert_eq!(verified.holder.thumbprint_uri(), second.thumbprint());

        // Ed25519 alone refuses it at the first signature.
        assert_eq!(
            step(present(&[&root, &derived], &pop, &anchors, ED25519)),
            "3a"
        );
    }
}

#[test]
fn each_parameter_set_is_permitted_by_name() {
    for algorithm in SETS {
        let issuer = Key::ed25519(1);
        let first = Key::ml_dsa(algorithm, 2);
        let second = Key::ed25519(3);
        let root = root(&issuer, &first);
        let derived = child(&root, &first, &second);
        let pop = pop(&derived, &second);
        let anchors = [issuer.anchor()];
        let chain = [root.as_str(), derived.as_str()];

        let permitted = [Algorithm::Ed25519, algorithm];
        assert!(present(&chain, &pop, &anchors, &permitted).is_ok());
        // Permitting the other parameter sets says nothing about this one:
        // the root that binds the key is refused.
        let others: Vec<Algorithm> = ALL.iter().copied().filter(|a| *a != algorithm).collect();
        assert_eq!(step(present(&chain, &pop, &anchors, &others)), "3l");
    }
}

#[test]
fn one_chain_may_mix_ed25519_and_every_parameter_set() {
    let issuer = Key::ed25519(1);
    let holders = [
        Key::ml_dsa(Algorithm::MlDsa44, 2),
        Key::ed25519(3),
        Key::ml_dsa(Algorithm::MlDsa65, 4),
        Key::ml_dsa(Algorithm::MlDsa87, 5),
    ];
    let mut chain = vec![root(&issuer, &holders[0])];
    for pair in holders.windows(2) {
        let derived = child(chain.last().unwrap(), &pair[0], &pair[1]);
        chain.push(derived);
    }
    let pop = pop(chain.last().unwrap(), &holders[3]);
    let anchors = [issuer.anchor()];
    let chain: Vec<&str> = chain.iter().map(String::as_str).collect();

    let verified = present(&chain, &pop, &anchors, ALL).expect("all four are permitted");
    assert_eq!(verified.token_ids.len(), 4);
    assert_eq!(verified.holder, holders[3].public());

    // Without ML-DSA-87 the token that binds the last holder is refused,
    // and without ML-DSA-65 the one before it.
    let without = |denied: Algorithm| -> Vec<Algorithm> {
        ALL.iter().copied().filter(|a| *a != denied).collect()
    };
    assert_eq!(
        step(present(
            &chain,
            &pop,
            &anchors,
            &without(Algorithm::MlDsa87)
        )),
        "4b2"
    );
    assert_eq!(
        step(present(
            &chain,
            &pop,
            &anchors,
            &without(Algorithm::MlDsa65)
        )),
        "4b2"
    );
    assert_eq!(
        step(present(
            &chain,
            &pop,
            &anchors,
            &without(Algorithm::MlDsa44)
        )),
        "3l"
    );
}

#[test]
fn a_chain_of_the_largest_keys_fits_the_default_limits() {
    let issuer = Key::ml_dsa(Algorithm::MlDsa87, 1);
    let holders: Vec<Key> = (2..=10)
        .map(|seed| Key::ml_dsa(Algorithm::MlDsa87, seed))
        .collect();
    let mut chain = vec![root(&issuer, &holders[0])];
    for pair in holders.windows(2) {
        let derived = child(chain.last().unwrap(), &pair[0], &pair[1]);
        chain.push(derived);
    }
    let pop = pop(chain.last().unwrap(), &holders[8]);
    let anchors = [issuer.anchor()];
    let chain: Vec<&str> = chain.iter().map(String::as_str).collect();

    // Nine tokens: the root and the eight derivations the default depth allows.
    assert_eq!(chain.len(), 9);
    let limits = Limits::default();
    let total: usize = chain.iter().map(|token| token.len()).sum();
    assert!(chain
        .iter()
        .all(|token| token.len() <= limits.max_token_size));
    assert!(total <= limits.max_chain_size, "{total}");
    let verified = present(&chain, &pop, &anchors, &[Algorithm::MlDsa87]).expect("permitted");
    assert_eq!(verified.token_ids.len(), 9);
}

#[test]
fn each_signature_is_checked_under_the_key_that_authorizes_it() {
    let algorithm = Algorithm::MlDsa44;
    let issuer = Key::ml_dsa(algorithm, 1);
    let first = Key::ml_dsa(algorithm, 2);
    let second = Key::ml_dsa(algorithm, 3);
    let stranger = Key::ml_dsa(algorithm, 9);
    let anchors = [issuer.anchor()];
    let permitted = [algorithm];

    let good_root = root(&issuer, &first);
    let good_child = child(&good_root, &first, &second);
    let good_pop = pop(&good_child, &second);

    // A root another key signed.
    let forged = root(&stranger, &first);
    assert_eq!(
        step(present(
            &[&forged],
            &pop(&forged, &first),
            &anchors,
            &permitted
        )),
        "3b"
    );
    // A derived token another key signed, under the holder's `iss`.
    let forged = stranger.sign(AAT, &child_claims(&good_root, &first, &second));
    assert_eq!(
        step(present(
            &[&good_root, &forged],
            &pop(&forged, &second),
            &anchors,
            &permitted
        )),
        "4b"
    );
    // A PoP another key signed.
    let forged = pop(&good_child, &stranger);
    assert_eq!(
        step(present(
            &[&good_root, &good_child],
            &forged,
            &anchors,
            &permitted
        )),
        "7b"
    );
    assert!(present(&[&good_root, &good_child], &good_pop, &anchors, &permitted).is_ok());
}

#[test]
fn a_signature_has_the_length_of_its_parameter_set_and_the_empty_context() {
    for (algorithm, len) in SETS.into_iter().zip([2420, 3309, 4627]) {
        let issuer = Key::ml_dsa(algorithm, 1);
        let holder = Key::ed25519(2);
        let root = root(&issuer, &holder);
        let pop = pop(&root, &holder);
        let anchors = [issuer.anchor()];
        let permitted = [Algorithm::Ed25519, algorithm];
        let signature = signature_of(&root);
        assert_eq!(signature.len(), len);
        let with = |signature: &[u8]| {
            let root = with_signature(&root, signature);
            present(&[&root], &pop, &anchors, &permitted)
        };
        assert!(with(&signature).is_ok());

        let mut flipped = signature.clone();
        flipped[len / 2] ^= 1;
        let mut longer = signature.clone();
        longer.push(0);
        let input = root.rsplit_once('.').unwrap().0;
        let refused: [(&str, Vec<u8>); 6] = [
            ("one changed bit", flipped),
            ("one byte short", signature[..len - 1].to_vec()),
            ("one byte long", longer),
            ("empty", Vec::new()),
            ("64 bytes", signature[..64].to_vec()),
            (
                "another context string",
                issuer.signature_with_context(input, b"aat"),
            ),
        ];
        for (what, signature) in refused {
            assert_eq!(step(with(&signature)), "3b", "{algorithm}: {what}");
        }
    }
}

#[test]
fn alg_must_be_the_one_the_verifying_key_fixes() {
    let issuer = Key::ml_dsa(Algorithm::MlDsa44, 1);
    let first = Key::ml_dsa(Algorithm::MlDsa65, 2);
    let second = Key::ed25519(3);
    let anchors = [issuer.anchor()];
    let good_root = root(&issuer, &first);

    // Under an ML-DSA-44 anchor only ML-DSA-44 is consistent.
    for alg in [
        "ML-DSA-65",
        "ML-DSA-87",
        "Ed25519",
        "EdDSA",
        "ES256",
        "none",
        "",
    ] {
        let root = issuer.sign_as(alg, AAT, &root_claims(&first));
        let pop = pop(&root, &first);
        assert_eq!(
            step(present(&[&root], &pop, &anchors, ALL)),
            "3a",
            "{alg:?}"
        );
    }
    // Under an ML-DSA-65 holder key, a derived token and a PoP likewise.
    for alg in ["ML-DSA-44", "ML-DSA-87", "Ed25519"] {
        let derived = first.sign_as(alg, AAT, &child_claims(&good_root, &first, &second));
        let pop_of = pop(&derived, &second);
        assert_eq!(
            step(present(&[&good_root, &derived], &pop_of, &anchors, ALL)),
            "4a",
            "{alg}"
        );
        let pop = first.sign_as(alg, POP, &pop_claims(&good_root));
        assert_eq!(
            step(present(&[&good_root], &pop, &anchors, ALL)),
            "7a",
            "{alg}"
        );
    }
    // An Ed25519 key is not used with an ML-DSA `alg`.
    let ed_issuer = Key::ed25519(4);
    let root = ed_issuer.sign_as("ML-DSA-44", AAT, &root_claims(&second));
    let pop = pop(&root, &second);
    assert_eq!(
        step(present(&[&root], &pop, &[ed_issuer.anchor()], ALL)),
        "3a"
    );
}

#[test]
fn iss_is_the_thumbprint_of_the_ml_dsa_key_that_signed() {
    let issuer = Key::ed25519(1);
    let first = Key::ml_dsa(Algorithm::MlDsa44, 2);
    let second = Key::ed25519(3);
    let anchors = [issuer.anchor()];
    let root = root(&issuer, &first);
    assert_eq!(first.public().thumbprint_uri(), first.thumbprint());

    let with_iss = |iss: String| {
        let mut claims = child_claims(&root, &first, &second);
        claims["iss"] = json!(iss);
        let derived = first.sign(AAT, &claims);
        let pop = pop(&derived, &second);
        present(&[&root, &derived], &pop, &anchors, ALL)
    };
    assert!(with_iss(first.thumbprint()).is_ok());
    // The thumbprint of the same bytes read as another parameter set's
    // members, and of another key.
    let Key::MlDsa { public, .. } = &first else {
        unreachable!()
    };
    let canonical = format!(
        r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{}"}}"#,
        b64u(public)
    );
    let other = format!(
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{}",
        sha256_b64u(&canonical)
    );
    assert!(with_iss(other).is_err());
    assert!(with_iss(Key::ml_dsa(Algorithm::MlDsa44, 9).thumbprint()).is_err());
}

#[test]
fn an_ml_dsa_cnf_jwk_is_a_public_key_of_its_parameter_set() {
    let issuer = Key::ed25519(1);
    let holder = Key::ml_dsa(Algorithm::MlDsa44, 2);
    let anchors = [issuer.anchor()];
    let with_jwk = |edit: &dyn Fn(&mut Value)| {
        let mut claims = root_claims(&holder);
        edit(&mut claims["cnf"]["jwk"]);
        let root = issuer.sign(AAT, &claims);
        let pop = pop(&root, &holder);
        present(&[&root], &pop, &anchors, ALL)
    };

    // Members the verifier does not read are allowed.
    assert!(with_jwk(&|jwk| {
        jwk["kid"] = json!("holder-1");
        jwk["use"] = json!("sig");
    })
    .is_ok());

    type Edit<'a> = &'a dyn Fn(&mut Value);
    let refused: [(&str, Edit); 8] = [
        ("the private member priv", &|jwk| {
            jwk["priv"] = json!(b64u([7u8; 32]))
        }),
        ("no alg", &|jwk| {
            jwk.as_object_mut().unwrap().remove("alg");
        }),
        ("no pub", &|jwk| {
            jwk.as_object_mut().unwrap().remove("pub");
        }),
        ("a pub one byte short", &|jwk| {
            let public = B64.decode(jwk["pub"].as_str().unwrap()).unwrap();
            jwk["pub"] = json!(b64u(&public[1..]));
        }),
        ("a padded pub", &|jwk| {
            jwk["pub"] = json!(format!("{}=", jwk["pub"].as_str().unwrap()));
        }),
        ("another parameter set's name", &|jwk| {
            jwk["alg"] = json!("ML-DSA-65")
        }),
        ("an alg that is not a parameter set", &|jwk| {
            jwk["alg"] = json!("Ed25519")
        }),
        ("another key type", &|jwk| jwk["kty"] = json!("OKP")),
    ];
    for (what, edit) in refused {
        assert_eq!(step(with_jwk(edit)), "3l", "{what}");
    }

    // The same check at step 4b2, for the key a derived token binds.
    let first = Key::ed25519(3);
    let root = root(&issuer, &first);
    let mut claims = child_claims(&root, &first, &holder);
    claims["cnf"]["jwk"]["priv"] = json!(b64u([7u8; 32]));
    let derived = first.sign(AAT, &claims);
    let pop = pop(&derived, &holder);
    assert_eq!(
        step(present(&[&root, &derived], &pop, &anchors, ALL)),
        "4b2"
    );
}

#[test]
fn anchors_of_both_key_types_may_name_one_issuer() {
    let old = Key::ed25519(1);
    let new = Key::ml_dsa(Algorithm::MlDsa65, 2);
    let holder = Key::ed25519(3);
    let anchors = [old.anchor(), new.anchor()];
    let permitted = [Algorithm::Ed25519, Algorithm::MlDsa65];

    for issuer in [&old, &new] {
        let root = root(issuer, &holder);
        let pop = pop(&root, &holder);
        assert!(present(&[&root], &pop, &anchors, &permitted).is_ok());
        let reversed = [new.anchor(), old.anchor()];
        assert!(present(&[&root], &pop, &reversed, &permitted).is_ok());
    }
    // Once Ed25519 leaves the list, only the ML-DSA root is accepted. The
    // holder here still has an Ed25519 key, so bind an ML-DSA one.
    let holder = Key::ml_dsa(Algorithm::MlDsa65, 4);
    let only = [Algorithm::MlDsa65];
    let new_root = root(&new, &holder);
    assert!(present(&[&new_root], &pop(&new_root, &holder), &anchors, &only).is_ok());
    let old_root = root(&old, &holder);
    assert_eq!(
        step(present(
            &[&old_root],
            &pop(&old_root, &holder),
            &anchors,
            &only
        )),
        "3a"
    );
}
