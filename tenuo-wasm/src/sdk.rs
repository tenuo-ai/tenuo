//! Production TypeScript SDK bindings.
//!
//! One WASM call signs PoP and authorizes — the same sequence as the Python
//! SDK, without exposing the intermediate signature to JavaScript.
//! Explorer-facing JSON helpers stay in `lib.rs`.

use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tenuo::approval::{compute_request_hash, ApprovalPayload, SignedApproval};
use tenuo::constraints::{Shlex, Subpath, UrlSafe};
use tenuo::payload::WarrantPayload;
use tenuo::receipt::{Receipt, ReceiptPayload};
use tenuo::wire::WarrantStack;
use tenuo::{
    encode_approval_gate_map, wire, All, Any, ApprovalGateMap, Authorizer, CelConstraint, Cidr,
    Constraint, ConstraintSet, ConstraintValue, Contains, Error, Exact, Not, NotOneOf, OneOf,
    Pattern, PublicKey, Range, RegexConstraint, Signature, SignedRevocationList, SigningKey,
    Subset, ToolApprovalGate, UrlPattern, Warrant, Wildcard, APPROVAL_GATE_EXTENSION_KEY,
    MAX_CONSTRAINT_DEPTH, MAX_DELEGATION_DEPTH, MAX_WARRANT_SIZE, MAX_WARRANT_TTL_SECS,
};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::init_panic_hook;

const DEFAULT_TTL_SECS: u64 = 300;
/// Bound JS values before they become Rust allocations. Core still enforces
/// [`MAX_WARRANT_SIZE`] / [`MAX_CONSTRAINT_DEPTH`] after decode.
const MAX_ARG_KEYS: usize = 256;
const MAX_COLLECTION_LEN: usize = 1024;
const MAX_INPUT_NODES: usize = 2048;
const MAX_INPUT_KEY_BYTES: usize = MAX_WARRANT_SIZE;
const MAX_INPUT_VALUE_BYTES: usize = MAX_WARRANT_SIZE;
const MAX_POP_CHARS: usize = 256;
const MAX_ENCODED_WARRANT_CHARS: usize = MAX_WARRANT_SIZE * 2;
/// Encoded chain cap follows core [`wire::MAX_STACK_SIZE`], not depth × warrant.
const MAX_ENCODED_CHAIN_CHARS: usize = wire::MAX_STACK_SIZE * 2;

#[derive(Default)]
pub(crate) struct InputBudget {
    nodes: usize,
    key_bytes: usize,
    value_bytes: usize,
}

impl InputBudget {
    fn charge_node(&mut self) -> Result<(), String> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_INPUT_NODES {
            return Err(format!(
                "arguments exceed the WASM node budget of {MAX_INPUT_NODES}"
            ));
        }
        Ok(())
    }

    fn charge_key(&mut self, len: usize) -> Result<(), String> {
        self.key_bytes = self.key_bytes.saturating_add(len);
        if self.key_bytes > MAX_INPUT_KEY_BYTES {
            return Err(format!(
                "arguments exceed the WASM key budget of {MAX_INPUT_KEY_BYTES} bytes"
            ));
        }
        Ok(())
    }

    fn charge_value(&mut self, len: usize) -> Result<(), String> {
        self.value_bytes = self.value_bytes.saturating_add(len);
        if self.value_bytes > MAX_INPUT_VALUE_BYTES {
            return Err(format!(
                "arguments exceed the WASM value budget of {MAX_INPUT_VALUE_BYTES} bytes"
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct DecisionDto {
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    args: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    received: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<String>,
}

#[derive(Serialize)]
struct InspectDto {
    payload_hex: String,
    signature_hex: String,
    id: String,
}

#[derive(Serialize)]
struct ReceiptInspectDto {
    authentic: bool,
    /// Hex key the receipt is signed under — the only field trust may be keyed
    /// on, resolved against the verifier's own authorizer set.
    signer_key: String,
    outcome: String,
    action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision_code: Option<String>,
    request_id: String,
    /// Absent when the enforcement point held no revocation data at all —
    /// a different claim from holding a list that revoked nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    srl_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    srl_hash: Option<String>,
    /// Commitment to the host ceiling applied to this decision.
    /// Commitment to the canonical invocation this decision was made over.
    #[serde(skip_serializing_if = "Option::is_none")]
    request_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_definition_hash: Option<String>,
    /// Link to the previous receipt from this signer. Absent on the first, or
    /// when the deployment does not chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_receipt_hash: Option<String>,
    /// Commitment to the trusted root set in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted_roots_hash: Option<String>,
}

#[derive(Serialize)]
struct ExportDto {
    warrants: Vec<String>,
    holder_hex: String,
    root_hex: String,
}

/// What `Session.inspect()` reports. Public keys and ids only — never the
/// holder secret.
#[derive(Serialize)]
struct SessionInfoDto {
    /// `"execution"` or `"issuer"`.
    kind: String,
    holder_public_key: String,
    root_public_key: String,
    depth: u32,
    max_depth: u32,
    terminal: bool,
    expires_at: i64,
    tools: Vec<String>,
    warrant_ids: Vec<String>,
    /// True when this process holds the leaf's holder secret and can sign
    /// proof-of-possession. False for a session issued or delegated to
    /// another holder: `toWire()` works, `authorize` does not.
    can_authorize: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    clearance: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    /// Issuer warrants only: tools this holder may issue execution sessions for.
    #[serde(skip_serializing_if = "Option::is_none")]
    issuable_tools: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_issue_depth: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_approvers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_approvals: Option<u32>,
    /// Tools with an approval gate on the leaf.
    approval_gated_tools: Vec<String>,
}

/// Security-relevant limits owned by tenuo-core. Language SDKs consume these
/// instead of duplicating values that could drift from core enforcement.
#[derive(Serialize)]
struct ProtocolLimitsDto {
    max_delegation_depth: u32,
    max_warrant_ttl_seconds: u64,
    max_approvals: usize,
}

/// `narrow(session, allow, options)` options. Unknown keys are rejected so a
/// typo like `holderKey` cannot silently keep the parent's holder.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NarrowOptions {
    /// Hex public key of the next holder. Omit to keep the current holder.
    holder: Option<String>,
    /// Child lifetime. Clamped by core to the parent's remaining lifetime.
    ttl_seconds: Option<u32>,
    /// Make the child terminal: its holder cannot delegate further.
    terminal: Option<bool>,
    /// Lower the delegation ceiling. Cannot exceed the parent's.
    max_depth: Option<u32>,
    /// Lower the clearance level (name or 0-255). Cannot exceed the parent's.
    clearance: Option<serde_json::Value>,
    /// Set or change the agent id recorded on the child.
    agent_id: Option<String>,
    /// Hex public keys to add as required approvers. Approvers can only be added.
    add_approvers: Option<Vec<String>>,
    /// Raise the approval threshold. It can only go up.
    min_approvals: Option<u32>,
}

/// Attenuation failures carry the code as a message prefix so TypeScript can
/// map them without parsing prose.
pub(crate) fn narrow_error(e: &Error) -> JsError {
    let code = match e {
        Error::DepthExceeded(_, _) => "TENUO_DEPTH_EXCEEDED",
        _ => "TENUO_CHAIN_INVALID",
    };
    JsError::new(&format!("{code}: {e}"))
}

/// Issuer + authorizer for `createTenuo({ root: devRoot() })`.
/// Verifier-only contexts have `issuer: None` and cannot mint.
#[wasm_bindgen]
pub struct SdkContext {
    pub(crate) issuer: Option<SigningKey>,
    pub(crate) authorizer: Authorizer,
    pub(crate) trusted_roots: Vec<PublicKey>,
    pub(crate) receipt_signer: SigningKey,
    /// `(version, sha256(wire bytes))` of the revocation list currently loaded.
    /// `None` until one is installed — receipts then omit keys 12 and 13, which
    /// is the honest claim that revocation was never consulted.
    pub(crate) srl_commitment: Option<(Option<u64>, [u8; 32])>,
    /// Commitment to the trusted root set (receipt key 15). Fixed at
    /// construction because the trust anchors do not change over a context's
    /// life.
    pub(crate) trusted_roots_hash: [u8; 32],
    /// Digest of the last receipt this context emitted (receipt key 14).
    ///
    /// `Cell` because authorization takes `&self` and chaining is inherently
    /// stateful. Single-threaded by construction: wasm has no threads, and one
    /// context serves one enforcement point.
    pub(crate) last_receipt_hash: std::cell::Cell<Option<[u8; 32]>>,
}

/// Opaque warrant chain (root first) + leaf holder key. Not JSON-serializable from JS.
///
/// `holder` is `None` when the leaf was issued or delegated to another agent's
/// key. Such a session can be exported with `toWire()` and handed over, but it
/// cannot sign proof-of-possession here; the holder imports it with
/// `SdkSession.fromWire` and its own secret.
#[wasm_bindgen]
pub struct SdkSession {
    pub(crate) chain: Vec<Warrant>,
    pub(crate) holder: Option<SigningKey>,
}

impl Default for SdkContext {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl SdkContext {
    #[wasm_bindgen(constructor)]
    pub fn new() -> SdkContext {
        init_panic_hook();
        let issuer = SigningKey::generate();
        let root = issuer.public_key();
        let authorizer = Authorizer::new().with_trusted_root(root.clone());
        SdkContext {
            srl_commitment: None,
            trusted_roots_hash: tenuo::trusted_roots_digest(&[root.to_bytes()]),
            last_receipt_hash: std::cell::Cell::new(None),
            issuer: Some(issuer.clone()),
            authorizer,
            trusted_roots: vec![root],
            receipt_signer: issuer,
        }
    }

    /// Authorizer-only context. `mint()` fails; import a session from the wire.
    #[wasm_bindgen(js_name = fromTrustedRoots)]
    pub fn from_trusted_roots(roots: JsValue) -> Result<SdkContext, JsError> {
        init_panic_hook();
        let hexes: Vec<String> = serde_wasm_bindgen::from_value(roots).map_err(|e| {
            JsError::new(&format!("trustedRoots must be an array of hex keys: {e}"))
        })?;
        if hexes.is_empty() {
            return Err(JsError::new("trustedRoots must not be empty"));
        }
        let mut authorizer = Authorizer::new();
        let mut trusted_roots = Vec::with_capacity(hexes.len());
        for hex in hexes {
            let key = parse_public_key_hex(&hex)?;
            authorizer = authorizer.with_trusted_root(key.clone());
            trusted_roots.push(key);
        }
        Ok(SdkContext {
            srl_commitment: None,
            trusted_roots_hash: tenuo::trusted_roots_digest(
                &trusted_roots
                    .iter()
                    .map(|r| r.to_bytes())
                    .collect::<Vec<_>>(),
            ),
            last_receipt_hash: std::cell::Cell::new(None),
            issuer: None,
            authorizer,
            trusted_roots,
            receipt_signer: SigningKey::generate(),
        })
    }

    /// Sign verifier receipts with this 32-byte holder secret instead of an
    /// ephemeral key. Used by the TypeScript `Runtime`.
    #[wasm_bindgen(js_name = withReceiptSigner)]
    pub fn with_receipt_signer(mut self, secret: &[u8]) -> Result<SdkContext, JsError> {
        init_panic_hook();
        let arr: [u8; 32] = secret
            .try_into()
            .map_err(|_| JsError::new("receipt signer must be a 32-byte Ed25519 seed"))?;
        self.receipt_signer = SigningKey::from_bytes(&arr);
        Ok(self)
    }

    /// Load a published SignedRevocationList. The SRL must be signed by a trusted root.
    #[wasm_bindgen(js_name = loadRevocationList)]
    pub fn load_revocation_list(&mut self, wire: &str) -> Result<(), JsError> {
        init_panic_hook();
        let bytes = parse_srl_bytes(wire)?;
        let digest = tenuo::srl_commitment_digest(&bytes);
        match SignedRevocationList::from_bytes(&bytes) {
            Ok(srl) => {
                let mut last = None;
                for root in &self.trusted_roots {
                    match self.authorizer.set_revocation_list(srl.clone(), root) {
                        Ok(()) => {
                            self.srl_commitment = Some((None, digest));
                            return Ok(());
                        }
                        Err(e) => last = Some(e),
                    }
                }
                Err(JsError::new(&format!(
                    "revocation list is not signed by a trusted root: {}",
                    last.map(|e| e.to_string())
                        .unwrap_or_else(|| "no trusted roots".into())
                )))
            }
            Err(_) => {
                let published = verify_published_srl(&bytes, &self.trusted_roots)?;
                let version = published.version;
                self.authorizer
                    .install_verified_revocation_ids(published.revoked_ids, version)
                    .map_err(|e| {
                        JsError::new(&format!("failed to install revocation list: {e}"))
                    })?;
                self.srl_commitment = Some((Some(version), digest));
                Ok(())
            }
        }
    }

    /// Test / host seam. Signs an SRL with the local issuer. Does not load it.
    #[wasm_bindgen(js_name = signRevocationList)]
    pub fn sign_revocation_list(&self, ids: JsValue) -> Result<String, JsError> {
        init_panic_hook();
        let issuer = self.issuer.as_ref().ok_or_else(|| {
            JsError::new("signRevocationList() needs a local issuer (devRoot context)")
        })?;
        sign_srl_hex(ids, issuer)
    }

    /// Public key of the local issuer, hex. Verifier-only contexts have none.
    ///
    /// This is what other processes put in `trustedRoots` to accept warrants
    /// this context mints. It is a public key: sharing it grants nothing.
    #[wasm_bindgen(js_name = issuerPublicKey)]
    pub fn issuer_public_key(&self) -> Result<String, JsError> {
        init_panic_hook();
        let issuer = self.issuer.as_ref().ok_or_else(|| {
            JsError::new("issuerPublicKey() needs a local issuer (devRoot context)")
        })?;
        Ok(hex::encode(issuer.public_key().to_bytes()))
    }

    /// Mint a short-lived session from an allow map:
    /// `{ "read_file": { "path": { "kind": "under", "root": "/data" } } }`
    ///
    /// `require_approval` is optional:
    /// `{ "approvers": ["hex..."], "min": 2, "tools": ["transfer"] }`
    ///
    /// `holder_hex` binds the warrant to another agent's public key. The
    /// returned session then has no holder secret: export it with `toWire()`
    /// and let that agent import it. Omit it to mint a local session with a
    /// fresh holder key.
    ///
    /// `max_depth` caps how many times the authority may be delegated below
    /// the root (0 = terminal). Omit for the protocol maximum.
    #[wasm_bindgen]
    pub fn mint(
        &self,
        allow_json: JsValue,
        ttl_seconds: u32,
        require_approval: JsValue,
        holder_hex: Option<String>,
        max_depth: Option<u32>,
    ) -> Result<SdkSession, JsError> {
        init_panic_hook();
        let (holder_public, holder_secret) = match holder_hex {
            Some(hex) => (parse_public_key_hex(&hex)?, None),
            None => {
                let key = SigningKey::generate();
                (key.public_key(), Some(key))
            }
        };
        let ttl = if ttl_seconds == 0 {
            DEFAULT_TTL_SECS
        } else {
            u64::from(ttl_seconds)
        };

        let allow: HashMap<String, HashMap<String, serde_json::Value>> =
            serde_wasm_bindgen::from_value(allow_json)
                .map_err(|e| JsError::new(&format!("invalid allow policy: {e}")))?;

        if allow.is_empty() {
            return Err(JsError::new(
                "allow policy must name at least one capability",
            ));
        }

        let tool_names: Vec<String> = allow.keys().cloned().collect();
        let mut builder = Warrant::builder()
            .ttl(Duration::from_secs(ttl))
            .holder(holder_public);

        if let Some(depth) = max_depth {
            if depth > MAX_DELEGATION_DEPTH {
                return Err(JsError::new(&format!(
                    "maxDepth {depth} exceeds the protocol maximum of {MAX_DELEGATION_DEPTH}"
                )));
            }
            builder = builder.max_depth(depth);
        }

        for (tool, fields) in allow {
            let mut set = ConstraintSet::new();
            for (field, expr) in fields {
                let constraint = constraint_from_expr(&expr)
                    .map_err(|e| JsError::new(&format!("allow.{tool}.{field}: {e}")))?;
                set.insert(field, constraint);
            }
            builder = builder.capability(tool, set);
        }

        builder = apply_require_approval(builder, &require_approval, &tool_names)?;

        let issuer = self.issuer.as_ref().ok_or_else(|| {
            JsError::new(
                "session() mints a warrant and needs a local issuer. Use createTenuo({ root: createTenuo.devRoot() }).",
            )
        })?;

        let warrant = builder
            .build(issuer)
            .map_err(|e| JsError::new(&format!("failed to mint session: {e}")))?;

        Ok(SdkSession {
            chain: vec![warrant],
            holder: holder_secret,
        })
    }

    /// Attenuate the leaf. The current holder signs.
    ///
    /// Without `options.holder` the same holder keeps the child. With it, the
    /// child is bound to that public key: this is delegation to another agent,
    /// and the returned session carries no holder secret (see `SdkSession`).
    /// Core rejects any child that is not within its parent — tools,
    /// constraints, lifetime, and depth — before a token exists.
    #[wasm_bindgen]
    pub fn narrow(
        &self,
        session: &SdkSession,
        allow_json: JsValue,
        options: JsValue,
    ) -> Result<SdkSession, JsError> {
        init_panic_hook();
        let leaf = session.leaf()?;
        let signer = session.holder.as_ref().ok_or_else(|| {
            JsError::new(
                "TENUO_CONFIGURATION: narrow() needs the session's holder key. This session was issued to another holder; that holder imports it with sessionFromWire() and narrows it there.",
            )
        })?;
        let options: NarrowOptions = if options.is_undefined() || options.is_null() {
            NarrowOptions::default()
        } else {
            serde_wasm_bindgen::from_value(options)
                .map_err(|e| JsError::new(&format!("invalid narrow options: {e}")))?
        };
        if options.terminal == Some(true) && options.max_depth.is_some() {
            return Err(JsError::new(
                "narrow options: pass terminal or maxDepth, not both",
            ));
        }
        let tools = tools_for_narrow(leaf, &allow_json)?;
        if tools.is_empty() {
            return Err(JsError::new("narrow() requires at least one capability"));
        }

        let mut builder = leaf.attenuate();
        for (tool, set) in tools {
            builder = builder.capability(tool, set);
        }
        if let Some(ttl) = options.ttl_seconds {
            if ttl == 0 {
                return Err(JsError::new("narrow options: ttlSeconds must be positive"));
            }
            builder = builder.ttl_capped_to_parent(Duration::from_secs(u64::from(ttl)));
        }
        let next_holder = match &options.holder {
            Some(hex) => Some(parse_public_key_hex(hex)?),
            None => None,
        };
        if let Some(public_key) = &next_holder {
            builder = builder.holder(public_key.clone());
        }
        if options.terminal == Some(true) {
            builder = builder.max_depth(leaf.depth() + 1);
        } else if let Some(depth) = options.max_depth {
            builder = builder.max_depth(depth);
        }
        if let Some(level) = &options.clearance {
            builder = builder.clearance(crate::sdk_ext::parse_clearance(level)?);
        }
        if let Some(agent_id) = &options.agent_id {
            builder = builder.agent_id(agent_id.clone());
        }
        if let Some(approvers) = &options.add_approvers {
            let mut keys = Vec::with_capacity(approvers.len());
            for hex in approvers {
                keys.push(parse_public_key_hex(hex)?);
            }
            builder = builder.add_approvers(keys);
        }
        if let Some(min) = options.min_approvals {
            if min == 0 {
                return Err(JsError::new(
                    "narrow options: minApprovals must be at least 1",
                ));
            }
            builder = builder.raise_min_approvals(min);
        }
        let child = builder.build(signer).map_err(|e| narrow_error(&e))?;

        let holder = match next_holder {
            Some(public_key) if public_key != signer.public_key() => None,
            _ => Some(signer.clone()),
        };
        let mut chain = session.chain.clone();
        chain.push(child);
        Ok(SdkSession { chain, holder })
    }

    /// Sign PoP and authorize in one call. Never returns allow without a core allow.
    ///
    /// `tool_allow` is the wrapper ceiling (`tenuo.tool(..., { allow })`). Null/undefined
    /// means no extra ceiling. Session and ceiling are AND'd; Rust decides both.
    #[wasm_bindgen]
    pub fn authorize(
        &self,
        session: &SdkSession,
        tool: &str,
        args_json: JsValue,
        approvals: JsValue,
        tool_allow: JsValue,
        request_id: Option<String>,
    ) -> JsValue {
        self.authorize_inner(
            session, tool, args_json, approvals, tool_allow, None, request_id,
        )
    }

    /// Test / replay seam. Not exposed on `createTenuo` or `execute`.
    #[wasm_bindgen(js_name = authorizeAsOf)]
    pub fn authorize_as_of(
        &self,
        session: &SdkSession,
        tool: &str,
        args_json: JsValue,
        as_of: f64,
        approvals: JsValue,
        tool_allow: JsValue,
    ) -> JsValue {
        self.authorize_inner(
            session,
            tool,
            args_json,
            approvals,
            tool_allow,
            Some(as_of as i64),
            None,
        )
    }

    /// Holder PoP only. Does not authorize. Used to fill `_meta.tenuo.signature`.
    #[wasm_bindgen(js_name = signPop)]
    pub fn sign_pop(
        &self,
        session: &SdkSession,
        tool: &str,
        args_json: JsValue,
    ) -> Result<String, JsError> {
        init_panic_hook();
        let args = js_to_args(&args_json).map_err(|e| JsError::new(&e))?;
        let leaf = session.leaf()?;
        let holder = session
            .holder
            .as_ref()
            .ok_or_else(|| JsError::new(NO_HOLDER_SECRET))?;
        let signature = leaf
            .sign(holder, tool, &args)
            .map_err(|e| JsError::new(&format!("failed to sign proof-of-possession: {e}")))?;
        Ok(canonical_token(&signature.to_bytes()))
    }

    /// `_meta.tenuo` for argument JSON text at `timestamp` (unix seconds).
    ///
    /// The proof covers the core's parse of `args_json`, including JSON null.
    #[wasm_bindgen(js_name = signMeta)]
    pub fn sign_meta(
        &self,
        session: &SdkSession,
        tool: &str,
        args_json: &str,
        timestamp: f64,
        approvals: JsValue,
    ) -> Result<JsValue, JsError> {
        init_panic_hook();
        let _ = self;
        let timestamp = unix_seconds(timestamp)?;
        let holder = session
            .holder
            .as_ref()
            .ok_or_else(|| JsError::new(NO_HOLDER_SECRET))?;
        let approvals = parse_approvals(&approvals).map_err(|err| JsError::new(&err))?;
        let meta = tenuo::meta_envelope::sign_meta(
            &session.chain,
            holder,
            tool,
            args_json,
            timestamp,
            &approvals,
        )
        .map_err(|err| JsError::new(&err.to_string()))?;
        Ok(to_js_value(&MetaEnvelopeJs {
            warrant: meta.warrant,
            signature: meta.signature,
            approvals: meta.approvals,
        }))
    }

    /// Check ONLY the holder proof, not trust, expiry, constraints, approvals or replay.
    #[wasm_bindgen(js_name = verifyMetaPop)]
    pub fn verify_meta_pop(
        &self,
        warrant: &str,
        signature: &str,
        tool: &str,
        args_json: &str,
        timestamp: f64,
    ) -> Result<bool, JsError> {
        init_panic_hook();
        let _ = self;
        let timestamp = unix_seconds(timestamp)?;
        tenuo::meta_envelope::verify_meta_pop(warrant, signature, tool, args_json, timestamp)
            .map_err(|err| JsError::new(&err.to_string()))
    }

    /// Compatibility alias for verifyMetaPop. NOT an authorization check.
    #[wasm_bindgen(js_name = verifyMeta)]
    pub fn verify_meta(
        &self,
        warrant: &str,
        signature: &str,
        tool: &str,
        args_json: &str,
        timestamp: f64,
    ) -> Result<bool, JsError> {
        self.verify_meta_pop(warrant, signature, tool, args_json, timestamp)
    }

    /// Authorize a warrant + PoP presented on the wire. No holder secret.
    ///
    /// `tool_allow` is the server host ceiling (`mcp.handler(..., { allow })`).
    /// Null/undefined: no extra ceiling. Empty object: open.
    #[wasm_bindgen(js_name = authorizePresented)]
    pub fn authorize_presented(
        &self,
        warrants: JsValue,
        tool: &str,
        args_json: JsValue,
        pop: &str,
        approvals: JsValue,
        tool_allow: JsValue,
        request_id: Option<String>,
        defaults_json: Option<String>,
    ) -> JsValue {
        self.authorize_presented_inner(
            warrants,
            tool,
            args_json,
            pop,
            approvals,
            tool_allow,
            None,
            request_id,
            defaults_json,
        )
    }

    /// Diagnose a warrant and proposed call without a holder secret.
    /// Reports chain, constraint and approval evidence independently. Possession
    /// is never checked, no authorization verdict or receipt is produced, and
    /// execution must still use authorizePresented with a valid PoP.
    #[wasm_bindgen(js_name = explainWarrant)]
    pub fn explain_warrant(
        &self,
        warrants: JsValue,
        tool: &str,
        args_json: JsValue,
        approvals_json: JsValue,
    ) -> JsValue {
        init_panic_hook();
        to_js_value(&self.explain_warrant_inner(warrants, tool, args_json, approvals_json))
    }
}

#[derive(Serialize)]
struct DiagnosticCheck {
    status: &'static str,
}

impl DiagnosticCheck {
    fn new(status: &'static str) -> Self {
        Self { status }
    }
}

#[derive(Serialize)]
struct ApprovalDiagnosticsDto {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rejected: Option<u32>,
}

impl ApprovalDiagnosticsDto {
    fn status(status: &'static str) -> Self {
        Self {
            status,
            valid: None,
            required: None,
            rejected: None,
        }
    }
}

#[derive(Serialize)]
struct WarrantExplanationDto {
    kind: &'static str,
    chain: DiagnosticCheck,
    constraints: DiagnosticCheck,
    approvals: ApprovalDiagnosticsDto,
    possession: DiagnosticCheck,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    holder_public_key: Option<String>,
}

impl WarrantExplanationDto {
    fn deny(code: &str, message: String) -> Self {
        Self {
            kind: "diagnostic",
            chain: DiagnosticCheck::new(if code == "TENUO_CANONICALIZATION" {
                "not_evaluated"
            } else {
                "invalid"
            }),
            constraints: DiagnosticCheck::new("not_evaluated"),
            approvals: ApprovalDiagnosticsDto::status("not_evaluated"),
            possession: DiagnosticCheck::new("not_checked"),
            code: Some(code.into()),
            message: Some(message),
            root_public_key: None,
            holder_public_key: None,
        }
    }
}

impl SdkContext {
    fn explain_warrant_inner(
        &self,
        warrants: JsValue,
        tool: &str,
        args_json: JsValue,
        approvals_json: JsValue,
    ) -> WarrantExplanationDto {
        let chain = match parse_presented_chain(&warrants) {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => {
                return WarrantExplanationDto::deny(
                    "TENUO_CONFIGURATION",
                    "warrant chain must not be empty".into(),
                )
            }
            Err(e) => return WarrantExplanationDto::deny("TENUO_CHAIN_INVALID", format!("{e:?}")),
        };
        let args = match canonical_args(&args_json) {
            Ok(a) => a,
            Err(e) => return WarrantExplanationDto::deny("TENUO_CANONICALIZATION", e),
        };
        let approvals = match parse_approvals(&approvals_json) {
            Ok(a) => a,
            Err(e) => return WarrantExplanationDto::deny("TENUO_CANONICALIZATION", e),
        };

        // Signatures, trust anchor, revocation, linkage, narrowing, expiry.
        let verified = match self.authorizer.verify_chain(&chain) {
            Ok(v) => v,
            Err(e) => {
                let d = deny_from_error(&e);
                return WarrantExplanationDto::deny(
                    d.code.as_deref().unwrap_or("TENUO_CHAIN_INVALID"),
                    e.to_string(),
                );
            }
        };
        let leaf = chain.last().expect("non-empty chain");
        let mut out = WarrantExplanationDto {
            kind: "diagnostic",
            chain: DiagnosticCheck::new("valid"),
            constraints: DiagnosticCheck::new("satisfied"),
            possession: DiagnosticCheck::new("not_checked"),
            code: None,
            message: None,
            root_public_key: verified.root_issuer.map(hex::encode),
            holder_public_key: Some(hex::encode(leaf.authorized_holder().to_bytes())),
            approvals: ApprovalDiagnosticsDto::status("not_evaluated"),
        };

        let constraints = constraint_view(&args);
        if let Err(e) = leaf.check_constraints(tool, &constraints) {
            let d = deny_from_error(&e);
            out.constraints.status = "unsatisfied";
            out.code = d.code;
            out.message = Some(e.to_string());
            return out;
        }

        // Constraints use the normalized view above; gates and approval hashes
        // use wire arguments, exactly as enforcement does.
        let requirement = match leaf
            .approval_gate_map()
            .and_then(|map| tenuo::approval_gate::approval_requirement(map.as_ref(), tool, &args))
        {
            Ok(r) => r,
            Err(e) => {
                // An unevaluable gate is not evidence that approvals are satisfied.
                out.approvals.status = "not_evaluated";
                out.code = Some("TENUO_APPROVAL_REQUIRED".into());
                out.message = Some(format!("approval gate could not be evaluated: {e}"));
                return out;
            }
        };
        match requirement {
            tenuo::ApprovalRequirement::NotGated | tenuo::ApprovalRequirement::Exempt { .. } => {
                out.approvals.status = "not_required";
                return out;
            }
            tenuo::ApprovalRequirement::Denied { code, reason } => {
                out.constraints.status = "unsatisfied";
                out.code = Some(code);
                out.message = Some(reason);
                return out;
            }
            // Required, and any future variant: fail closed to the approval check.
            _ => {}
        }

        let approvers = leaf.required_approvers().cloned().unwrap_or_default();
        let required = leaf.approval_threshold();
        if approvers.is_empty() || required == 0 {
            // Gated with nobody able to approve: fail closed.
            out.approvals.status = "required";
            out.code = Some("TENUO_APPROVAL_REQUIRED".into());
            out.message = Some("approval required but the warrant names no approvers".into());
            out.approvals = ApprovalDiagnosticsDto {
                status: "required",
                valid: Some(0),
                required: Some(required),
                rejected: Some(approvals.len() as u32),
            };
            return out;
        }

        if approvals.len() > approvers.len().saturating_mul(2) {
            out.approvals.status = "not_evaluated";
            out.code = Some("TENUO_INSUFFICIENT_APPROVALS".into());
            out.message = Some("too many approval envelopes".into());
            return out;
        }

        // Approvals commit to (warrant id, tool, args, holder). Each envelope is
        // verified before it counts, and each approver counts once, so an
        // invalid envelope cannot displace a valid one from the same key.
        let request_hash = compute_request_hash(
            &leaf.id().to_string(),
            tool,
            &args,
            Some(leaf.authorized_holder()),
        );
        let mut counted: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
        let mut rejected = 0u32;
        for approval in &approvals {
            let ok = approvers.contains(&approval.approver_key)
                && matches!(approval.verify(), Ok(p) if p.request_hash == request_hash && !p.is_expired());
            if !ok || !counted.insert(approval.approver_key.to_bytes()) {
                rejected += 1;
            }
        }
        let valid = counted.len() as u32;
        out.approvals = ApprovalDiagnosticsDto {
            status: "satisfied",
            valid: Some(valid),
            required: Some(required),
            rejected: Some(rejected),
        };
        if valid < required {
            out.approvals.status = "required";
            out.code = Some(if valid == 0 {
                "TENUO_APPROVAL_REQUIRED".into()
            } else {
                "TENUO_INSUFFICIENT_APPROVALS".into()
            });
            out.message = Some(format!("{valid} of {required} required approvals"));
        }
        out
    }
}

#[wasm_bindgen]
impl SdkSession {
    /// Import a published warrant (base64 or envelope hex) plus the holder secret.
    #[wasm_bindgen(js_name = fromWire)]
    pub fn from_wire(warrant: &str, holder_secret: &[u8]) -> Result<SdkSession, JsError> {
        init_panic_hook();
        session_from_chain(parse_chain(warrant)?, holder_secret)
    }

    /// Reconstruct a warrant from published payload + signature hex (A.14).
    #[wasm_bindgen(js_name = fromParts)]
    pub fn from_parts(
        payload_hex: &str,
        signature_hex: &str,
        holder_secret: &[u8],
    ) -> Result<SdkSession, JsError> {
        init_panic_hook();
        session_from_chain(
            vec![warrant_from_parts(payload_hex, signature_hex)?],
            holder_secret,
        )
    }

    /// Import a chain: string[] of wire tokens, or `{ payload_hex, signature_hex }[]`.
    #[wasm_bindgen(js_name = fromChain)]
    pub fn from_chain(parts: JsValue, holder_secret: &[u8]) -> Result<SdkSession, JsError> {
        init_panic_hook();
        session_from_chain(parse_chain_parts(parts)?, holder_secret)
    }

    /// Warrant IDs, root first. Test / revoke seam.
    #[wasm_bindgen(js_name = warrantIds)]
    pub fn warrant_ids(&self) -> Result<JsValue, JsError> {
        init_panic_hook();
        let ids: Vec<String> = self.chain.iter().map(|w| w.id().to_string()).collect();
        Ok(to_js_value(&ids))
    }

    /// CBOR warrant stack as unpadded URL-safe base64. Same bytes as `_meta.tenuo.warrant`.
    #[wasm_bindgen(js_name = toStackWire)]
    pub fn to_stack_wire(&self) -> Result<String, JsError> {
        init_panic_hook();
        tenuo::meta_envelope::encode_warrant_chain(&self.chain)
            .map_err(|err| JsError::new(&err.to_string()))
    }

    /// Application idempotency key: SHA-256 of `(warrant_id, tool, canonical args)`.
    /// Not a PoP. MCP replay uses the PoP signature, not this key.
    #[wasm_bindgen(js_name = dedupKey)]
    pub fn dedup_key(&self, tool: &str, args_json: JsValue) -> Result<String, JsError> {
        init_panic_hook();
        let args = js_to_args(&args_json).map_err(|e| JsError::new(&e))?;
        let leaf = self.leaf()?;
        Ok(leaf.dedup_key(tool, &args))
    }

    /// Warrant tokens, root first. Does not include the holder secret.
    #[wasm_bindgen(js_name = toWire)]
    pub fn to_wire(&self) -> Result<JsValue, JsError> {
        init_panic_hook();
        let mut warrants = Vec::with_capacity(self.chain.len());
        for warrant in &self.chain {
            warrants.push(
                wire::encode_base64(warrant)
                    .map_err(|e| JsError::new(&format!("failed to encode warrant: {e}")))?,
            );
        }
        Ok(to_js_value(&warrants))
    }

    /// Test / interop seam. Not on the public TypeScript Session type.
    #[wasm_bindgen(js_name = exportWire)]
    pub fn export_wire(&self) -> Result<JsValue, JsError> {
        init_panic_hook();
        let root = self
            .chain
            .first()
            .ok_or_else(|| JsError::new("session chain is empty"))?;
        let mut warrants = Vec::with_capacity(self.chain.len());
        for warrant in &self.chain {
            warrants.push(
                wire::encode_base64(warrant)
                    .map_err(|e| JsError::new(&format!("failed to encode warrant: {e}")))?,
            );
        }
        let holder = self
            .holder
            .as_ref()
            .ok_or_else(|| JsError::new("session has no holder secret to export"))?;
        Ok(to_js_value(&ExportDto {
            warrants,
            holder_hex: hex::encode(holder.secret_key_bytes()),
            root_hex: hex::encode(root.issuer().to_bytes()),
        }))
    }

    /// Public view of the leaf: holder public key, depth, ceiling, lifetime,
    /// tools. Never the holder secret.
    #[wasm_bindgen]
    pub fn describe(&self) -> Result<JsValue, JsError> {
        init_panic_hook();
        let root = self
            .chain
            .first()
            .ok_or_else(|| JsError::new("session chain is empty"))?;
        let leaf = self.leaf()?;
        Ok(to_js_value(&SessionInfoDto {
            kind: match leaf.r#type() {
                tenuo::WarrantType::Issuer => "issuer".into(),
                tenuo::WarrantType::Execution => "execution".into(),
            },
            holder_public_key: hex::encode(leaf.authorized_holder().to_bytes()),
            root_public_key: hex::encode(root.issuer().to_bytes()),
            depth: leaf.depth(),
            max_depth: leaf.effective_max_depth(),
            terminal: leaf.is_terminal(),
            expires_at: leaf.expires_at().timestamp(),
            tools: leaf.tools(),
            warrant_ids: self.chain.iter().map(|w| w.id().to_string()).collect(),
            can_authorize: self.holder.is_some(),
            clearance: leaf.clearance().map(|c| c.0),
            session_id: leaf.session_id().map(str::to_string),
            agent_id: leaf.agent_id().map(str::to_string),
            issuable_tools: leaf.issuable_tools().map(|t| t.to_vec()),
            max_issue_depth: leaf.max_issue_depth(),
            required_approvers: leaf
                .required_approvers()
                .map(|keys| keys.iter().map(|k| hex::encode(k.to_bytes())).collect()),
            min_approvals: leaf.min_approvals(),
            approval_gated_tools: crate::sdk_ext::approval_gated_tools(leaf),
        }))
    }
}

/// Message for operations that need the leaf holder's secret on a session
/// that was issued or delegated to someone else.
const NO_HOLDER_SECRET: &str = "TENUO_CONFIGURATION: this session was issued to another holder and cannot sign proof-of-possession here. Send toWire() to that holder; it imports the warrant with sessionFromWire() and its own holder key.";

impl SdkSession {
    pub(crate) fn leaf(&self) -> Result<&Warrant, JsError> {
        self.chain
            .last()
            .ok_or_else(|| JsError::new("session chain is empty"))
    }
}

#[wasm_bindgen(js_name = sdkProtocolLimits)]
pub fn sdk_protocol_limits() -> Result<JsValue, JsError> {
    Ok(to_js_value(&ProtocolLimitsDto {
        max_delegation_depth: MAX_DELEGATION_DEPTH,
        max_warrant_ttl_seconds: MAX_WARRANT_TTL_SECS,
        max_approvals: tenuo::meta_envelope::MAX_APPROVALS,
    }))
}

#[wasm_bindgen(js_name = sdkInspectWarrant)]
pub fn sdk_inspect_warrant(wire: &str) -> Result<JsValue, JsError> {
    init_panic_hook();
    let warrant = parse_warrant(wire)?;
    Ok(inspect_js(&warrant))
}

/// Decode a warrant chain (stack string, single token, or token array), root
/// first. Not authorization: no trusted root, linkage, expiry, or revocation check.
#[wasm_bindgen(js_name = sdkDecodeChain)]
pub fn sdk_decode_chain(warrants: JsValue) -> Result<JsValue, JsError> {
    init_panic_hook();
    let chain = parse_presented_chain(&warrants)?;
    if chain.is_empty() {
        return Err(JsError::new("warrant chain must not be empty"));
    }
    let decoded = chain
        .iter()
        .map(inspect_chain_warrant)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| JsError::new(&format!("failed to inspect chain: {e}")))?;
    // JSON numbers cannot retain every protocol i64. Reject rather than silently
    // changing signed policy values during JSON.parse in JavaScript.
    for warrant in &decoded {
        check_inspection_integer_precision(warrant).map_err(|e| JsError::new(&e))?;
    }
    // JSON.parse defines own data properties, including __proto__. The generic
    // map serializer uses property assignment and can lose signed policy keys.
    let json = serde_json::to_string(&decoded)
        .map_err(|e| JsError::new(&format!("failed to serialize chain: {e}")))?;
    js_sys::JSON::parse(&json).map_err(|_| JsError::new("failed to parse decoded chain JSON"))
}

fn check_inspection_integer_precision(value: &serde_json::Value) -> Result<(), String> {
    const MAX_SAFE: i64 = 9_007_199_254_740_991;
    match value {
        serde_json::Value::Number(number) => {
            let unsafe_integer = number
                .as_i64()
                .is_some_and(|n| !(-MAX_SAFE..=MAX_SAFE).contains(&n))
                || number.as_u64().is_some_and(|n| n > MAX_SAFE as u64);
            if unsafe_integer {
                return Err(format!(
                    "inspection cannot represent integer {number} exactly in JavaScript"
                ));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                check_inspection_integer_precision(item)?;
            }
        }
        serde_json::Value::Object(fields) => {
            for field in fields.values() {
                check_inspection_integer_precision(field)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn inspect_chain_warrant(warrant: &Warrant) -> Result<serde_json::Value, serde_json::Error> {
    let mut decoded = serde_json::to_value(crate::extract_decoded_warrant(warrant))?;
    // The explorer's legacy readable map omits constraint-set rules and some
    // constraint fields. SDK inspection must retain the core serialization.
    decoded["capabilities"] = match warrant.capabilities() {
        Some(capabilities) => serde_json::to_value(capabilities)?,
        None => serde_json::json!({}),
    };
    decoded["constraint_bounds"] = serde_json::to_value(warrant.constraint_bounds())?;
    // Chrono accessors fall back to the epoch outside their date range.
    // Inspection must retain the signed integers before checking JS precision.
    decoded["issued_at"] = serde_json::json!(warrant.payload.issued_at);
    decoded["expires_at"] = serde_json::json!(warrant.payload.expires_at);
    Ok(decoded)
}

/// Diagnose all capability-constraint failures without authorizing the call.
#[wasm_bindgen(js_name = sdkDiagnoseConstraints)]
pub fn sdk_diagnose_constraints(
    wire: &str,
    tool: &str,
    args_json: JsValue,
) -> Result<JsValue, JsError> {
    init_panic_hook();
    let warrant = parse_warrant(wire)?;
    let args = canonical_args(&args_json).map_err(|e| JsError::new(&e))?;
    let constraints = constraint_view(&args);
    let diagnostics = warrant
        .diagnose_constraints(tool, &constraints)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(to_js_value(&diagnostics))
}

#[wasm_bindgen(js_name = sdkInspectParts)]
pub fn sdk_inspect_parts(payload_hex: &str, signature_hex: &str) -> Result<JsValue, JsError> {
    init_panic_hook();
    let warrant = warrant_from_parts(payload_hex, signature_hex)?;
    Ok(inspect_js(&warrant))
}

/// Public key (hex) for a 32-byte Ed25519 holder secret. What an agent hands
/// to whoever will issue or delegate a warrant to it.
#[wasm_bindgen(js_name = sdkPublicKeyFromHolderKey)]
pub fn sdk_public_key_from_holder_key(holder_secret: &[u8]) -> Result<String, JsError> {
    init_panic_hook();
    let holder = parse_holder_secret(holder_secret)?;
    Ok(hex::encode(holder.public_key().to_bytes()))
}

/// Test / host seam. Signs an SRL with a provided issuer secret. Does not load it.
#[wasm_bindgen(js_name = sdkSignRevocationList)]
pub fn sdk_sign_revocation_list(ids: JsValue, issuer_secret: &[u8]) -> Result<String, JsError> {
    init_panic_hook();
    let issuer = parse_holder_secret(issuer_secret)?;
    sign_srl_hex(ids, &issuer)
}

/// Test seam. Signs the published generator envelope (not the in-memory SRL codec).
#[wasm_bindgen(js_name = sdkSignPublishedRevocationList)]
pub fn sdk_sign_published_revocation_list(
    ids: JsValue,
    version: u32,
    issuer_secret: &[u8],
) -> Result<String, JsError> {
    init_panic_hook();
    let issuer = parse_holder_secret(issuer_secret)?;
    sign_published_srl_hex(ids, u64::from(version), &issuer)
}

/// Signature authenticity only. Not authorization.
#[wasm_bindgen(js_name = sdkVerifyReceipt)]
pub fn sdk_verify_receipt(wire: &str) -> Result<JsValue, JsError> {
    init_panic_hook();
    let bytes = parse_srl_bytes(wire)?;
    let receipt: Receipt = ciborium::from_reader(bytes.as_slice())
        .map_err(|e| JsError::new(&format!("invalid receipt: {e}")))?;
    let payload = receipt
        .verify_signature()
        .map_err(|e| JsError::new(&format!("receipt signature does not verify: {e}")))?;
    Ok(to_js_value(&ReceiptInspectDto {
        authentic: true,
        signer_key: hex::encode(receipt.signer_key.to_bytes()),
        outcome: match payload.outcome {
            tenuo::receipt::Outcome::Allow => "allow".into(),
            tenuo::receipt::Outcome::Deny => "deny".into(),
        },
        action: payload.action,
        decision_code: payload.decision_code,
        request_id: payload.request_id,
        srl_version: payload.srl_version,
        srl_hash: payload.srl_hash.map(hex::encode),
        request_hash: payload.request_hash.map(hex::encode),
        policy_definition_hash: payload.policy_definition_hash.map(hex::encode),
        prev_receipt_hash: payload.prev_receipt_hash.map(hex::encode),
        trusted_roots_hash: payload.trusted_roots_hash.map(hex::encode),
    }))
}

#[derive(Serialize)]
struct ReceiptChainDto {
    /// Hex key the receipt is signed under. Membership in the verifier's
    /// authorizer set is the caller's check — this function has no opinion on
    /// who is a legitimate signer.
    signer_key: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision_code: Option<String>,
    timestamp: i64,
    /// The embedded chain verifies to one of the supplied roots at the
    /// receipt's decision instant.
    chain_valid: bool,
    /// Canonical error name when the chain does not verify.
    #[serde(skip_serializing_if = "Option::is_none")]
    chain_error: Option<String>,
    /// Deny receipts only: the chain failure matches the stated decision_code,
    /// so the embedded authority independently corroborates the refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    corroborates_denial: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    leaf_holder: Option<String>,
}

/// Verify a receipt's embedded warrant chain against trusted roots, at the
/// receipt's own decision instant.
///
/// This is the root-anchored half of receipt verification: it needs no trust
/// in `signer_key` at all, because the chain is signed by the root and the
/// holder, not by the enforcement point. The signature over the receipt is
/// still checked first — an unauthenticated payload is never parsed into a
/// chain to verify.
///
/// A deny receipt whose chain fails with the same error it states is
/// *corroborated*: the embedded authority independently supports the refusal.
/// A deny whose chain verifies is not inconsistent — constraint and
/// possession failures deny over a valid chain, and chain-level verification
/// does not evaluate those.
#[wasm_bindgen(js_name = sdkVerifyReceiptChain)]
pub fn sdk_verify_receipt_chain(wire: &str, roots: JsValue) -> Result<JsValue, JsError> {
    init_panic_hook();
    let root_hexes: Vec<String> = serde_wasm_bindgen::from_value(roots)
        .map_err(|e| JsError::new(&format!("roots must be an array of hex keys: {e}")))?;
    if root_hexes.is_empty() {
        return Err(JsError::new("at least one trusted root is required"));
    }
    let mut authorizer = Authorizer::new();
    for hex_key in &root_hexes {
        authorizer = authorizer.with_trusted_root(parse_public_key_hex(hex_key)?);
    }

    let bytes = parse_srl_bytes(wire)?;
    let receipt: Receipt = ciborium::from_reader(bytes.as_slice())
        .map_err(|e| JsError::new(&format!("invalid receipt: {e}")))?;
    let payload = receipt
        .verify_signature()
        .map_err(|e| JsError::new(&format!("receipt signature does not verify: {e}")))?;

    let stack = wire::decode_stack(&payload.warrant_chain)
        .map_err(|e| JsError::new(&format!("embedded warrant chain does not decode: {e}")))?;
    let chain = stack.0;

    let outcome = payload.outcome.as_str().to_string();
    let verification = authorizer.verify_chain_as_of(&chain, payload.timestamp);
    let (chain_valid, chain_error) = match &verification {
        Ok(_) => (true, None),
        Err(e) => (false, Some(e.name().to_string())),
    };
    let corroborates_denial = match (&payload.outcome, &chain_error) {
        (tenuo::receipt::Outcome::Deny, Some(err)) => {
            Some(payload.decision_code.as_deref() == Some(err.as_str()))
        }
        _ => None,
    };

    Ok(to_js_value(&ReceiptChainDto {
        signer_key: hex::encode(receipt.signer_key.to_bytes()),
        outcome,
        decision_code: payload.decision_code,
        timestamp: payload.timestamp,
        chain_valid,
        chain_error,
        corroborates_denial,
        root_issuer: chain.first().map(|w| hex::encode(w.issuer().to_bytes())),
        leaf_holder: chain
            .last()
            .map(|w| hex::encode(w.authorized_holder().to_bytes())),
    }))
}

/// Test / host seam. Signs a SignedApproval envelope; does not authorize.
#[wasm_bindgen(js_name = sdkSignApproval)]
pub fn sdk_sign_approval(
    session: &SdkSession,
    tool: &str,
    args_json: JsValue,
    approver_secret: &[u8],
    external_id: &str,
    as_of: Option<f64>,
) -> Result<String, JsError> {
    init_panic_hook();
    let leaf = session.leaf()?;
    let args = js_to_args(&args_json).map_err(|e| JsError::new(&e))?;
    let approver = parse_holder_secret(approver_secret)?;
    let now = as_of
        .map(|t| t as i64)
        .unwrap_or_else(|| Utc::now().timestamp());
    if now < 0 {
        return Err(JsError::new("asOf must be a non-negative unix timestamp"));
    }
    let approved_at = now as u64;
    let warrant_expires = leaf.expires_at().timestamp().max(0) as u64;
    let expires_at = warrant_expires.min(approved_at.saturating_add(3600));
    let request_hash = compute_request_hash(
        &leaf.id().to_string(),
        tool,
        &args,
        Some(leaf.authorized_holder()),
    );
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&now.to_le_bytes());
    nonce[8..].copy_from_slice(&approver.public_key().to_bytes()[..8]);
    let payload = ApprovalPayload {
        version: 1,
        request_hash,
        nonce,
        external_id: if external_id.is_empty() {
            "test-approver".into()
        } else {
            external_id.to_string()
        },
        approved_at,
        expires_at,
        extensions: None,
    };
    let signed = SignedApproval::create(payload, &approver);
    let mut buf = Vec::new();
    ciborium::into_writer(&signed, &mut buf)
        .map_err(|e| JsError::new(&format!("failed to encode SignedApproval: {e}")))?;
    Ok(hex::encode(buf))
}

impl SdkContext {
    fn authorize_inner(
        &self,
        session: &SdkSession,
        tool: &str,
        args_json: JsValue,
        approvals_json: JsValue,
        tool_allow: JsValue,
        as_of: Option<i64>,
        request_id: Option<String>,
    ) -> JsValue {
        init_panic_hook();
        let timestamp = as_of.unwrap_or_else(|| Utc::now().timestamp());
        // The host's own identifier when it has one, so a receipt can be
        // matched against its logs. The derived fallback is a correlation aid,
        // not an identity: repeats within a second collide, which is why
        // distinguishing them is the chain link's job.
        let request_id = request_id.unwrap_or_else(|| format!("{tool}:{timestamp}"));
        let policy_hash = policy_digest(&tool_allow);
        // Filled once the leaf and arguments resolve. Stays None when the
        // arguments could not be canonicalized — a receipt must not claim to
        // commit to arguments it never parsed.
        let mut request_hash: Option<[u8; 32]> = None;

        let args = match canonical_args(&args_json) {
            Ok(a) => a,
            Err(e) => {
                return self.finish_decision(
                    &session.chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CANONICALIZATION".into()),
                        field: None,
                        message: Some(e),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("canonicalization"),
                )
            }
        };

        let leaf = match session.leaf() {
            Ok(w) => w,
            Err(e) => {
                return self.finish_decision(
                    &session.chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CONFIGURATION".into()),
                        field: None,
                        message: Some(format!("{e:?}")),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("configuration"),
                )
            }
        };

        request_hash = Some(compute_request_hash(
            &leaf.id().to_string(),
            tool,
            &args,
            Some(leaf.authorized_holder()),
        ));

        let holder = match session.holder.as_ref() {
            Some(h) => h,
            None => {
                return self.finish_decision(
                    &session.chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CONFIGURATION".into()),
                        field: None,
                        message: Some(NO_HOLDER_SECRET.into()),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("configuration"),
                )
            }
        };

        let signature = match as_of {
            Some(t) => leaf.sign_with_timestamp(holder, tool, &args, Some(t)),
            None => leaf.sign(holder, tool, &args),
        };
        let signature = match signature {
            Ok(s) => s,
            Err(e) => {
                return self.finish_decision(
                    &session.chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    deny_from_error(&e),
                    None,
                    false,
                    Some(e.name()),
                )
            }
        };

        let approvals = match parse_approvals(&approvals_json) {
            Ok(a) => a,
            Err(e) => {
                return self.finish_decision(
                    &session.chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CANONICALIZATION".into()),
                        field: None,
                        message: Some(e),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    Some(&signature),
                    false,
                    Some("canonicalization"),
                )
            }
        };

        let constraints = constraint_view(&args);
        let result = match as_of {
            Some(t) => self.authorizer.check_chain_with_pop_args_as_of(
                &session.chain,
                tool,
                &args,
                &constraints,
                Some(&signature),
                &approvals,
                t,
            ),
            None => self.authorizer.check_chain_with_pop_args(
                &session.chain,
                tool,
                &args,
                &constraints,
                Some(&signature),
                &approvals,
            ),
        };

        match result {
            Ok(_) => {
                if let Err(e) = apply_tool_ceiling(&tool_allow, &constraints) {
                    return self.finish_decision(
                        &session.chain,
                        tool,
                        timestamp,
                        &request_id,
                        request_hash,
                        policy_hash,
                        deny_from_error(&e),
                        Some(&signature),
                        true,
                        Some(e.name()),
                    );
                }
                let mut obj = serde_json::Map::new();
                for (k, v) in &args {
                    obj.insert(k.clone(), cv_to_json(v));
                }
                self.finish_decision(
                    &session.chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "allow".into(),
                        code: None,
                        field: None,
                        message: None,
                        args: Some(serde_json::Value::Object(obj)),
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    Some(&signature),
                    true,
                    None,
                )
            }
            Err(e) => self.finish_decision(
                &session.chain,
                tool,
                timestamp,
                &request_id,
                request_hash,
                policy_hash,
                deny_from_error(&e),
                Some(&signature),
                pop_established_before_error(&e),
                Some(e.name()),
            ),
        }
    }

    fn authorize_presented_inner(
        &self,
        warrants: JsValue,
        tool: &str,
        args_json: JsValue,
        pop: &str,
        approvals_json: JsValue,
        tool_allow: JsValue,
        as_of: Option<i64>,
        request_id: Option<String>,
        defaults_json: Option<String>,
    ) -> JsValue {
        init_panic_hook();
        let timestamp = as_of.unwrap_or_else(|| Utc::now().timestamp());
        // The host's own identifier when it has one, so a receipt can be
        // matched against its logs. The derived fallback is a correlation aid,
        // not an identity: repeats within a second collide, which is why
        // distinguishing them is the chain link's job.
        let request_id = request_id.unwrap_or_else(|| format!("{tool}:{timestamp}"));
        let policy_hash = policy_digest(&tool_allow);
        // Filled once the leaf and arguments resolve. Stays None when the
        // arguments could not be canonicalized — a receipt must not claim to
        // commit to arguments it never parsed.
        let mut request_hash: Option<[u8; 32]> = None;
        let empty: Vec<Warrant> = Vec::new();

        let chain = match parse_presented_chain(&warrants) {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => {
                return self.finish_decision(
                    &empty,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CONFIGURATION".into()),
                        field: None,
                        message: Some("warrant chain must not be empty".into()),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("configuration"),
                )
            }
            Err(e) => {
                return self.finish_decision(
                    &empty,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CHAIN_INVALID".into()),
                        field: None,
                        message: Some(format!("{e:?}")),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("chain-broken"),
                )
            }
        };

        let args = match canonical_args(&args_json) {
            Ok(a) => a,
            Err(e) => {
                return self.finish_decision(
                    &chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CANONICALIZATION".into()),
                        field: None,
                        message: Some(e),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("canonicalization"),
                )
            }
        };

        // Key 7 for the presented path too: without it an MCP-host receipt
        // records that a decision happened but not what it was made over.
        if let Some(leaf) = chain.last() {
            request_hash = Some(compute_request_hash(
                &leaf.id().to_string(),
                tool,
                &args,
                Some(leaf.authorized_holder()),
            ));
        }

        let signature = match parse_pop_signature(pop) {
            Ok(s) => s,
            Err(e) => {
                return self.finish_decision(
                    &chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_INVALID_POP".into()),
                        field: None,
                        message: Some(e),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    None,
                    false,
                    Some("pop-signature-invalid"),
                )
            }
        };

        let approvals = match parse_approvals(&approvals_json) {
            Ok(a) => a,
            Err(e) => {
                return self.finish_decision(
                    &chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "deny".into(),
                        code: Some("TENUO_CANONICALIZATION".into()),
                        field: None,
                        message: Some(e),
                        args: None,
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    Some(&signature),
                    false,
                    Some("canonicalization"),
                )
            }
        };

        let mut constraints = constraint_view(&args);
        if let Some(defaults_json) = defaults_json {
            let defaults = match canonical_args(&JsValue::from_str(&defaults_json)) {
                Ok(defaults) => defaults,
                Err(e) => {
                    return self.finish_decision(
                        &chain,
                        tool,
                        timestamp,
                        &request_id,
                        request_hash,
                        policy_hash,
                        DecisionDto {
                            outcome: "deny".into(),
                            code: Some("TENUO_CANONICALIZATION".into()),
                            field: None,
                            message: Some(e),
                            args: None,
                            tool: None,
                            required: None,
                            received: None,
                            receipt: None,
                        },
                        Some(&signature),
                        false,
                        Some("canonicalization"),
                    )
                }
            };
            // Match Python: required fields still have to be sent, and only
            // defaults of fields the leaf marks optional join the checked view.
            // PoP and approval hashes continue to cover the original call.
            for field in chain.last().expect("nonempty chain").optional_fields(tool) {
                if !args.contains_key(field) {
                    if let Some(value) = defaults.get(field) {
                        if !matches!(value, ConstraintValue::Null) {
                            constraints.insert(field.to_owned(), value.clone());
                        }
                    }
                }
            }
        }
        let result = match as_of {
            Some(t) => self.authorizer.check_chain_with_pop_args_as_of(
                &chain,
                tool,
                &args,
                &constraints,
                Some(&signature),
                &approvals,
                t,
            ),
            None => self.authorizer.check_chain_with_pop_args(
                &chain,
                tool,
                &args,
                &constraints,
                Some(&signature),
                &approvals,
            ),
        };

        match result {
            Ok(_) => {
                if let Err(e) = apply_tool_ceiling(&tool_allow, &constraints) {
                    return self.finish_decision(
                        &chain,
                        tool,
                        timestamp,
                        &request_id,
                        request_hash,
                        policy_hash,
                        deny_from_error(&e),
                        Some(&signature),
                        true,
                        Some(e.name()),
                    );
                }
                let mut obj = serde_json::Map::new();
                for (k, v) in &args {
                    obj.insert(k.clone(), cv_to_json(v));
                }
                self.finish_decision(
                    &chain,
                    tool,
                    timestamp,
                    &request_id,
                    request_hash,
                    policy_hash,
                    DecisionDto {
                        outcome: "allow".into(),
                        code: None,
                        field: None,
                        message: None,
                        args: Some(serde_json::Value::Object(obj)),
                        tool: None,
                        required: None,
                        received: None,
                        receipt: None,
                    },
                    Some(&signature),
                    true,
                    None,
                )
            }
            Err(e) => self.finish_decision(
                &chain,
                tool,
                timestamp,
                &request_id,
                request_hash,
                policy_hash,
                deny_from_error(&e),
                Some(&signature),
                pop_established_before_error(&e),
                Some(e.name()),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_decision(
        &self,
        chain: &[Warrant],
        tool: &str,
        timestamp: i64,
        request_id: &str,
        request_hash: Option<[u8; 32]>,
        policy_hash: Option<[u8; 32]>,
        mut dto: DecisionDto,
        pop: Option<&Signature>,
        after_pop: bool,
        decision_code: Option<&str>,
    ) -> JsValue {
        let emitted = encode_receipt(
            &self.receipt_signer,
            chain,
            tool,
            timestamp,
            request_id,
            dto.outcome == "allow",
            after_pop,
            pop,
            decision_code,
            self.srl_commitment,
            request_hash,
            policy_hash,
            self.trusted_roots_hash,
            self.last_receipt_hash.get(),
        );
        // Advance the chain only on a receipt that was actually emitted; a
        // failure to encode must not silently break every later link.
        if let Some((wire, link)) = emitted {
            self.last_receipt_hash.set(Some(link));
            dto.receipt = Some(wire);
        }
        to_js(&dto)
    }
}

#[derive(serde::Deserialize)]
struct RequireApprovalDto {
    approvers: Vec<String>,
    min: u32,
    #[serde(default)]
    tools: Option<Vec<String>>,
}

fn apply_require_approval(
    mut builder: tenuo::WarrantBuilder,
    require_json: &JsValue,
    allow_tools: &[String],
) -> Result<tenuo::WarrantBuilder, JsError> {
    if require_json.is_null() || require_json.is_undefined() {
        return Ok(builder);
    }
    let require: RequireApprovalDto = serde_wasm_bindgen::from_value(require_json.clone())
        .map_err(|e| JsError::new(&format!("invalid requireApproval: {e}")))?;
    if require.approvers.is_empty() {
        return Err(JsError::new("requireApproval.approvers must not be empty"));
    }
    if require.min == 0 {
        return Err(JsError::new("requireApproval.min must be at least 1"));
    }
    let mut keys = Vec::with_capacity(require.approvers.len());
    for hex in &require.approvers {
        keys.push(parse_public_key_hex(hex)?);
    }
    builder = builder.required_approvers(keys).min_approvals(require.min);

    let gated = require.tools.unwrap_or_else(|| allow_tools.to_vec());
    if gated.is_empty() {
        return Err(JsError::new(
            "requireApproval.tools must name at least one capability",
        ));
    }
    let mut gates = ApprovalGateMap::new();
    for tool in gated {
        gates.insert(tool, ToolApprovalGate::whole_tool());
    }
    let encoded = encode_approval_gate_map(&gates)
        .map_err(|e| JsError::new(&format!("failed to encode approval gates: {e}")))?;
    Ok(builder.extension(APPROVAL_GATE_EXTENSION_KEY, encoded))
}

pub(crate) fn parse_approvals(value: &JsValue) -> Result<Vec<SignedApproval>, String> {
    if value.is_null() || value.is_undefined() {
        return Ok(Vec::new());
    }
    if !js_sys::Array::is_array(value) {
        return Err("approvals must be an array of SignedApproval envelopes".into());
    }
    // Array::from would copy all elements before the budget check.
    let arr = value.unchecked_ref::<js_sys::Array>();
    if arr.length() as usize > tenuo::meta_envelope::MAX_APPROVALS {
        return Err("too many approvals".into());
    }
    let mut out = Vec::with_capacity(arr.length() as usize);
    for i in 0..arr.length() {
        out.push(parse_one_approval(&arr.get(i))?);
    }
    Ok(out)
}

pub(crate) fn bounded_approval_text(value: &JsValue) -> Result<String, String> {
    if !value.is_string() {
        return Err("approvals must be array of base64 strings".into());
    }
    // Check UTF-16 length on the borrowed JS value before copying into Rust.
    if value.unchecked_ref::<js_sys::JsString>().length() as usize
        > tenuo::meta_envelope::APPROVAL_STRING_MAX
    {
        return Err("approval exceeds size limit".into());
    }
    let text = value.as_string().ok_or("approval must be a string")?;
    // Non-ASCII input can take more UTF-8 bytes than UTF-16 code units.
    if text.len() > tenuo::meta_envelope::APPROVAL_STRING_MAX {
        return Err("approval exceeds size limit".into());
    }
    Ok(text)
}

pub(crate) fn parse_one_approval(value: &JsValue) -> Result<SignedApproval, String> {
    if value.is_string() {
        return signed_approval_from_text(&bounded_approval_text(value)?);
    }
    if js_sys::Uint8Array::instanceof(value) {
        let bytes = value.unchecked_ref::<js_sys::Uint8Array>();
        if bytes.length() as usize > tenuo::meta_envelope::APPROVAL_STRING_MAX {
            return Err("approval exceeds size limit".into());
        }
        let mut buf = vec![0u8; bytes.length() as usize];
        bytes.copy_to(&mut buf);
        return signed_approval_from_bytes(&buf);
    }
    Err("each approval must be hex, base64, or bytes".into())
}

pub(crate) fn signed_approval_from_text(text: &str) -> Result<SignedApproval, String> {
    if text.len() > tenuo::meta_envelope::APPROVAL_STRING_MAX {
        return Err("approval exceeds size limit".into());
    }
    // The MCP alphabets, whitespace policy, size limits and CBOR decoding
    // live in the core. Hex remains an SDK import convenience only.
    if let Ok(approval) = tenuo::meta_envelope::decode_approval(text) {
        return Ok(approval);
    }
    let trimmed = text.trim();
    if let Ok(bytes) = parse_hex(trimmed) {
        if let Ok(approval) = signed_approval_from_bytes(&bytes) {
            return Ok(approval);
        }
    }
    Err("approval is not valid hex or base64 SignedApproval CBOR".into())
}

pub(crate) fn signed_approval_from_bytes(bytes: &[u8]) -> Result<SignedApproval, String> {
    ciborium::from_reader(bytes).map_err(|e| format!("invalid SignedApproval: {e}"))
}

/// Wire vocabulary for constraint expressions: the `{ kind, ... }` objects
/// the TypeScript builders emit and that JSON/YAML policies, approval gates,
/// `constraintBounds`, and `narrow()` all feed through `constraint_from_expr`.
///
/// One definition drives kind dispatch, the keys each kind accepts, and the
/// type each value must have. A key the kind does not know or a value of the
/// wrong type is an error, never silently dropped: dropping `allowDomains`
/// or reading `min: "10"` as absent would widen authority.
#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum ConstraintExpr {
    #[serde(rename = "under", rename_all = "camelCase")]
    Under {
        root: String,
        case_sensitive: Option<bool>,
        allow_equal: Option<bool>,
    },
    #[serde(rename = "email")]
    Email { domain: String },
    #[serde(rename = "max")]
    Max { value: f64 },
    #[serde(rename = "min")]
    Min { value: f64 },
    #[serde(rename = "range", rename_all = "camelCase")]
    Range {
        min: Option<f64>,
        max: Option<f64>,
        min_exclusive: Option<bool>,
        max_exclusive: Option<bool>,
    },
    #[serde(rename = "oneOf")]
    OneOf { values: Vec<String> },
    #[serde(rename = "notOneOf")]
    NotOneOf { values: Vec<String> },
    #[serde(rename = "pattern")]
    Pattern { pattern: String },
    #[serde(rename = "regex")]
    Regex { source: String },
    #[serde(rename = "exact")]
    Exact { value: serde_json::Value },
    #[serde(rename = "wildcard")]
    Wildcard {},
    #[serde(rename = "cidr")]
    Cidr { network: String },
    #[serde(rename = "urlPattern")]
    UrlPattern { pattern: String },
    #[serde(rename = "urlSafe", rename_all = "camelCase")]
    UrlSafe {
        schemes: Option<Vec<String>>,
        allow_domains: Option<Vec<String>>,
        deny_domains: Option<Vec<String>>,
    },
    #[serde(rename = "shlex")]
    Shlex { allow: Vec<String> },
    #[serde(rename = "contains")]
    Contains { values: Vec<serde_json::Value> },
    #[serde(rename = "subset")]
    Subset { values: Vec<serde_json::Value> },
    #[serde(rename = "anyOf")]
    AnyOf { constraints: Vec<serde_json::Value> },
    #[serde(rename = "all")]
    All { constraints: Vec<serde_json::Value> },
    #[serde(rename = "not")]
    Not { constraint: serde_json::Value },
    #[serde(rename = "cel")]
    Cel { expression: String },
}

fn value_list(values: &[serde_json::Value]) -> Result<Vec<ConstraintValue>, String> {
    let mut budget = InputBudget::default();
    values
        .iter()
        .map(|v| json_to_cv(v, 0, &mut budget))
        .collect()
}

fn inner_list(kind: &str, items: &[serde_json::Value]) -> Result<Vec<Constraint>, String> {
    if items.is_empty() {
        return Err(format!("{kind} requires at least one constraint"));
    }
    items.iter().map(constraint_from_expr).collect()
}

pub(crate) fn constraint_from_expr(expr: &serde_json::Value) -> Result<Constraint, String> {
    let kind = expr
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or("constraint is missing kind")?;
    let parsed: ConstraintExpr = serde_json::from_value(expr.clone()).map_err(|e| {
        let message = e.to_string();
        if message.starts_with("unknown variant") {
            format!("unknown constraint kind '{kind}'")
        } else {
            format!("{kind}: {message}")
        }
    })?;
    match parsed {
        ConstraintExpr::Under {
            root,
            case_sensitive: None,
            allow_equal: None,
        } => Ok(Subpath::new(&root).map_err(|e| e.to_string())?.into()),
        ConstraintExpr::Under {
            root,
            case_sensitive,
            allow_equal,
        } => Ok(Subpath::with_options(
            &root,
            case_sensitive.unwrap_or(true),
            allow_equal.unwrap_or(true),
        )
        .map_err(|e| e.to_string())?
        .into()),
        ConstraintExpr::Email { domain } => {
            if domain.is_empty() || domain.contains('@') {
                return Err("email domain must be a hostname, not an address".into());
            }
            Ok(Pattern::new(&format!("*@{domain}"))
                .map_err(|e| e.to_string())?
                .into())
        }
        ConstraintExpr::Max { value } => Ok(Range::new(None, Some(value))
            .map_err(|e| e.to_string())?
            .into()),
        ConstraintExpr::Min { value } => Ok(Range::new(Some(value), None)
            .map_err(|e| e.to_string())?
            .into()),
        ConstraintExpr::Range {
            min,
            max,
            min_exclusive,
            max_exclusive,
        } => {
            if min.is_none() && max.is_none() {
                return Err("range requires min, max, or both".into());
            }
            let mut range = Range::new(min, max).map_err(|e| e.to_string())?;
            if min_exclusive == Some(true) {
                range = range.min_exclusive();
            }
            if max_exclusive == Some(true) {
                range = range.max_exclusive();
            }
            Ok(range.into())
        }
        ConstraintExpr::OneOf { values } => Ok(OneOf::new(values).into()),
        ConstraintExpr::NotOneOf { values } => Ok(NotOneOf::new(values).into()),
        ConstraintExpr::Pattern { pattern } => {
            Ok(Pattern::new(&pattern).map_err(|e| e.to_string())?.into())
        }
        ConstraintExpr::Regex { source } => Ok(RegexConstraint::new(&source)
            .map_err(|e| e.to_string())?
            .into()),
        ConstraintExpr::Exact { value } => {
            let cv = json_to_cv(&value, 0, &mut InputBudget::default())?;
            Ok(Exact::new(cv).into())
        }
        ConstraintExpr::Wildcard {} => Ok(Wildcard::new().into()),
        ConstraintExpr::Cidr { network } => {
            Ok(Cidr::new(&network).map_err(|e| e.to_string())?.into())
        }
        ConstraintExpr::UrlPattern { pattern } => {
            Ok(UrlPattern::new(&pattern).map_err(|e| e.to_string())?.into())
        }
        ConstraintExpr::UrlSafe {
            schemes,
            allow_domains,
            deny_domains,
        } => {
            let mut safe = UrlSafe::new();
            if let Some(schemes) = schemes {
                if schemes.is_empty() {
                    return Err("urlSafe schemes must not be empty".into());
                }
                safe.schemes = schemes;
            }
            if allow_domains.is_some() {
                safe.allow_domains = allow_domains;
            }
            if deny_domains.is_some() {
                safe.deny_domains = deny_domains;
            }
            Ok(safe.into())
        }
        ConstraintExpr::Shlex { allow } => {
            if allow.is_empty() {
                return Err("shlex requires at least one allowed command".into());
            }
            Ok(Shlex::new(allow).into())
        }
        ConstraintExpr::Contains { values } => Ok(Contains::new(value_list(&values)?).into()),
        ConstraintExpr::Subset { values } => Ok(Subset::new(value_list(&values)?).into()),
        ConstraintExpr::AnyOf { constraints } => {
            Ok(Any::new(inner_list("anyOf", &constraints)?).into())
        }
        ConstraintExpr::All { constraints } => {
            Ok(All::new(inner_list("all", &constraints)?).into())
        }
        ConstraintExpr::Not { constraint } => {
            Ok(Not::new(constraint_from_expr(&constraint)?).into())
        }
        ConstraintExpr::Cel { expression } => {
            if expression.trim().is_empty() {
                return Err("cel expression must not be empty".into());
            }
            Ok(CelConstraint::new(&expression).into())
        }
    }
}

pub(crate) fn json_to_cv(
    value: &serde_json::Value,
    depth: u32,
    budget: &mut InputBudget,
) -> Result<ConstraintValue, String> {
    if depth > MAX_CONSTRAINT_DEPTH {
        return Err(format!(
            "value nesting exceeds maximum depth {MAX_CONSTRAINT_DEPTH}"
        ));
    }
    budget.charge_node()?;
    match value {
        serde_json::Value::Null => Ok(ConstraintValue::Null),
        serde_json::Value::Bool(b) => Ok(ConstraintValue::Boolean(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(ConstraintValue::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(ConstraintValue::Float(f))
            } else {
                Err("number is not a finite ConstraintValue".into())
            }
        }
        serde_json::Value::String(s) => {
            reject_string_budget(s.len())?;
            budget.charge_value(s.len())?;
            Ok(ConstraintValue::String(s.clone()))
        }
        serde_json::Value::Array(xs) => {
            reject_collection_budget(xs.len())?;
            let mut vals = Vec::with_capacity(xs.len());
            for v in xs {
                vals.push(json_to_cv(v, depth + 1, budget)?);
            }
            Ok(ConstraintValue::List(vals))
        }
        serde_json::Value::Object(map) => {
            reject_collection_budget(map.len())?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                budget.charge_key(k.len())?;
                out.insert(k.clone(), json_to_cv(v, depth + 1, budget)?);
            }
            Ok(ConstraintValue::Object(out))
        }
    }
}

pub(crate) fn js_to_args(value: &JsValue) -> Result<HashMap<String, ConstraintValue>, String> {
    if value.is_null() || value.is_undefined() {
        return Ok(HashMap::new());
    }
    if js_sys::Array::is_array(value) || !value.is_object() {
        return Err("arguments must be a plain object".into());
    }
    let obj = js_sys::Object::from(value.clone());
    let keys = js_sys::Object::keys(&obj);
    if keys.length() as usize > MAX_ARG_KEYS {
        return Err(format!("arguments exceed maximum of {MAX_ARG_KEYS} keys"));
    }
    let mut budget = InputBudget::default();
    budget.charge_node()?;
    let mut out = HashMap::new();
    for i in 0..keys.length() {
        let key_js = keys.get(i);
        let key = key_js
            .as_string()
            .ok_or_else(|| "argument keys must be strings".to_string())?;
        budget.charge_key(key.len())?;
        let v = js_sys::Reflect::get(&obj, &key_js)
            .map_err(|_| format!("failed to read argument '{key}'"))?;
        if v.is_undefined() {
            return Err(format!(
                "undefined is not allowed for '{key}' (omit the field instead)"
            ));
        }
        if v.js_typeof().as_string().as_deref() == Some("function") {
            return Err(format!("functions are not allowed for '{key}'"));
        }
        if v.js_typeof().as_string().as_deref() == Some("bigint") {
            return Err(format!("bigint is not a ConstraintValue ('{key}')"));
        }
        if v.js_typeof().as_string().as_deref() == Some("symbol") {
            return Err(format!("symbols are not allowed for '{key}'"));
        }
        out.insert(key, js_to_cv(&v, 0, &mut budget)?);
    }
    Ok(out)
}

fn js_to_cv(
    value: &JsValue,
    depth: u32,
    budget: &mut InputBudget,
) -> Result<ConstraintValue, String> {
    if depth > MAX_CONSTRAINT_DEPTH {
        return Err(format!(
            "argument nesting exceeds maximum depth {MAX_CONSTRAINT_DEPTH}"
        ));
    }
    budget.charge_node()?;
    if value.is_null() {
        return Ok(ConstraintValue::Null);
    }
    if let Some(b) = value.as_bool() {
        return Ok(ConstraintValue::Boolean(b));
    }
    if let Some(n) = value.as_f64() {
        if !n.is_finite() {
            return Err("non-finite numbers are not ConstraintValues".into());
        }
        if n.fract() == 0.0 && n >= i64::MIN as f64 && n <= i64::MAX as f64 {
            return Ok(ConstraintValue::Integer(n as i64));
        }
        return Ok(ConstraintValue::Float(n));
    }
    if let Some(s) = value.as_string() {
        reject_string_budget(s.len())?;
        budget.charge_value(s.len())?;
        return Ok(ConstraintValue::String(s));
    }
    if js_sys::Array::is_array(value) {
        let arr = js_sys::Array::from(value);
        reject_collection_budget(arr.length() as usize)?;
        let mut vals = Vec::with_capacity(arr.length() as usize);
        for i in 0..arr.length() {
            vals.push(js_to_cv(&arr.get(i), depth + 1, budget)?);
        }
        return Ok(ConstraintValue::List(vals));
    }
    if value.is_object() {
        let obj = js_sys::Object::from(value.clone());
        let keys = js_sys::Object::keys(&obj);
        reject_collection_budget(keys.length() as usize)?;
        let mut map = BTreeMap::new();
        for i in 0..keys.length() {
            let key_js = keys.get(i);
            let key = key_js
                .as_string()
                .ok_or_else(|| "object keys must be strings".to_string())?;
            budget.charge_key(key.len())?;
            let v = js_sys::Reflect::get(&obj, &key_js)
                .map_err(|_| format!("failed to read '{key}'"))?;
            map.insert(key, js_to_cv(&v, depth + 1, budget)?);
        }
        return Ok(ConstraintValue::Object(map));
    }
    Err("value cannot be represented as a ConstraintValue".into())
}

fn reject_string_budget(len: usize) -> Result<(), String> {
    if len > MAX_WARRANT_SIZE {
        return Err(format!(
            "string exceeds the WASM input budget of {MAX_WARRANT_SIZE} bytes"
        ));
    }
    Ok(())
}

fn reject_collection_budget(len: usize) -> Result<(), String> {
    if len > MAX_COLLECTION_LEN {
        return Err(format!(
            "collection exceeds the WASM input budget of {MAX_COLLECTION_LEN} items"
        ));
    }
    Ok(())
}

fn reject_encoded_budget(input: &str, max: usize, what: &str) -> Result<(), JsError> {
    if input.len() > max {
        return Err(JsError::new(&format!(
            "TENUO_CHAIN_INVALID: {what} exceeds the WASM input budget"
        )));
    }
    Ok(())
}

pub(crate) fn cv_to_json(value: &ConstraintValue) -> serde_json::Value {
    match value {
        ConstraintValue::String(s) => json!(s),
        ConstraintValue::Integer(i) => json!(i),
        ConstraintValue::Float(f) => json!(f),
        ConstraintValue::Boolean(b) => json!(b),
        ConstraintValue::Null => json!(null),
        ConstraintValue::List(xs) => json!(xs.iter().map(cv_to_json).collect::<Vec<_>>()),
        ConstraintValue::Object(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                obj.insert(k.clone(), cv_to_json(v));
            }
            serde_json::Value::Object(obj)
        }
    }
}

pub(crate) fn deny_from_error(e: &Error) -> DecisionDto {
    if let Error::ApprovalRequired { tool, request } = e {
        return DecisionDto {
            outcome: "approval_required".into(),
            code: Some("TENUO_APPROVAL_REQUIRED".into()),
            field: None,
            message: Some(e.to_string()),
            args: None,
            tool: Some(tool.clone()),
            required: Some(request.min_approvals),
            received: Some(0),
            receipt: None,
        };
    }
    if let Error::InsufficientApprovals {
        required, received, ..
    } = e
    {
        return DecisionDto {
            outcome: "deny".into(),
            code: Some("TENUO_INSUFFICIENT_APPROVALS".into()),
            field: None,
            message: Some(e.to_string()),
            args: None,
            tool: None,
            required: Some(*required),
            received: Some(*received),
            receipt: None,
        };
    }

    DecisionDto {
        outcome: "deny".into(),
        code: Some(map_code(e).into()),
        field: error_field(e).map(str::to_string),
        message: Some(e.to_string()),
        args: None,
        tool: None,
        required: None,
        received: None,
        receipt: None,
    }
}

// `IntegerNotInRange` is left out on purpose: it comes from checking a chain's
// links, which happens before the proof is verified, so a receipt for it must
// not claim possession.
fn pop_established_before_error(e: &Error) -> bool {
    matches!(
        e,
        Error::ConstraintNotSatisfied { .. }
            | Error::PathNotContained { .. }
            | Error::InvalidPath { .. }
            | Error::ValueNotInRange { .. }
            | Error::UrlMismatch { .. }
            | Error::UrlNotSafe { .. }
            | Error::ApprovalRequired { .. }
            | Error::InsufficientApprovals { .. }
            | Error::ApprovalExpired { .. }
            | Error::InvalidApproval(_)
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_receipt(
    signer: &SigningKey,
    chain: &[Warrant],
    tool: &str,
    timestamp: i64,
    request_id: &str,
    allowed: bool,
    after_pop: bool,
    pop: Option<&Signature>,
    decision_code: Option<&str>,
    srl_commitment: Option<(Option<u64>, [u8; 32])>,
    request_hash: Option<[u8; 32]>,
    policy_hash: Option<[u8; 32]>,
    trusted_roots_hash: [u8; 32],
    prev_receipt_hash: Option<[u8; 32]>,
) -> Option<(String, [u8; 32])> {
    let warrant_chain = wire::encode_stack(&WarrantStack(chain.to_vec())).unwrap_or_default();
    let mut payload = if allowed {
        let pop = pop?;
        ReceiptPayload::allow(
            warrant_chain,
            tool.to_string(),
            timestamp,
            request_id.to_string(),
            pop.to_bytes(),
        )
    } else if after_pop {
        let pop = pop?;
        ReceiptPayload::deny(
            warrant_chain,
            tool.to_string(),
            timestamp,
            request_id.to_string(),
            decision_code.unwrap_or("denied").to_string(),
            pop.to_bytes(),
        )
    } else {
        ReceiptPayload::deny_before_pop(
            warrant_chain,
            tool.to_string(),
            timestamp,
            request_id.to_string(),
            decision_code.unwrap_or("denied").to_string(),
        )
    };
    if let Some((version, digest)) = srl_commitment {
        payload.srl_version = version;
        payload.srl_hash = Some(digest);
    }
    // Key 7. Without it a receipt records that a decision happened but not what
    // it was made over, which is most of what makes it evidence.
    payload.request_hash = request_hash;
    payload.policy_definition_hash = policy_hash;
    payload.trusted_roots_hash = Some(trusted_roots_hash);
    payload.prev_receipt_hash = prev_receipt_hash;
    let receipt = Receipt::create(&payload, signer).ok()?;
    let link = receipt.digest().ok()?;
    let mut buf = Vec::new();
    ciborium::into_writer(&receipt, &mut buf).ok()?;
    Some((hex::encode(buf), link))
}

/// Commitment to the host ceiling applied to this decision (receipt key 11).
///
/// `None` when no ceiling was supplied, which is a different claim from an
/// empty ceiling: the first says the host imposed nothing, the second says it
/// deliberately imposed an open policy. The encoding is canonical_policy_bytes,
/// so a verifier can reproduce the digest from the same policy.
fn policy_digest(tool_allow: &JsValue) -> Option<[u8; 32]> {
    if tool_allow.is_null() || tool_allow.is_undefined() {
        return None;
    }
    let raw: serde_json::Value = serde_wasm_bindgen::from_value(tool_allow.clone()).ok()?;
    if raw.is_null() {
        return None;
    }
    normalized_policy_digest(&raw)
}

// Compile first so path normalization, defaults and aliases match Python.
fn normalized_policy_digest(raw: &serde_json::Value) -> Option<[u8; 32]> {
    let fields = raw
        .as_object()?
        .iter()
        .map(|(name, expr)| constraint_from_expr(expr).map(|constraint| (name.clone(), constraint)))
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()
        .ok()?;
    tenuo::host_policy::HostPolicy::new(fields)
        .ok()
        .map(|p| p.digest())
}

pub(crate) fn sign_srl_hex(ids: JsValue, issuer: &SigningKey) -> Result<String, JsError> {
    let revoked: Vec<String> = serde_wasm_bindgen::from_value(ids)
        .map_err(|e| JsError::new(&format!("revoked ids must be an array of strings: {e}")))?;
    if revoked.is_empty() {
        return Err(JsError::new(
            "revocation list must name at least one warrant id",
        ));
    }
    let srl = SignedRevocationList::builder()
        .revoke_all(revoked)
        .build(issuer)
        .map_err(|e| JsError::new(&format!("failed to sign revocation list: {e}")))?;
    let bytes = srl
        .to_bytes()
        .map_err(|e| JsError::new(&format!("failed to encode revocation list: {e}")))?;
    Ok(hex::encode(bytes))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PublishedSrlPayload {
    revoked_ids: Vec<String>,
    version: u64,
    issued_at: u64,
    issuer: [u8; 32],
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PublishedSrl {
    payload: PublishedSrlPayload,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

fn published_srl_preimage(payload: &PublishedSrlPayload) -> Result<Vec<u8>, JsError> {
    let mut payload_bytes = Vec::new();
    ciborium::into_writer(payload, &mut payload_bytes)
        .map_err(|e| JsError::new(&format!("failed to encode revocation payload: {e}")))?;
    let mut preimage = Vec::with_capacity(b"tenuo-srl-v1".len() + payload_bytes.len());
    preimage.extend_from_slice(b"tenuo-srl-v1");
    preimage.extend_from_slice(&payload_bytes);
    Ok(preimage)
}

fn sign_published_srl_hex(
    ids: JsValue,
    version: u64,
    issuer: &SigningKey,
) -> Result<String, JsError> {
    let revoked: Vec<String> = serde_wasm_bindgen::from_value(ids)
        .map_err(|e| JsError::new(&format!("revoked ids must be an array of strings: {e}")))?;
    if revoked.is_empty() {
        return Err(JsError::new(
            "revocation list must name at least one warrant id",
        ));
    }
    if version == 0 {
        return Err(JsError::new("revocation list version must be at least 1"));
    }
    let payload = PublishedSrlPayload {
        revoked_ids: revoked,
        version,
        issued_at: Utc::now().timestamp().max(0) as u64,
        issuer: issuer.public_key().to_bytes(),
    };
    let preimage = published_srl_preimage(&payload)?;
    let published = PublishedSrl {
        payload,
        signature: issuer.sign(&preimage).to_bytes().to_vec(),
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&published, &mut bytes)
        .map_err(|e| JsError::new(&format!("failed to encode revocation list: {e}")))?;
    Ok(hex::encode(bytes))
}

fn verify_published_srl(
    bytes: &[u8],
    trusted_roots: &[PublicKey],
) -> Result<PublishedSrlPayload, JsError> {
    let published: PublishedSrl = ciborium::from_reader(bytes)
        .map_err(|e| JsError::new(&format!("invalid revocation list: {e}")))?;
    if published.signature.len() != 64 {
        return Err(JsError::new("revocation list signature must be 64 bytes"));
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&published.signature);
    let signature = Signature::from_bytes(&sig)
        .map_err(|e| JsError::new(&format!("invalid revocation list signature: {e}")))?;

    let preimage = published_srl_preimage(&published.payload)?;
    let issuer = PublicKey::from_bytes(&published.payload.issuer)
        .map_err(|e| JsError::new(&format!("invalid revocation list issuer: {e}")))?;
    if !trusted_roots.iter().any(|root| root == &issuer) {
        return Err(JsError::new(
            "revocation list is not signed by a trusted root",
        ));
    }
    issuer
        .verify(&preimage, &signature)
        .map_err(|e| JsError::new(&format!("revocation list signature does not verify: {e}")))?;
    if published.payload.revoked_ids.is_empty() {
        return Err(JsError::new(
            "revocation list must name at least one warrant id",
        ));
    }
    Ok(published.payload)
}

pub(crate) fn parse_srl_bytes(input: &str) -> Result<Vec<u8>, JsError> {
    let trimmed = input.trim();
    if let Ok(bytes) = parse_hex(trimmed) {
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()) {
        return Ok(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(compact.as_bytes()) {
        return Ok(bytes);
    }
    Err(JsError::new("invalid revocation list or receipt encoding"))
}

pub(crate) fn map_code(e: &Error) -> &'static str {
    match e {
        Error::WarrantExpired { .. } => "TENUO_WARRANT_EXPIRED",
        Error::WarrantRevoked(_) => "TENUO_REVOKED",
        Error::UntrustedRoot => "TENUO_UNTRUSTED_ROOT",
        Error::SignatureInvalid(msg) if msg.contains("Proof-of-Possession") => "TENUO_INVALID_POP",
        Error::MissingSignature(_) => "TENUO_INVALID_POP",
        Error::SignatureInvalid(_) => "TENUO_SIGNATURE_INVALID",
        Error::DepthExceeded(_, _) | Error::IssueDepthExceeded { .. } => "TENUO_DEPTH_EXCEEDED",
        Error::ChainVerificationFailed(_)
        | Error::MonotonicityViolation(_)
        | Error::DelegationAuthorityError { .. }
        | Error::ToolMismatch { .. }
        | Error::IncompatibleConstraintTypes { .. }
        | Error::WildcardExpansion { .. }
        | Error::PatternExpanded { .. }
        | Error::EmptyResultSet { .. }
        | Error::ExclusionRemoved { .. } => "TENUO_CHAIN_INVALID",
        Error::ConstraintNotSatisfied { field, .. } if field == "tool" => {
            "TENUO_TOOL_NOT_AUTHORIZED"
        }
        Error::ConstraintNotSatisfied { .. }
        | Error::PathNotContained { .. }
        | Error::InvalidPath { .. }
        | Error::ValueNotInRange { .. }
        | Error::IntegerNotInRange { .. }
        | Error::UrlMismatch { .. }
        | Error::UrlNotSafe { .. } => "TENUO_CONSTRAINT_VIOLATION",
        Error::Unauthorized(_) => "TENUO_TOOL_NOT_AUTHORIZED",
        Error::InvalidApproval(_) => "TENUO_INSUFFICIENT_APPROVALS",
        _ => "TENUO_TOOL_NOT_AUTHORIZED",
    }
}

pub(crate) fn parse_hex(input: &str) -> Result<Vec<u8>, JsError> {
    reject_encoded_budget(input, MAX_ENCODED_CHAIN_CHARS, "hex")?;
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(clean).map_err(|e| JsError::new(&format!("invalid hex: {e}")))
}

pub(crate) fn parse_public_key_hex(hex: &str) -> Result<PublicKey, JsError> {
    let bytes = parse_hex(hex)?;
    if bytes.len() != 32 {
        return Err(JsError::new(
            "trusted root must be a 32-byte hex public key",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    PublicKey::from_bytes(&arr).map_err(|e| JsError::new(&format!("invalid public key: {e}")))
}

pub(crate) fn parse_holder_secret(bytes: &[u8]) -> Result<SigningKey, JsError> {
    if bytes.len() != 32 {
        return Err(JsError::new("holder key must be 32 bytes"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Ok(SigningKey::from_bytes(&arr))
}

pub(crate) fn session_from_chain(
    chain: Vec<Warrant>,
    holder_secret: &[u8],
) -> Result<SdkSession, JsError> {
    if chain.is_empty() {
        return Err(JsError::new("chain must not be empty"));
    }
    let holder = parse_holder_secret(holder_secret)?;
    let leaf = chain.last().expect("non-empty chain");
    if holder.public_key() != *leaf.authorized_holder() {
        return Err(JsError::new(
            "TENUO_INVALID_POP: holder key does not match the warrant's authorized holder. Holding a copy of a warrant is not authority; only the key it was issued to can use it.",
        ));
    }
    Ok(SdkSession {
        chain,
        holder: Some(holder),
    })
}

pub(crate) fn parse_chain(input: &str) -> Result<Vec<Warrant>, JsError> {
    reject_encoded_budget(input, MAX_ENCODED_CHAIN_CHARS, "encoded warrant chain")?;
    let trimmed = input.trim();
    if let Ok(chain) = tenuo::meta_envelope::decode_warrant_chain(trimmed) {
        if !chain.is_empty() {
            return Ok(chain);
        }
    }
    if let Ok(warrant) = parse_warrant(trimmed) {
        return Ok(vec![warrant]);
    }
    if let Ok(bytes) = parse_hex(trimmed) {
        if let Ok(stack) = wire::decode_stack(&bytes) {
            return Ok(stack.0);
        }
    }
    Err(JsError::new(
        "TENUO_CHAIN_INVALID: invalid warrant or warrant chain",
    ))
}

fn canonical_args(value: &JsValue) -> Result<HashMap<String, ConstraintValue>, String> {
    if let Some(text) = value.as_string() {
        return tenuo::meta_envelope::args_from_json(&text).map_err(|err| err.to_string());
    }
    js_to_args(value)
}

/// The arguments the warrant and the host's own limits are checked against:
/// the call exactly as the handler receives it and as the proof covers it.
///
/// A null is a value like any other. An argument given as null is checked
/// under its name, and a null inside a list is checked in its place, so the
/// decision is never made over a different call than the one that runs.
fn constraint_view(args: &HashMap<String, ConstraintValue>) -> HashMap<String, ConstraintValue> {
    args.clone()
}

fn canonical_token(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unix_seconds(timestamp: f64) -> Result<i64, JsError> {
    if !timestamp.is_finite()
        || timestamp.fract() != 0.0
        || timestamp < i64::MIN as f64
        || timestamp > i64::MAX as f64
    {
        return Err(JsError::new(
            "timestamp must be an integer number of unix seconds",
        ));
    }
    Ok(timestamp as i64)
}

#[derive(Serialize)]
struct MetaEnvelopeJs {
    warrant: String,
    signature: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    approvals: Vec<String>,
}

fn parse_presented_chain(warrants: &JsValue) -> Result<Vec<Warrant>, JsError> {
    if let Some(text) = warrants.as_string() {
        return parse_chain(&text);
    }
    parse_chain_parts(warrants.clone())
}

fn parse_pop_signature(input: &str) -> Result<Signature, String> {
    if input.len() > MAX_POP_CHARS {
        return Err("proof-of-possession exceeds the WASM input budget".into());
    }
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex::decode(&compact)
        .ok()
        .filter(|b| b.len() == 64)
        .or_else(|| {
            base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .ok()
        })
        .or_else(|| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(compact.as_bytes())
                .ok()
        })
        .ok_or_else(|| "invalid proof-of-possession encoding".to_string())?;
    if bytes.len() != 64 {
        return Err("proof-of-possession signature must be 64 bytes".into());
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&bytes);
    Signature::from_bytes(&arr).map_err(|e| format!("invalid proof-of-possession: {e}"))
}

fn parse_chain_parts(parts: JsValue) -> Result<Vec<Warrant>, JsError> {
    // Reject oversized JS arrays before serde traverses or allocates their contents.
    if js_sys::Array::is_array(&parts)
        && parts.unchecked_ref::<js_sys::Array>().length() > MAX_DELEGATION_DEPTH
    {
        return Err(JsError::new(
            "TENUO_CHAIN_INVALID: chain exceeds the WASM input budget",
        ));
    }
    let value: serde_json::Value = serde_wasm_bindgen::from_value(parts)
        .map_err(|e| JsError::new(&format!("invalid chain: {e}")))?;
    let arr = value
        .as_array()
        .ok_or_else(|| JsError::new("chain must be an array"))?;
    if arr.is_empty() {
        return Err(JsError::new("chain must not be empty"));
    }
    if arr.len() > MAX_DELEGATION_DEPTH as usize {
        return Err(JsError::new(
            "TENUO_CHAIN_INVALID: chain exceeds the WASM input budget",
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        if let Some(s) = item.as_str() {
            out.push(
                parse_warrant(s)
                    .map_err(|_| JsError::new(&format!("chain[{i}] is not a valid warrant")))?,
            );
            continue;
        }
        let obj = item.as_object().ok_or_else(|| {
            JsError::new(&format!(
                "chain[{i}] must be a wire string or payload/signature pair"
            ))
        })?;
        let payload = obj
            .get("payload_hex")
            .or_else(|| obj.get("payloadHex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsError::new(&format!("chain[{i}] missing payload_hex")))?;
        let signature = obj
            .get("signature_hex")
            .or_else(|| obj.get("signatureHex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsError::new(&format!("chain[{i}] missing signature_hex")))?;
        out.push(warrant_from_parts(payload, signature)?);
    }
    Ok(out)
}

pub(crate) fn tools_for_narrow(
    leaf: &Warrant,
    allow_json: &JsValue,
) -> Result<HashMap<String, ConstraintSet>, JsError> {
    let raw: serde_json::Value = serde_wasm_bindgen::from_value(allow_json.clone())
        .map_err(|e| JsError::new(&format!("invalid allow policy: {e}")))?;
    let obj = raw
        .as_object()
        .ok_or_else(|| JsError::new("allow must be an object"))?;
    if obj.is_empty() {
        return Err(JsError::new("narrow() requires a non-empty allow policy"));
    }

    let field_level = obj
        .values()
        .all(|v| v.get("kind").and_then(|k| k.as_str()).is_some());

    if field_level {
        let set = constraint_set_from_fields(obj)?;
        let tools = leaf
            .capabilities()
            .ok_or_else(|| JsError::new("leaf has no capabilities to narrow"))?;
        if tools.is_empty() {
            return Err(JsError::new("leaf has no capabilities to narrow"));
        }
        let mut out = HashMap::new();
        for name in tools.keys() {
            out.insert(name.clone(), set.clone());
        }
        return Ok(out);
    }

    let mut out = HashMap::new();
    for (tool, fields) in obj {
        let fields = fields
            .as_object()
            .ok_or_else(|| JsError::new(&format!("allow.{tool} must be an object")))?;
        out.insert(tool.clone(), constraint_set_from_fields(fields)?);
    }
    Ok(out)
}

/// Wrapper `allow` ceiling. Null/undefined: no extra gate. Empty object: open.
fn apply_tool_ceiling(
    tool_allow: &JsValue,
    args: &HashMap<String, ConstraintValue>,
) -> Result<(), Error> {
    if tool_allow.is_null() || tool_allow.is_undefined() {
        return Ok(());
    }
    let raw: serde_json::Value = serde_wasm_bindgen::from_value(tool_allow.clone())
        .map_err(|e| Error::ConfigurationError(format!("invalid tool allow policy: {e}")))?;
    if raw.is_null() {
        return Ok(());
    }
    let obj = raw
        .as_object()
        .ok_or_else(|| Error::ConfigurationError("tool allow must be an object".into()))?;
    if obj.is_empty() {
        return Ok(());
    }
    let mut set = ConstraintSet::new();
    for (field, expr) in obj {
        let constraint = constraint_from_expr(expr)
            .map_err(|e| Error::ConfigurationError(format!("tool allow.{field}: {e}")))?;
        set.insert(field.clone(), constraint);
    }
    set.matches(args)
}

pub(crate) fn constraint_set_from_fields(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<ConstraintSet, JsError> {
    let mut set = ConstraintSet::new();
    for (field, expr) in fields {
        let constraint =
            constraint_from_expr(expr).map_err(|e| JsError::new(&format!("allow.{field}: {e}")))?;
        set.insert(field.clone(), constraint);
    }
    Ok(set)
}

fn parse_warrant(input: &str) -> Result<Warrant, JsError> {
    reject_encoded_budget(input, MAX_ENCODED_WARRANT_CHARS, "encoded warrant")?;
    let trimmed = input.trim();
    if let Ok(warrant) = wire::decode_base64(trimmed) {
        return Ok(warrant);
    }
    let bytes = parse_hex(trimmed)?;
    wire::decode(&bytes)
        .map_err(|e| JsError::new(&format!("TENUO_CHAIN_INVALID: invalid warrant: {e}")))
}

fn warrant_from_parts(payload_hex: &str, signature_hex: &str) -> Result<Warrant, JsError> {
    let payload_bytes = parse_hex(payload_hex)?;
    let sig_bytes = parse_hex(signature_hex)?;
    if sig_bytes.len() != 64 {
        return Err(JsError::new("signature must be 64 bytes"));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let payload: WarrantPayload = ciborium::de::from_reader(payload_bytes.as_slice())
        .map_err(|e| JsError::new(&format!("invalid warrant payload: {e}")))?;
    let signature = Signature::from_bytes(&sig_arr)
        .map_err(|e| JsError::new(&format!("invalid signature: {e}")))?;
    Ok(Warrant {
        payload,
        signature,
        payload_bytes,
        envelope_version: 1,
    })
}

fn inspect_js(warrant: &Warrant) -> JsValue {
    to_js_inspect(&InspectDto {
        payload_hex: hex::encode(warrant.payload_bytes()),
        signature_hex: hex::encode(warrant.signature().to_bytes()),
        id: warrant.id().to_string(),
    })
}

fn to_js_inspect(dto: &InspectDto) -> JsValue {
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    dto.serialize(&serializer)
        .unwrap_or_else(|_| JsValue::from_str("internal serialize error"))
}

pub(crate) fn error_field(e: &Error) -> Option<&str> {
    match e {
        Error::ConstraintNotSatisfied { field, .. } => Some(field.as_str()),
        Error::PathNotContained { .. } | Error::InvalidPath { .. } => Some("path"),
        _ => None,
    }
}

fn to_js(dto: &DecisionDto) -> JsValue {
    to_js_value(dto)
}

/// Reject a repeated key in any object.
///
/// A tools/call the host has already turned into an object cannot be checked:
/// the duplicate key is gone. Call this while the text is still available.
/// Nested objects are checked too. On success the caller parses `json_text`
/// with the host parser. This function does not build a JavaScript object:
/// that conversion turns `__proto__` into a prototype change and `null` into
/// `undefined`.
#[wasm_bindgen]
pub fn parse_strict_json(json_text: &str) -> Result<(), JsError> {
    tenuo::parse_json_strict(json_text).map_err(|err| JsError::new(&err.to_string()))?;
    Ok(())
}

pub(crate) fn to_js_value<T: Serialize>(dto: &T) -> JsValue {
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    dto.serialize(&serializer)
        .unwrap_or_else(|_| JsValue::from_str("internal serialize error"))
}

#[cfg(test)]
mod constraint_expr_tests {
    use super::constraint_from_expr;
    use serde_json::json;

    #[test]
    fn normalized_host_policy_matches_python_fixtures() {
        for root in ["/data/reports", "/data/reports/", "/data/./reports/"] {
            for explicit in [false, true] {
                let mut path = json!({"kind": "under", "root": root});
                if explicit {
                    path["caseSensitive"] = json!(true);
                    path["allowEqual"] = json!(true);
                }
                let digest = super::normalized_policy_digest(&json!({
                    "path": path, "name": {"kind": "pattern", "pattern": "*.pdf"},
                    "id": {"kind": "regex", "source": "^[a-z]+$"}
                }))
                .unwrap();
                assert_eq!(
                    hex::encode(digest),
                    "3a9650ba739a196f3c89002df971134793368dc4406f9264cb85d7b27d6b1386"
                );
            }
        }
        for explicit in [false, true] {
            let mut url = json!({"kind": "urlSafe", "allowDomains": ["api.example.com"]});
            if explicit {
                url["schemes"] = json!(["http", "https"]);
            }
            let digest = super::normalized_policy_digest(&json!({
                "url": url, "host": {"kind": "cidr", "network": "10.0.0.0/8"},
                "endpoint": {"kind": "urlPattern", "pattern": "https://api.example.com/*"}
            }))
            .unwrap();
            assert_eq!(
                hex::encode(digest),
                "140b575406ae9d437fa5790210b1dd9de5a1356a45eb1c0b588e191e9b885017"
            );
        }
    }

    #[test]
    fn unknown_key_on_a_known_kind_is_rejected() {
        let err = constraint_from_expr(&json!({ "kind": "urlSafe", "domains": ["example.com"] }))
            .unwrap_err();
        assert!(err.contains("urlSafe"), "{err}");
        assert!(err.contains("unknown field `domains`"), "{err}");
        assert!(err.contains("allowDomains"), "{err}");
    }

    #[test]
    fn wrong_typed_values_are_rejected_not_dropped() {
        for expr in [
            json!({ "kind": "range", "min": "10", "max": 100 }),
            json!({ "kind": "range", "min": 1, "minExclusive": "true" }),
            json!({ "kind": "under", "root": "/data", "allowEqual": "false" }),
            json!({ "kind": "oneOf", "values": ["a", 1] }),
            json!({ "kind": "urlSafe", "allowDomains": "example.com" }),
        ] {
            let err = constraint_from_expr(&expr).unwrap_err();
            assert!(err.contains("invalid type"), "{expr}: {err}");
        }
    }

    #[test]
    fn unknown_keys_are_rejected_inside_composites() {
        let inner = json!({ "kind": "under", "root": "/data", "allowEquals": true });
        for expr in [
            json!({ "kind": "not", "constraint": inner }),
            json!({ "kind": "anyOf", "constraints": [inner] }),
            json!({ "kind": "all", "constraints": [json!({ "kind": "wildcard" }), inner] }),
        ] {
            let err = constraint_from_expr(&expr).unwrap_err();
            assert!(err.contains("unknown field `allowEquals`"), "{expr}: {err}");
        }
    }

    #[test]
    fn every_kind_parses_with_its_documented_keys() {
        for expr in [
            json!({ "kind": "under", "root": "/data" }),
            json!({ "kind": "under", "root": "/data", "caseSensitive": false, "allowEqual": false }),
            json!({ "kind": "email", "domain": "example.com" }),
            json!({ "kind": "max", "value": 10 }),
            json!({ "kind": "min", "value": 1.5 }),
            json!({ "kind": "range", "min": 1, "max": 2, "minExclusive": true, "maxExclusive": true }),
            json!({ "kind": "oneOf", "values": ["a"] }),
            json!({ "kind": "notOneOf", "values": ["a"] }),
            json!({ "kind": "pattern", "pattern": "a*" }),
            json!({ "kind": "regex", "source": "^a$" }),
            json!({ "kind": "exact", "value": { "nested": [1, "x"] } }),
            json!({ "kind": "wildcard" }),
            json!({ "kind": "cidr", "network": "10.0.0.0/8" }),
            json!({ "kind": "urlPattern", "pattern": "https://*.example.com/*" }),
            json!({ "kind": "urlSafe", "schemes": ["https"], "allowDomains": ["*.example.com"], "denyDomains": ["evil.example.com"] }),
            json!({ "kind": "shlex", "allow": ["ls"] }),
            json!({ "kind": "contains", "values": ["a", 1, true] }),
            json!({ "kind": "subset", "values": ["a"] }),
            json!({ "kind": "anyOf", "constraints": [{ "kind": "wildcard" }] }),
            json!({ "kind": "all", "constraints": [{ "kind": "wildcard" }] }),
            json!({ "kind": "not", "constraint": { "kind": "wildcard" } }),
            json!({ "kind": "cel", "expression": "value > 1" }),
        ] {
            constraint_from_expr(&expr).unwrap_or_else(|e| panic!("{expr}: {e}"));
        }
    }

    #[test]
    fn kind_and_semantic_errors_keep_their_messages() {
        let cases = [
            (json!({ "root": "/data" }), "constraint is missing kind"),
            (
                json!({ "kind": "glob", "pattern": "*" }),
                "unknown constraint kind 'glob'",
            ),
            (json!({ "kind": "under" }), "under: missing field `root`"),
            (
                json!({ "kind": "range" }),
                "range requires min, max, or both",
            ),
            (
                json!({ "kind": "urlSafe", "schemes": [] }),
                "urlSafe schemes must not be empty",
            ),
            (
                json!({ "kind": "shlex", "allow": [] }),
                "shlex requires at least one allowed command",
            ),
            (
                json!({ "kind": "anyOf", "constraints": [] }),
                "anyOf requires at least one constraint",
            ),
            (
                json!({ "kind": "cel", "expression": "  " }),
                "cel expression must not be empty",
            ),
            (
                json!({ "kind": "email", "domain": "a@b" }),
                "email domain must be a hostname, not an address",
            ),
        ];
        for (expr, expected) in cases {
            let err = constraint_from_expr(&expr).unwrap_err();
            assert_eq!(err, expected, "{expr}");
        }
    }
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    #[test]
    fn a_refused_chain_link_does_not_claim_possession() {
        // Raised while a chain's links are checked, before the proof is verified.
        let refused = Error::IntegerNotInRange {
            value: 9_007_199_254_740_993,
            min: None,
            max: Some(9_007_199_254_740_992.0),
        };
        assert!(!pop_established_before_error(&refused));
        assert_eq!(map_code(&refused), "TENUO_CONSTRAINT_VIOLATION");
        // A refusal of the call's own arguments comes after the proof.
        assert!(pop_established_before_error(
            &Error::ConstraintNotSatisfied {
                field: "amount".to_string(),
                reason: "out of range".to_string(),
            }
        ));
    }

    #[test]
    fn an_issue_depth_refusal_is_a_depth_error() {
        let refused = Error::IssueDepthExceeded { depth: 4, max: 3 };
        assert_eq!(map_code(&refused), "TENUO_DEPTH_EXCEEDED");
        assert_eq!(
            map_code(&Error::DepthExceeded(4, 3)),
            "TENUO_DEPTH_EXCEEDED"
        );
    }
}

#[cfg(test)]
mod inspection_tests {
    use super::*;

    #[test]
    fn inspection_rejects_unsafe_nested_integers_without_rounding() {
        for value in [
            i64::MIN,
            i64::MAX,
            9_007_199_254_740_992_i64,
            -9_007_199_254_740_992_i64,
        ] {
            let nested = serde_json::json!({"constraints": {"amount": [1, {"value": value}]}});
            assert!(check_inspection_integer_precision(&nested)
                .unwrap_err()
                .contains(&value.to_string()));
        }
        for value in [-9_007_199_254_740_991_i64, 0, 9_007_199_254_740_991_i64] {
            assert!(check_inspection_integer_precision(&serde_json::json!(value)).is_ok());
        }
    }

    #[test]
    fn inspection_preserves_issuer_bounds_and_checks_their_precision() {
        let key = SigningKey::generate();
        let mut views = Vec::new();
        for amount in [5_i64, 10, 9_007_199_254_740_993] {
            let warrant = Warrant::builder()
                .r#type(tenuo::WarrantType::Issuer)
                .issuable_tools(vec!["pay".into()])
                .constraint_bound("amount", Exact::new(amount))
                .max_issue_depth(2)
                .holder(key.public_key())
                .ttl(std::time::Duration::from_secs(60))
                .build(&key)
                .unwrap();
            let view = inspect_chain_warrant(&warrant).unwrap();
            assert_eq!(view["warrant_type"], 1);
            assert_eq!(view["issuable_tools"], serde_json::json!(["pay"]));
            assert_eq!(view["max_issue_depth"], 2);
            let bounds: ConstraintSet =
                serde_json::from_value(view["constraint_bounds"].clone()).unwrap();
            assert_eq!(Some(&bounds), warrant.constraint_bounds());
            assert_eq!(
                check_inspection_integer_precision(&view).is_ok(),
                amount <= 10
            );
            views.push(view["constraint_bounds"].clone());
        }
        assert_ne!(views[0], views[1]);
    }

    #[test]
    fn inspection_preserves_optional_fields_and_unknown_argument_policy() {
        let key = SigningKey::generate();
        let mut required = ConstraintSet::new();
        required.insert("value", Exact::new("a"));
        let mut optional = ConstraintSet::new();
        optional.insert_optional("value", Exact::new("a"));
        let mut open = required.clone();
        open.set_allow_unknown(true);
        let mut views = Vec::new();
        for constraints in [&required, &optional, &open] {
            let warrant = Warrant::builder()
                .capability("read", constraints.clone())
                .holder(key.public_key())
                .ttl(std::time::Duration::from_secs(60))
                .build(&key)
                .unwrap();
            let view = inspect_chain_warrant(&warrant).unwrap()["capabilities"]["read"].clone();
            // Lossless: round-tripping the view reconstructs every set rule.
            let roundtrip: ConstraintSet = serde_json::from_value(view.clone()).unwrap();
            assert_eq!(&roundtrip, constraints);
            views.push(view);
        }
        assert_ne!(views[0], views[1]);
        assert_ne!(views[0], views[2]);
        assert_eq!(views[1]["optional_fields"], serde_json::json!(["value"]));
        assert_eq!(views[2]["allow_unknown"], serde_json::json!(true));
    }
}
