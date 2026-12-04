//! Heartbeat module for control plane integration.
//!
//! This module provides automatic registration, heartbeat, SRL synchronization,
//! and audit event streaming for authorizers connecting to a control plane.
//!
//! # Usage
//!
//! The heartbeat is enabled when all three environment variables are set:
//! - `TENUO_CONTROL_PLANE_URL`: The control plane API endpoint
//! - `TENUO_API_KEY`: API key for authentication
//! - `TENUO_AUTHORIZER_NAME`: Unique name for this authorizer instance
//!
//! # Behavior
//!
//! 1. On startup, registers with the control plane to get an `authorizer_id`
//! 2. Spawns a background task that sends heartbeats at the configured interval
//! 3. Registration retries retryable failures until shutdown; a non-retryable
//!    status continues in standalone mode
//! 4. If heartbeats fail, logs warnings and continues retrying
//! 5. On every heartbeat tick, re-fetches the SRL so tracker freshness
//!    does not depend on the control plane advertising a new version
//! 6. Applies the fetched list when verification succeeds
//! 7. Flushes buffered audit events to the control plane (signed if key configured)
//!
//! # Signed Events (Receipts)
//!
//! When `signing_key` is configured, events become cryptographic receipts:
//! - Each event is signed by the authorizer using Ed25519
//! - The control plane verifies the signature and stores as a receipt
//! - This provides non-repudiation: the authorizer (witness) signed the event

#[cfg(target_os = "macos")]
extern crate libc;

use crate::crypto::SigningKey;
use crate::planes::Authorizer;
use crate::revocation::SignedRevocationList;
use crate::PublicKey;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio::time::interval;
use tracing::{debug, info, warn};

// ============================================================================
// Audit Event Streaming
// ============================================================================

/// A verified approval record included in authorization events.
#[derive(Clone, Debug, Serialize)]
pub struct ApprovalRecord {
    /// Hex-encoded Ed25519 public key of the approver
    pub approver_key: String,
    /// External identity reference (e.g., "arn:aws:iam::123:user/admin")
    pub external_id: String,
    /// When the approval was granted (Unix seconds)
    pub approved_at: u64,
    /// When the approval expires (Unix seconds)
    pub expires_at: u64,
    /// Hex-encoded hash binding the approval to (warrant_id, tool, args, holder)
    pub request_hash: String,
    /// Standard base64-encoded CBOR [`crate::approval::SignedApproval`] for independent verification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_approval_cbor_b64: Option<String>,
}

/// An authorization event to be sent to the control plane for dashboard/analytics.
#[derive(Clone, Debug, Serialize)]
pub struct AuthorizationEvent {
    /// ISO 8601 timestamp
    pub timestamp: String,
    /// Authorizer instance ID (assigned by control plane on registration)
    pub authorizer_id: String,
    /// Warrant ID being authorized (leaf warrant)
    pub warrant_id: String,
    /// Decision: "allow" or "deny"
    pub decision: &'static str,
    /// Reason for denial (if denied)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
    /// Tool being authorized
    pub tool: String,
    /// Specific constraint that failed (if denied)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_constraint: Option<String>,
    /// Delegation chain depth
    pub chain_depth: u8,
    /// Root principal (issuer of root warrant in chain)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_principal: Option<String>,
    /// Full warrant chain (base64-encoded CBOR WarrantStack)
    /// Contains all warrants from root to leaf for chain reconstruction
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warrant_stack: Option<String>,
    /// Authorization latency in microseconds
    pub latency_us: u64,
    /// Unique request ID for tracing
    pub request_id: String,
    /// JSON string of the tool arguments passed by the agent
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    /// Verified approval records (present when human-in-the-loop approvals were required)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Vec<ApprovalRecord>>,
    /// Hex SHA-256 that names the call this event records: the warrant, the
    /// tool, the arguments that were checked and the holder
    /// ([`crate::approval::compute_request_hash`]). Covered by the receipt
    /// signature. Set with [`AuthorizationEvent::bind_request`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_hash: Option<String>,
    /// Standard base64 of the canonical CBOR of the arguments that
    /// `request_hash` covers ([`crate::approval::canonical_tool_args_cbor`]),
    /// so the hash can be recomputed from the stored event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_args_cbor: Option<String>,
    /// Facts for this decision's version 1 receipt, held until the event is
    /// signed for upload. Never sent. Set with
    /// [`AuthorizationEvent::with_receipt_evidence`].
    #[serde(skip)]
    pub receipt_evidence: Option<ReceiptEvidence>,
    /// Standard base64 of the signed version 1 receipt for this decision: the
    /// CBOR of a [`crate::receipt::Receipt`]. Present once the event has been
    /// signed for upload, when it carried receipt evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_cbor_b64: Option<String>,
}

/// The revocation list and trusted roots an enforcement point decided under,
/// as a version 1 receipt commits to them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiptTrustContext {
    /// Version of the installed revocation list, if one is installed.
    pub srl_version: Option<u64>,
    /// SHA-256 of the installed revocation list ([`crate::srl_commitment_digest`]).
    pub srl_hash: Option<[u8; 32]>,
    /// SHA-256 of the trusted root set ([`crate::trusted_roots_digest`]).
    pub trusted_roots_hash: Option<[u8; 32]>,
}

/// Computes a [`ReceiptTrustContext`]. Each signed list caches its own artifact digest.
#[derive(Debug, Default)]
pub struct ReceiptTrustCache;

impl ReceiptTrustCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self
    }

    /// The trust context `authorizer` is deciding under now.
    pub fn context(&self, authorizer: &Authorizer) -> ReceiptTrustContext {
        let roots: Vec<[u8; 32]> = authorizer
            .trusted_root_keys()
            .iter()
            .map(|key| key.to_bytes())
            .collect();
        let mut context = ReceiptTrustContext {
            srl_version: None,
            srl_hash: None,
            trusted_roots_hash: Some(crate::trusted_roots_digest(&roots)),
        };
        if let Some(srl) = authorizer.installed_revocation_list() {
            context.srl_version = Some(srl.version());
            context.srl_hash = srl.commitment_digest().ok();
        }
        context
    }
}

/// What a version 1 receipt records that the event's own fields do not carry.
///
/// The rest of the receipt is taken from the event it is attached to, so the
/// two cannot describe different decisions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiptEvidence {
    /// The holder's proof of possession, when it verified for this call. An
    /// allowed call without one gets no receipt.
    pub pop_signature: Option<[u8; 64]>,
    /// Kebab-case error name for a refusal ([`crate::Error::name`]).
    pub decision_code: Option<String>,
    /// The revocation list and trusted roots in force.
    pub trust: ReceiptTrustContext,
}

impl AuthorizationEvent {
    /// Create a new "allow" event
    #[allow(clippy::too_many_arguments)]
    pub fn allow(
        authorizer_id: String,
        warrant_id: String,
        tool: String,
        chain_depth: u8,
        root_principal: Option<String>,
        warrant_stack: Option<String>,
        latency_us: u64,
        request_id: String,
        arguments: Option<String>,
        approvals: Option<Vec<ApprovalRecord>>,
    ) -> Self {
        Self {
            timestamp: chrono::Utc::now().to_rfc3339(),
            authorizer_id,
            warrant_id,
            decision: "allow",
            deny_reason: None,
            tool,
            failed_constraint: None,
            chain_depth,
            root_principal,
            warrant_stack,
            latency_us,
            request_id,
            arguments,
            approvals,
            request_hash: None,
            request_args_cbor: None,
            receipt_evidence: None,
            receipt_cbor_b64: None,
        }
    }

    /// Create a new "deny" event
    #[allow(clippy::too_many_arguments)]
    pub fn deny(
        authorizer_id: String,
        warrant_id: String,
        tool: String,
        deny_reason: String,
        failed_constraint: Option<String>,
        chain_depth: u8,
        root_principal: Option<String>,
        warrant_stack: Option<String>,
        latency_us: u64,
        request_id: String,
        arguments: Option<String>,
        approvals: Option<Vec<ApprovalRecord>>,
    ) -> Self {
        Self {
            timestamp: chrono::Utc::now().to_rfc3339(),
            authorizer_id,
            warrant_id,
            decision: "deny",
            deny_reason: Some(deny_reason),
            tool,
            failed_constraint,
            chain_depth,
            root_principal,
            warrant_stack,
            latency_us,
            request_id,
            arguments,
            approvals,
            request_hash: None,
            request_args_cbor: None,
            receipt_evidence: None,
            receipt_cbor_b64: None,
        }
    }
}

impl AuthorizationEvent {
    /// Bind this event to the call it records.
    ///
    /// `args` are the arguments the warrant was checked against and `holder`
    /// is the leaf warrant's holder. Sets `request_hash`, which the receipt
    /// signature covers, and `request_args_cbor`. The hash is the one an
    /// approval for the same call carries. The event is returned unchanged
    /// when the arguments cannot be encoded.
    pub fn bind_request(
        mut self,
        args: &HashMap<String, crate::constraints::ConstraintValue>,
        holder: Option<&PublicKey>,
    ) -> Self {
        if let Some(args_cbor) = crate::approval::canonical_tool_args_cbor(args) {
            let hash =
                crate::approval::compute_request_hash(&self.warrant_id, &self.tool, args, holder);
            self.request_hash = Some(hex::encode(hash));
            self.request_args_cbor = Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                args_cbor,
            ));
        }
        self
    }

    /// Bind the event to the same instant used for authorization.
    pub fn evaluated_at(mut self, at: DateTime<Utc>) -> Self {
        self.timestamp = at.to_rfc3339();
        self
    }

    /// Ask for a version 1 receipt ([`crate::receipt`]) for this decision.
    ///
    /// The receipt is signed once, when the event is first prepared for
    /// upload, and travels with the event as `receipt_cbor_b64`. It is built
    /// from this event's warrant chain, tool, decision, time, request hash and
    /// request ID, plus `evidence`. No receipt is made when the event has no
    /// warrant chain, or records an allowed call without a proof of possession.
    pub fn with_receipt_evidence(mut self, evidence: ReceiptEvidence) -> Self {
        self.receipt_evidence = Some(evidence);
        self
    }
}

/// Sign the version 1 receipt for an event that carries receipt evidence.
///
/// Consumes the evidence, so an event that is uploaded again keeps the receipt
/// it already has. `last_receipt_hash` links each receipt to the one before it
/// and is advanced only when a receipt is signed.
fn seal_receipt(
    event: &mut AuthorizationEvent,
    signing_key: &SigningKey,
    authorizer_id: &str,
    last_receipt_hash: &mut Option<[u8; 32]>,
) {
    use crate::receipt::{Receipt, ReceiptPayload};

    let Some(evidence) = event.receipt_evidence.take() else {
        return;
    };
    let Some(warrant_chain) = event
        .warrant_stack
        .as_ref()
        .and_then(|ws| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ws).ok())
        .filter(|bytes| !bytes.is_empty())
    else {
        return;
    };
    let Ok(timestamp) =
        chrono::DateTime::parse_from_rfc3339(&event.timestamp).map(|dt| dt.timestamp())
    else {
        return;
    };
    // A version 1 receipt names the tool as the warrant does, so a verifier
    // can check the request hash and the proof of possession against it. The
    // event signature keeps its `tool:` form.
    let action = event.tool.clone();
    let request_id = event.request_id.clone();
    let mut payload = match (event.decision, evidence.pop_signature) {
        ("allow", Some(pop)) => {
            ReceiptPayload::allow(warrant_chain, action, timestamp, request_id, pop)
        }
        ("allow", None) => return,
        (_, pop) => {
            let code = evidence
                .decision_code
                .unwrap_or_else(|| "denied".to_string());
            match pop {
                Some(pop) => {
                    ReceiptPayload::deny(warrant_chain, action, timestamp, request_id, code, pop)
                }
                None => ReceiptPayload::deny_before_pop(
                    warrant_chain,
                    action,
                    timestamp,
                    request_id,
                    code,
                ),
            }
        }
    };
    payload.authorizer_id = Some(authorizer_id.to_string());
    payload.root_principal = event.root_principal.clone();
    payload.request_hash = event
        .request_hash
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|bytes| bytes.try_into().ok());
    payload.srl_version = evidence.trust.srl_version;
    payload.srl_hash = evidence.trust.srl_hash;
    payload.trusted_roots_hash = evidence.trust.trusted_roots_hash;
    payload.prev_receipt_hash = *last_receipt_hash;

    let Ok(receipt) = Receipt::create(&payload, signing_key) else {
        return;
    };
    let mut artifact = Vec::new();
    let (Ok(digest), Ok(())) = (
        receipt.digest(),
        ciborium::into_writer(&receipt, &mut artifact),
    ) else {
        return;
    };
    *last_receipt_hash = Some(digest);
    event.receipt_cbor_b64 = Some(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        artifact,
    ));
}

/// Signed event envelope for cryptographic receipts.
///
/// When the authorizer has a signing key configured, events are wrapped in this
/// envelope with an Ed25519 signature. The control plane verifies the signature
/// and stores the event as a non-repudiable receipt.
///
/// **Verification:** Decode [`SignedEvent::signing_payload`] from standard base64 and verify
/// this [`SignedEvent::signature`] against those exact bytes using the authorizer's Ed25519
/// public key. Do not re-encode CBOR from JSON fields; canonical CBOR (including map key
/// ordering and optional field omission) must match what the authorizer signed.
#[derive(Clone, Debug, Serialize)]
pub struct SignedEvent {
    /// The authorization event data
    #[serde(flatten)]
    pub event: AuthorizationEvent,
    /// Base64-encoded Ed25519 signature over the bytes in [`Self::signing_payload`]
    /// (after base64 decode).
    ///
    /// Those bytes are a CBOR map with string keys `"1"` through `"5"` always present
    /// (authorizer id, warrant chain as a byte string, action, outcome, Unix timestamp),
    /// and optional keys: `"6"` (`root_principal`) when the event includes a root
    /// principal, `"7"` (the 32-byte request hash, as a byte string) when the event
    /// was bound to its call with [`AuthorizationEvent::bind_request`], and `"8"`
    /// (the request id) when the event has one. The authorizer encodes using
    /// `ReceiptSigningPayload` in this module. Keys `"1"` to `"6"` have the layout
    /// of the Go control plane's `AuthorizerReceiptPayload`.
    ///
    /// **Integrators should treat `signing_payload` as the source of truth** for
    /// verification; do not hand-roll CBOR from the JSON event.
    pub signature: String,
    /// Base64-encoded CBOR bytes that were signed (envelope pattern).
    /// Verifiers must decode this field and verify [`Self::signature`] over the decoded
    /// bytes; reconstructing CBOR from the JSON event risks subtle mismatches.
    pub signing_payload: String,
    /// The action that was authorized (for receipt indexing)
    pub action: String,
    /// Session ID for grouping related actions (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Action category for filtering (http, file, shell, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_category: Option<String>,
}

/// CBOR signing payload format (matches Go control plane's AuthorizerReceiptPayload).
/// Uses string keys "1", "2", etc. via serde(rename).
/// IMPORTANT: warrant_chain uses serde_bytes to encode as CBOR byte string (not array).
#[derive(serde::Serialize)]
struct ReceiptSigningPayload<'a> {
    #[serde(rename = "1")]
    authorizer_id: &'a str,
    #[serde(rename = "2", with = "serde_bytes")]
    warrant_chain: &'a [u8],
    #[serde(rename = "3")]
    action: &'a str,
    #[serde(rename = "4")]
    outcome: &'a str,
    #[serde(rename = "5")]
    timestamp: i64,
    #[serde(rename = "6", skip_serializing_if = "Option::is_none")]
    root_principal: Option<&'a str>,
    /// SHA-256 naming the call: warrant, tool, checked arguments and holder.
    #[serde(
        rename = "7",
        with = "serde_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    request_hash: Option<&'a [u8]>,
    #[serde(rename = "8", skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
}

/// Channel-based sender for audit events.
/// Clone this and pass to request handlers.
pub type AuditEventSender = mpsc::Sender<AuthorizationEvent>;

/// Create an audit event channel with the specified buffer size.
/// Returns (sender, receiver). The sender can be cloned for multiple handlers.
pub fn create_audit_channel(
    buffer_size: usize,
) -> (AuditEventSender, mpsc::Receiver<AuthorizationEvent>) {
    mpsc::channel(buffer_size)
}

// ============================================================================
// Runtime Metrics (sent with each heartbeat)
// ============================================================================

/// Runtime metrics collected and sent with each heartbeat.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RuntimeMetrics {
    /// Uptime in seconds since authorizer started
    pub uptime_seconds: u64,
    /// Total requests since startup
    pub requests_total: u64,
    /// Requests since last heartbeat
    pub requests_since_last: u64,
    /// Average latency in microseconds (since last heartbeat)
    pub avg_latency_us: u64,
    /// P99 latency in microseconds (since last heartbeat)
    pub p99_latency_us: u64,
    /// Current memory usage in bytes (approximate)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
}

/// Aggregate statistics sent with each heartbeat (reduces event volume).
#[derive(Clone, Debug, Default, Serialize)]
pub struct HeartbeatStats {
    /// Number of allowed requests since last heartbeat
    pub allow_count: u64,
    /// Number of denied requests since last heartbeat
    pub deny_count: u64,
    /// Top denial reasons with counts (max 10)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_deny_reasons: Vec<(String, u64)>,
    /// Top tools/actions with counts (max 10)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_actions: Vec<(String, u64)>,
    /// Number of unique principals seen since last heartbeat
    pub unique_principals: u64,
    /// Number of unique warrants seen since last heartbeat
    pub unique_warrants: u64,
}

/// SRL synchronization health status.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SrlHealth {
    /// Last successful SRL fetch timestamp (ISO 8601)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_fetch_at: Option<String>,
    /// Whether the last fetch attempt succeeded
    pub last_fetch_success: bool,
    /// Total fetch failures since startup
    pub fetch_failures_total: u64,
    /// Total SRL verification failures since startup
    pub verification_failures_total: u64,
    /// Current SRL version (None if no SRL loaded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_srl_version: Option<u64>,
}

/// Environment information sent during registration.
#[derive(Clone, Debug, Default, Serialize)]
pub struct EnvironmentInfo {
    // Kubernetes context
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_pod_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_node_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_cluster: Option<String>,

    // Cloud context
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_region: Option<String>,

    // Deployment context
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deploy_id: Option<String>,

    /// SDK and Framework context for Fleet Health UI
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    pub metadata: HashMap<String, String>,
}

impl EnvironmentInfo {
    /// Create environment info from standard environment variables.
    ///
    /// # Security Note
    ///
    /// This function ONLY reads non-sensitive metadata variables:
    /// - Kubernetes identifiers (namespace, pod name, node name)
    /// - Cloud region names (not credentials)
    /// - Deployment identifiers (environment name, build ID)
    ///
    /// It does NOT read any secrets, tokens, keys, passwords, or credentials.
    /// If you add new variables here, ensure they are safe to transmit to
    /// the control plane.
    pub fn from_env() -> Self {
        Self {
            // Kubernetes (standard downward API env vars - non-sensitive identifiers)
            k8s_namespace: std::env::var("TENUO_K8S_NAMESPACE")
                .or_else(|_| std::env::var("POD_NAMESPACE"))
                .ok(),
            k8s_pod_name: std::env::var("TENUO_K8S_POD_NAME")
                .or_else(|_| std::env::var("POD_NAME"))
                .or_else(|_| std::env::var("HOSTNAME"))
                .ok(),
            k8s_node_name: std::env::var("TENUO_K8S_NODE_NAME")
                .or_else(|_| std::env::var("NODE_NAME"))
                .ok(),
            k8s_cluster: std::env::var("TENUO_K8S_CLUSTER").ok(),

            // Cloud context (region names only - NOT credentials)
            cloud_provider: std::env::var("TENUO_CLOUD_PROVIDER").ok(),
            cloud_region: std::env::var("TENUO_CLOUD_REGION")
                .or_else(|_| std::env::var("AWS_REGION"))
                .or_else(|_| std::env::var("GOOGLE_CLOUD_REGION"))
                .ok(),

            // Deployment context (identifiers only - NOT secrets)
            environment: std::env::var("TENUO_ENVIRONMENT")
                .or_else(|_| std::env::var("ENV"))
                .or_else(|_| std::env::var("ENVIRONMENT"))
                .ok(),
            deploy_id: std::env::var("TENUO_DEPLOY_ID")
                .or_else(|_| std::env::var("BUILD_ID"))
                .or_else(|_| std::env::var("CI_COMMIT_SHA"))
                .ok(),
            metadata: HashMap::new(),
        }
    }
}

// ============================================================================
// Shared Metrics State (updated by request handlers)
// ============================================================================

/// Shared metrics state that can be updated by request handlers.
/// Clone and pass to handlers; updates are thread-safe.
#[derive(Clone)]
pub struct MetricsCollector {
    inner: Arc<MetricsCollectorInner>,
}

struct MetricsCollectorInner {
    start_time: Instant,
    requests_total: AtomicU64,
    requests_since_last: AtomicU64,
    allow_count: AtomicU64,
    deny_count: AtomicU64,

    // Latency tracking (circular buffer for p99)
    latencies: Mutex<LatencyTracker>,

    // Aggregation maps (protected by mutex)
    deny_reasons: Mutex<HashMap<String, u64>>,
    actions: Mutex<HashMap<String, u64>>,
    principals: Mutex<std::collections::HashSet<String>>,
    warrants: Mutex<std::collections::HashSet<String>>,

    // SRL health
    srl_last_fetch_at: Mutex<Option<String>>,
    srl_last_fetch_success: AtomicU64, // 0 = false, 1 = true
    srl_fetch_failures: AtomicU64,
    srl_verification_failures: AtomicU64,
    srl_current_version: AtomicU64,
}

/// Simple latency tracker with circular buffer for percentile estimation.
struct LatencyTracker {
    buffer: Vec<u64>,
    index: usize,
    total_sum: u64,
    total_count: u64,
}

impl LatencyTracker {
    fn new(capacity: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(capacity),
            index: 0,
            total_sum: 0,
            total_count: 0,
        }
    }

    fn record(&mut self, latency_us: u64) {
        self.total_sum += latency_us;
        self.total_count += 1;

        if self.buffer.len() < self.buffer.capacity() {
            self.buffer.push(latency_us);
        } else {
            self.buffer[self.index] = latency_us;
            self.index = (self.index + 1) % self.buffer.capacity();
        }
    }

    fn avg(&self) -> u64 {
        self.total_sum.checked_div(self.total_count).unwrap_or(0)
    }

    fn p99(&self) -> u64 {
        if self.buffer.is_empty() {
            return 0;
        }
        let mut sorted = self.buffer.clone();
        sorted.sort_unstable();
        let idx = ((sorted.len() as f64) * 0.99).ceil() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    fn reset_interval(&mut self) {
        self.total_sum = 0;
        self.total_count = 0;
        // Keep buffer for p99 continuity, just reset sum/count
    }
}

impl MetricsCollector {
    /// Create a new metrics collector.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MetricsCollectorInner {
                start_time: Instant::now(),
                requests_total: AtomicU64::new(0),
                requests_since_last: AtomicU64::new(0),
                allow_count: AtomicU64::new(0),
                deny_count: AtomicU64::new(0),
                latencies: Mutex::new(LatencyTracker::new(1000)), // Keep last 1000 for p99
                deny_reasons: Mutex::new(HashMap::new()),
                actions: Mutex::new(HashMap::new()),
                principals: Mutex::new(std::collections::HashSet::new()),
                warrants: Mutex::new(std::collections::HashSet::new()),
                srl_last_fetch_at: Mutex::new(None),
                srl_last_fetch_success: AtomicU64::new(0),
                srl_fetch_failures: AtomicU64::new(0),
                srl_verification_failures: AtomicU64::new(0),
                srl_current_version: AtomicU64::new(0),
            }),
        }
    }

    /// Record an authorization decision.
    pub async fn record_authorization(
        &self,
        allowed: bool,
        tool: &str,
        latency_us: u64,
        warrant_id: &str,
        principal: Option<&str>,
        deny_reason: Option<&str>,
    ) {
        self.inner.requests_total.fetch_add(1, Ordering::Relaxed);
        self.inner
            .requests_since_last
            .fetch_add(1, Ordering::Relaxed);

        if allowed {
            self.inner.allow_count.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inner.deny_count.fetch_add(1, Ordering::Relaxed);
            if let Some(reason) = deny_reason {
                let mut reasons = self.inner.deny_reasons.lock().await;
                *reasons.entry(reason.to_string()).or_insert(0) += 1;
            }
        }

        // Record latency
        {
            let mut latencies = self.inner.latencies.lock().await;
            latencies.record(latency_us);
        }

        // Track unique warrants and principals
        {
            let mut warrants = self.inner.warrants.lock().await;
            warrants.insert(warrant_id.to_string());
        }
        if let Some(p) = principal {
            let mut principals = self.inner.principals.lock().await;
            principals.insert(p.to_string());
        }

        // Track tool usage
        {
            let mut actions = self.inner.actions.lock().await;
            *actions.entry(tool.to_string()).or_insert(0) += 1;
        }
    }

    /// Record SRL fetch result.
    pub async fn record_srl_fetch(&self, success: bool, version: Option<u64>) {
        if success {
            self.inner
                .srl_last_fetch_success
                .store(1, Ordering::Relaxed);
            if let Some(v) = version {
                self.inner.srl_current_version.store(v, Ordering::Relaxed);
            }
            let mut last_fetch = self.inner.srl_last_fetch_at.lock().await;
            *last_fetch = Some(chrono::Utc::now().to_rfc3339());
        } else {
            self.inner
                .srl_last_fetch_success
                .store(0, Ordering::Relaxed);
            self.inner
                .srl_fetch_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record SRL verification failure.
    pub fn record_srl_verification_failure(&self) {
        self.inner
            .srl_verification_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Collect runtime metrics for heartbeat.
    pub async fn collect_runtime_metrics(&self) -> RuntimeMetrics {
        let latencies = self.inner.latencies.lock().await;
        RuntimeMetrics {
            uptime_seconds: self.inner.start_time.elapsed().as_secs(),
            requests_total: self.inner.requests_total.load(Ordering::Relaxed),
            requests_since_last: self.inner.requests_since_last.load(Ordering::Relaxed),
            avg_latency_us: latencies.avg(),
            p99_latency_us: latencies.p99(),
            memory_bytes: get_memory_usage(),
        }
    }

    /// Collect heartbeat stats and reset interval counters.
    pub async fn collect_and_reset_stats(&self) -> HeartbeatStats {
        // Collect deny reasons (top 10)
        let top_deny_reasons = {
            let mut reasons = self.inner.deny_reasons.lock().await;
            let mut sorted: Vec<_> = reasons.drain().collect();
            sorted.sort_by_key(|b| std::cmp::Reverse(b.1));
            sorted.truncate(10);
            sorted
        };

        // Collect top actions (top 10)
        let top_actions = {
            let mut actions = self.inner.actions.lock().await;
            let mut sorted: Vec<_> = actions.drain().collect();
            sorted.sort_by_key(|b| std::cmp::Reverse(b.1));
            sorted.truncate(10);
            sorted
        };

        // Collect unique counts and reset
        let unique_principals = {
            let mut principals = self.inner.principals.lock().await;
            let count = principals.len() as u64;
            principals.clear();
            count
        };

        let unique_warrants = {
            let mut warrants = self.inner.warrants.lock().await;
            let count = warrants.len() as u64;
            warrants.clear();
            count
        };

        // Get counts and reset interval counters
        let allow_count = self.inner.allow_count.swap(0, Ordering::Relaxed);
        let deny_count = self.inner.deny_count.swap(0, Ordering::Relaxed);
        self.inner.requests_since_last.store(0, Ordering::Relaxed);

        // Reset latency interval stats
        {
            let mut latencies = self.inner.latencies.lock().await;
            latencies.reset_interval();
        }

        HeartbeatStats {
            allow_count,
            deny_count,
            top_deny_reasons,
            top_actions,
            unique_principals,
            unique_warrants,
        }
    }

    /// Collect SRL health status.
    pub async fn collect_srl_health(&self) -> SrlHealth {
        let last_fetch_at = self.inner.srl_last_fetch_at.lock().await.clone();
        let version = self.inner.srl_current_version.load(Ordering::Relaxed);
        SrlHealth {
            last_fetch_at,
            last_fetch_success: self.inner.srl_last_fetch_success.load(Ordering::Relaxed) == 1,
            fetch_failures_total: self.inner.srl_fetch_failures.load(Ordering::Relaxed),
            verification_failures_total: self
                .inner
                .srl_verification_failures
                .load(Ordering::Relaxed),
            // Convert 0 to None (0 is internal sentinel for "no SRL")
            current_srl_version: if version == 0 { None } else { Some(version) },
        }
    }
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Get current process memory usage (platform-dependent).
fn get_memory_usage() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // Read from /proc/self/statm
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages.parse::<u64>() {
                    // Page size is typically 4096
                    return Some(pages * 4096);
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        // getrusage(RUSAGE_SELF) ru_maxrss is in bytes on macOS (unlike Linux
        // where it is kilobytes). This gives the process peak RSS, which is
        // the closest equivalent to Linux's VmRSS available without mach APIs.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        if ret == 0 && usage.ru_maxrss > 0 {
            Some(usage.ru_maxrss as u64)
        } else {
            None
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

// ============================================================================
// Connection Status
// ============================================================================

/// Connection to the control plane, as seen by the background task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectionState {
    /// Not registered yet; registration is being retried.
    Registering = 0,
    /// Registered, and the last heartbeat succeeded.
    Connected = 1,
    /// Registered, but the last heartbeat failed. Audit events are buffered.
    Degraded = 2,
    /// Registration was rejected; running without a control plane.
    Standalone = 3,
    /// The background task has exited.
    Stopped = 4,
}

impl ConnectionState {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connected,
            2 => Self::Degraded,
            3 => Self::Standalone,
            4 => Self::Stopped,
            _ => Self::Registering,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registering => "registering",
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Standalone => "standalone",
            Self::Stopped => "stopped",
        }
    }
}

/// Shared, lock-light view of control plane health and audit delivery.
///
/// Cloned into every task through [`HeartbeatConfig::status`] so callers can
/// expose it (health checks, the Python `status` property) without polling
/// the network.
#[derive(Debug, Default)]
pub struct ControlPlaneStatus {
    state: AtomicU8,
    last_error: std::sync::Mutex<Option<String>>,
    buffered: AtomicU64,
    flushed: AtomicU64,
    dropped: AtomicU64,
}

impl ControlPlaneStatus {
    pub fn state(&self) -> ConnectionState {
        ConnectionState::from_u8(self.state.load(Ordering::SeqCst))
    }

    /// Most recent registration, heartbeat or flush error, if any.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    /// Audit events held in memory waiting to be sent.
    pub fn buffered(&self) -> u64 {
        self.buffered.load(Ordering::Relaxed)
    }

    /// Audit events the control plane accepted.
    pub fn flushed(&self) -> u64 {
        self.flushed.load(Ordering::Relaxed)
    }

    /// Audit events lost: queue full, buffer cap reached, rejected by the
    /// control plane, or still unsent when the task stopped.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn record_dropped(&self, n: u64) {
        if n > 0 {
            self.dropped.fetch_add(n, Ordering::Relaxed);
        }
    }

    fn set_buffered(&self, n: usize) {
        self.buffered.store(n as u64, Ordering::Relaxed);
    }

    fn record_flushed(&self, n: usize) {
        self.flushed.fetch_add(n as u64, Ordering::Relaxed);
    }

    fn set_error(&self, error: impl Into<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(error.into());
        }
    }

    /// Move to `to`, returning the previous state if it changed.
    fn transition(&self, to: ConnectionState) -> Option<ConnectionState> {
        let prev = ConnectionState::from_u8(self.state.swap(to as u8, Ordering::SeqCst));
        (prev != to).then_some(prev)
    }
}

// ============================================================================
// Heartbeat Configuration
// ============================================================================

/// Configuration for the heartbeat client.
#[derive(Clone)]
pub struct HeartbeatConfig {
    /// Control plane URL
    pub control_plane_url: String,
    /// API key for authentication
    pub api_key: String,
    /// Human-readable name for this authorizer
    pub authorizer_name: String,
    /// Type of authorizer (e.g., "sidecar", "gateway")
    pub authorizer_type: String,
    /// Full version string (e.g., "0.1.0-beta.7+authz.1")
    pub version: String,
    /// Interval between heartbeats in seconds
    pub interval_secs: u64,
    /// Shared authorizer for SRL updates (optional)
    pub authorizer: Option<Arc<RwLock<Authorizer>>>,
    /// Trusted root public key for SRL verification
    pub trusted_root: Option<PublicKey>,
    /// Maximum events to batch before flushing (default: 100)
    pub audit_batch_size: usize,
    /// Flush interval for audit events in seconds (default: 10)
    pub audit_flush_interval_secs: u64,
    /// Environment information for registration
    pub environment: EnvironmentInfo,
    /// Shared metrics collector (optional, for metrics reporting)
    pub metrics: Option<MetricsCollector>,
    /// Signing key for cryptographic receipts.
    /// Events are signed by the authorizer and become non-repudiable receipts.
    /// The public key is sent during registration for verification on the control plane.
    pub signing_key: SigningKey,
    /// Optional watch channel sender notified immediately after the authorizer
    /// ID is assigned by the control plane. Python bindings use this to avoid
    /// polling; all other callers leave this as `None`.
    pub id_notify: Option<tokio::sync::watch::Sender<Option<String>>>,
    /// Optional agent ID to bind this authorizer to a registered agent.
    /// Set automatically when constructed via [`HeartbeatConfig::from_connect_token`].
    pub agent_id: Option<String>,
    /// Optional connect token for auto-claiming the agent before the first
    /// heartbeat. Stored so the heartbeat loop can call `claim_agent` at startup.
    pub connect_token: Option<crate::connect_token::ConnectToken>,
    /// When set, fetched SRLs go through the tracker (freshness + file floor)
    /// before they are installed on the authorizer.
    pub revocation_tracker: Option<Arc<crate::revocation_tracker::RevocationTracker>>,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        let signing_key = SigningKey::generate();
        Self {
            control_plane_url: String::new(),
            api_key: String::new(),
            authorizer_name: String::new(),
            authorizer_type: "sidecar".to_string(),
            version: String::new(),
            interval_secs: 30,
            authorizer: None,
            trusted_root: None,
            audit_batch_size: 100,
            audit_flush_interval_secs: 10,
            environment: EnvironmentInfo::default(),
            metrics: None,
            signing_key,
            id_notify: None,
            agent_id: None,
            connect_token: None,
            revocation_tracker: None,
        }
    }
}

impl HeartbeatConfig {
    /// Build a [`HeartbeatConfig`] from a connect token string.
    ///
    /// Parses the token, generates a fresh signing key, and populates
    /// `control_plane_url`, `api_key`, and `agent_id` from the token payload.
    /// The caller still needs to set `authorizer_name` and `authorizer_type`.
    pub fn from_connect_token(
        raw_token: &str,
        authorizer_name: &str,
        authorizer_type: &str,
    ) -> Result<Self, crate::connect_token::ConnectTokenError> {
        let ct = crate::connect_token::ConnectToken::parse(raw_token)?;
        let signing_key = SigningKey::generate();

        Ok(Self {
            control_plane_url: crate::connect_token::normalize_control_plane_url(&ct.endpoint),
            api_key: ct.api_key.clone(),
            authorizer_name: authorizer_name.to_string(),
            authorizer_type: authorizer_type.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            signing_key,
            agent_id: ct.agent_id.clone(),
            connect_token: Some(ct),
            ..Default::default()
        })
    }
}

/// Request body for authorizer registration.
/// Fields are flattened to match the Go control plane's expected format.
#[derive(Serialize)]
struct RegisterRequest<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    authorizer_type: &'a str,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<&'a HashMap<String, String>>,
    // Flattened environment fields (Go control plane expects these at top level)
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k8s_namespace: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k8s_pod_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k8s_cluster: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_provider: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_region: Option<&'a str>,
}

/// Response from authorizer registration.
#[derive(Deserialize)]
struct RegisterResponse {
    id: String,
}

/// Request body for heartbeat with metrics.
#[derive(Serialize)]
struct HeartbeatRequest {
    /// Current SRL version (None if no SRL loaded)
    #[serde(skip_serializing_if = "Option::is_none")]
    srl_version: Option<u64>,
    /// Runtime metrics
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<RuntimeMetrics>,
    /// Aggregate stats since last heartbeat
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<HeartbeatStats>,
    /// SRL synchronization health
    #[serde(skip_serializing_if = "Option::is_none")]
    srl_health: Option<SrlHealth>,
}

/// Response from heartbeat endpoint.
#[derive(Deserialize)]
struct HeartbeatResponse {
    /// Status of the authorizer (e.g., "active"). Logged on each heartbeat cycle.
    status: String,
    /// Latest SRL version available on the control plane
    #[serde(default)]
    latest_srl_version: Option<u64>,
    /// Urgent refresh flag - immediate SRL update needed
    #[serde(default)]
    refresh_required: bool,
}

/// Response from SRL endpoint (CBOR or JSON wrapper).
#[derive(Deserialize)]
struct SrlResponse {
    /// Base64-encoded CBOR SRL
    srl: String,
    /// SRL version
    version: u64,
}

/// A [`HeartbeatConfig`] plus the status handle the loops report into.
///
/// The handle lives here rather than on [`HeartbeatConfig`] so the public
/// struct keeps the fields it had in 0.3.2 and struct literals still compile.
#[derive(Clone)]
struct LoopConfig {
    inner: HeartbeatConfig,
    status: Arc<ControlPlaneStatus>,
}

impl std::ops::Deref for LoopConfig {
    type Target = HeartbeatConfig;

    fn deref(&self) -> &HeartbeatConfig {
        &self.inner
    }
}

/// Start the heartbeat loop in the background (legacy signature for backwards compatibility).
///
/// This function will:
/// 1. Attempt to register with the control plane (with retries)
/// 2. If successful, fetch initial SRL
/// 3. Start sending periodic heartbeats
/// 4. If registration fails, log a warning and return (authorizer runs standalone)
/// 5. On each heartbeat, check if SRL needs updating and fetch if needed
///
/// This function is designed to be spawned as a tokio task and will run
/// indefinitely until the process exits.
pub async fn start_heartbeat_loop(config: HeartbeatConfig) {
    start_heartbeat_loop_with_audit(config, None).await;
}

/// Start the heartbeat and audit event loops in the background.
///
/// This function will:
/// 1. Attempt to register with the control plane (with retries)
/// 2. If successful, fetch initial SRL and spawn audit event flush task
/// 3. Start sending periodic heartbeats
/// 4. If registration fails, log a warning and return (authorizer runs standalone)
/// 5. On each heartbeat, check if SRL needs updating and fetch if needed
///
/// If `audit_rx` is provided, audit events will be batched and sent to the control plane.
///
/// This function is designed to be spawned as a tokio task and will run
/// indefinitely until the process exits.
pub async fn start_heartbeat_loop_with_audit(
    config: HeartbeatConfig,
    audit_rx: Option<mpsc::Receiver<AuthorizationEvent>>,
) {
    start_heartbeat_loop_with_audit_and_id(config, audit_rx, Arc::new(RwLock::new(None))).await;
}

/// Start the heartbeat and audit event loops in the background, with shared authorizer_id.
///
/// Same as `start_heartbeat_loop_with_audit`, but writes the authorizer_id to the provided
/// shared state after registration. This allows request handlers to include the authorizer_id
/// in audit events.
pub async fn start_heartbeat_loop_with_audit_and_id(
    config: HeartbeatConfig,
    audit_rx: Option<mpsc::Receiver<AuthorizationEvent>>,
    shared_authorizer_id: Arc<RwLock<Option<String>>>,
) {
    start_heartbeat_loop_until(config, audit_rx, shared_authorizer_id, None).await;
}

/// Same as [`start_heartbeat_loop_with_audit_and_id`], stopping when `shutdown` fires.
///
/// After the HTTP server drains, drop the audit sender and signal this receiver
/// so the flush task can drain the remaining queue before the process exits.
pub async fn start_heartbeat_loop_until(
    config: HeartbeatConfig,
    audit_rx: Option<mpsc::Receiver<AuthorizationEvent>>,
    shared_authorizer_id: Arc<RwLock<Option<String>>>,
    shutdown: Option<oneshot::Receiver<()>>,
) {
    start_heartbeat_loop_with_status(
        config,
        audit_rx,
        shared_authorizer_id,
        shutdown,
        Arc::default(),
    )
    .await;
}

/// Same as [`start_heartbeat_loop_until`], reporting into `status`.
///
/// Keep a clone of `status` to read the connection state and audit delivery
/// counters ([`ControlPlaneStatus`]) while the loop runs. It does no I/O, so a
/// health check can read it.
pub async fn start_heartbeat_loop_with_status(
    config: HeartbeatConfig,
    audit_rx: Option<mpsc::Receiver<AuthorizationEvent>>,
    shared_authorizer_id: Arc<RwLock<Option<String>>>,
    mut shutdown: Option<oneshot::Receiver<()>>,
    status: Arc<ControlPlaneStatus>,
) {
    let config = LoopConfig {
        inner: config,
        status,
    };
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Failed to create HTTP client");

    // Start the audit flush task before registering so events emitted while
    // the control plane is unreachable are buffered instead of filling the
    // channel and being dropped. It sends nothing until it has an ID.
    let (target_tx, target_rx) = tokio::sync::watch::channel(AuditTarget::Pending);
    let flush_handle = audit_rx.map(|rx| {
        tokio::spawn(run_audit_flush_loop(
            client.clone(),
            config.clone(),
            target_rx,
            rx,
        ))
    });

    // Auto-claim agent if a connect token with agent binding is present.
    // This is idempotent — repeated claims by other authorizer instances
    // sharing the same token are silently accepted.
    if let Some(ref ct) = config.connect_token {
        if let Err(e) = ct.claim_agent(&config.signing_key).await {
            warn!(error = %e, "connect token agent claim failed (non-fatal)");
        }
    }

    // Register with retry until success, a non-retryable status, or shutdown.
    let authorizer_id = match register_with_retry(&client, &config, &mut shutdown).await {
        Registration::Registered(id) => id,
        Registration::Rejected => {
            warn!(
                "Failed to register with control plane. \
                 Authorizer will run in standalone mode without heartbeats."
            );
            config.status.transition(ConnectionState::Standalone);
            let _ = target_tx.send(AuditTarget::Unavailable);
            join_flush_task(flush_handle).await;
            return;
        }
        Registration::Stopped => {
            let _ = target_tx.send(AuditTarget::Unavailable);
            join_flush_task(flush_handle).await;
            config.status.transition(ConnectionState::Stopped);
            return;
        }
    };

    info!(
        authorizer_id = %authorizer_id,
        name = %config.authorizer_name,
        "Registered with control plane"
    );

    config.status.transition(ConnectionState::Connected);
    let _ = target_tx.send(AuditTarget::Registered(authorizer_id.clone()));

    // Store authorizer_id in shared state for request handlers
    {
        let mut id_guard = shared_authorizer_id.write().await;
        *id_guard = Some(authorizer_id.clone());
    }

    // Notify any watch-based subscriber (e.g. Python bindings) immediately,
    // eliminating the need for a polling watcher.
    if let Some(ref tx) = config.id_notify {
        let _ = tx.send(Some(authorizer_id.clone()));
    }

    // Track local SRL version (0 = no SRL loaded)
    let mut local_srl_version: u64 = 0;

    // Fetch initial SRL
    if let (Some(ref authorizer), Some(ref trusted_root)) =
        (&config.authorizer, &config.trusted_root)
    {
        match fetch_and_apply_srl(&client, &config, authorizer, trusted_root).await {
            Ok(version) => {
                local_srl_version = version;
                info!(srl_version = version, "Initial SRL fetched");
                // Record successful fetch
                if let Some(ref metrics) = config.metrics {
                    metrics.record_srl_fetch(true, Some(version)).await;
                }
            }
            Err(e) => {
                warn!(error = %e, "Failed to fetch initial SRL, will retry on heartbeat");
                // Record failed fetch
                if let Some(ref metrics) = config.metrics {
                    metrics.record_srl_fetch(false, None).await;
                }
            }
        }
    }

    // Heartbeat loop
    let mut ticker = interval(Duration::from_secs(config.interval_secs));

    // Skip the first immediate tick
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => {
                info!("Heartbeat loop stopping");
                break;
            }
            _ = ticker.tick() => {}
        }

        match send_heartbeat(&client, &config, &authorizer_id).await {
            Ok(response) => {
                if config.status.transition(ConnectionState::Connected)
                    == Some(ConnectionState::Degraded)
                {
                    info!(authorizer_id = %authorizer_id, "Reconnected to control plane");
                    eprintln!(
                        "[tenuo] reconnected to control plane at {}",
                        config.control_plane_url
                    );
                }
                debug!(
                    authorizer_id = %authorizer_id,
                    status = %response.status,
                    latest_srl_version = ?response.latest_srl_version,
                    refresh_required = response.refresh_required,
                    "Heartbeat sent successfully"
                );
            }
            Err(e) => {
                warn!(
                    authorizer_id = %authorizer_id,
                    error = %e,
                    "Heartbeat failed, will retry on next interval"
                );
                config.status.set_error(e.to_string());
                if config.status.transition(ConnectionState::Degraded)
                    == Some(ConnectionState::Connected)
                {
                    eprintln!(
                        "[tenuo] WARN: lost contact with control plane at {} ({}). \
                         Authorization is unaffected; audit events are buffered \
                         (up to {}) until it is reachable.",
                        config.control_plane_url,
                        e,
                        audit_buffer_cap(config.audit_batch_size),
                    );
                }
            }
        }

        // Re-fetch on every tick so tracker freshness does not lapse while
        // the published list version is unchanged.
        if should_refresh_srl_after_tick() {
            if let (Some(authorizer), Some(trusted_root)) =
                (&config.authorizer, &config.trusted_root)
            {
                match fetch_and_apply_srl(&client, &config, authorizer, trusted_root).await {
                    Ok(new_version) => {
                        if new_version != local_srl_version {
                            info!(
                                srl_version = new_version,
                                "SRL refreshed from control plane"
                            );
                        }
                        local_srl_version = new_version;
                        if let Some(ref metrics) = config.metrics {
                            metrics.record_srl_fetch(true, Some(new_version)).await;
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "Failed to fetch SRL from control plane");
                        if let Some(ref metrics) = config.metrics {
                            metrics.record_srl_fetch(false, None).await;
                        }
                    }
                }
            }
        }
    }

    join_flush_task(flush_handle).await;
    config.status.transition(ConnectionState::Stopped);
}

/// Where the audit flush task may send events.
#[derive(Clone, Debug)]
enum AuditTarget {
    /// Registration in progress: buffer, do not send.
    Pending,
    /// Registered under this authorizer ID: send.
    Registered(String),
    /// Registration rejected or the task is stopping before registering:
    /// nothing can be sent, so drop what is buffered and exit.
    Unavailable,
}

enum Registration {
    Registered(String),
    Rejected,
    Stopped,
}

async fn join_flush_task(handle: Option<tokio::task::JoinHandle<()>>) {
    if let Some(handle) = handle {
        match tokio::time::timeout(Duration::from_secs(10), handle).await {
            Ok(Ok(())) => info!("Audit flush loop finished"),
            Ok(Err(e)) => warn!(error = %e, "Audit flush task failed"),
            Err(_) => warn!("Audit flush timed out after 10s"),
        }
    }
}

async fn wait_shutdown(shutdown: &mut Option<oneshot::Receiver<()>>) {
    match shutdown.as_mut() {
        Some(rx) => {
            let _ = rx.await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Run the audit event flush loop.
///
/// Collects events from the channel and flushes them in batches once
/// `target` carries an authorizer ID. Until then events are buffered, up to
/// [`audit_buffer_cap`]; past that the oldest are dropped and counted.
async fn run_audit_flush_loop(
    client: Client,
    config: LoopConfig,
    mut target: tokio::sync::watch::Receiver<AuditTarget>,
    mut rx: mpsc::Receiver<AuthorizationEvent>,
) {
    let status = config.status.clone();
    let cap = audit_buffer_cap(config.audit_batch_size);
    let mut buffer: Vec<AuthorizationEvent> = Vec::with_capacity(config.audit_batch_size);
    let mut flush_ticker = interval(Duration::from_secs(config.audit_flush_interval_secs));
    let mut next_flush_at = Instant::now();
    let mut target_open = true;
    let mut registered_id: Option<String> = None;
    let mut in_flight: Option<tokio::task::JoinHandle<FlushCompletion>> = None;
    let mut in_flight_count = 0usize;
    let mut flush_requested = false;
    let mut draining = false;
    let mut rx_open = true;
    let mut consecutive_failures = 0u32;
    // Digest of the last version 1 receipt signed, for the next one's link.
    let mut last_receipt_hash: Option<[u8; 32]> = None;

    // Skip the first immediate tick
    flush_ticker.tick().await;

    loop {
        tokio::select! {
            event = rx.recv(), if rx_open => {
                match event {
                    Some(e) => {
                        buffer.push(e);
                        let available = cap.saturating_sub(in_flight_count);
                        status.record_dropped(cap_audit_buffer(&mut buffer, available) as u64);
                        flush_requested |= buffer.len() >= config.audit_batch_size;
                    }
                    None => {
                        rx_open = false;
                        draining = true;
                        flush_requested = true;
                    }
                }
            }
            changed = target.changed(), if target_open => {
                if changed.is_err() {
                    target_open = false;
                } else if matches!(*target.borrow(), AuditTarget::Unavailable) {
                    // Nothing can be sent: count what is buffered or queued.
                    rx.close();
                    let mut queued = 0u64;
                    while rx.try_recv().is_ok() {
                        queued += 1;
                    }
                    status.record_dropped(queued);
                    drop_unsent(&status, &mut buffer, "control plane unavailable");
                    break;
                }
                registered_id = match &*target.borrow() {
                    AuditTarget::Registered(id) => Some(id.clone()),
                    _ => None,
                };
                flush_requested |= registered_id.is_some();
            }
            // Periodic flush
            _ = flush_ticker.tick() => {
                flush_requested = true;
            }
            _ = tokio::time::sleep_until(next_flush_at.into()),
                if in_flight.is_none()
                    && !buffer.is_empty()
                    && registered_id.is_some()
                    && Instant::now() < next_flush_at =>
            {
                flush_requested = true;
            }
            completed = async { in_flight.as_mut().expect("guarded").await }, if in_flight.is_some() => {
                in_flight = None;
                let lost_in_flight = std::mem::take(&mut in_flight_count);
                match completed {
                    Ok(FlushCompletion::Sent) | Ok(FlushCompletion::Rejected) => {
                        // The control plane answered. A rejected batch was
                        // already counted; the rest of the buffer still goes.
                        consecutive_failures = 0;
                        flush_requested |= !buffer.is_empty();
                    }
                    Ok(FlushCompletion::Retry { mut events, retry_after }) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        events.append(&mut buffer);
                        buffer = events;
                        next_flush_at = Instant::now()
                            + retry_after.unwrap_or_else(|| flush_backoff(consecutive_failures));
                        // While draining, the requeued batch goes straight out
                        // as the last attempt instead of waiting.
                        flush_requested |= draining;
                    }
                    Ok(FlushCompletion::FinalAttemptFailed) => {
                        // Shutdown gets one attempt; the rest cannot be sent either.
                        drop_unsent(&status, &mut buffer, "final flush failed");
                    }
                    Err(e) => {
                        warn!(error = %e, "Audit flush task failed");
                        status.record_dropped(lost_in_flight as u64);
                        drop_unsent(&status, &mut buffer, "audit flush task failed");
                    }
                }
            }
        }

        if draining && registered_id.is_none() {
            drop_unsent(
                &status,
                &mut buffer,
                "stopped before registering with the control plane",
            );
        }

        // Shutdown flushes immediately: waiting out Retry-After or backoff
        // would outlast the caller's timeout and lose the events uncounted.
        if in_flight.is_none()
            && flush_requested
            && !buffer.is_empty()
            && (draining || Instant::now() >= next_flush_at)
        {
            if let Some(id) = registered_id.clone() {
                let batch_len = buffer.len().min(config.audit_batch_size.max(1));
                let mut batch: Vec<_> = buffer.drain(..batch_len).collect();
                for event in &mut batch {
                    seal_receipt(event, &config.signing_key, &id, &mut last_receipt_hash);
                }
                in_flight_count = batch_len;
                let flush_client = client.clone();
                let flush_config = config.clone();
                in_flight = Some(tokio::spawn(async move {
                    flush_audit_events(&flush_client, &flush_config, &id, batch, draining).await
                }));
                flush_requested = false;
            }
        }

        status.set_buffered(buffer.len() + in_flight_count);
        if draining && in_flight.is_none() && buffer.is_empty() {
            info!("Audit channel closed, exiting flush loop");
            break;
        }
    }
    status.set_buffered(0);
}

/// Sign an authorization event to create a cryptographic receipt.
///
/// Creates a CBOR signing payload and signs it with the authorizer's key.
/// The signature covers: (authorizer_id, warrant_chain, action, outcome, timestamp,
/// root_principal, request_hash, request_id). The last three are left out when absent.
///
/// `authorizer_id_override` ensures the signing payload uses the real registered
/// authorizer ID even if the event was created before registration completed.
fn sign_event(
    event: &AuthorizationEvent,
    signing_key: &SigningKey,
    authorizer_id_override: &str,
) -> SignedEvent {
    // Decode warrant stack if present (base64 -> bytes)
    let warrant_chain_bytes = event
        .warrant_stack
        .as_ref()
        .and_then(|ws| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ws).ok())
        .unwrap_or_default();

    // Build action string from tool
    let action = format!("tool:{}", event.tool);

    // Parse timestamp to Unix epoch
    let timestamp = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|_| chrono::Utc::now().timestamp());

    // A request hash that is not 32 bytes of hex is left out, never signed as given.
    let request_hash = event
        .request_hash
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .filter(|bytes| bytes.len() == 32);

    // Build signing payload using the canonical authorizer ID (not the
    // potentially-stale value the event was created with).
    let payload = ReceiptSigningPayload {
        authorizer_id: authorizer_id_override,
        warrant_chain: &warrant_chain_bytes,
        action: &action,
        outcome: event.decision,
        timestamp,
        root_principal: event.root_principal.as_deref(),
        request_hash: request_hash.as_deref(),
        request_id: Some(event.request_id.as_str()).filter(|id| !id.is_empty()),
    };

    // Encode to CBOR
    let mut payload_buf = Vec::new();
    if ciborium::into_writer(&payload, &mut payload_buf).is_err() {
        payload_buf.clear();
    }

    // Sign the payload
    let signature = signing_key.sign(&payload_buf);
    let signature_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        signature.to_bytes(),
    );

    // Include the exact signed bytes so the control plane can verify
    // without reconstructing the CBOR (envelope pattern).
    let signing_payload_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &payload_buf);

    // Patch the event's authorizer_id to match what was signed
    let mut patched_event = event.clone();
    patched_event.authorizer_id = authorizer_id_override.to_string();

    SignedEvent {
        event: patched_event,
        signature: signature_b64,
        signing_payload: signing_payload_b64,
        action,
        session_id: None,
        action_category: Some("tool".to_string()),
    }
}

/// Outcome of one audit batch upload.
enum FlushCompletion {
    Sent,
    /// Retryable failure; the batch comes back to be requeued. `retry_after`
    /// is the server's Retry-After, otherwise the caller backs off.
    Retry {
        events: Vec<AuthorizationEvent>,
        retry_after: Option<Duration>,
    },
    /// Non-retryable rejection of this batch; it was counted as dropped.
    Rejected,
    /// The last attempt during shutdown failed; this batch was counted as dropped.
    FinalAttemptFailed,
}

/// Backoff after `failures` consecutive retryable flush failures:
/// 2s, 4s, 8s ... capped at 60s, jittered.
fn flush_backoff(failures: u32) -> Duration {
    let secs = 2u64.saturating_pow(failures.clamp(1, 6)).min(60);
    jittered(Duration::from_secs(secs))
}

/// Flush buffered audit events to the control plane.
/// If a signing key is configured, events are signed before sending.
async fn flush_audit_events(
    client: &Client,
    config: &LoopConfig,
    authorizer_id: &str,
    events: Vec<AuthorizationEvent>,
    last_attempt: bool,
) -> FlushCompletion {
    let event_count = events.len();
    let url = format!(
        "{}/v1/authorizers/{}/events",
        config.control_plane_url, authorizer_id
    );

    // Sign all events, using the canonical authorizer_id from registration
    // (events may carry a stale "pending" ID if emitted before registration completed)
    let signed_events: Vec<SignedEvent> = events
        .iter()
        .map(|event| sign_event(event, &config.signing_key, authorizer_id))
        .collect();

    let result = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", config.api_key))
        .header("Content-Type", "application/json")
        .json(&signed_events)
        .send()
        .await;

    let status = &config.status;
    match result {
        Ok(response) if response.status().is_success() => {
            debug!(
                authorizer_id = %authorizer_id,
                event_count = %event_count,
                "Flushed audit events to control plane"
            );
            status.record_flushed(event_count);
            FlushCompletion::Sent
        }
        Ok(response) => {
            let http_status = response.status();
            let retry_after = parse_retry_after(response.headers());
            let body = response.text().await.unwrap_or_default();
            let body: String = body.chars().take(200).collect();
            let retryable = http_status.as_u16() == 429 || http_status.is_server_error();
            status.set_error(format!("audit flush failed: HTTP {}", http_status));
            if !retryable {
                warn!(
                    authorizer_id = %authorizer_id,
                    event_count = %event_count,
                    status = %http_status,
                    "Audit batch rejected; dropping"
                );
                eprintln!(
                    "[tenuo] WARN: flush rejected status={} body={} (authorizer={}); dropping batch",
                    http_status, body, authorizer_id
                );
                status.record_dropped(event_count as u64);
                return FlushCompletion::Rejected;
            }
            warn!(
                authorizer_id = %authorizer_id,
                event_count = %event_count,
                status = %http_status,
                body = %body,
                "Failed to flush audit events, will retry"
            );
            if last_attempt {
                status.record_dropped(event_count as u64);
                FlushCompletion::FinalAttemptFailed
            } else {
                FlushCompletion::Retry {
                    events,
                    retry_after,
                }
            }
        }
        Err(e) => {
            status.set_error(format!("audit flush failed: {}", e));
            warn!(
                authorizer_id = %authorizer_id,
                event_count = %event_count,
                error = %e,
                "Network error flushing audit events, will retry"
            );
            if last_attempt {
                status.record_dropped(event_count as u64);
                FlushCompletion::FinalAttemptFailed
            } else {
                FlushCompletion::Retry {
                    events,
                    retry_after: None,
                }
            }
        }
    }
}

/// Most audit events held in memory before the oldest are dropped.
fn audit_buffer_cap(batch_size: usize) -> usize {
    batch_size.saturating_mul(10).max(1)
}

/// Drop the oldest events beyond `cap`, returning how many were dropped.
fn cap_audit_buffer(buffer: &mut Vec<AuthorizationEvent>, cap: usize) -> usize {
    let excess = buffer.len().saturating_sub(cap);
    if excess > 0 {
        debug!(
            dropped_events = %excess,
            "Dropping oldest audit events due to buffer overflow"
        );
        buffer.drain(0..excess);
    }
    excess
}

/// Count and report events that will never be sent, then clear them.
fn drop_unsent(status: &ControlPlaneStatus, buffer: &mut Vec<AuthorizationEvent>, reason: &str) {
    if buffer.is_empty() {
        return;
    }
    let n = buffer.len();
    warn!(dropped_events = n, reason, "Dropping unsent audit events");
    eprintln!(
        "[tenuo] WARN: dropping {} unsent audit events ({})",
        n, reason
    );
    status.record_dropped(n as u64);
    buffer.clear();
}

fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs.min(300)));
    }
    DateTime::parse_from_rfc2822(raw).ok().map(|dt| {
        let delta = dt.with_timezone(&Utc) - Utc::now();
        Duration::from_secs(delta.num_seconds().max(0) as u64)
    })
}

/// Register with the control plane, retrying retryable failures until shutdown.
///
/// Prints one notice on the first failure instead of one per attempt; the
/// per-attempt detail goes to `tracing` and [`ControlPlaneStatus::last_error`].
async fn register_with_retry(
    client: &Client,
    config: &LoopConfig,
    shutdown: &mut Option<oneshot::Receiver<()>>,
) -> Registration {
    let mut attempt = 0u32;

    loop {
        attempt = attempt.saturating_add(1);
        match register(client, config).await {
            Ok(id) => {
                if attempt > 1 {
                    eprintln!(
                        "[tenuo] registered with control plane at {} after {} attempts",
                        config.control_plane_url, attempt
                    );
                }
                return Registration::Registered(id);
            }
            Err(e) if !e.is_retryable() => {
                warn!(
                    attempt = attempt,
                    error = %e,
                    "Registration failed with a non-retryable status"
                );
                config.status.set_error(e.to_string());
                eprintln!(
                    "[tenuo] WARN: failed to register '{}' with {}: {}. \
                     Running in standalone mode; audit events will not be sent.",
                    config.authorizer_name, config.control_plane_url, e,
                );
                return Registration::Rejected;
            }
            Err(e) => {
                let backoff = e
                    .retry_after()
                    .unwrap_or_else(|| jittered(Duration::from_secs(2u64.pow(attempt.min(6)))));
                warn!(
                    attempt = attempt,
                    error = %e,
                    backoff_secs = backoff.as_secs(),
                    "Registration attempt failed, retrying..."
                );
                config.status.set_error(e.to_string());
                if attempt == 1 {
                    let waiting_for_list = config
                        .revocation_tracker
                        .as_ref()
                        .is_some_and(|tracker| !tracker.has_accepted());
                    let effect = if waiting_for_list {
                        "requests are refused until a signed revocation list is \
                         fetched, once any start-up grace ends,"
                    } else {
                        "authorization is unaffected"
                    };
                    eprintln!(
                        "[tenuo] WARN: cannot reach control plane at {} ({}). \
                         Retrying in the background; {} and \
                         audit events are buffered (up to {}).",
                        config.control_plane_url,
                        e,
                        effect,
                        audit_buffer_cap(config.audit_batch_size),
                    );
                }

                tokio::select! {
                    _ = wait_shutdown(shutdown) => return Registration::Stopped,
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
        }
    }
}

/// Spread retries over [base/2, base] so a fleet that lost the control plane
/// together does not reconnect in lockstep.
fn jittered(base: Duration) -> Duration {
    base.mul_f64(0.5 + rand::random::<f64>() * 0.5)
}

/// Register this authorizer with the control plane.
async fn register(client: &Client, config: &HeartbeatConfig) -> Result<String, HeartbeatError> {
    let url = format!("{}/v1/authorizers/register", config.control_plane_url);

    // Get public key hex from signing key
    let public_key_hex = hex::encode(config.signing_key.public_key().to_bytes());

    let env = &config.environment;
    let meta = if config.environment.metadata.is_empty() {
        None
    } else {
        Some(&config.environment.metadata)
    };
    let request_body = RegisterRequest {
        name: &config.authorizer_name,
        authorizer_type: &config.authorizer_type,
        version: &config.version,
        public_key: Some(public_key_hex),
        agent_id: config.agent_id.as_deref(),
        metadata: meta,
        environment: env.environment.as_deref(),
        k8s_namespace: env.k8s_namespace.as_deref(),
        k8s_pod_name: env.k8s_pod_name.as_deref(),
        k8s_cluster: env.k8s_cluster.as_deref(),
        cloud_provider: env.cloud_provider.as_deref(),
        cloud_region: env.cloud_region.as_deref(),
    };

    let response = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", config.api_key))
        .header("Content-Type", "application/json")
        .json(&request_body)
        .send()
        .await
        .map_err(|e| HeartbeatError::Network(e.to_string()))?;

    if !response.status().is_success() {
        return Err(api_status_error(response).await);
    }

    let register_response: RegisterResponse = response
        .json()
        .await
        .map_err(|e| HeartbeatError::Parse(e.to_string()))?;

    Ok(register_response.id)
}

/// Send a heartbeat to the control plane with metrics.
async fn send_heartbeat(
    client: &Client,
    config: &HeartbeatConfig,
    authorizer_id: &str,
) -> Result<HeartbeatResponse, HeartbeatError> {
    let url = format!(
        "{}/v1/authorizers/{}/heartbeat",
        config.control_plane_url, authorizer_id
    );

    // Collect metrics if collector is available
    let (metrics, stats, srl_health) = if let Some(ref collector) = config.metrics {
        let metrics = collector.collect_runtime_metrics().await;
        let stats = collector.collect_and_reset_stats().await;
        let srl_health = collector.collect_srl_health().await;
        (Some(metrics), Some(stats), Some(srl_health))
    } else {
        (None, None, None)
    };

    // Extract srl_version from srl_health for top-level field (Go control plane convenience)
    let srl_version = srl_health.as_ref().and_then(|h| h.current_srl_version);

    let request_body = HeartbeatRequest {
        srl_version,
        metrics,
        stats,
        srl_health,
    };

    let response = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", config.api_key))
        .header("Content-Type", "application/json")
        .json(&request_body)
        .send()
        .await
        .map_err(|e| HeartbeatError::Network(e.to_string()))?;

    if !response.status().is_success() {
        return Err(api_status_error(response).await);
    }

    let heartbeat_response: HeartbeatResponse = response
        .json()
        .await
        .map_err(|e| HeartbeatError::Parse(e.to_string()))?;

    Ok(heartbeat_response)
}

/// Always re-fetch after a heartbeat tick. Freshness is wall-clock age, not
/// a version advertisement from the control plane.
fn should_refresh_srl_after_tick() -> bool {
    true
}

/// Fetch the latest SRL from the control plane and apply it to the authorizer.
async fn fetch_and_apply_srl(
    client: &Client,
    config: &HeartbeatConfig,
    authorizer: &Arc<RwLock<Authorizer>>,
    trusted_root: &PublicKey,
) -> Result<u64, HeartbeatError> {
    let url = format!("{}/v1/revocations/srl/signed", config.control_plane_url);

    let response = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", config.api_key))
        .send()
        .await
        .map_err(|e| HeartbeatError::Network(e.to_string()))?;

    if !response.status().is_success() {
        return Err(api_status_error(response).await);
    }

    let srl_response: SrlResponse = response
        .json()
        .await
        .map_err(|e| HeartbeatError::Parse(e.to_string()))?;

    // Decode base64 SRL
    let srl_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &srl_response.srl,
    )
    .map_err(|e| HeartbeatError::Parse(format!("Invalid base64 SRL: {}", e)))?;

    // Parse and verify SRL
    let srl = SignedRevocationList::from_bytes(&srl_bytes)
        .map_err(|e| HeartbeatError::Parse(format!("Invalid SRL format: {}", e)))?;

    if let Some(tracker) = &config.revocation_tracker {
        let fetched_at = chrono::Utc::now();
        tracker
            .accept(
                crate::revocation_tracker::RevocationUpdate {
                    srl: srl.clone(),
                    fetched_at,
                },
                fetched_at,
            )
            .map_err(|e| HeartbeatError::Parse(format!("SRL tracker rejected update: {}", e)))?;
        let snap = tracker
            .latest(fetched_at)
            .map_err(|e| HeartbeatError::Parse(format!("SRL tracker has no usable list: {}", e)))?;
        let mut auth = authorizer.write().await;
        auth.set_revocation_list(snap.srl().clone(), trusted_root)
            .map_err(|e| HeartbeatError::Parse(format!("SRL verification failed: {}", e)))?;
    } else {
        let mut auth = authorizer.write().await;
        auth.set_revocation_list(srl, trusted_root)
            .map_err(|e| HeartbeatError::Parse(format!("SRL verification failed: {}", e)))?;
    }

    Ok(srl_response.version)
}

async fn api_status_error(response: reqwest::Response) -> HeartbeatError {
    let retry_after = parse_retry_after(response.headers());
    let status = response.status().as_u16();
    let message = response
        .text()
        .await
        .unwrap_or_else(|_| "<no body>".to_string());
    HeartbeatError::Api {
        status,
        message,
        retry_after,
    }
}

/// Errors that can occur during heartbeat operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum HeartbeatError {
    /// Network error (connection failed, timeout, etc.)
    Network(String),
    /// API returned an error status
    Api {
        status: u16,
        message: String,
        retry_after: Option<Duration>,
    },
    /// Failed to parse response
    Parse(String),
}

impl std::fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeartbeatError::Network(msg) => write!(f, "Network error: {}", msg),
            HeartbeatError::Api {
                status, message, ..
            } => {
                write!(f, "API error ({}): {}", status, message)
            }
            HeartbeatError::Parse(msg) => write!(f, "Parse error: {}", msg),
        }
    }
}

impl HeartbeatError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Network(_) => true,
            Self::Api { status, .. } if *status == 429 || *status >= 500 => true,
            Self::Api { .. } | Self::Parse(_) => false,
        }
    }

    fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Api { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

impl std::error::Error for HeartbeatError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> HeartbeatConfig {
        HeartbeatConfig {
            control_plane_url: "https://control.example.com".to_string(),
            api_key: "tc_test".to_string(),
            authorizer_name: "test-auth".to_string(),
            authorizer_type: "sidecar".to_string(),
            version: "0.1.0-beta.7+authz.1".to_string(),
            interval_secs: 30,
            authorizer: None,
            trusted_root: None,
            audit_batch_size: 100,
            audit_flush_interval_secs: 10,
            environment: EnvironmentInfo::default(),
            metrics: None,
            signing_key: SigningKey::generate(),
            id_notify: None,
            agent_id: None,
            connect_token: None,
            revocation_tracker: None,
        }
    }

    #[test]
    fn test_environment_info_default() {
        let env = EnvironmentInfo::default();
        assert!(env.k8s_namespace.is_none());
        assert!(env.cloud_provider.is_none());
        assert!(env.environment.is_none());
    }

    #[test]
    fn test_runtime_metrics_default() {
        let metrics = RuntimeMetrics::default();
        assert_eq!(metrics.uptime_seconds, 0);
        assert_eq!(metrics.requests_total, 0);
    }

    #[test]
    fn test_heartbeat_stats_default() {
        let stats = HeartbeatStats::default();
        assert_eq!(stats.allow_count, 0);
        assert_eq!(stats.deny_count, 0);
        assert!(stats.top_deny_reasons.is_empty());
    }

    #[test]
    fn test_srl_health_default() {
        let health = SrlHealth::default();
        assert!(health.last_fetch_at.is_none());
        assert!(!health.last_fetch_success);
        assert_eq!(health.current_srl_version, None);
    }

    #[tokio::test]
    async fn test_metrics_collector_record_authorization() {
        let collector = MetricsCollector::new();

        // Record an allowed request
        collector
            .record_authorization(true, "read_file", 100, "wid-1", Some("user-1"), None)
            .await;

        // Record a denied request
        collector
            .record_authorization(
                false,
                "write_file",
                200,
                "wid-2",
                Some("user-1"),
                Some("constraint_violation"),
            )
            .await;

        let stats = collector.collect_and_reset_stats().await;
        assert_eq!(stats.allow_count, 1);
        assert_eq!(stats.deny_count, 1);
        assert_eq!(stats.unique_principals, 1);
        assert_eq!(stats.unique_warrants, 2);
    }

    #[tokio::test]
    async fn test_metrics_collector_latency() {
        let collector = MetricsCollector::new();

        // Record some latencies
        for i in 1..=100 {
            collector
                .record_authorization(true, "test", i * 10, &format!("wid-{}", i), None, None)
                .await;
        }

        let metrics = collector.collect_runtime_metrics().await;
        assert_eq!(metrics.requests_total, 100);
        assert!(metrics.avg_latency_us > 0);
        assert!(metrics.p99_latency_us >= metrics.avg_latency_us);
    }

    #[test]
    fn test_authorization_event_allow() {
        let event = AuthorizationEvent::allow(
            "auth-123".to_string(),
            "wid-456".to_string(),
            "read_file".to_string(),
            0,
            Some("root-pk".to_string()),
            Some("base64stack".to_string()),
            1234,
            "req-789".to_string(),
            None,
            None,
        );
        assert_eq!(event.decision, "allow");
        assert!(event.deny_reason.is_none());
        assert_eq!(event.tool, "read_file");
        assert_eq!(event.chain_depth, 0);
        assert_eq!(event.warrant_stack, Some("base64stack".to_string()));
        assert!(event.approvals.is_none());
    }

    #[test]
    fn test_authorization_event_deny() {
        let event = AuthorizationEvent::deny(
            "auth-123".to_string(),
            "wid-456".to_string(),
            "write_file".to_string(),
            "constraint_violation".to_string(),
            Some("path".to_string()),
            1,
            Some("root-pk".to_string()),
            Some("base64stack".to_string()),
            5678,
            "req-999".to_string(),
            None,
            None,
        );
        assert_eq!(event.decision, "deny");
        assert_eq!(event.deny_reason, Some("constraint_violation".to_string()));
        assert_eq!(event.failed_constraint, Some("path".to_string()));
        assert_eq!(event.chain_depth, 1);
        assert_eq!(event.warrant_stack, Some("base64stack".to_string()));
        assert!(event.approvals.is_none());
    }

    #[test]
    fn test_authorization_event_with_approvals() {
        let records = vec![ApprovalRecord {
            approver_key: "abcd1234".to_string(),
            external_id: "arn:aws:iam::123:user/admin".to_string(),
            approved_at: 1700000000,
            expires_at: 1700000300,
            request_hash: "deadbeef".to_string(),
            signed_approval_cbor_b64: Some("Zm9vYmFy".to_string()),
        }];
        let event = AuthorizationEvent::allow(
            "auth-123".to_string(),
            "wid-456".to_string(),
            "execute_payment".to_string(),
            2,
            Some("root-pk".to_string()),
            None,
            500,
            "req-approval".to_string(),
            None,
            Some(records),
        );
        assert_eq!(event.decision, "allow");
        let approvals = event.approvals.as_ref().unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].external_id, "arn:aws:iam::123:user/admin");
        assert_eq!(approvals[0].approved_at, 1700000000);
        assert_eq!(
            approvals[0].signed_approval_cbor_b64.as_deref(),
            Some("Zm9vYmFy")
        );
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"approvals\""));
        assert!(json.contains("arn:aws:iam::123:user/admin"));
        assert!(json.contains("signed_approval_cbor_b64"));
    }

    #[test]
    fn test_authorization_event_serialization() {
        let event = AuthorizationEvent::allow(
            "auth-123".to_string(),
            "wid-456".to_string(),
            "read_file".to_string(),
            0,
            None,
            None, // No warrant stack
            1234,
            "req-789".to_string(),
            None,
            None,
        );
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"decision\":\"allow\""));
        assert!(json.contains("\"tool\":\"read_file\""));
        // Optional fields should be omitted when None
        assert!(!json.contains("deny_reason"));
        assert!(!json.contains("warrant_stack"));
        assert!(!json.contains("approvals"));
    }

    #[test]
    fn test_create_audit_channel() {
        let (tx, _rx) = create_audit_channel(100);
        // Should be able to clone the sender
        let _tx2 = tx.clone();
    }

    #[test]
    fn test_heartbeat_config_clone() {
        let config = test_config();

        let cloned = config.clone();
        assert_eq!(cloned.control_plane_url, config.control_plane_url);
        assert_eq!(cloned.api_key, config.api_key);
        assert_eq!(cloned.authorizer_name, config.authorizer_name);
    }

    #[test]
    fn test_heartbeat_error_display() {
        let network_err = HeartbeatError::Network("connection refused".to_string());
        assert!(network_err.to_string().contains("Network error"));

        let api_err = HeartbeatError::Api {
            status: 401,
            message: "Unauthorized".to_string(),
            retry_after: None,
        };
        assert!(api_err.to_string().contains("401"));

        let parse_err = HeartbeatError::Parse("invalid json".to_string());
        assert!(parse_err.to_string().contains("Parse error"));
    }

    #[test]
    fn test_heartbeat_response_deserialization() {
        // Test minimal response (backwards compatible)
        let minimal = r#"{"status": "active"}"#;
        let resp: HeartbeatResponse = serde_json::from_str(minimal).unwrap();
        assert_eq!(resp.status, "active");
        assert_eq!(resp.latest_srl_version, None);
        assert!(!resp.refresh_required);

        // Test full response with SRL info
        let full = r#"{"status": "active", "latest_srl_version": 8, "refresh_required": true}"#;
        let resp: HeartbeatResponse = serde_json::from_str(full).unwrap();
        assert_eq!(resp.status, "active");
        assert_eq!(resp.latest_srl_version, Some(8));
        assert!(resp.refresh_required);
    }

    #[test]
    fn test_srl_response_deserialization() {
        let json = r#"{"srl": "dGVzdA==", "version": 5}"#;
        let resp: SrlResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.srl, "dGVzdA==");
        assert_eq!(resp.version, 5);
    }

    #[test]
    fn test_receipt_signing_payload_cbor_encoding() {
        // This test verifies the exact CBOR encoding of the signing payload
        // so we can compare with Go's encoding for cross-language compatibility.
        let payload = ReceiptSigningPayload {
            authorizer_id: "test",
            warrant_chain: &[1, 2, 3],
            action: "hello",
            outcome: "world",
            timestamp: 42,
            root_principal: None,
            request_hash: None,
            request_id: None,
        };

        let mut buf = Vec::new();
        ciborium::into_writer(&payload, &mut buf).unwrap();

        let hex_str: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
        println!("Rust CBOR hex: {}", hex_str);

        // Verify it's a map with string keys
        // First byte should be 0xa5 (map of 5 items, since root_principal is None)
        assert_eq!(buf[0], 0xa5, "Expected CBOR map of 5 items");

        // Verify the key "1" is a text string (0x61 = text of 1 byte, then 0x31 = '1')
        assert_eq!(buf[1], 0x61, "Key should be 1-byte text string");
        assert_eq!(buf[2], 0x31, "Key should be ASCII '1'");

        // Now test with Go's expected encoding:
        // Go string keys: a56131647465737461324301020361336568656c6c6f613465776f726c646135182a
        let go_hex = "a56131647465737461324301020361336568656c6c6f613465776f726c646135182a";
        assert_eq!(
            hex_str, go_hex,
            "Rust CBOR encoding must match Go encoding for signature verification"
        );
    }

    #[test]
    fn test_receipt_signing_payload_with_root_principal() {
        let payload = ReceiptSigningPayload {
            authorizer_id: "auth-1",
            warrant_chain: &[],
            action: "tool:read",
            outcome: "allow",
            timestamp: 1000,
            root_principal: Some("org:acme"),
            request_hash: None,
            request_id: None,
        };

        let mut buf = Vec::new();
        ciborium::into_writer(&payload, &mut buf).unwrap();

        // Map of 6 items when root_principal is present
        assert_eq!(buf[0], 0xa6, "Expected CBOR map of 6 items");

        // Verify deterministic: re-encode produces identical bytes
        let mut buf2 = Vec::new();
        ciborium::into_writer(&payload, &mut buf2).unwrap();
        assert_eq!(buf, buf2, "CBOR encoding must be deterministic");
    }

    fn call_args(amount: i64) -> HashMap<String, crate::constraints::ConstraintValue> {
        use crate::constraints::ConstraintValue;
        [
            ("to".to_string(), ConstraintValue::String("acct-7".into())),
            ("amount".to_string(), ConstraintValue::Integer(amount)),
        ]
        .into()
    }

    fn transfer_event(request_id: &str) -> AuthorizationEvent {
        AuthorizationEvent::allow(
            "".to_string(),
            "wrt-transfer".to_string(),
            "transfer".to_string(),
            1,
            Some("org:bank".to_string()),
            Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"fake-chain",
            )),
            10,
            request_id.to_string(),
            None,
            None,
        )
    }

    fn signed_map(signed: &SignedEvent) -> Vec<(String, ciborium::Value)> {
        let bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signing_payload,
        )
        .unwrap();
        let value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        value
            .into_map()
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k.into_text().unwrap(), v))
            .collect()
    }

    fn signed_field(signed: &SignedEvent, key: &str) -> Option<ciborium::Value> {
        signed_map(signed)
            .into_iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    #[test]
    fn receipt_signs_the_request_hash_and_request_id() {
        let signing_key = SigningKey::generate();
        let holder = SigningKey::generate().public_key();
        let args = call_args(50);
        let event = transfer_event("req-1").bind_request(&args, Some(&holder));
        let signed = sign_event(&event, &signing_key, "auth-1");

        let expected =
            crate::approval::compute_request_hash("wrt-transfer", "transfer", &args, Some(&holder));
        assert_eq!(
            signed_field(&signed, "7"),
            Some(ciborium::Value::Bytes(expected.to_vec()))
        );
        assert_eq!(
            signed_field(&signed, "8"),
            Some(ciborium::Value::Text("req-1".into()))
        );
        assert_eq!(signed.event.request_hash, Some(hex::encode(expected)));

        let payload = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signing_payload,
        )
        .unwrap();
        let sig_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signature,
        )
        .unwrap();
        let sig =
            crate::crypto::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap()).unwrap();
        assert!(signing_key.public_key().verify(&payload, &sig).is_ok());
    }

    /// The stored event is enough to check the signed hash: no JSON round trip.
    #[test]
    fn request_hash_recomputes_from_the_stored_argument_bytes() {
        let holder = SigningKey::generate().public_key();
        let event = transfer_event("req-1").bind_request(&call_args(50), Some(&holder));
        let json = serde_json::to_value(&event).unwrap();

        let args_cbor = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            json["request_args_cbor"].as_str().unwrap(),
        )
        .unwrap();
        let recomputed = crate::approval::request_hash_from_args_cbor(
            json["warrant_id"].as_str().unwrap(),
            json["tool"].as_str().unwrap(),
            &args_cbor,
            Some(&holder),
        );
        assert_eq!(json["request_hash"], hex::encode(recomputed));

        let decoded: std::collections::BTreeMap<String, crate::constraints::ConstraintValue> =
            ciborium::from_reader(args_cbor.as_slice()).unwrap();
        assert_eq!(
            decoded.get("amount"),
            Some(&crate::constraints::ConstraintValue::Integer(50))
        );
    }

    #[test]
    fn receipt_differs_when_an_argument_or_the_request_differs() {
        let signing_key = SigningKey::generate();
        let holder = SigningKey::generate().public_key();
        let payload_of = |amount: i64, request_id: &str| {
            let mut event =
                transfer_event(request_id).bind_request(&call_args(amount), Some(&holder));
            event.timestamp = "2026-12-01T00:00:00+00:00".to_string();
            sign_event(&event, &signing_key, "auth-1").signing_payload
        };
        assert_eq!(payload_of(50, "req-1"), payload_of(50, "req-1"));
        assert_ne!(payload_of(50, "req-1"), payload_of(50_000, "req-1"));
        assert_ne!(payload_of(50, "req-1"), payload_of(50, "req-2"));
    }

    /// An event that is not bound to a call and has no request id is signed
    /// with the six fields earlier releases signed, byte for byte.
    #[test]
    fn unbound_receipt_keeps_the_earlier_layout() {
        let signing_key = SigningKey::generate();
        let mut event = transfer_event("");
        event.timestamp = "2026-12-01T00:00:00+00:00".to_string();
        let signed = sign_event(&event, &signing_key, "auth-1");

        let earlier = ciborium::Value::Map(vec![
            ("1".into(), "auth-1".into()),
            ("2".into(), ciborium::Value::Bytes(b"fake-chain".to_vec())),
            ("3".into(), "tool:transfer".into()),
            ("4".into(), "allow".into()),
            ("5".into(), ciborium::Value::Integer(1_796_083_200.into())),
            ("6".into(), "org:bank".into()),
        ]);
        let mut expected = Vec::new();
        ciborium::into_writer(&earlier, &mut expected).unwrap();
        assert_eq!(
            signed.signing_payload,
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &expected)
        );

        let unbound = sign_event(&transfer_event("req-1"), &signing_key, "auth-1");
        assert_eq!(signed_field(&unbound, "7"), None);
        assert!(signed_field(&unbound, "8").is_some());
    }

    #[test]
    fn malformed_request_hash_is_not_signed() {
        let signing_key = SigningKey::generate();
        for bad in ["zz", "abcd", ""] {
            let mut event = transfer_event("req-1");
            event.request_hash = Some(bad.to_string());
            let signed = sign_event(&event, &signing_key, "auth-1");
            assert_eq!(signed_field(&signed, "7"), None, "{bad:?}");
        }
    }

    // ---- version 1 receipts attached to events ----

    fn evidence(pop: Option<[u8; 64]>, code: Option<&str>) -> ReceiptEvidence {
        ReceiptEvidence {
            pop_signature: pop,
            decision_code: code.map(str::to_string),
            trust: ReceiptTrustContext {
                srl_version: Some(4),
                srl_hash: Some([1u8; 32]),
                trusted_roots_hash: Some([2u8; 32]),
            },
        }
    }

    fn refused_event(request_id: &str) -> AuthorizationEvent {
        AuthorizationEvent::deny(
            "".to_string(),
            "wrt-transfer".to_string(),
            "transfer".to_string(),
            "amount above the limit".to_string(),
            Some("amount".to_string()),
            1,
            Some("org:bank".to_string()),
            Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"fake-chain",
            )),
            10,
            request_id.to_string(),
            None,
            None,
        )
    }

    fn attached_receipt(event: &AuthorizationEvent) -> crate::receipt::Receipt {
        let bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            event.receipt_cbor_b64.as_ref().expect("a receipt"),
        )
        .unwrap();
        ciborium::from_reader(bytes.as_slice()).unwrap()
    }

    #[test]
    fn allowed_event_gets_a_receipt_that_verifies_and_names_the_call() {
        let signing_key = SigningKey::generate();
        let holder = SigningKey::generate().public_key();
        let args = call_args(50);
        let mut event = transfer_event("req-1")
            .bind_request(&args, Some(&holder))
            .with_receipt_evidence(evidence(Some([7u8; 64]), None));
        let mut last = None;
        seal_receipt(&mut event, &signing_key, "auth-1", &mut last);

        let receipt = attached_receipt(&event);
        assert_eq!(receipt.signer_key, signing_key.public_key());
        let payload = receipt.verify_signature().expect("receipt verifies");
        assert_eq!(payload.authorizer_id.as_deref(), Some("auth-1"));
        assert_eq!(payload.warrant_chain, b"fake-chain");
        assert_eq!(payload.action, "transfer");
        assert_eq!(payload.outcome, crate::receipt::Outcome::Allow);
        assert_eq!(
            payload.timestamp,
            chrono::DateTime::parse_from_rfc3339(&event.timestamp)
                .unwrap()
                .timestamp()
        );
        assert_eq!(payload.root_principal.as_deref(), Some("org:bank"));
        assert_eq!(
            payload.request_hash,
            Some(crate::approval::compute_request_hash(
                "wrt-transfer",
                "transfer",
                &args,
                Some(&holder)
            ))
        );
        assert_eq!(payload.pop_signature, Some([7u8; 64]));
        assert_eq!(payload.request_id, "req-1");
        assert_eq!(payload.decision_code, None);
        assert_eq!(payload.srl_version, Some(4));
        assert_eq!(payload.srl_hash, Some([1u8; 32]));
        assert_eq!(payload.trusted_roots_hash, Some([2u8; 32]));
        assert_eq!(payload.prev_receipt_hash, None);
        assert_eq!(last, Some(receipt.digest().unwrap()));
        assert_eq!(event.receipt_evidence, None);
    }

    #[test]
    fn refused_event_receipt_has_the_code_and_the_proof_only_when_it_verified() {
        let signing_key = SigningKey::generate();
        let mut last = None;

        let mut after_pop = refused_event("req-1")
            .with_receipt_evidence(evidence(Some([7u8; 64]), Some("constraint-violation")));
        seal_receipt(&mut after_pop, &signing_key, "auth-1", &mut last);
        let payload = attached_receipt(&after_pop).verify_signature().unwrap();
        assert_eq!(payload.outcome, crate::receipt::Outcome::Deny);
        assert_eq!(
            payload.decision_code.as_deref(),
            Some("constraint-violation")
        );
        assert_eq!(payload.pop_signature, Some([7u8; 64]));

        let mut before_pop =
            refused_event("req-2").with_receipt_evidence(evidence(None, Some("warrant-expired")));
        seal_receipt(&mut before_pop, &signing_key, "auth-1", &mut last);
        let payload = attached_receipt(&before_pop).verify_signature().unwrap();
        assert_eq!(payload.decision_code.as_deref(), Some("warrant-expired"));
        assert_eq!(payload.pop_signature, None);
        assert_eq!(payload.request_hash, None);

        let mut uncoded = refused_event("req-3").with_receipt_evidence(evidence(None, None));
        seal_receipt(&mut uncoded, &signing_key, "auth-1", &mut last);
        let payload = attached_receipt(&uncoded).verify_signature().unwrap();
        assert_eq!(payload.decision_code.as_deref(), Some("denied"));
    }

    #[test]
    fn receipts_link_in_order_and_are_signed_once() {
        let signing_key = SigningKey::generate();
        let mut last = None;
        let mut first =
            transfer_event("req-1").with_receipt_evidence(evidence(Some([7u8; 64]), None));
        let mut second =
            refused_event("req-2").with_receipt_evidence(evidence(None, Some("warrant-expired")));
        seal_receipt(&mut first, &signing_key, "auth-1", &mut last);
        seal_receipt(&mut second, &signing_key, "auth-1", &mut last);

        let receipts = [attached_receipt(&first), attached_receipt(&second)];
        let payloads =
            crate::receipt::verify_chain(&receipts, Some(&signing_key.public_key())).unwrap();
        assert_eq!(
            payloads[1].prev_receipt_hash,
            Some(receipts[0].digest().unwrap())
        );
        assert_eq!(last, Some(receipts[1].digest().unwrap()));

        // A batch that is uploaded again keeps its receipts and the link.
        let before = (first.receipt_cbor_b64.clone(), last);
        seal_receipt(&mut first, &signing_key, "auth-1", &mut last);
        assert_eq!((first.receipt_cbor_b64.clone(), last), before);
    }

    #[test]
    fn no_receipt_without_evidence_a_chain_or_a_proof_for_an_allow() {
        let signing_key = SigningKey::generate();
        let mut last = None;

        let mut plain = transfer_event("req-1");
        let mut no_chain =
            transfer_event("req-2").with_receipt_evidence(evidence(Some([7u8; 64]), None));
        no_chain.warrant_stack = None;
        let mut no_proof = transfer_event("req-3").with_receipt_evidence(evidence(None, None));

        for event in [&mut plain, &mut no_chain, &mut no_proof] {
            seal_receipt(event, &signing_key, "auth-1", &mut last);
            assert_eq!(event.receipt_cbor_b64, None, "{}", event.request_id);
        }
        assert_eq!(last, None);
    }

    #[test]
    fn uploaded_event_carries_the_receipt_and_never_the_evidence() {
        let signing_key = SigningKey::generate();
        let mut last = None;
        let mut event =
            transfer_event("req-1").with_receipt_evidence(evidence(Some([7u8; 64]), None));
        let unsealed = serde_json::to_value(sign_event(&event, &signing_key, "auth-1")).unwrap();
        assert!(unsealed.get("receipt_evidence").is_none());
        assert!(unsealed.get("receipt_cbor_b64").is_none());

        seal_receipt(&mut event, &signing_key, "auth-1", &mut last);
        let sealed = serde_json::to_value(sign_event(&event, &signing_key, "auth-1")).unwrap();
        assert!(sealed.get("receipt_evidence").is_none());
        assert_eq!(
            sealed["receipt_cbor_b64"].as_str(),
            event.receipt_cbor_b64.as_deref()
        );
        // The event signature is unchanged by the attached receipt.
        assert_eq!(sealed["signing_payload"], unsealed["signing_payload"]);
        assert_eq!(sealed["signature"], unsealed["signature"]);
    }

    #[test]
    fn trust_context_commits_to_each_installed_envelope() {
        let root = SigningKey::generate();
        let original = SignedRevocationList::builder()
            .version(3)
            .build(&root)
            .unwrap();
        let original_bytes = original.to_bytes().unwrap();
        let mut value: ciborium::Value = ciborium::from_reader(original_bytes.as_slice()).unwrap();
        let ciborium::Value::Map(entries) = &mut value else {
            panic!("SRL map")
        };
        entries.reverse();
        let mut alternate_bytes = Vec::new();
        ciborium::into_writer(&value, &mut alternate_bytes).unwrap();
        assert_ne!(original_bytes, alternate_bytes);
        let alternate = SignedRevocationList::from_bytes(&alternate_bytes).unwrap();
        alternate.verify(&root.public_key()).unwrap();
        assert_eq!(alternate.issued_at(), original.issued_at());
        assert_eq!(alternate.to_bytes().unwrap(), alternate_bytes);
        let mut authorizer = Authorizer::new().with_trusted_root(root.public_key());
        let cache = ReceiptTrustCache::new();
        for (list, bytes) in [(original, original_bytes), (alternate, alternate_bytes)] {
            authorizer
                .set_revocation_list(list, &root.public_key())
                .unwrap();
            for _ in 0..2 {
                assert_eq!(
                    cache.context(&authorizer).srl_hash,
                    Some(crate::srl_commitment_digest(&bytes))
                );
            }
        }
    }

    #[test]
    fn receipt_uses_evaluation_time_even_when_constructed_after_expiry() {
        let root = SigningKey::generate();
        let evaluated_at = Utc::now() - chrono::Duration::seconds(60);
        let mut warrant = crate::Warrant::builder()
            .capability("transfer", crate::ConstraintSet::new())
            .holder(root.public_key())
            .build(&root)
            .unwrap();
        warrant.payload.issued_at = evaluated_at.timestamp() as u64 - 1;
        warrant.payload.expires_at = evaluated_at.timestamp() as u64 + 1;
        warrant.payload_bytes = crate::wire::to_vec(&warrant.payload).unwrap();
        warrant.signature = root.sign_raw(&warrant.signed_message());
        let args = HashMap::new();
        let pop = warrant
            .sign_with_timestamp(&root, "transfer", &args, Some(evaluated_at.timestamp()))
            .unwrap();
        let authorizer = Authorizer::new().with_trusted_root(root.public_key());
        let chain = [warrant];
        authorizer
            .check_chain_with_pop_args_as_of(
                &chain,
                "transfer",
                &args,
                &args,
                Some(&pop),
                &[],
                evaluated_at.timestamp(),
            )
            .unwrap();
        assert!(authorizer
            .check_chain(&chain, "transfer", &args, Some(&pop), &[])
            .is_err());
        let mut event = transfer_event("delayed")
            .evaluated_at(evaluated_at)
            .with_receipt_evidence(evidence(Some(pop.to_bytes()), None));
        seal_receipt(&mut event, &root, "auth-1", &mut None);
        let receipt = attached_receipt(&event);
        let payload = receipt.verify_signature().unwrap();
        assert_eq!(payload.timestamp, evaluated_at.timestamp());
        authorizer
            .verify_chain_as_of(&chain, payload.timestamp)
            .unwrap();
    }

    #[test]
    fn trust_context_follows_the_installed_list_and_roots() {
        let root = SigningKey::generate();
        let mut authorizer = Authorizer::new().with_trusted_root(root.public_key());
        let cache = ReceiptTrustCache::new();

        let bare = cache.context(&authorizer);
        assert_eq!(
            bare.trusted_roots_hash,
            Some(crate::trusted_roots_digest(&[root.public_key().to_bytes()]))
        );
        assert_eq!((bare.srl_version, bare.srl_hash), (None, None));

        for version in [3u64, 4] {
            let srl = SignedRevocationList::builder()
                .revoke("wrt-revoked")
                .version(version)
                .build(&root)
                .unwrap();
            let expected = crate::srl_commitment_digest(&srl.to_bytes().unwrap());
            authorizer
                .set_revocation_list(srl, &root.public_key())
                .unwrap();
            for _ in 0..2 {
                let context = cache.context(&authorizer);
                assert_eq!(context.srl_version, Some(version));
                assert_eq!(context.srl_hash, Some(expected));
            }
        }
    }

    #[test]
    fn trust_context_refreshes_for_same_version_within_one_second() {
        let root = SigningKey::generate();
        let build = || {
            SignedRevocationList::builder()
                .revoke("wrt-revoked")
                .version(3)
                .build(&root)
                .unwrap()
        };
        // Retry if building the pair happens to cross a second boundary.
        let (first, refreshed) = (0..100)
            .find_map(|_| {
                let first = build();
                let refreshed = build();
                (first.issued_at().timestamp() == refreshed.issued_at().timestamp()
                    && first.issued_at() != refreshed.issued_at())
                .then_some((first, refreshed))
            })
            .expect("two distinct SRLs issued in the same second");
        let first_digest = crate::srl_commitment_digest(&first.to_bytes().unwrap());
        let refreshed_digest = crate::srl_commitment_digest(&refreshed.to_bytes().unwrap());
        assert_ne!(first_digest, refreshed_digest);
        let mut authorizer = Authorizer::new().with_trusted_root(root.public_key());
        let cache = ReceiptTrustCache::new();
        authorizer
            .set_revocation_list(first, &root.public_key())
            .unwrap();
        assert_eq!(cache.context(&authorizer).srl_hash, Some(first_digest));
        authorizer
            .set_revocation_list(refreshed, &root.public_key())
            .unwrap();
        for _ in 0..2 {
            let context = cache.context(&authorizer);
            assert_eq!(context.srl_version, Some(3));
            assert_eq!(context.srl_hash, Some(refreshed_digest));
        }
    }

    #[test]
    fn test_sign_event_produces_verifiable_signature() {
        let signing_key = SigningKey::generate();

        let event = AuthorizationEvent::allow(
            "".to_string(),
            "wrt-test-456".to_string(),
            "send_email".to_string(),
            2,
            Some("org:acme".to_string()),
            Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"fake-chain",
            )),
            42,
            "req-sign-test".to_string(),
            None,
            None,
        );

        let signed = sign_event(&event, &signing_key, "authz-real-id");

        // Verify the authorizer_id was patched
        assert_eq!(signed.event.authorizer_id, "authz-real-id");

        // Decode signing_payload and verify the signature
        let payload_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signing_payload,
        )
        .expect("signing_payload must be valid base64");

        let sig_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signature,
        )
        .expect("signature must be valid base64");

        let sig = crate::crypto::Signature::from_bytes(
            sig_bytes
                .as_slice()
                .try_into()
                .expect("signature is 64 bytes"),
        )
        .expect("valid Ed25519 signature");

        assert!(
            signing_key
                .public_key()
                .verify(&payload_bytes, &sig)
                .is_ok(),
            "receipt signature must be verifiable with the signing key's public key"
        );
    }

    #[test]
    fn test_sign_event_different_keys_produce_different_signatures() {
        let key1 = SigningKey::generate();
        let key2 = SigningKey::generate();

        let event = AuthorizationEvent::allow(
            "".to_string(),
            "wrt-1".to_string(),
            "read_file".to_string(),
            0,
            None,
            None,
            10,
            "req-1".to_string(),
            None,
            None,
        );

        let signed1 = sign_event(&event, &key1, "auth-1");
        let signed2 = sign_event(&event, &key2, "auth-1");

        assert_ne!(
            signed1.signature, signed2.signature,
            "different keys must produce different signatures"
        );
    }

    #[test]
    fn test_sign_event_tampered_payload_fails_verification() {
        let signing_key = SigningKey::generate();

        let event = AuthorizationEvent::deny(
            "".to_string(),
            "wrt-deny".to_string(),
            "delete_db".to_string(),
            "constraint_violation".to_string(),
            Some("path".to_string()),
            1,
            None,
            None,
            99,
            "req-deny".to_string(),
            None,
            None,
        );

        let signed = sign_event(&event, &signing_key, "auth-id");

        // Decode signing payload and tamper with it
        let mut payload_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signing_payload,
        )
        .unwrap();
        if let Some(byte) = payload_bytes.last_mut() {
            *byte ^= 0xFF;
        }

        let sig_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signature,
        )
        .unwrap();
        let sig = crate::crypto::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap())
            .expect("valid Ed25519 signature bytes");

        assert!(
            signing_key
                .public_key()
                .verify(&payload_bytes, &sig)
                .is_err(),
            "tampered payload must fail signature verification"
        );
    }

    #[test]
    fn test_sign_event_with_approvals_in_event() {
        let signing_key = SigningKey::generate();

        let records = vec![
            ApprovalRecord {
                approver_key: "aabb".to_string(),
                external_id: "admin@corp.com".to_string(),
                approved_at: 1700000000,
                expires_at: 1700000300,
                request_hash: "ccdd".to_string(),
                signed_approval_cbor_b64: Some("YWRtaW4=".to_string()),
            },
            ApprovalRecord {
                approver_key: "eeff".to_string(),
                external_id: "security@corp.com".to_string(),
                approved_at: 1700000001,
                expires_at: 1700000301,
                request_hash: "ccdd".to_string(),
                signed_approval_cbor_b64: Some("c2Vj".to_string()),
            },
        ];

        let event = AuthorizationEvent::allow(
            "".to_string(),
            "wrt-approval".to_string(),
            "execute_payment".to_string(),
            1,
            Some("org:bank".to_string()),
            None,
            50,
            "req-approval".to_string(),
            None,
            Some(records),
        );

        let signed = sign_event(&event, &signing_key, "auth-bank");

        // Approvals are present in the serialized event but NOT in the signing payload.
        // This is by design: individual approvals are self-signed by their approver keys.
        let json = serde_json::to_string(&signed).unwrap();
        assert!(json.contains("admin@corp.com"));
        assert!(json.contains("security@corp.com"));
        assert!(json.contains("approvals"));

        // The signing payload (CBOR of ReceiptSigningPayload) should NOT contain approval data
        let payload_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signing_payload,
        )
        .unwrap();
        let payload_hex: String = payload_bytes.iter().map(|b| format!("{:02x}", b)).collect();
        assert!(
            !payload_hex.contains(&hex::encode(b"admin@corp.com")),
            "approval data must not leak into the signing payload"
        );

        // Signature must still verify
        let sig_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &signed.signature,
        )
        .unwrap();
        let sig = crate::crypto::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap())
            .expect("valid Ed25519 signature bytes");
        assert!(
            signing_key
                .public_key()
                .verify(&payload_bytes, &sig)
                .is_ok(),
            "signature must verify even with approvals in the event"
        );
    }

    #[test]
    fn test_approval_record_serialization_skip_none() {
        let event_with = AuthorizationEvent::allow(
            "a".into(),
            "w".into(),
            "t".into(),
            0,
            None,
            None,
            0,
            "r".into(),
            None,
            Some(vec![ApprovalRecord {
                approver_key: "key".into(),
                external_id: "id".into(),
                approved_at: 1,
                expires_at: 2,
                request_hash: "hash".into(),
                signed_approval_cbor_b64: None,
            }]),
        );
        let event_without = AuthorizationEvent::allow(
            "a".into(),
            "w".into(),
            "t".into(),
            0,
            None,
            None,
            0,
            "r".into(),
            None,
            None,
        );

        let json_with = serde_json::to_string(&event_with).unwrap();
        let json_without = serde_json::to_string(&event_without).unwrap();

        assert!(json_with.contains("\"approvals\""));
        assert!(
            !json_without.contains("\"approvals\""),
            "None approvals must be omitted from JSON (skip_serializing_if)"
        );
    }

    #[test]
    fn srl_refresh_does_not_depend_on_advertised_version() {
        assert!(should_refresh_srl_after_tick());
    }

    #[test]
    fn cap_audit_buffer_applies_without_a_flush() {
        let event = AuthorizationEvent::allow(
            "a".into(),
            "w".into(),
            "t".into(),
            0,
            None,
            None,
            0,
            "r".into(),
            None,
            None,
        );
        let mut buffer = vec![event; 21];
        assert_eq!(cap_audit_buffer(&mut buffer, audit_buffer_cap(2)), 1);
        assert_eq!(buffer.len(), 20);
    }

    #[test]
    fn jittered_backoff_stays_within_half_to_full() {
        let base = Duration::from_secs(8);
        for _ in 0..200 {
            let d = jittered(base);
            assert!(d >= base / 2 && d <= base, "{d:?}");
        }
    }

    // ---- control plane outage behavior, against an in-process mock ----

    use axum::{body::Bytes, extract::State, http::StatusCode, http::Uri, response::IntoResponse};
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[derive(Default)]
    struct MockCp {
        /// Registration answers 503 (Retry-After: 1) until this is set.
        register_open: AtomicBool,
        /// Registration answers 401 (non-retryable).
        register_reject: AtomicBool,
        /// Heartbeats answer 503 while this is set.
        heartbeat_down: AtomicBool,
        events: AtomicUsize,
        max_event_batch: AtomicUsize,
        /// The next event upload answers 503 (Retry-After: 1).
        events_fail_once: AtomicBool,
        /// Every event upload received, including a refused one.
        event_batches: std::sync::Mutex<Vec<Vec<serde_json::Value>>>,
    }

    async fn mock_handler(
        State(cp): State<Arc<MockCp>>,
        uri: Uri,
        body: Bytes,
    ) -> impl IntoResponse {
        let path = uri.path();
        let unavailable = || {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [("retry-after", "1")],
                String::new(),
            )
        };
        if path.ends_with("/register") {
            if cp.register_reject.load(Ordering::SeqCst) {
                return (
                    StatusCode::UNAUTHORIZED,
                    [("retry-after", "0")],
                    String::new(),
                );
            }
            if !cp.register_open.load(Ordering::SeqCst) {
                return unavailable();
            }
            return (
                StatusCode::OK,
                [("retry-after", "0")],
                r#"{"id":"auth-1"}"#.into(),
            );
        }
        if path.ends_with("/events") {
            let batch: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
            cp.event_batches.lock().unwrap().push(batch.clone());
            if cp.events_fail_once.swap(false, Ordering::SeqCst) {
                return unavailable();
            }
            cp.max_event_batch.fetch_max(batch.len(), Ordering::SeqCst);
            cp.events.fetch_add(batch.len(), Ordering::SeqCst);
            return (StatusCode::OK, [("retry-after", "0")], "{}".into());
        }
        if path.ends_with("/heartbeat") {
            if cp.heartbeat_down.load(Ordering::SeqCst) {
                return unavailable();
            }
            return (
                StatusCode::OK,
                [("retry-after", "0")],
                r#"{"status":"active"}"#.into(),
            );
        }
        (StatusCode::NOT_FOUND, [("retry-after", "0")], String::new())
    }

    async fn start_mock(cp: Arc<MockCp>) -> String {
        let app = axum::Router::new().fallback(mock_handler).with_state(cp);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn outage_config(url: String) -> HeartbeatConfig {
        HeartbeatConfig {
            control_plane_url: url,
            interval_secs: 1,
            audit_batch_size: 100,
            audit_flush_interval_secs: 60,
            ..test_config()
        }
    }

    fn event() -> AuthorizationEvent {
        AuthorizationEvent::allow(
            "pending".into(),
            "w".into(),
            "t".into(),
            0,
            None,
            None,
            0,
            "r".into(),
            None,
            None,
        )
    }

    async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..100 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn events_emitted_before_registration_are_delivered() {
        let cp = Arc::new(MockCp::default());
        let config = outage_config(start_mock(cp.clone()).await);
        let status: Arc<ControlPlaneStatus> = Arc::default();
        let (tx, rx) = create_audit_channel(config.audit_batch_size);
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(start_heartbeat_loop_with_status(
            config,
            Some(rx),
            Arc::new(RwLock::new(None)),
            Some(stop_rx),
            status.clone(),
        ));

        // More than the channel holds: only works if something is consuming
        // the channel while registration is still failing.
        for _ in 0..250 {
            tokio::time::timeout(Duration::from_secs(5), tx.send(event()))
                .await
                .expect("audit channel not drained before registration")
                .unwrap();
        }
        wait_for("events buffered", || status.buffered() == 250).await;
        assert_eq!(status.state(), ConnectionState::Registering);
        assert!(status.last_error().is_some());
        assert_eq!(cp.events.load(Ordering::SeqCst), 0);

        cp.register_open.store(true, Ordering::SeqCst);
        wait_for("backlog delivered", || {
            cp.events.load(Ordering::SeqCst) == 250 && status.flushed() == 250
        })
        .await;
        assert_eq!(status.flushed(), 250);
        assert_eq!(status.dropped(), 0);
        assert_eq!(cp.max_event_batch.load(Ordering::SeqCst), 100);
        assert_eq!(status.state(), ConnectionState::Connected);

        drop(tx);
        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state(), ConnectionState::Stopped);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_retried_upload_sends_the_same_linked_receipts() {
        let cp = Arc::new(MockCp::default());
        cp.events_fail_once.store(true, Ordering::SeqCst);
        let config = outage_config(start_mock(cp.clone()).await);
        let signer = config.signing_key.public_key();
        let status: Arc<ControlPlaneStatus> = Arc::default();
        let (tx, rx) = create_audit_channel(config.audit_batch_size);
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(start_heartbeat_loop_with_status(
            config,
            Some(rx),
            Arc::new(RwLock::new(None)),
            Some(stop_rx),
            status.clone(),
        ));

        for request_id in ["req-1", "req-2"] {
            let mut event = event().with_receipt_evidence(ReceiptEvidence {
                pop_signature: Some([7u8; 64]),
                ..Default::default()
            });
            event.request_id = request_id.to_string();
            event.warrant_stack = Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"fake-chain",
            ));
            tx.send(event).await.unwrap();
        }
        wait_for("events buffered", || status.buffered() == 2).await;
        cp.register_open.store(true, Ordering::SeqCst);
        wait_for("events delivered", || status.flushed() == 2).await;

        let batches = cp.event_batches.lock().unwrap().clone();
        assert_eq!(batches.len(), 2, "one refused upload and one retry");
        assert_eq!(batches[0], batches[1]);
        let receipts: Vec<crate::receipt::Receipt> = batches[1]
            .iter()
            .map(|event| {
                let bytes = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    event["receipt_cbor_b64"].as_str().expect("a receipt"),
                )
                .unwrap();
                ciborium::from_reader(bytes.as_slice()).unwrap()
            })
            .collect();
        let payloads = crate::receipt::verify_chain(&receipts, Some(&signer)).unwrap();
        assert_eq!(payloads[0].request_id, "req-1");
        assert_eq!(payloads[0].authorizer_id.as_deref(), Some("auth-1"));
        assert_eq!(payloads[0].prev_receipt_hash, None);
        assert_eq!(payloads[1].request_id, "req-2");

        drop(tx);
        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejected_registration_counts_buffered_events_as_dropped() {
        let cp = Arc::new(MockCp::default());
        cp.register_reject.store(true, Ordering::SeqCst);
        let config = outage_config(start_mock(cp.clone()).await);
        let status: Arc<ControlPlaneStatus> = Arc::default();
        let (tx, rx) = create_audit_channel(config.audit_batch_size);
        for _ in 0..5 {
            tx.try_send(event()).unwrap();
        }
        let task = tokio::spawn(start_heartbeat_loop_with_status(
            config,
            Some(rx),
            Arc::new(RwLock::new(None)),
            None,
            status.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state(), ConnectionState::Standalone);
        assert_eq!(status.dropped(), 5);
        assert_eq!(status.buffered(), 0);
        assert!(tx.try_send(event()).is_err(), "channel should be closed");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_while_registering_stops_and_counts_drops() {
        let cp = Arc::new(MockCp::default());
        let config = outage_config(start_mock(cp.clone()).await);
        let status: Arc<ControlPlaneStatus> = Arc::default();
        let (tx, rx) = create_audit_channel(config.audit_batch_size);
        for _ in 0..5 {
            tx.try_send(event()).unwrap();
        }
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(start_heartbeat_loop_with_status(
            config,
            Some(rx),
            Arc::new(RwLock::new(None)),
            Some(stop_rx),
            status.clone(),
        ));
        wait_for("first registration failure", || {
            status.last_error().is_some()
        })
        .await;
        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state(), ConnectionState::Stopped);
        assert_eq!(status.dropped(), 5);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn heartbeat_failure_degrades_then_recovers() {
        let cp = Arc::new(MockCp::default());
        cp.register_open.store(true, Ordering::SeqCst);
        let config = outage_config(start_mock(cp.clone()).await);
        let status: Arc<ControlPlaneStatus> = Arc::default();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(start_heartbeat_loop_with_status(
            config,
            None,
            Arc::new(RwLock::new(None)),
            Some(stop_rx),
            status.clone(),
        ));
        wait_for("connected", || status.state() == ConnectionState::Connected).await;
        cp.heartbeat_down.store(true, Ordering::SeqCst);
        wait_for("degraded", || status.state() == ConnectionState::Degraded).await;
        cp.heartbeat_down.store(false, Ordering::SeqCst);
        wait_for("reconnected", || {
            status.state() == ConnectionState::Connected
        })
        .await;
        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(test)]
mod flush_failure_tests {
    use super::*;
    use axum::{body::Bytes, extract::State, http::StatusCode, http::Uri};
    use std::sync::atomic::AtomicUsize;

    /// Registers immediately; the first events request gets `first_status`
    /// with `retry_after`, later ones succeed.
    struct Cp {
        first_status: StatusCode,
        retry_after: &'static str,
        calls: AtomicUsize,
        delivered: AtomicUsize,
        first_batch: AtomicUsize,
    }

    type Reply = (StatusCode, [(&'static str, &'static str); 1], String);

    async fn handler(State(cp): State<Arc<Cp>>, uri: Uri, body: Bytes) -> Reply {
        let ok = |b: &str| (StatusCode::OK, [("retry-after", "0")], b.to_string());
        let path = uri.path();
        if path.ends_with("/register") {
            return ok(r#"{"id":"auth-1"}"#);
        }
        if path.ends_with("/events") {
            let batch: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
            if cp.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                cp.first_batch.store(batch.len(), Ordering::SeqCst);
                return (
                    cp.first_status,
                    [("retry-after", cp.retry_after)],
                    String::new(),
                );
            }
            cp.delivered.fetch_add(batch.len(), Ordering::SeqCst);
            return ok("{}");
        }
        ok(r#"{"status":"active"}"#)
    }

    fn event() -> AuthorizationEvent {
        AuthorizationEvent::allow(
            "pending".into(),
            "w".into(),
            "t".into(),
            0,
            None,
            None,
            0,
            "r".into(),
            None,
            None,
        )
    }

    /// Queue `n` events, start the loop, wait for the first events request,
    /// then shut down. Returns the mock, the status and how long shutdown took.
    async fn run_then_shutdown(
        first_status: StatusCode,
        retry_after: &'static str,
        n: usize,
    ) -> (Arc<Cp>, Arc<ControlPlaneStatus>, Duration) {
        let cp = Arc::new(Cp {
            first_status,
            retry_after,
            calls: AtomicUsize::new(0),
            delivered: AtomicUsize::new(0),
            first_batch: AtomicUsize::new(0),
        });
        let app = axum::Router::new().fallback(handler).with_state(cp.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config = HeartbeatConfig {
            control_plane_url: url,
            interval_secs: 60,
            audit_batch_size: 100,
            audit_flush_interval_secs: 1,
            ..Default::default()
        };
        let status: Arc<ControlPlaneStatus> = Arc::default();
        let (tx, rx) = create_audit_channel(1000);
        for _ in 0..n {
            tx.try_send(event()).unwrap();
        }
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(start_heartbeat_loop_with_status(
            config,
            Some(rx),
            Arc::new(RwLock::new(None)),
            Some(stop_rx),
            status.clone(),
        ));
        for _ in 0..50 {
            if cp.calls.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let start = Instant::now();
        drop(tx);
        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .unwrap()
            .unwrap();
        (cp, status, start.elapsed())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejected_batch_drops_only_that_batch() {
        let (cp, status, _) = run_then_shutdown(StatusCode::BAD_REQUEST, "0", 250).await;
        // The first request holds whatever had arrived when registration
        // landed (at most one batch); only those events are lost.
        let rejected = cp.first_batch.load(Ordering::SeqCst);
        assert!((1..=100).contains(&rejected), "first batch was {rejected}");
        assert_eq!(status.dropped(), rejected as u64);
        assert_eq!(cp.delivered.load(Ordering::SeqCst), 250 - rejected);
        assert_eq!(status.flushed(), (250 - rejected) as u64);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_flushes_without_waiting_out_retry_after() {
        let (cp, status, took) = run_then_shutdown(StatusCode::TOO_MANY_REQUESTS, "30", 5).await;
        assert!(took < Duration::from_secs(5), "shutdown took {took:?}");
        assert_eq!(cp.delivered.load(Ordering::SeqCst), 5);
        assert_eq!(status.dropped(), 0);
        assert_eq!(status.buffered(), 0);
    }

    #[test]
    fn flush_backoff_grows_and_caps() {
        for _ in 0..50 {
            let first = flush_backoff(1);
            assert!(first >= Duration::from_secs(1) && first <= Duration::from_secs(2));
            let third = flush_backoff(3);
            assert!(third >= Duration::from_secs(4) && third <= Duration::from_secs(8));
            let many = flush_backoff(50);
            assert!(many >= Duration::from_secs(30) && many <= Duration::from_secs(60));
        }
    }
}
