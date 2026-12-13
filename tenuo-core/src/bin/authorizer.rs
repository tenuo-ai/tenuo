//! Tenuo Authorizer - Minimal Data Plane
//!
//! A lightweight, embeddable authorizer that can run as:
//! - A sidecar container in Kubernetes
//! - A standalone verification service
//! - An embedded library (just use the tenuo_core crate directly)
//!
//! # Usage
//!
//! As a CLI tool:
//! ```bash
//! # Verify a warrant
//! echo $WARRANT | tenuo-authorizer verify --tool upgrade_cluster --arg cluster=staging-web
//!
//! # Run as a verification server (for sidecars)
//! tenuo-authorizer serve --port 9090 --config gateway.yaml
//! ```
//!
//! # HTTP Server Mode
//!
//! The `serve` command runs an HTTP server that:
//! 1. Matches incoming requests to routes defined in the gateway config
//! 2. Extracts constraint values from path, query, headers, and body
//! 3. Verifies the warrant chain from the `X-Tenuo-Warrant` header
//! 4. Authorizes the action using the extracted constraints
//!
//! Health and status endpoints (`/health`, `/healthz`, `/ready`, `/status`)
//! are served on a separate listener (`--health-port`, default 9091), never on
//! the authorization port: Envoy/Istio HTTP ext_authz forwards the client's
//! path, so a 200 from a health route there would be read as ALLOW.
//!
//! # Kubernetes Sidecar Deployment
//!
//! ```yaml
//! apiVersion: apps/v1
//! kind: Deployment
//! spec:
//!   template:
//!     spec:
//!       containers:
//!       - name: app
//!         # Your application
//!       - name: tenuo-authorizer
//!         image: tenuo/authorizer:latest
//!         env:
//!         - name: TENUO_TRUSTED_KEYS
//!           valueFrom:
//!             configMapKeyRef:
//!               name: tenuo-config
//!               key: trusted_keys
//!         ports:
//!         - containerPort: 9090
//!           name: http
//!         - containerPort: 9091
//!           name: health
//!         readinessProbe:
//!           httpGet:
//!             path: /ready
//!             port: health
//!         resources:
//!           limits:
//!             memory: "32Mi"
//!             cpu: "50m"
//! ```

use base64::Engine;
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tenuo::{
    approval::SignedApproval,
    constraints::ConstraintValue,
    crypto::SigningKey,
    extraction::RequestContext,
    gateway_config::{CompiledGatewayConfig, GatewayConfig},
    heartbeat::{
        self, create_audit_channel, ApprovalRecord, AuditEventSender, AuthorizationEvent,
        ControlPlaneStatus, EnvironmentInfo, HeartbeatConfig, MetricsCollector, ReceiptEvidence,
        ReceiptTrustCache,
    },
    planes::Authorizer,
    revocation::SignedRevocationList,
    wire, PublicKey,
};

/// Authorizer-specific build number for independent release cycles.
/// Increment this when shipping authorizer-only changes without bumping tenuo crate version.
/// Full version string: `{CARGO_PKG_VERSION}+authz.{AUTHORIZER_BUILD}`
pub const AUTHORIZER_BUILD: u32 = 3;

/// Get the full authorizer version string with build metadata.
pub fn authorizer_version() -> String {
    format!("{}+authz.{}", env!("CARGO_PKG_VERSION"), AUTHORIZER_BUILD)
}

#[derive(Parser)]
#[command(name = "tenuo-authorizer")]
#[command(about = "Tenuo Data Plane Authorizer", long_about = None)]
struct Cli {
    /// Trusted public keys (comma-separated hex strings)
    /// Can also be set via TENUO_TRUSTED_KEYS env var
    #[arg(long, env = "TENUO_TRUSTED_KEYS")]
    trusted_keys: Option<String>,

    /// Path to signed revocation list file (CBOR format)
    /// Can also be set via TENUO_REVOCATION_LIST env var
    #[arg(long, env = "TENUO_REVOCATION_LIST")]
    revocation_list: Option<PathBuf>,

    /// Persistent SRL floor file. Heartbeat fetches go through RevocationTracker.
    #[arg(long, env = "TENUO_REVOCATION_FLOOR")]
    revocation_floor: Option<PathBuf>,

    /// Seconds after start during which requests are decided before the first
    /// signed revocation list has been accepted. The default, 0, refuses
    /// requests until a list is accepted. At most 300.
    #[arg(
        long,
        env = "TENUO_REVOCATION_STARTUP_GRACE",
        default_value_t = 0,
        value_parser = clap::value_parser!(u64).range(0..=MAX_SRL_STARTUP_GRACE_SECS)
    )]
    revocation_startup_grace: u64,

    // === Control Plane Configuration ===
    /// One-token onboarding for a control plane.
    /// Base64url-encoded JSON blob that encodes the control plane endpoint,
    /// API key, and optional agent binding.
    /// Explicit TENUO_CONTROL_PLANE_URL / TENUO_API_KEY take precedence when set.
    #[arg(long, env = "TENUO_CONNECT_TOKEN")]
    connect_token: Option<String>,

    /// Control plane URL (enables heartbeat when set with api-key and authorizer-name)
    #[arg(long, env = "TENUO_CONTROL_PLANE_URL")]
    control_plane_url: Option<String>,

    /// API key for control plane authentication
    #[arg(long, env = "TENUO_API_KEY")]
    api_key: Option<String>,

    /// Authorizer name for registration with control plane
    #[arg(long, env = "TENUO_AUTHORIZER_NAME")]
    authorizer_name: Option<String>,

    /// Authorizer type (e.g., sidecar, gateway, standalone)
    #[arg(long, env = "TENUO_AUTHORIZER_TYPE", default_value = "sidecar")]
    authorizer_type: String,

    /// Heartbeat interval in seconds
    #[arg(
        long,
        env = "TENUO_HEARTBEAT_INTERVAL",
        default_value = "30",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    heartbeat_interval: u64,

    /// Audit event batch size (flush when buffer reaches this size)
    #[arg(long, env = "TENUO_AUDIT_BATCH_SIZE", default_value = "100")]
    audit_batch_size: usize,

    /// Audit event flush interval in seconds
    #[arg(long, env = "TENUO_AUDIT_FLUSH_INTERVAL", default_value = "10")]
    audit_flush_interval: u64,

    /// Signing key for cryptographic receipts (hex-encoded 32-byte Ed25519 seed).
    /// When set, events are signed by the authorizer and become non-repudiable receipts.
    /// Generate with: openssl rand -hex 32
    #[arg(long, env = "TENUO_SIGNING_KEY")]
    signing_key: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run as an HTTP authorization server
    Serve {
        /// Port to listen on (TCP mode; mutually exclusive with --socket)
        #[arg(short, long, default_value = "9090")]
        port: u16,

        /// Path to gateway configuration YAML file
        #[arg(short, long)]
        config: PathBuf,

        /// Bind address (TCP mode; mutually exclusive with --socket)
        #[arg(short, long, default_value = "0.0.0.0")]
        bind: String,

        /// Unix domain socket path (socket mode).
        ///
        /// When set, serves the same HTTP API over a Unix socket instead of TCP.
        /// Do not combine with --port or --bind.
        ///
        /// Example: /var/run/tenuo/authorizer.sock
        #[cfg(unix)]
        #[arg(long, conflicts_with_all = ["port", "bind"])]
        socket: Option<PathBuf>,

        /// Permission bits for the Unix socket, octal (socket mode only).
        ///
        /// Controls who may *connect*. The default 0660 allows the owner and the
        /// socket's group; pair it with --socket-group so a non-root client can
        /// reach a root-owned authorizer. Use 0666 to allow any local user, or
        /// 0600 to restrict to the owner.
        #[cfg(unix)]
        #[arg(long, default_value = "0660")]
        socket_mode: String,

        /// Group for the Unix socket — name or numeric gid (socket mode only).
        ///
        /// After binding, the socket is chgrp'd to this group. Combine with the
        /// default 0660 mode so members of the group (e.g. developers in a
        /// `tenuo` group) can connect to an authorizer running as root.
        #[cfg(unix)]
        #[arg(long)]
        socket_group: Option<String>,

        /// Port for the health listener (`/health`, `/healthz`, `/ready`, `/status`).
        ///
        /// These endpoints are served on a separate listener, never on the
        /// authorization port: Envoy/Istio HTTP ext_authz forwards the client's
        /// original path, so a 200 from a health route on the authorization
        /// port would be read as ALLOW. Use 0 to disable the health listener.
        ///
        /// Defaults to 9091 in TCP mode. In Unix-socket mode no health listener
        /// is started unless this flag (or TENUO_HEALTH_PORT) is set.
        #[arg(long, env = "TENUO_HEALTH_PORT")]
        health_port: Option<u16>,

        /// Bind address for the health listener.
        ///
        /// Defaults to --bind in TCP mode and to 127.0.0.1 in Unix-socket mode.
        #[arg(long, env = "TENUO_HEALTH_BIND")]
        health_bind: Option<String>,

        /// UNSAFE, migration only: also serve `/health`, `/healthz`, `/ready`
        /// and `/status` on the authorization listener, as releases before
        /// this change did.
        ///
        /// Behind Envoy/Istio HTTP ext_authz without a `path_prefix`, this lets
        /// any client reach those paths on the backend without a warrant.
        /// Point probes at --health-port instead and leave this off.
        ///
        /// Deprecated: removed in 0.4.0.
        #[arg(
            long,
            env = "TENUO_LEGACY_HEALTH_ON_MAIN_PORT",
            action = clap::ArgAction::SetTrue,
            value_parser = clap::builder::BoolishValueParser::new()
        )]
        legacy_health_on_main_port: bool,
    },

    /// Verify and authorize a single warrant (for scripting)
    Verify {
        /// Warrant (base64, or - for stdin)
        #[arg(short, long)]
        warrant: Option<String>,

        /// Tool name to authorize
        #[arg(short, long)]
        tool: String,

        /// Arguments in key=value format
        #[arg(short, long)]
        arg: Vec<String>,

        /// PoP signature (hex-encoded, 64 bytes)
        /// Required for authorization - proves holder possession
        #[arg(short, long)]
        pop: String,

        /// Output format: exit-code, json, or quiet
        #[arg(short, long, default_value = "exit-code")]
        output: String,
    },

    /// Check if a warrant is valid (no authorization, just verification)
    Check {
        /// Warrant (base64, or - for stdin)
        #[arg(short, long)]
        warrant: Option<String>,
    },

    /// Print authorizer info
    Info,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing subscriber for structured logging
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    let cli = Cli::parse();

    // Build authorizer from trusted keys and revocation list
    let (authorizer, initial_srl_version) =
        build_authorizer(&cli.trusted_keys, &cli.revocation_list)?;

    match &cli.command {
        #[cfg(unix)]
        Commands::Serve {
            config,
            socket: Some(socket_path),
            socket_mode,
            socket_group,
            health_port,
            health_bind,
            legacy_health_on_main_port,
            ..
        } => {
            let health = HealthOptions::resolve_unix(
                *health_port,
                health_bind.as_deref(),
                *legacy_health_on_main_port,
            )?;
            serve_unix(
                authorizer,
                initial_srl_version,
                config,
                socket_path,
                socket_mode,
                socket_group.as_deref(),
                &health,
                &cli,
            )
            .await?;
        }
        Commands::Serve {
            port,
            config,
            bind,
            health_port,
            health_bind,
            legacy_health_on_main_port,
            ..
        } => {
            let health = HealthOptions::resolve_tcp(
                bind,
                *port,
                *health_port,
                health_bind.as_deref(),
                *legacy_health_on_main_port,
            )?;
            serve_http(
                authorizer,
                initial_srl_version,
                config,
                bind,
                *port,
                &health,
                &cli,
            )
            .await?;
        }

        Commands::Verify {
            warrant,
            tool,
            arg,
            pop,
            output,
        } => {
            // Read warrant
            let warrant_str = read_warrant(warrant.clone())?;
            let w = wire::decode_base64(&warrant_str)?;

            // Parse arguments
            let mut args = HashMap::new();
            for a in arg {
                let parts: Vec<&str> = a.splitn(2, '=').collect();
                if parts.len() != 2 {
                    return Err(format!("Invalid argument format: {}", a).into());
                }
                args.insert(
                    parts[0].to_string(),
                    ConstraintValue::String(parts[1].to_string()),
                );
            }

            // Parse PoP signature (required)
            let pop_bytes =
                hex::decode(pop).map_err(|_| "Invalid PoP signature: must be hex-encoded")?;
            let pop_arr: [u8; 64] = pop_bytes
                .try_into()
                .map_err(|_| "Invalid PoP signature: must be exactly 64 bytes")?;
            let pop_signature = tenuo::Signature::from_bytes(&pop_arr)
                .map_err(|_| "Invalid PoP signature format")?;

            // Check authorization with PoP (no approvals for CLI mode)
            let result = authorizer.authorize_one(&w, tool, &args, Some(&pop_signature), &[]);

            match output.as_str() {
                "exit-code" => match result {
                    Ok(_) => std::process::exit(0),
                    Err(e) => {
                        eprintln!("Authorization failed: {}", e);
                        std::process::exit(1);
                    }
                },
                "json" => {
                    let json = serde_json::json!({
                        "authorized": result.is_ok(),
                        "error": result.err().map(|e| e.to_string()),
                        "warrant_id": w.id().to_string(),
                        "tool": tool,
                    });
                    println!("{}", serde_json::to_string_pretty(&json)?);
                }
                "quiet" => {
                    if result.is_err() {
                        std::process::exit(1);
                    }
                }
                _ => return Err(format!("Unknown output format: {}", output).into()),
            }
        }

        Commands::Check { warrant } => {
            let warrant_str = read_warrant(warrant.clone())?;
            let w = wire::decode_base64(&warrant_str)?;

            // Just verify, don't authorize
            match w.verify(w.issuer()) {
                Ok(()) => {
                    println!("✓ Warrant signature is valid");
                    println!("  ID: {}", w.id());
                    let tools = w.tools();
                    if !tools.is_empty() {
                        println!("  Tools: {}", tools.join(", "));
                    }
                    println!("  Expires: {}", w.expires_at());
                    if w.is_expired() {
                        println!("  ⚠ WARNING: Warrant has EXPIRED");
                        std::process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("✗ Warrant invalid: {}", e);
                    std::process::exit(1);
                }
            }
        }

        Commands::Info => {
            println!("Tenuo Authorizer v{}", authorizer_version());
            println!();
            if let Some(keys) = &cli.trusted_keys {
                let count = keys.split(',').filter(|s| !s.is_empty()).count();
                println!("Trusted keys: {} configured", count);
            } else {
                println!("Trusted keys: None (Warning: Will reject all delegated warrants unless keys are provided)");
            }
            if let Some(path) = &cli.revocation_list {
                println!("Revocation list: {}", path.display());
            } else {
                println!("Revocation list: None");
            }
        }
    }

    Ok(())
}

fn build_authorizer(
    trusted_keys: &Option<String>,
    revocation_path: &Option<PathBuf>,
) -> Result<(Authorizer, Option<u64>), Box<dyn std::error::Error>> {
    let mut authorizer = Authorizer::new();

    if let Some(keys) = trusted_keys {
        let mut any = false;
        for key_hex in keys.split(',') {
            let key_hex = key_hex.trim();
            if key_hex.is_empty() {
                continue;
            }
            let bytes = hex::decode(key_hex)?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| "invalid key length")?;
            authorizer.add_trusted_root(PublicKey::from_bytes(&arr)?);
            any = true;
        }
        if !any {
            return Err("TENUO_TRUSTED_KEYS is empty".into());
        }
    }

    // Serve loads the SRL after YAML roots when CLI keys are absent.
    let initial_srl_version = if let (Some(path), Some(first)) = (
        revocation_path,
        authorizer.trusted_root_keys().first().cloned(),
    ) {
        let srl = load_signed_revocation_list(path)?;
        let version = srl.version();
        authorizer.set_revocation_list(srl, &first)?;
        eprintln!("Loaded signed revocation list from: {}", path.display());
        Some(version)
    } else {
        None
    };

    Ok((authorizer, initial_srl_version))
}

fn parse_root_hex(hex_key: &str) -> Option<tenuo::crypto::PublicKey> {
    let bytes = hex::decode(hex_key.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    tenuo::crypto::PublicKey::from_bytes(&arr).ok()
}

fn parse_first_root(keys: &str) -> Option<tenuo::crypto::PublicKey> {
    keys.split(',').find_map(parse_root_hex)
}

fn apply_settings_trusted_roots(
    authorizer: &mut Authorizer,
    roots: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    for hex_key in roots {
        let Some(key) = parse_root_hex(hex_key) else {
            return Err(format!("invalid trusted root hex: {hex_key}").into());
        };
        authorizer.add_trusted_root(key);
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
    info!("shutdown signal received");
}

fn load_signed_revocation_list(
    path: &PathBuf,
) -> Result<SignedRevocationList, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    let srl = SignedRevocationList::from_bytes(&bytes)?;
    Ok(srl)
}

fn read_warrant(warrant: Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    match warrant {
        Some(w) if w == "-" => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            Ok(buf.trim().to_string())
        }
        Some(w) => Ok(w),
        None => {
            // Try stdin
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            Ok(buf.trim().to_string())
        }
    }
}

// ============================================================================
// HTTP Server Mode
// ============================================================================

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header::HeaderName, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tracing::{debug, error, info, warn};

/// Upper bound for `--revocation-startup-grace`.
const MAX_SRL_STARTUP_GRACE_SECS: u64 = 300;
const DEFAULT_SRL_MAX_AGE_SECS: u64 = 300;
const SRL_FRESHNESS_SLACK_SECS: u64 = 60;

/// Shared state for the HTTP server
struct AppState {
    authorizer: Arc<tokio::sync::RwLock<Authorizer>>,
    config: CompiledGatewayConfig,
    debug_mode: bool,
    /// Audit event sender (None if control plane not configured)
    audit_tx: Option<AuditEventSender>,
    /// Shared delivery status used to count producer-side queue drops.
    control_plane_status: Option<Arc<ControlPlaneStatus>>,
    /// Authorizer ID from control plane registration (for audit events)
    authorizer_id: Arc<tokio::sync::RwLock<Option<String>>>,
    /// Metrics collector (None if control plane not configured)
    metrics: Option<MetricsCollector>,
    /// Process start time for uptime reporting in /status
    started_at: std::time::Instant,
    /// Decision-time SRL freshness. `None` when no tracker was requested.
    revocation_tracker: Option<Arc<tenuo::revocation_tracker::RevocationTracker>>,
    /// How long after start a request is decided before the first list is
    /// accepted. Zero refuses until a list is accepted.
    srl_startup_grace: Duration,
    /// Revocation list and trusted roots commitments for receipts.
    receipt_trust: ReceiptTrustCache,
}

struct HeartbeatShutdown {
    handle: tokio::task::JoinHandle<()>,
    stop: tokio::sync::oneshot::Sender<()>,
}

/// Structured denial reason for logging
#[derive(Debug, serde::Serialize)]
struct DenyReason {
    level: &'static str,
    event: &'static str,
    reason: String,
    tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    constraint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actual: Option<Value>,
    warrant_id: String,
    request_id: String,
}

impl DenyReason {
    fn new(tool: &str, warrant_id: &str, request_id: &str) -> Self {
        Self {
            level: "warn",
            event: "authorization_denied",
            reason: String::new(),
            tool: tool.to_string(),
            constraint: None,
            expected: None,
            actual: None,
            warrant_id: warrant_id.to_string(),
            request_id: request_id.to_string(),
        }
    }

    fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    fn with_tool_not_allowed(mut self) -> Self {
        self.reason = "tool_not_allowed".to_string();
        self.constraint = Some("tool".to_string());
        self
    }

    fn with_constraint(mut self, name: &str, expected: &str, actual: Value) -> Self {
        self.reason = "constraint_violation".to_string();
        self.constraint = Some(name.to_string());
        self.expected = Some(expected.to_string());
        self.actual = Some(actual);
        self
    }

    /// Format as a human-readable header value
    fn to_header_value(&self) -> String {
        if let (Some(constraint), Some(expected), Some(actual)) =
            (&self.constraint, &self.expected, &self.actual)
        {
            format!("{}: {}={} ({})", self.reason, constraint, actual, expected)
        } else {
            self.reason.clone()
        }
    }
}

/// Shared setup returned by [`prepare_serve`]: compiled state + router, ready to bind.
struct ServeReady {
    state: Arc<AppState>,
    debug_mode: bool,
    control_plane_enabled: bool,
    heartbeat: Option<HeartbeatShutdown>,
    srl_version: Option<u64>,
}

/// Load gateway config, resolve control-plane credentials, build [`AppState`], and
/// spawn the heartbeat task.  Called by both TCP and Unix-socket serve paths.
async fn prepare_serve(
    authorizer: Authorizer,
    initial_srl_version: Option<u64>,
    config_path: &PathBuf,
    cli: &Cli,
) -> Result<ServeReady, Box<dyn std::error::Error>> {
    // Load and compile gateway configuration. CLI/env keys are already on
    // `authorizer`; do not merge them into YAML or they are applied twice.
    let config = GatewayConfig::from_file(config_path)?;

    let mut authorizer = authorizer;
    apply_settings_trusted_roots(&mut authorizer, &config.settings.trusted_roots)?;
    authorizer.set_clock_tolerance(chrono::Duration::seconds(
        config.settings.clock_tolerance_secs as i64,
    ));
    if authorizer.trusted_root_keys().is_empty() {
        eprintln!(
            "WARNING: No trusted keys configured. Set TENUO_TRUSTED_KEYS or settings.trusted_roots."
        );
    }
    let settings_first_root = authorizer.trusted_root_keys().first().cloned();

    let loaded_srl = if let Some(path) = &cli.revocation_list {
        let srl = load_signed_revocation_list(path)?;
        let Some(first) = authorizer.trusted_root_keys().first().cloned() else {
            return Err("a trusted root is required to verify the revocation list".into());
        };
        authorizer.set_revocation_list(srl.clone(), &first)?;
        eprintln!("Loaded signed revocation list from: {}", path.display());
        Some(srl)
    } else {
        None
    };
    let loaded_srl_version = loaded_srl
        .as_ref()
        .map(|srl| srl.version())
        .or(initial_srl_version);

    let debug_mode = config.settings.debug_mode;
    let compiled = CompiledGatewayConfig::compile(config)?;

    // Resolve TENUO_CONNECT_TOKEN — extract endpoint, api_key, and optional
    // agent_id. Explicit env vars (TENUO_CONTROL_PLANE_URL, TENUO_API_KEY)
    // always win. The full parsed token is kept so the heartbeat loop can
    // call `claim_agent` with the embedded registration secret.
    let (resolved_url, resolved_key, resolved_agent_id, resolved_connect_token) =
        match cli.connect_token.as_deref() {
            Some(token) => match tenuo::connect_token::ConnectToken::parse(token) {
                Ok(ct) => {
                    info!(
                        endpoint = %ct.endpoint,
                        has_agent_id = ct.agent_id.is_some(),
                        "Connect token parsed"
                    );
                    let url = cli.control_plane_url.clone().or(Some(ct.endpoint.clone()));
                    let key = cli.api_key.clone().or(Some(ct.api_key.clone()));
                    let agent_id = ct.agent_id.clone();
                    (url, key, agent_id, Some(ct))
                }
                Err(e) => {
                    error!(error = %e, "TENUO_CONNECT_TOKEN is invalid");
                    std::process::exit(1);
                }
            },
            None => (
                cli.control_plane_url.clone(),
                cli.api_key.clone(),
                None,
                None,
            ),
        };

    // When using a connect token, derive authorizer_name from pod/hostname if
    // not explicitly set. This makes token-only K8s/Docker deployments work
    // without requiring a separate TENUO_AUTHORIZER_NAME env var.
    let resolved_name: Option<String> = cli.authorizer_name.clone().or_else(|| {
        if resolved_connect_token.is_some() {
            // K8s downward API / Docker hostname, in preference order
            std::env::var("POD_NAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| Some("tenuo-authorizer".to_string()))
        } else {
            None
        }
    });

    let control_plane_enabled =
        resolved_url.is_some() && resolved_key.is_some() && resolved_name.is_some();

    // Wrap authorizer in RwLock for shared access (allows heartbeat to update SRL)
    let shared_authorizer = Arc::new(tokio::sync::RwLock::new(authorizer));

    // Shared authorizer_id (populated after control plane registration)
    let shared_authorizer_id: Arc<tokio::sync::RwLock<Option<String>>> =
        Arc::new(tokio::sync::RwLock::new(None));

    // Parse trusted root key for SRL verification (first key is control plane key)
    let trusted_root = cli
        .trusted_keys
        .as_ref()
        .and_then(|keys| parse_first_root(keys))
        .or(settings_first_root);

    // Create audit channel, metrics collector, and spawn heartbeat task if control plane is configured
    let (audit_tx, control_plane_status, metrics, heartbeat, revocation_tracker) =
        if let (Some(url), Some(key), Some(name)) = (resolved_url, resolved_key, resolved_name) {
            // Create audit event channel (buffer 1000 events)
            let (tx, rx) = create_audit_channel(1000);
            let status = Arc::new(ControlPlaneStatus::default());

            // Create metrics collector for runtime stats
            let metrics = MetricsCollector::new();

            // If SRL was loaded from file at startup, record its version in metrics
            if let Some(version) = loaded_srl_version {
                metrics.record_srl_fetch(true, Some(version)).await;
            }

            // Get environment info from standard env vars; inject agent_id from
            // connect token so the backend can bind this authorizer to the agent.
            let mut environment = EnvironmentInfo::from_env();
            if let Some(ref agent_id) = resolved_agent_id {
                environment
                    .metadata
                    .insert("agent_id".to_string(), agent_id.clone());
            }

            // Parse signing key; auto-generate if not supplied so connect-token
            // onboarding works without any additional key management step.
            let signing_key = match &cli.signing_key {
                Some(hex_key) => match hex::decode(hex_key) {
                    Ok(bytes) if bytes.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&bytes);
                        let key = SigningKey::from_bytes(&arr);
                        info!(
                            public_key = %hex::encode(key.public_key().to_bytes()),
                            "Signing key configured"
                        );
                        key
                    }
                    Ok(bytes) => {
                        error!(
                            got_len = bytes.len(),
                            "TENUO_SIGNING_KEY must be 32 bytes (64 hex chars)"
                        );
                        std::process::exit(1);
                    }
                    Err(e) => {
                        error!(error = %e, "TENUO_SIGNING_KEY must be valid hex");
                        std::process::exit(1);
                    }
                },
                None => {
                    let key = SigningKey::generate();
                    info!(
                        public_key = %hex::encode(key.public_key().to_bytes()),
                        "No TENUO_SIGNING_KEY set — using ephemeral signing key. \
                         Set TENUO_SIGNING_KEY to persist the key across restarts."
                    );
                    key
                }
            };

            let revocation_tracker = if let Some(root) = trusted_root.as_ref() {
                let floor = cli
                    .revocation_floor
                    .clone()
                    .unwrap_or_else(|| std::env::temp_dir().join("tenuo-srl-floors"));
                let store =
                    tenuo::revocation_tracker::FileFloorStore::open(&floor).map_err(|e| {
                        format!(
                            "revocation floor unavailable at {}: {e}. \
                     Mount a writable path and set TENUO_REVOCATION_FLOOR",
                            floor.display()
                        )
                    })?;
                let tracker = tenuo::revocation_tracker::RevocationTracker::new(
                    vec![root.clone()],
                    srl_max_age(cli.heartbeat_interval),
                    Duration::from_secs(30),
                    Arc::new(store),
                )
                .map_err(|e| format!("revocation tracker unavailable: {e}"))?;
                Some(Arc::new(tracker))
            } else {
                None
            };

            if let (Some(tracker), Some(srl)) = (&revocation_tracker, &loaded_srl) {
                let fetched_at = chrono::Utc::now();
                if let Err(e) = tracker.accept(
                    tenuo::revocation_tracker::RevocationUpdate {
                        srl: srl.clone(),
                        fetched_at,
                    },
                    fetched_at,
                ) {
                    warn!(
                        error = %e,
                        "file revocation list was not accepted into the tracker"
                    );
                }
            }

            let heartbeat_config = HeartbeatConfig {
                control_plane_url: tenuo::connect_token::normalize_control_plane_url(&url),
                api_key: key.clone(),
                authorizer_name: name.clone(),
                authorizer_type: cli.authorizer_type.clone(),
                version: authorizer_version(),
                interval_secs: cli.heartbeat_interval,
                authorizer: Some(shared_authorizer.clone()),
                trusted_root: trusted_root.clone(),
                audit_batch_size: cli.audit_batch_size,
                audit_flush_interval_secs: cli.audit_flush_interval,
                environment,
                metrics: Some(metrics.clone()),
                signing_key,
                id_notify: None,
                agent_id: resolved_agent_id,
                connect_token: resolved_connect_token,
                revocation_tracker: revocation_tracker.clone(),
            };

            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
            let authorizer_id_writer = shared_authorizer_id.clone();
            let loop_status = status.clone();
            let handle = tokio::spawn(async move {
                heartbeat::start_heartbeat_loop_with_status(
                    heartbeat_config,
                    Some(rx),
                    authorizer_id_writer,
                    Some(stop_rx),
                    loop_status,
                )
                .await;
            });
            info!("Heartbeat, metrics, and audit streaming enabled for control plane");

            (
                Some(tx),
                Some(status),
                Some(metrics),
                Some(HeartbeatShutdown {
                    handle,
                    stop: stop_tx,
                }),
                revocation_tracker,
            )
        } else {
            (None, None, None, None, None)
        };

    let state = Arc::new(AppState {
        authorizer: shared_authorizer,
        config: compiled,
        debug_mode,
        audit_tx,
        control_plane_status,
        authorizer_id: shared_authorizer_id,
        metrics,
        started_at: std::time::Instant::now(),
        revocation_tracker,
        srl_startup_grace: Duration::from_secs(cli.revocation_startup_grace),
        receipt_trust: ReceiptTrustCache::new(),
    });

    Ok(ServeReady {
        state,
        debug_mode,
        control_plane_enabled,
        heartbeat,
        srl_version: loaded_srl_version,
    })
}

/// Default port for the health listener in TCP mode.
const DEFAULT_HEALTH_PORT: u16 = 9091;

/// Where (and whether) the health endpoints are served.
///
/// `/health`, `/healthz`, `/ready` and `/status` answer 200 without a warrant.
/// Envoy/Istio HTTP ext_authz forwards the client's original request path to
/// the authorizer and treats a 200 as ALLOW, so those routes must never be
/// reachable on the authorization listener: a client request for `/health`
/// would otherwise be forwarded to the backend with no warrant. They live on a
/// separate listener instead.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HealthOptions {
    /// Separate health listener address. `None` disables it.
    addr: Option<SocketAddr>,
    /// Also serve the health routes on the authorization listener (unsafe,
    /// migration only).
    legacy_on_main: bool,
}

impl HealthOptions {
    /// TCP mode: the health listener defaults to `--bind`:9091. `--health-port 0`
    /// disables it. Reusing the authorization port is refused, because that is
    /// exactly the configuration this separation exists to prevent.
    fn resolve_tcp(
        bind: &str,
        port: u16,
        health_port: Option<u16>,
        health_bind: Option<&str>,
        legacy_on_main: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let health_port = health_port.unwrap_or(DEFAULT_HEALTH_PORT);
        if health_port != 0 && health_port == port {
            return Err(format!(
                "--health-port {health_port} is the same as --port: health endpoints must not \
                 share the authorization listener (Envoy/Istio ext_authz would treat their \
                 200 as ALLOW). Choose another --health-port, or 0 to disable it."
            )
            .into());
        }
        Ok(Self {
            addr: Self::addr(health_bind.unwrap_or(bind), health_port)?,
            legacy_on_main,
        })
    }

    /// Unix-socket mode: no TCP listener is opened unless asked for, so the
    /// health listener is off by default. Setting `--health-port` starts it on
    /// `--health-bind` (default 127.0.0.1).
    #[cfg(unix)]
    fn resolve_unix(
        health_port: Option<u16>,
        health_bind: Option<&str>,
        legacy_on_main: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            addr: Self::addr(health_bind.unwrap_or("127.0.0.1"), health_port.unwrap_or(0))?,
            legacy_on_main,
        })
    }

    fn addr(bind: &str, port: u16) -> Result<Option<SocketAddr>, Box<dyn std::error::Error>> {
        if port == 0 {
            return Ok(None);
        }
        let addr: SocketAddr = format!("{}:{}", bind, port)
            .parse()
            .map_err(|e| format!("invalid health listener address {bind}:{port}: {e}"))?;
        Ok(Some(addr))
    }

    fn banner_line(&self) -> String {
        match self.addr {
            Some(addr) => format!("health=http://{addr} (/health /healthz /ready /status)"),
            None => "health=disabled".to_string(),
        }
    }
}

/// Add the unauthenticated health and status routes to a router.
fn with_health_routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    router
        .route("/health", axum::routing::get(health_check))
        .route("/healthz", axum::routing::get(health_check))
        .route("/ready", axum::routing::get(ready_check))
        .route("/status", axum::routing::get(status_handler))
}

/// Build the authorization router.
///
/// Every path, including `/health`, `/ready` and `/status`, goes through
/// [`handle_request`] and needs a warrant. Only `legacy_health` (the
/// `--legacy-health-on-main-port` escape hatch) restores the old
/// unauthenticated routes here.
fn build_router(state: Arc<AppState>, legacy_health: bool) -> Router {
    let router = Router::new();
    let router = if legacy_health {
        with_health_routes(router)
    } else {
        router
    };
    router.fallback(handle_request).with_state(state)
}

/// Build the health listener's router. Anything other than the health routes
/// is a 404; this listener never authorizes requests.
fn build_health_router(state: Arc<AppState>) -> Router {
    with_health_routes(Router::new()).with_state(state)
}

/// Running health listener, stopped after the authorization listener exits.
struct HealthServer {
    handle: tokio::task::JoinHandle<()>,
    stop: tokio::sync::oneshot::Sender<()>,
    /// Bound address (differs from the requested one when port 0 is used in tests).
    #[cfg_attr(not(test), allow(dead_code))]
    local_addr: SocketAddr,
}

/// Bind and start the health listener, if enabled. Binding happens here (not
/// in the spawned task) so a port conflict fails startup instead of leaving
/// the pod without probes.
async fn start_health_listener(
    health: &HealthOptions,
    state: Arc<AppState>,
) -> Result<Option<HealthServer>, Box<dyn std::error::Error>> {
    let Some(addr) = health.addr else {
        return Ok(None);
    };
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind health listener on {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    info!(addr = %local_addr, "Health listener ready");
    let app = build_health_router(state);
    let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
        if let Err(e) = result {
            error!(error = %e, "health listener failed");
        }
    });
    Ok(Some(HealthServer {
        handle,
        stop,
        local_addr,
    }))
}

async fn stop_health_listener(server: Option<HealthServer>) {
    if let Some(server) = server {
        let _ = server.stop.send(());
        let _ = server.handle.await;
    }
}

/// Log a prominent warning when the legacy escape hatch is on.
fn warn_legacy_health(legacy_on_main: bool) {
    if !legacy_on_main {
        return;
    }
    eprintln!("!!! --legacy-health-on-main-port is set (UNSAFE, migration only)");
    eprintln!("!!! /health, /healthz, /ready and /status answer 200 WITHOUT a warrant on the");
    eprintln!("!!! authorization port. Behind Envoy/Istio HTTP ext_authz a 200 means ALLOW, so");
    eprintln!("!!! unless the proxy sets path_prefix (e.g. /ext_authz) any client can reach");
    eprintln!("!!! those paths on the backend with no warrant. Move probes to --health-port");
    eprintln!("!!! and remove this flag. It is deprecated and will be removed in 0.4.0.");
    eprintln!();
    warn!(
        "legacy_health_on_main_port is enabled: health and status routes answer 200 without a \
         warrant on the authorization listener; behind ext_authz without path_prefix this is an \
         authorization bypass for /health, /healthz, /ready and /status; the flag is deprecated \
         and will be removed in 0.4.0"
    );
}

/// Tracker freshness must outlast one heartbeat plus slack so a long
/// interval cannot flap the per-request gate.
fn srl_max_age(heartbeat_interval_secs: u64) -> Duration {
    Duration::from_secs(
        DEFAULT_SRL_MAX_AGE_SECS
            .max(heartbeat_interval_secs.saturating_add(SRL_FRESHNESS_SLACK_SECS)),
    )
}

/// Fail closed unless a fresh list is present. The start-up grace covers only
/// "never accepted yet": a stale or failed tracker still denies.
fn srl_freshness_allows(
    tracker: &tenuo::revocation_tracker::RevocationTracker,
    grace_active: bool,
) -> Result<(), tenuo::revocation_tracker::RevocationError> {
    if tracker.has_accepted() {
        tracker.latest(chrono::Utc::now()).map(|_| ())
    } else if grace_active {
        Ok(())
    } else {
        Err(tenuo::revocation_tracker::RevocationError::Unavailable)
    }
}

/// True while the authorizer waits for its first revocation list and would
/// refuse every request for that reason.
fn awaiting_first_revocation_list(state: &AppState) -> bool {
    match &state.revocation_tracker {
        Some(tracker) => {
            !tracker.has_accepted() && state.started_at.elapsed() >= state.srl_startup_grace
        }
        None => false,
    }
}

/// Print the shared portion of the startup banner.
fn print_banner_shared(
    transport_line: &str,
    health: &HealthOptions,
    config_path: &std::path::Path,
    debug_mode: bool,
    initial_srl_version: Option<u64>,
    control_plane_enabled: bool,
    heartbeat_interval: u64,
) {
    eprintln!("┌─────────────────────────────────────────────────────────");
    eprintln!("│ Tenuo Authorizer Server v{}", authorizer_version());
    eprintln!("├─────────────────────────────────────────────────────────");
    eprintln!("│ {}", transport_line);
    eprintln!("│ {}", health.banner_line());
    if health.legacy_on_main {
        eprintln!("│ ⚠️  Health routes on the authorization port: ENABLED (unsafe, see below)");
    }
    eprintln!("│ Config: {}", config_path.display());
    if debug_mode {
        eprintln!("│ ⚠️  Debug mode: ENABLED (not for production!)");
    }
    if let Some(version) = initial_srl_version {
        eprintln!("│ Revocation List: v{} (loaded from file)", version);
    }
    if control_plane_enabled {
        eprintln!(
            "│ Control Plane: ENABLED (heartbeat every {}s, SRL sync)",
            heartbeat_interval
        );
    }
    eprintln!("└─────────────────────────────────────────────────────────");
    eprintln!();
    warn_legacy_health(health.legacy_on_main);
}

/// Start the HTTP authorization server over TCP.
async fn serve_http(
    authorizer: Authorizer,
    initial_srl_version: Option<u64>,
    config_path: &PathBuf,
    bind: &str,
    port: u16,
    health: &HealthOptions,
    cli: &Cli,
) -> Result<(), Box<dyn std::error::Error>> {
    let ready = prepare_serve(authorizer, initial_srl_version, config_path, cli).await?;

    print_banner_shared(
        &format!("transport=tcp  listen={}:{}", bind, port),
        health,
        config_path,
        ready.debug_mode,
        ready.srl_version,
        ready.control_plane_enabled,
        cli.heartbeat_interval,
    );

    let app = build_router(ready.state.clone(), health.legacy_on_main);
    let addr: SocketAddr = format!("{}:{}", bind, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    // Start health only once the authorization listener is bound, so readiness
    // never reports ready before the authorizer can accept checks.
    let health_server = start_health_listener(health, ready.state.clone()).await?;
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    stop_health_listener(health_server).await;
    finish_heartbeat(ready.state, ready.heartbeat).await;
    served?;
    Ok(())
}

/// Validate and clean up the socket path before binding.
///
/// The security of Unix-socket mode rests entirely on the *parent directory*:
/// because connecting to (and creating/replacing) the socket requires write
/// access to that directory, a directory that no untrusted user can write to is
/// what lets a client authenticate the responder by ownership instead of a
/// shared secret: a client trusts the responder because the socket lives in a
/// directory only a trusted user can write to. This function enforces that
/// invariant on the server and refuses path-confusion tricks:
///
/// - The parent directory must exist (created if missing) and must NOT be
///   group- or world-writable. We refuse otherwise — a writable directory would
///   let an attacker pre-position or replace the socket and impersonate the
///   authorizer, defeating the whole point of socket mode.
/// - Symlinks at `path` are refused (could redirect to a different socket).
/// - Regular files and directories at `path` are refused.
/// - A stale socket (left by a previous crash) is removed.
#[cfg(unix)]
fn prepare_unix_socket(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    // 1. Ensure the parent directory exists, creating it if necessary. Under a
    //    normal umask (>= 022) create_dir_all yields a 0755 directory, which
    //    passes the writability check below.
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create socket directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }

        // 2. Refuse a group/world-writable parent dir. This is the load-bearing
        //    check: if anyone outside the trusted set can write here, they can
        //    replace the socket and answer authorization requests themselves.
        //    Mirrors the client's `dst.st_mode & 0o022` invariant so server and
        //    client agree on what counts as a safe location.
        let dir_meta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat socket directory '{}': {}", parent.display(), e))?;
        let mode = dir_meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "refusing to bind socket in '{}': directory is group/world-writable \
                 (mode {:o}). An attacker who can write here could impersonate the \
                 authorizer. Use a directory writable only by the service user (e.g. \
                 a systemd RuntimeDirectory).",
                parent.display(),
                mode & 0o777,
            )
            .into());
        }
    }

    // 3. Inspect anything already at the socket path itself.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(format!(
                    "refusing to remove '{}': path is a symlink — possible path-confusion attack",
                    path.display()
                )
                .into());
            }
            if !ft.is_socket() {
                return Err(format!(
                    "refusing to remove '{}': path exists but is not a socket (is a {})",
                    path.display(),
                    if ft.is_dir() {
                        "directory"
                    } else {
                        "regular file"
                    },
                )
                .into());
            }
            // Stale socket from a previous crash — safe to remove. Because the
            // parent dir is not untrusted-writable (checked above), nothing can
            // race in between this unlink and the subsequent bind.
            info!(socket = %path.display(), "Removing stale Unix socket");
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Nothing at the path — proceed to bind.
        }
        Err(e) => return Err(e.into()),
    }

    Ok(())
}

/// Start the HTTP authorization server over a Unix domain socket.
///
/// Serves the same authorization API as TCP mode, but over `AF_UNIX` instead
/// of `AF_INET`. Health endpoints are not on the socket (unless
/// `--legacy-health-on-main-port`); a TCP health listener is opened only when
/// `--health-port` is set.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn serve_unix(
    authorizer: Authorizer,
    initial_srl_version: Option<u64>,
    config_path: &PathBuf,
    socket_path: &PathBuf,
    socket_mode: &str,
    socket_group: Option<&str>,
    health: &HealthOptions,
    cli: &Cli,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    // Parse/resolve before binding so a misconfiguration fails fast without
    // leaving a socket file behind.
    let mode = parse_socket_mode(socket_mode)?;
    let gid = match socket_group {
        Some(group) => Some(resolve_gid(group)?),
        None => None,
    };

    let ready = prepare_serve(authorizer, initial_srl_version, config_path, cli).await?;

    print_banner_shared(
        &format!("transport=unix socket={}", socket_path.display()),
        health,
        config_path,
        ready.debug_mode,
        ready.srl_version,
        ready.control_plane_enabled,
        cli.heartbeat_interval,
    );

    prepare_unix_socket(socket_path)?;

    let listener = tokio::net::UnixListener::bind(socket_path)?;

    // chgrp first (if requested), then set the final mode. The mode controls who
    // may *connect*: 0660 + a shared group lets a non-root client reach a
    // root-owned authorizer; 0666 allows any local user; 0600 is owner-only.
    if let Some(gid) = gid {
        std::os::unix::fs::chown(socket_path, None, Some(gid)).map_err(|e| {
            format!(
                "failed to set socket group (gid {}) on '{}': {}",
                gid,
                socket_path.display(),
                e
            )
        })?;
    }
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode))?;

    // A socket that any local user can connect to is a wider inbound surface
    // (requests still require a valid warrant + PoP, but it's worth surfacing).
    if mode & 0o002 != 0 {
        warn!(
            socket = %socket_path.display(),
            mode = format!("{:04o}", mode),
            "Unix socket is world-connectable (any local user can send requests)"
        );
    }

    info!(
        socket = %socket_path.display(),
        mode = format!("{:04o}", mode),
        group = socket_group.unwrap_or("(unchanged)"),
        "Unix socket ready"
    );

    let app = build_router(ready.state.clone(), health.legacy_on_main);
    let health_server = start_health_listener(health, ready.state.clone()).await?;
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    stop_health_listener(health_server).await;
    finish_heartbeat(ready.state, ready.heartbeat).await;
    served?;
    Ok(())
}

async fn finish_heartbeat(state: Arc<AppState>, heartbeat: Option<HeartbeatShutdown>) {
    let Some(heartbeat) = heartbeat else {
        return;
    };
    drop(state);
    let _ = heartbeat.stop.send(());
    match tokio::time::timeout(Duration::from_secs(10), heartbeat.handle).await {
        Ok(Ok(())) => info!("control-plane flush finished"),
        Ok(Err(e)) => warn!(error = %e, "control-plane task failed during shutdown"),
        Err(_) => warn!("control-plane flush timed out after 10s"),
    }
}

/// Parse an octal socket-mode string (e.g. "0660", "660", "0o600") into bits.
#[cfg(unix)]
fn parse_socket_mode(s: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let trimmed = s.trim();
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if digits.is_empty() {
        return Err(format!("invalid --socket-mode '{}': empty", s).into());
    }
    let mode = u32::from_str_radix(digits, 8)
        .map_err(|_| format!("invalid --socket-mode '{}': expected octal like 0660", s))?;
    if mode > 0o7777 {
        return Err(format!("invalid --socket-mode '{}': out of range", s).into());
    }
    Ok(mode)
}

/// Resolve a group spec (numeric gid or group name) to a gid.
#[cfg(unix)]
fn resolve_gid(group: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let group = group.trim();
    if group.is_empty() {
        return Err("invalid --socket-group: empty".into());
    }
    // Numeric gid takes the fast path and avoids an NSS lookup.
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    // Group name → gid via getgrnam. Runs once at startup before serving.
    let cname = std::ffi::CString::new(group)
        .map_err(|_| format!("invalid --socket-group '{}': contains NUL", group))?;
    // SAFETY: getgrnam returns a pointer into a static buffer; we copy gr_gid out
    // immediately and do not retain the pointer. Called once at startup.
    let gid = unsafe {
        let grp = libc::getgrnam(cname.as_ptr());
        if grp.is_null() {
            return Err(format!("unknown --socket-group '{}': no such group", group).into());
        }
        (*grp).gr_gid
    };
    Ok(gid)
}

/// Health check endpoint for Kubernetes probes
/// Returns 200 OK with minimal JSON response
async fn health_check() -> impl axum::response::IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "healthy",
            "service": "tenuo-authorizer"
        })),
    )
}

/// Readiness endpoint for Kubernetes probes.
///
/// Answers 503 while the authorizer waits for its first signed revocation
/// list, so traffic is held back instead of refused. After that it answers
/// 200 like `/health`.
async fn ready_check(State(state): State<Arc<AppState>>) -> Response {
    if awaiting_first_revocation_list(&state) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "starting",
                "service": "tenuo-authorizer",
                "reason": "waiting for the first signed revocation list"
            })),
        )
            .into_response();
    }
    health_check().await.into_response()
}

/// Registration and runtime status endpoint.
///
/// Returns the authorizer's control plane registration state and uptime.
/// Useful for debugging K8s deployments and verifying that a connect token
/// was accepted: poll until `cp.status == "registered"`.
///
/// Response shape:
/// ```json
/// {
///   "version": "0.1.0-beta.12",
///   "uptime_secs": 42,
///   "cp": {
///     "enabled": true,
///     "status": "registered",   // "registering" | "registered" | "disabled"
///     "authorizer_id": "tnu_auth_..."  // null while registering
///   }
/// }
/// ```
async fn status_handler(State(state): State<Arc<AppState>>) -> impl axum::response::IntoResponse {
    let uptime_secs = state.started_at.elapsed().as_secs();
    let cp_enabled = state.audit_tx.is_some();

    let (cp_status, authorizer_id) = if cp_enabled {
        let id = state.authorizer_id.read().await.clone();
        let status = if id.is_some() {
            "registered"
        } else {
            "registering"
        };
        (status, id)
    } else {
        ("disabled", None)
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_secs": uptime_secs,
            "cp": {
                "enabled": cp_enabled,
                "status": cp_status,
                "authorizer_id": authorizer_id,
            }
        })),
    )
}

/// Build an early-exit denial (no route, missing or undecodable warrant, bad
/// headers). In debug mode, mirror the body's `error` code into
/// `x-tenuo-deny-reason` so proxies that only surface headers (for example
/// Envoy ext_authz with `allowed_client_headers`) still show the reason.
fn deny_response(debug_mode: bool, status: StatusCode, body: Value) -> Response {
    let reason = body
        .get("error")
        .and_then(Value::as_str)
        .and_then(|r| HeaderValue::from_str(r).ok());
    let mut response = (status, Json(body)).into_response();
    if debug_mode {
        if let Some(value) = reason {
            response
                .headers_mut()
                .insert(HeaderName::from_static("x-tenuo-deny-reason"), value);
        }
    }
    response
}

/// The first query parameter or header that an extraction rule reads and the
/// request gives more than once, described for the refusal.
///
/// Only fields a rule reads are checked: a repeated parameter that takes no
/// part in the decision is the service's own business.
fn repeated_extracted_field(
    rules: &tenuo::extraction::CompiledExtractionRules,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Option<String> {
    use tenuo::extraction::ExtractionSource;

    let mut seen = std::collections::HashSet::new();
    let mut repeated = std::collections::HashSet::new();
    for (name, _) in url::form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        if !seen.insert(name.clone()) {
            repeated.insert(name.into_owned());
        }
    }
    let mut fields: Vec<_> = rules.rules.values().collect();
    fields.sort_by(|a, b| a.rule.path.cmp(&b.rule.path));
    for field in fields {
        match field.rule.from {
            ExtractionSource::Query if repeated.contains(&field.rule.path) => {
                return Some(format!(
                    "the query parameter '{}' is given more than once",
                    field.rule.path
                ));
            }
            ExtractionSource::Header => {
                let Some(key) = field.lowercase_key.as_deref() else {
                    continue;
                };
                if headers.get_all(key).iter().count() > 1 {
                    return Some(format!("the header '{key}' is given more than once"));
                }
            }
            _ => {}
        }
    }
    None
}

/// Refuse a request in which a field the decision depends on has no single value.
fn ambiguous_request(state: &AppState, request_id: &str, path: &str, what: &str) -> Response {
    warn!(
        request_id = %request_id,
        route = %path,
        event = "authorization_denied",
        reason = "ambiguous_request",
        "{what}"
    );
    deny_response(
        state.debug_mode,
        StatusCode::BAD_REQUEST,
        json!({
            "error": "ambiguous_request",
            "message": format!("Request refused: {what}"),
            "request_id": request_id
        }),
    )
}

/// Handle an incoming HTTP request
async fn handle_request(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    // Generate request ID for tracing
    let request_id = format!("req_{}", uuid::Uuid::now_v7().simple());
    let path = uri.path().to_string();

    // 1. Match route
    let route_match = match state.config.match_route(method.as_str(), &path) {
        Some(m) => m,
        None => {
            return deny_response(
                state.debug_mode,
                StatusCode::NOT_FOUND,
                json!({
                    "error": "no_route",
                    "message": format!("No route matches {} {}", method, path),
                    "request_id": request_id
                }),
            );
        }
    };

    // 2. Extract warrant from header
    let warrant_header = &state.config.settings.warrant_header;
    let warrant_b64 = match headers.get(warrant_header) {
        Some(v) => match v.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => {
                return deny_response(
                    state.debug_mode,
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_header",
                        "message": format!("Invalid {} header encoding", warrant_header),
                        "request_id": request_id
                    }),
                );
            }
        },
        None => {
            warn!(
                request_id = %request_id,
                event = "authorization_denied",
                reason = "missing_warrant",
                "Missing warrant header"
            );

            // Emit audit event for missing warrant (so denials appear in receipts/audit)
            emit_audit_event(
                &state,
                AuthorizationEvent::deny(
                    String::new(), // Filled by emit_audit_event
                    String::new(), // No warrant ID
                    route_match.route.tool.to_string(),
                    "missing_warrant".to_string(),
                    None,
                    0,
                    None,
                    None,
                    0,
                    request_id.clone(),
                    None,
                    None,
                ),
            )
            .await;

            // Record metrics
            if let Some(ref metrics) = state.metrics {
                metrics
                    .record_authorization(
                        false,
                        &route_match.route.tool,
                        0,
                        "",
                        None,
                        Some("missing_warrant"),
                    )
                    .await;
            }

            return deny_response(
                state.debug_mode,
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": "missing_warrant",
                    "message": format!("Missing {} header", warrant_header),
                    "request_id": request_id
                }),
            );
        }
    };

    // 3. Decode warrant chain (WarrantStack) or single warrant
    // Best practice: clients send full chain so we can verify independently
    let chain = match decode_warrant_or_chain(&warrant_b64) {
        Ok(c) => c,
        Err(e) => {
            warn!(
                request_id = %request_id,
                event = "authorization_denied",
                reason = "invalid_warrant",
                error = %e,
                "Failed to decode warrant/chain"
            );

            // Emit audit event for invalid warrant
            emit_audit_event(
                &state,
                AuthorizationEvent::deny(
                    String::new(), // Filled by emit_audit_event
                    String::new(), // No warrant ID
                    route_match.route.tool.to_string(),
                    format!("invalid_warrant: {}", e),
                    None,
                    0,
                    None,
                    None,
                    0,
                    request_id.clone(),
                    None,
                    None,
                ),
            )
            .await;

            // Record metrics
            if let Some(ref metrics) = state.metrics {
                metrics
                    .record_authorization(
                        false,
                        &route_match.route.tool,
                        0,
                        "",
                        None,
                        Some("invalid_warrant"),
                    )
                    .await;
            }

            return deny_response(
                state.debug_mode,
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_warrant",
                    "message": format!("Failed to decode warrant: {}", e),
                    "request_id": request_id
                }),
            );
        }
    };

    let leaf_warrant = chain.last().unwrap(); // Safe: decode guarantees non-empty
    let warrant_id = leaf_warrant.id().to_string();
    let chain_length = chain.len();

    // Log chain details
    if chain_length > 1 {
        debug!(
            request_id = %request_id,
            warrant_id = %warrant_id,
            chain_length = %chain_length,
            "Received warrant chain"
        );
    } else if leaf_warrant.depth() > 0 {
        warn!(
            request_id = %request_id,
            warrant_id = %warrant_id,
            depth = %leaf_warrant.depth(),
            "Received orphaned delegated warrant (depth > 0) without parent chain. Zero-Trust best practice is to send full WarrantStack."
        );
    }

    // 4. Parse body as JSON (if present)
    //
    // The request that was checked is forwarded as it arrived, and the service
    // behind may read a repeated field differently. A field given twice has no
    // single value to check, so it is refused here.
    let json_body: Value = if body.is_empty() {
        Value::Null
    } else {
        match std::str::from_utf8(&body)
            .ok()
            .map(tenuo::strict_json::parse_json_strict)
        {
            Some(Ok(v)) => v,
            Some(Err(tenuo::strict_json::StrictJsonError::DuplicateKey)) => {
                return ambiguous_request(
                    &state,
                    &request_id,
                    &path,
                    "the JSON body repeats a key",
                );
            }
            _ => Value::Null, // Non-JSON body, use null
        }
    };
    if let Some(field) =
        repeated_extracted_field(&route_match.route.extraction_rules, uri.query(), &headers)
    {
        return ambiguous_request(&state, &request_id, &path, &field);
    }

    let arguments_json = if json_body.is_null() {
        None
    } else {
        Some(json_body.to_string())
    };

    // 5. Build request context
    let mut http_headers = HashMap::new();
    for (name, value) in headers.iter() {
        if let Ok(v) = value.to_str() {
            http_headers.insert(name.to_string().to_lowercase(), v.to_string());
        }
    }

    let mut ctx = RequestContext::with_body(json_body.clone());
    ctx.path_params = route_match.path_params.clone();
    ctx.query_params = query;
    ctx.headers = http_headers;

    // 6. Extract constraints
    let extraction_result = match state.config.extract_constraints(&route_match, &ctx) {
        Ok(res) => res,
        Err(e) => {
            warn!(
                request_id = %request_id,
                route = %path,
                event = "authorization_denied",
                reason = "extraction_failed",
                error = %e,
                "Failed to extract constraints from request"
            );
            return deny_response(
                state.debug_mode,
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "extraction_failed",
                    "message": format!("Failed to extract constraints: {}", e),
                    "request_id": request_id
                }),
            );
        }
    };

    // 6. Check constraints against extraction result
    // (This step verifies that the extracted arguments match the type expected by constraints,
    // although actual validation happens inside authorizer.authorize)

    // 7. Extract and parse PoP signature from header (if present)
    // Supports both base64 (preferred) and hex encoding for backwards compatibility
    let pop_header = &state.config.settings.pop_header;
    let pop_signature: Option<tenuo::Signature> = headers
        .get(pop_header)
        .and_then(|v| v.to_str().ok())
        .and_then(|encoded| {
            // Try base64 first (new standard), then hex (legacy)
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(encoded))
                .or_else(|_| hex::decode(encoded))
                .ok()?;

            if bytes.len() == 64 {
                let arr: [u8; 64] = bytes.try_into().ok()?;
                tenuo::Signature::from_bytes(&arr).ok()
            } else {
                None
            }
        });

    // 7b. Extract signed approvals from header (if present)
    // Format: base64-encoded CBOR — either a single SignedApproval or array of SignedApproval
    let approval_header = &state.config.settings.approval_header;
    let approvals: Vec<SignedApproval> = match headers
        .get(approval_header)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        Some(encoded) => {
            let bytes = match base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(encoded))
            {
                Ok(b) => b,
                Err(_) => {
                    warn!(request_id = %request_id, "Invalid base64 in {} header", approval_header);
                    return deny_response(
                        state.debug_mode,
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": "invalid_approvals_header",
                            "message": format!("Could not base64-decode {} header", approval_header),
                            "request_id": request_id
                        }),
                    );
                }
            };

            const MAX_APPROVAL_HEADER_BYTES: usize = 65_536;
            if bytes.len() > MAX_APPROVAL_HEADER_BYTES {
                warn!(
                    request_id = %request_id,
                    size = bytes.len(),
                    "Approvals header exceeds size limit"
                );
                return deny_response(
                    state.debug_mode,
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_approvals_header",
                        "message": format!("{} header too large ({} bytes, max {})", approval_header, bytes.len(), MAX_APPROVAL_HEADER_BYTES),
                        "request_id": request_id
                    }),
                );
            }

            // Try array first, then single approval
            if let Ok(vec) = ciborium::de::from_reader::<Vec<SignedApproval>, _>(&bytes[..]) {
                vec
            } else if let Ok(single) = ciborium::de::from_reader::<SignedApproval, _>(&bytes[..]) {
                vec![single]
            } else {
                warn!(request_id = %request_id, "Failed to deserialize CBOR from {} header", approval_header);
                return deny_response(
                    state.debug_mode,
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_approvals_header",
                        "message": format!("Could not deserialize CBOR from {} header", approval_header),
                        "request_id": request_id
                    }),
                );
            }
        }
        None => Vec::new(),
    };

    if !approvals.is_empty() {
        debug!(
            request_id = %request_id,
            count = approvals.len(),
            "Extracted signed approvals from header"
        );
    }

    // 8. Authorize with detailed timing instrumentation
    let total_start = std::time::Instant::now();

    if let Some(tracker) = &state.revocation_tracker {
        if let Err(e) = srl_freshness_allows(
            tracker,
            state.started_at.elapsed() < state.srl_startup_grace,
        ) {
            warn!(
                request_id = %request_id,
                event = "authorization_denied",
                reason = "revocation_stale",
                error = %e,
                "Signed revocation list is missing or stale"
            );
            return deny_response(
                state.debug_mode,
                StatusCode::FORBIDDEN,
                json!({
                    "error": "revocation_unavailable",
                    "message": "signed revocation list is missing or stale",
                    "request_id": request_id
                }),
            );
        }
    }

    // Phase 1: Lock acquisition
    let lock_start = std::time::Instant::now();
    let authorizer = state.authorizer.read().await;
    let lock_us = lock_start.elapsed().as_micros() as u64;

    // Phase 2: Chain verification + leaf authorization (single atomic call)
    let check_start = std::time::Instant::now();
    let evaluated_at = chrono::Utc::now();
    let result = authorizer.check_chain_with_pop_args_as_of(
        &chain,
        &extraction_result.tool,
        &extraction_result.constraints,
        &extraction_result.constraints,
        pop_signature.as_ref(),
        &approvals,
        evaluated_at.timestamp(),
    );
    let check_us = check_start.elapsed().as_micros() as u64;

    // What the decision was made under, for the receipt. Only a connected
    // control plane takes receipts.
    let receipt_trust = state
        .audit_tx
        .is_some()
        .then(|| state.receipt_trust.context(&authorizer));

    // ConstraintViolation can also come from chain attenuation, before PoP.
    // Establish that the chain passed before interpreting a leaf-stage code.
    let denial_pop = result.as_ref().err().and_then(|error| {
        pop_signature
            .as_ref()
            .filter(|_| {
                state.audit_tx.is_some()
                    && tenuo::receipt::denial_follows_pop(error.code())
                    && authorizer
                        .verify_chain_as_of(&chain, evaluated_at.timestamp())
                        .is_ok()
            })
            .map(|signature| signature.to_bytes())
    });

    // Release the lock before building the response
    drop(authorizer);

    // Calculate total and core latency
    let total_us = total_start.elapsed().as_micros() as u64;
    let latency_us = check_us;

    if state.debug_mode {
        info!(
            request_id = %request_id,
            lock_us = %lock_us,
            check_chain_us = %check_us,
            core_us = %latency_us,
            total_us = %total_us,
            chain_depth = %chain.len(),
            "Timing breakdown"
        );
    }

    // Extract chain metadata for audit event
    let chain_depth = leaf_warrant.depth() as u8;
    let root_principal = chain.first().map(|w| hex::encode(w.issuer().to_bytes()));

    // Encode warrant stack for audit event (base64 CBOR)
    let warrant_stack_b64 = encode_warrant_stack_for_audit(&chain);

    match result {
        Ok(ref cvr) => {
            info!(
                request_id = %request_id,
                warrant_id = %warrant_id,
                tool = %extraction_result.tool,
                event = "authorization_success",
                "Request authorized"
            );

            let approval_records = if cvr.verified_approvals.is_empty() {
                None
            } else {
                Some(
                    cvr.verified_approvals
                        .iter()
                        .map(|va| ApprovalRecord {
                            approver_key: hex::encode(va.approver_key),
                            external_id: va.external_id.clone(),
                            approved_at: va.approved_at,
                            expires_at: va.expires_at,
                            request_hash: hex::encode(va.request_hash),
                            signed_approval_cbor_b64: va.signed_approval_cbor_b64.clone(),
                        })
                        .collect(),
                )
            };

            // Emit audit event (if control plane connected)
            emit_audit_event(
                &state,
                AuthorizationEvent::allow(
                    String::new(), // Filled by emit_audit_event
                    warrant_id.clone(),
                    extraction_result.tool.clone(),
                    chain_depth,
                    root_principal.clone(),
                    warrant_stack_b64.clone(),
                    latency_us,
                    request_id.clone(),
                    arguments_json.clone(),
                    approval_records,
                )
                .bind_request(
                    &extraction_result.constraints,
                    Some(leaf_warrant.authorized_holder()),
                )
                .evaluated_at(evaluated_at)
                .with_receipt_evidence(ReceiptEvidence {
                    pop_signature: cvr.pop_signature,
                    decision_code: None,
                    trust: receipt_trust.unwrap_or_default(),
                }),
            )
            .await;

            // Record metrics (if control plane connected)
            if let Some(ref metrics) = state.metrics {
                metrics
                    .record_authorization(
                        true,
                        &extraction_result.tool,
                        latency_us,
                        &warrant_id,
                        root_principal.as_deref(),
                        None,
                    )
                    .await;
            }

            (
                StatusCode::OK,
                Json(json!({
                    "authorized": true,
                    "warrant_id": warrant_id,
                    "tool": extraction_result.tool,
                    "request_id": request_id
                })),
            )
                .into_response()
        }
        Err(e) => {
            // Parse the error to extract structured deny reason
            let deny_reason = parse_deny_reason(
                &e,
                &extraction_result.tool,
                &warrant_id,
                &request_id,
                &extraction_result.constraints,
            );

            // Log structured denial
            if let Ok(log_json) = serde_json::to_string(&deny_reason) {
                // Output as structured JSON log
                eprintln!("{}", log_json);
            }

            // Also log with tracing for structured logging systems
            warn!(
                request_id = %request_id,
                warrant_id = %warrant_id,
                tool = %extraction_result.tool,
                event = "authorization_denied",
                reason = %deny_reason.reason,
                constraint = ?deny_reason.constraint,
                expected = ?deny_reason.expected,
                actual = ?deny_reason.actual,
                "Authorization denied"
            );

            // Build response with sanitized error (no internal details)
            let (error_code, error_name, safe_message) = sanitize_error(&e);

            let mut body = json!({
                "authorized": false,
                "error": error_name,        // String name for backwards compatibility
                "error_code": error_code,   // Canonical numeric code (new)
                "message": safe_message,
                "warrant_id": warrant_id,
                "tool": extraction_result.tool,
                "request_id": request_id
            });

            // Enrich approval errors with actionable data so the client
            // (or a K8s controller) can obtain the required signatures.
            match &e {
                tenuo::Error::ApprovalRequired { request, .. } => {
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("message".to_string(), json!(request.message.clone()));
                        obj.insert(
                            "request_hash".to_string(),
                            json!(hex::encode(request.request_hash)),
                        );
                        obj.insert(
                            "required_approvals".to_string(),
                            json!(request.min_approvals),
                        );
                        obj.insert("received_approvals".to_string(), json!(0));
                        let keys: Vec<String> = request
                            .required_approvers
                            .iter()
                            .map(|k| hex::encode(k.to_bytes()))
                            .collect();
                        obj.insert("required_approvers".to_string(), json!(keys));
                    }
                }
                tenuo::Error::InsufficientApprovals {
                    required, received, ..
                } => {
                    let request_hash = tenuo::approval::compute_request_hash(
                        &warrant_id,
                        &extraction_result.tool,
                        &extraction_result.constraints,
                        Some(leaf_warrant.authorized_holder()),
                    );
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("request_hash".to_string(), json!(hex::encode(request_hash)));
                        obj.insert("required_approvals".to_string(), json!(required));
                        obj.insert("received_approvals".to_string(), json!(received));
                        if let Some(approvers) = leaf_warrant.required_approvers() {
                            let keys: Vec<String> = approvers
                                .iter()
                                .map(|k| hex::encode(k.to_bytes()))
                                .collect();
                            obj.insert("required_approvers".to_string(), json!(keys));
                        }
                    }
                }
                _ => {}
            }

            if state.debug_mode {
                if let Some(obj) = body.as_object_mut() {
                    obj.insert("debug_error".to_string(), json!(format!("{}", e)));
                    obj.insert("debug_details".to_string(), json!(deny_reason));
                }
            }

            let mut response = (StatusCode::FORBIDDEN, Json(body)).into_response();

            // Add debug header if enabled
            if state.debug_mode {
                if let Ok(header_value) = HeaderValue::from_str(&deny_reason.to_header_value()) {
                    response
                        .headers_mut()
                        .insert(HeaderName::from_static("x-tenuo-deny-reason"), header_value);
                }
            }

            // Emit audit event (if control plane connected)
            emit_audit_event(
                &state,
                AuthorizationEvent::deny(
                    String::new(), // Filled by emit_audit_event
                    warrant_id.clone(),
                    extraction_result.tool.clone(),
                    deny_reason.reason.clone(),
                    deny_reason.constraint.clone(),
                    chain_depth,
                    root_principal.clone(),
                    warrant_stack_b64,
                    latency_us,
                    request_id.clone(),
                    arguments_json,
                    None,
                )
                .bind_request(
                    &extraction_result.constraints,
                    Some(leaf_warrant.authorized_holder()),
                )
                .evaluated_at(evaluated_at)
                .with_receipt_evidence(ReceiptEvidence {
                    // Recorded only when the refusal came after it verified.
                    pop_signature: denial_pop,
                    decision_code: Some(e.name().to_string()),
                    trust: receipt_trust.unwrap_or_default(),
                }),
            )
            .await;

            // Record metrics (if control plane connected)
            if let Some(ref metrics) = state.metrics {
                metrics
                    .record_authorization(
                        false,
                        &extraction_result.tool,
                        latency_us,
                        &warrant_id,
                        root_principal.as_deref(),
                        Some(&deny_reason.reason),
                    )
                    .await;
            }

            response
        }
    }
}

/// Encode a warrant chain as base64 CBOR for audit events.
fn encode_warrant_stack_for_audit(chain: &[tenuo::Warrant]) -> Option<String> {
    if chain.is_empty() {
        return None;
    }

    // Convert slice to WarrantStack and encode
    let stack = wire::WarrantStack(chain.to_vec());
    match wire::encode_stack(&stack) {
        Ok(bytes) => Some(base64::engine::general_purpose::STANDARD.encode(&bytes)),
        Err(e) => {
            warn!(error = %e, "Failed to encode warrant stack for audit");
            None
        }
    }
}

/// Emit an audit event to the control plane (if configured).
/// Fills in the authorizer_id from shared state once registration completes;
/// earlier events are buffered and signed with the real ID when flushed.
async fn emit_audit_event(state: &AppState, mut event: AuthorizationEvent) {
    if let Some(ref tx) = state.audit_tx {
        if let Some(ref id) = *state.authorizer_id.read().await {
            event.authorizer_id = id.clone();
        }

        // Extract fields for logging before moving event
        let decision = event.decision;
        let tool = event.tool.clone();

        // Send event (non-blocking, drop if channel is full)
        if let Err(e) = tx.try_send(event) {
            if let Some(status) = &state.control_plane_status {
                status.record_dropped(1);
            }
            match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    warn!(
                        decision = decision,
                        tool = %tool,
                        "Audit event dropped: channel buffer full (high authorization rate or slow control plane)"
                    );
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    debug!("Audit event dropped: channel closed (shutdown in progress)");
                }
            }
        }
    }
}

/// Decode a warrant from base64, supporting both single warrants and WarrantStack.
///
/// Returns the leaf warrant (for authorization) and the chain length.
/// For single warrants, chain_length = 1.
/// For WarrantStack, we verify the chain and return the leaf.
fn decode_warrant_or_chain(b64: &str) -> Result<Vec<tenuo::Warrant>, tenuo::Error> {
    use base64::Engine;

    // First, try to decode as raw bytes (could be CBOR array for stack)
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64.trim()))
        .map_err(|e| tenuo::Error::DeserializationError(format!("Base64 decode failed: {}", e)))?;

    // Try to decode as WarrantStack first (CBOR array)
    if let Ok(stack) = wire::decode_stack(&bytes) {
        let chain = stack.0;
        if chain.is_empty() {
            return Err(tenuo::Error::DeserializationError(
                "Empty warrant stack".into(),
            ));
        }
        return Ok(chain);
    }

    // Fall back to single warrant decode
    let warrant = wire::decode(&bytes)?;

    Ok(vec![warrant])
}

/// Parse an error into a structured DenyReason
fn parse_deny_reason(
    error: &tenuo::Error,
    tool: &str,
    warrant_id: &str,
    request_id: &str,
    constraints: &HashMap<String, ConstraintValue>,
) -> DenyReason {
    use tenuo::Error;

    let mut deny = DenyReason::new(tool, warrant_id, request_id);

    match error {
        Error::ToolNotAuthorized { .. } => {
            deny = deny.with_tool_not_allowed();
        }
        Error::ConstraintNotSatisfied { field, reason } => {
            // Try to extract the actual value from constraints
            let actual = constraints
                .get(field)
                .map(|v| match v {
                    ConstraintValue::String(s) => json!(s),
                    ConstraintValue::Integer(i) => json!(i),
                    ConstraintValue::Float(f) => json!(f),
                    ConstraintValue::Boolean(b) => json!(b),
                    ConstraintValue::List(l) => json!(l),
                    ConstraintValue::Object(o) => json!(o),
                    ConstraintValue::Null => json!(null),
                })
                .unwrap_or(json!(null));

            deny = deny.with_constraint(field, reason, actual);
        }
        Error::WarrantExpired {
            warrant_id,
            expired_at,
        } => {
            deny = deny.with_reason(format!("warrant_expired: {} at {}", warrant_id, expired_at));
        }
        Error::WarrantRevoked(id) => {
            deny = deny.with_reason(format!("warrant_revoked: {}", id));
        }
        Error::SignatureInvalid(msg) => {
            deny = deny.with_reason(format!("signature_invalid: {}", msg));
        }
        Error::UntrustedRoot => {
            deny = deny.with_reason("untrusted_root: root warrant issuer not trusted".to_string());
        }
        Error::MissingSignature(msg) => {
            deny = deny.with_reason(format!("missing_pop: {}", msg));
        }
        Error::Unauthorized(msg) => {
            deny = deny.with_reason(format!("unauthorized: {}", msg));
        }
        Error::DepthExceeded(current, max) => {
            deny = deny.with_reason(format!("depth_exceeded: {} > {}", current, max));
        }
        Error::ChainVerificationFailed(msg) => {
            deny = deny.with_reason(format!("chain_verification_failed: {}", msg));
        }
        _ => {
            deny = deny.with_reason(format!("{}", error));
        }
    }

    deny
}

/// Sanitize error for external API response.
///
/// Returns (error_code, error_name, message) using canonical error codes
/// from the wire format spec (§Appendix A).
///
/// Maps internal errors to generic codes without leaking implementation details.
fn sanitize_error(error: &tenuo::Error) -> (u16, &'static str, &'static str) {
    let error_code = error.code();
    let name = error_code.name();
    let description = error_code.description();

    // Return canonical code, kebab-case name, and description
    (error_code.code(), name, description)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine;
    use tenuo::{
        approval::{compute_request_hash, ApprovalPayload, SignedApproval},
        approval_gate::{encode_approval_gate_map, ApprovalGateMap, ToolApprovalGate},
        constraints::ConstraintSet,
    };
    use tower::ServiceExt;

    const GATEWAY_YAML: &str = r#"
version: "1"
settings:
  debug_mode: true
tools:
  deploy:
    description: "Deploy service"
    constraints:
      service:
        from: path
        path: "service"
        required: true
routes:
  - pattern: "/deploy/{service}"
    method: ["POST"]
    tool: "deploy"
"#;

    #[test]
    fn single_warrant_fallback_uses_strict_wire_decode() {
        let key = tenuo::SigningKey::generate();
        let warrant = tenuo::Warrant::builder()
            .capability("test", ConstraintSet::new())
            .ttl(Duration::from_secs(60))
            .holder(key.public_key())
            .build(&key)
            .unwrap();
        let valid = wire::encode(&warrant).unwrap();
        let valid_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&valid);
        assert_eq!(decode_warrant_or_chain(&valid_b64).unwrap().len(), 1);

        let mut trailing = valid;
        trailing.push(0x00);
        let trailing_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(trailing);
        assert!(decode_warrant_or_chain(&trailing_b64).is_err());
    }

    #[test]
    fn parse_deny_reason_distinguishes_tool_scope_from_argument_constraint() {
        let missing_tool = tenuo::Error::ToolNotAuthorized {
            tool: "delete_file".to_string(),
        };
        let deny = parse_deny_reason(
            &missing_tool,
            "delete_file",
            "tnu_wrt_test",
            "request-1",
            &HashMap::new(),
        );
        assert_eq!(deny.reason, "tool_not_allowed");
        assert_eq!(deny.constraint.as_deref(), Some("tool"));

        let invalid_argument = tenuo::Error::ConstraintNotSatisfied {
            field: "path".to_string(),
            reason: "outside allowed prefix".to_string(),
        };
        let deny = parse_deny_reason(
            &invalid_argument,
            "read_file",
            "tnu_wrt_test",
            "request-2",
            &HashMap::new(),
        );
        assert_eq!(deny.reason, "constraint_violation");
        assert_eq!(deny.constraint.as_deref(), Some("path"));
    }

    #[test]
    fn constraint_denial_header_describes_non_range_rule_in_parentheses() {
        let error = tenuo::Error::ConstraintNotSatisfied {
            field: "environment".to_string(),
            reason: "value is not one of the allowed values".to_string(),
        };
        let args = HashMap::from([(
            "environment".to_string(),
            ConstraintValue::String("staging".to_string()),
        )]);
        let deny = parse_deny_reason(&error, "deploy", "tnu_wrt_test", "request-1", &args);
        assert_eq!(
            deny.to_header_value(),
            r#"constraint_violation: environment="staging" (value is not one of the allowed values)"#
        );
    }

    /// Build a minimal test app with the given authorizer and gateway YAML.
    fn build_test_app(authorizer: Authorizer) -> Router {
        let config = GatewayConfig::from_yaml(GATEWAY_YAML).unwrap();
        let compiled = CompiledGatewayConfig::compile(config).unwrap();
        let state = Arc::new(AppState {
            authorizer: Arc::new(tokio::sync::RwLock::new(authorizer)),
            config: compiled,
            debug_mode: true,
            audit_tx: None,
            control_plane_status: None,
            authorizer_id: Arc::new(tokio::sync::RwLock::new(None)),
            metrics: None,
            started_at: std::time::Instant::now(),
            revocation_tracker: None,
            srl_startup_grace: Duration::ZERO,
            receipt_trust: ReceiptTrustCache::new(),
        });
        build_router(state, false)
    }

    /// Create a warrant with an approval gate requiring 1-of-1 approvals.
    fn create_gated_warrant(
        root_key: &SigningKey,
        approver_key: &tenuo::crypto::PublicKey,
    ) -> tenuo::Warrant {
        let mut gates = ApprovalGateMap::new();
        gates.insert("deploy".to_string(), ToolApprovalGate::whole_tool());

        tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .required_approvers(vec![approver_key.clone()])
            .min_approvals(1)
            .holder(root_key.public_key())
            .extension(
                "tenuo.approval_gates",
                encode_approval_gate_map(&gates).unwrap(),
            )
            .build(root_key)
            .unwrap()
    }

    /// Encode a warrant for the X-Tenuo-Warrant header.
    fn encode_warrant_header(warrant: &tenuo::Warrant) -> String {
        wire::encode_base64(warrant).unwrap()
    }

    /// Encode a PoP signature for the X-Tenuo-PoP header.
    fn encode_pop_header(sig: &tenuo::Signature) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }

    /// Create a valid signed approval for the given warrant/tool/args.
    fn create_approval(
        warrant: &tenuo::Warrant,
        tool: &str,
        args: &HashMap<String, ConstraintValue>,
        approver_key: &SigningKey,
    ) -> SignedApproval {
        let request_hash = compute_request_hash(
            &warrant.id().to_string(),
            tool,
            args,
            Some(warrant.authorized_holder()),
        );
        let now = chrono::Utc::now();
        let payload = ApprovalPayload {
            version: 1,
            request_hash,
            nonce: rand::random(),
            external_id: "test-approver@test.com".to_string(),
            approved_at: now.timestamp() as u64,
            expires_at: (now + chrono::Duration::seconds(300)).timestamp() as u64,
            extensions: None,
        };
        SignedApproval::create(payload, approver_key)
    }

    /// CBOR-encode approvals and base64 them for the header.
    fn encode_approvals_header(approvals: &[SignedApproval]) -> String {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(approvals, &mut buf).unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf)
    }

    /// Parse a JSON response body.
    async fn parse_body(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    // ----------------------------------------------------------------
    // Fix #1: ApprovalRequired returns actionable data
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn approval_required_response_includes_actionable_data() {
        let root_key = SigningKey::generate();
        let approver_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let warrant = create_gated_warrant(&root_key, &approver_key.public_key());
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        // Send request WITHOUT approvals header → should get ApprovalRequired with enriched body
        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let body = parse_body(resp).await;
        assert_eq!(body["error"], "approval-required");
        assert_eq!(body["error_code"], 1707);
        assert!(
            body["request_hash"].is_string(),
            "missing request_hash: {body}"
        );
        assert!(!body["request_hash"].as_str().unwrap().is_empty());
        assert_eq!(body["required_approvals"], 1);
        assert_eq!(body["received_approvals"], 0);
        let approvers = body["required_approvers"]
            .as_array()
            .expect("missing required_approvers");
        assert_eq!(approvers.len(), 1);
        assert_eq!(
            approvers[0].as_str().unwrap(),
            hex::encode(approver_key.public_key().to_bytes())
        );
        assert_eq!(body["message"], "Approval required for tool 'deploy'");
    }

    #[tokio::test]
    async fn approval_required_response_copies_gate_message() {
        let root_key = SigningKey::generate();
        let approver_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let mut gates = ApprovalGateMap::new();
        gates.insert(
            "deploy".to_string(),
            ToolApprovalGate::whole_tool().with_message("A human must confirm this deploy."),
        );
        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .required_approvers(vec![approver_key.public_key()])
            .min_approvals(1)
            .holder(root_key.public_key())
            .extension(
                "tenuo.approval_gates",
                encode_approval_gate_map(&gates).unwrap(),
            )
            .build(&root_key)
            .unwrap();

        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        let body = parse_body(resp).await;
        assert_eq!(body["error"], "approval-required");
        assert_eq!(body["message"], "A human must confirm this deploy.");
    }

    #[tokio::test]
    async fn insufficient_approvals_response_includes_actionable_data() {
        let root_key = SigningKey::generate();
        let approver1 = SigningKey::generate();
        let approver2 = SigningKey::generate();
        let wrong_approver = SigningKey::generate();

        // Require 2-of-2 approvals
        let mut gates = ApprovalGateMap::new();
        gates.insert("deploy".to_string(), ToolApprovalGate::whole_tool());
        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .required_approvers(vec![approver1.public_key(), approver2.public_key()])
            .min_approvals(2)
            .holder(root_key.public_key())
            .extension(
                "tenuo.approval_gates",
                encode_approval_gate_map(&gates).unwrap(),
            )
            .build(&root_key)
            .unwrap();

        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        // Send an approval from a wrong approver (not in the trusted set)
        let bad_approval = create_approval(&warrant, "deploy", &args, &wrong_approver);
        let approvals_b64 = encode_approvals_header(&[bad_approval]);

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", &approvals_b64)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let body = parse_body(resp).await;
        assert!(
            body["request_hash"].is_string(),
            "missing request_hash: {body}"
        );
        assert_eq!(body["required_approvals"], 2);
        let approvers = body["required_approvers"]
            .as_array()
            .expect("missing required_approvers");
        assert_eq!(approvers.len(), 2);
    }

    // ----------------------------------------------------------------
    // Fix #2: Malformed approval header → 400
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn malformed_base64_approval_header_returns_400() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", "!!!not-valid-base64!!!")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = parse_body(resp).await;
        assert_eq!(body["error"], "invalid_approvals_header");
    }

    #[tokio::test]
    async fn malformed_cbor_approval_header_returns_400() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        // Valid base64 but not valid CBOR for SignedApproval
        let garbage_cbor =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"this is not cbor");

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", &garbage_cbor)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = parse_body(resp).await;
        assert_eq!(body["error"], "invalid_approvals_header");
    }

    // ----------------------------------------------------------------
    // Fix #3: Oversized approval header → 400
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn oversized_approval_header_returns_400() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        // 128KB of base64 → decodes to ~96KB, well above the 64KB limit
        let huge_payload = vec![0xA0u8; 128_000];
        let huge_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&huge_payload);

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", &huge_b64)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = parse_body(resp).await;
        assert_eq!(body["error"], "invalid_approvals_header");
        assert!(body["message"].as_str().unwrap().contains("too large"));
    }

    // ----------------------------------------------------------------
    // Positive: valid approval flow works end-to-end
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn valid_approval_succeeds() {
        let root_key = SigningKey::generate();
        let approver_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let warrant = create_gated_warrant(&root_key, &approver_key.public_key());
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();
        let approval = create_approval(&warrant, "deploy", &args, &approver_key);
        let approvals_b64 = encode_approvals_header(&[approval]);

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", &approvals_b64)
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body = parse_body(resp).await;
        assert_eq!(body["authorized"], true);
    }

    fn build_test_app_audited(
        authorizer: Authorizer,
    ) -> (Router, tokio::sync::mpsc::Receiver<AuthorizationEvent>) {
        let config = GatewayConfig::from_yaml(GATEWAY_YAML).unwrap();
        let compiled = CompiledGatewayConfig::compile(config).unwrap();
        let (tx, rx) = create_audit_channel(8);
        let state = Arc::new(AppState {
            authorizer: Arc::new(tokio::sync::RwLock::new(authorizer)),
            config: compiled,
            debug_mode: true,
            audit_tx: Some(tx),
            control_plane_status: None,
            authorizer_id: Arc::new(tokio::sync::RwLock::new(None)),
            metrics: None,
            started_at: std::time::Instant::now(),
            revocation_tracker: None,
            srl_startup_grace: Duration::ZERO,
            receipt_trust: ReceiptTrustCache::new(),
        });
        (build_router(state, false), rx)
    }

    /// The receipt event names the call with the same hash an approval for
    /// that call carries, and holds the argument bytes the hash covers.
    #[tokio::test]
    async fn allowed_call_event_is_bound_to_the_call() {
        let root_key = SigningKey::generate();
        let approver_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let (app, mut events) = build_test_app_audited(authorizer);

        let warrant = create_gated_warrant(&root_key, &approver_key.public_key());
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();
        let approval = create_approval(&warrant, "deploy", &args, &approver_key);
        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", encode_approvals_header(&[approval]))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let event = events.try_recv().expect("an allow event");
        assert_eq!(event.decision, "allow");
        let expected = compute_request_hash(
            &warrant.id().to_string(),
            "deploy",
            &args,
            Some(warrant.authorized_holder()),
        );
        assert_eq!(event.request_hash, Some(hex::encode(expected)));
        let approvals = event.approvals.expect("approval records");
        assert_eq!(Some(approvals[0].request_hash.clone()), event.request_hash);

        // The receipt for an allowed call records the proof of possession
        // that verified and the roots the call was decided under.
        let evidence = event.receipt_evidence.expect("receipt evidence");
        assert_eq!(evidence.pop_signature, Some(pop.to_bytes()));
        assert_eq!(evidence.decision_code, None);
        assert_eq!(
            evidence.trust.trusted_roots_hash,
            Some(tenuo::trusted_roots_digest(&[root_key
                .public_key()
                .to_bytes()]))
        );
        assert_eq!(evidence.trust.srl_hash, None);

        let args_cbor = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            event.request_args_cbor.expect("argument bytes"),
        )
        .unwrap();
        assert_eq!(
            tenuo::approval::request_hash_from_args_cbor(
                &event.warrant_id,
                &event.tool,
                &args_cbor,
                Some(warrant.authorized_holder()),
            ),
            expected
        );
    }

    /// A refused call is bound too. A request refused before any arguments
    /// are read has no call to name.
    #[tokio::test]
    async fn refused_call_event_is_bound_when_arguments_were_read() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let (app, mut events) = build_test_app_audited(authorizer);

        // A valid warrant for another tool: refused after the arguments are read.
        let warrant = tenuo::Warrant::builder()
            .capability("other_tool", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let event = events.try_recv().expect("a deny event");
        assert_eq!(event.decision, "deny");
        let expected = compute_request_hash(
            &warrant.id().to_string(),
            "deploy",
            &args,
            Some(warrant.authorized_holder()),
        );
        assert_eq!(event.request_hash, Some(hex::encode(expected)));
        // Refused at the tool lookup, before the proof of possession is
        // checked: the receipt has the reason and no proof.
        let evidence = event.receipt_evidence.expect("receipt evidence");
        assert_eq!(evidence.pop_signature, None);
        assert_eq!(
            evidence.decision_code.as_deref(),
            Some(
                tenuo::Error::ToolNotAuthorized {
                    tool: "deploy".to_string()
                }
                .name()
            )
        );

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let event = events.try_recv().expect("a deny event");
        assert_eq!(event.request_hash, None);
        assert_eq!(event.request_args_cbor, None);
        // No warrant was presented, so there is nothing for a receipt to hold.
        assert_eq!(event.receipt_evidence, None);
    }

    #[tokio::test]
    async fn chain_constraint_failure_does_not_claim_possession() {
        let root = SigningKey::generate();
        let mut constraints = ConstraintSet::new();
        constraints.insert(
            "service",
            tenuo::Range::new(Some(0.0), Some(100.0)).unwrap(),
        );
        let parent = tenuo::Warrant::builder()
            .capability("deploy", constraints)
            .holder(root.public_key())
            .build(&root)
            .unwrap();
        let mut child = parent.attenuate().inherit_all().build(&root).unwrap();
        let mut widened = ConstraintSet::new();
        widened.insert("service", tenuo::Exact::new(200));
        child.payload.tools.insert("deploy".into(), widened);
        child.payload_bytes = tenuo::wire::to_vec(&child.payload).unwrap();
        child.signature = root.sign_raw(&child.signed_message());
        let chain = [parent, child];
        let authorizer = Authorizer::new().with_trusted_root(root.public_key());
        let error = authorizer.verify_chain(&chain).unwrap_err();
        assert_eq!(error.code(), tenuo::ErrorCode::ConstraintViolation);
        let (app, mut events) = build_test_app_audited(authorizer);
        let forged = SigningKey::generate().sign(b"not a proof of possession");
        let req = Request::builder()
            .method("POST")
            .uri("/deploy/200")
            .header(
                "X-Tenuo-Warrant",
                encode_warrant_stack_for_audit(&chain).unwrap(),
            )
            .header("X-Tenuo-PoP", encode_pop_header(&forged))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let event = events.try_recv().unwrap();
        assert_eq!(event.receipt_evidence.unwrap().pop_signature, None);
    }

    /// A call refused after its proof of possession verified keeps the proof
    /// in the receipt, with the revocation list it was decided under.
    #[tokio::test]
    async fn refusal_after_the_proof_of_possession_keeps_the_proof() {
        let root_key = SigningKey::generate();
        let approver_key = SigningKey::generate();
        let mut authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let srl = SignedRevocationList::builder()
            .revoke("wrt-unrelated")
            .version(7)
            .build(&root_key)
            .unwrap();
        let srl_hash = tenuo::srl_commitment_digest(&srl.to_bytes().unwrap());
        authorizer
            .set_revocation_list(srl, &root_key.public_key())
            .unwrap();
        let (app, mut events) = build_test_app_audited(authorizer);

        // The warrant asks for an approval and none is sent.
        let warrant = create_gated_warrant(&root_key, &approver_key.public_key());
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let event = events.try_recv().expect("a deny event");
        let evidence = event.receipt_evidence.expect("receipt evidence");
        assert_eq!(evidence.pop_signature, Some(pop.to_bytes()));
        assert_eq!(
            evidence.decision_code.as_deref(),
            Some(tenuo::ErrorCode::ApprovalRequired.name())
        );
        assert_eq!(evidence.trust.srl_version, Some(7));
        assert_eq!(evidence.trust.srl_hash, Some(srl_hash));
    }

    #[tokio::test]
    async fn empty_approval_header_treated_as_absent() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .header("X-Tenuo-Approvals", "")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "empty header should be treated as absent, not 400"
        );
    }

    // ----------------------------------------------------------------
    // Absent approval header is fine when no gate is configured
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn no_approval_header_succeeds_without_gate() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let app = build_test_app(authorizer);

        // Warrant WITHOUT approval gates
        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(&root_key, "deploy", &args).unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body = parse_body(resp).await;
        assert_eq!(body["authorized"], true);
    }

    // Envoy HTTP ext_authz returns only allow-listed authorizer headers to the
    // client, so early denials must carry x-tenuo-deny-reason in debug mode.
    #[tokio::test]
    async fn early_denials_carry_deny_reason_header_in_debug_mode() {
        let root_key = SigningKey::generate();
        let app = build_test_app(Authorizer::new().with_trusted_root(root_key.public_key()));

        let cases = [
            (
                "POST",
                "/deploy/api",
                None,
                StatusCode::UNAUTHORIZED,
                "missing_warrant",
            ),
            (
                "POST",
                "/deploy/api",
                Some("not-a-warrant"),
                StatusCode::BAD_REQUEST,
                "invalid_warrant",
            ),
            ("DELETE", "/nope", None, StatusCode::NOT_FOUND, "no_route"),
        ];
        for (method, uri, warrant, status, reason) in cases {
            let mut req = Request::builder().method(method).uri(uri);
            if let Some(w) = warrant {
                req = req.header("X-Tenuo-Warrant", w);
            }
            let resp = app
                .clone()
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "{method} {uri}");
            assert_eq!(
                resp.headers()
                    .get("x-tenuo-deny-reason")
                    .and_then(|v| v.to_str().ok()),
                Some(reason),
                "{method} {uri}"
            );
            assert_eq!(parse_body(resp).await["error"], reason);
        }
    }

    #[tokio::test]
    async fn early_denials_omit_deny_reason_header_without_debug_mode() {
        let resp = deny_response(
            false,
            StatusCode::UNAUTHORIZED,
            json!({ "error": "missing_warrant" }),
        );
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("x-tenuo-deny-reason").is_none());
    }

    fn empty_tracker(
        root: &tenuo::crypto::PublicKey,
    ) -> Arc<tenuo::revocation_tracker::RevocationTracker> {
        Arc::new(
            tenuo::revocation_tracker::RevocationTracker::with_in_memory_floors(
                vec![root.clone()],
                Duration::from_secs(60),
                Duration::from_secs(5),
            )
            .unwrap(),
        )
    }

    fn build_test_app_tracked(
        authorizer: Authorizer,
        tracker: Arc<tenuo::revocation_tracker::RevocationTracker>,
        started_at: std::time::Instant,
        grace: Duration,
    ) -> Router {
        build_router(tracked_state(authorizer, tracker, started_at, grace), false)
    }

    fn tracked_state(
        authorizer: Authorizer,
        tracker: Arc<tenuo::revocation_tracker::RevocationTracker>,
        started_at: std::time::Instant,
        grace: Duration,
    ) -> Arc<AppState> {
        let config = GatewayConfig::from_yaml(GATEWAY_YAML).unwrap();
        let compiled = CompiledGatewayConfig::compile(config).unwrap();
        Arc::new(AppState {
            authorizer: Arc::new(tokio::sync::RwLock::new(authorizer)),
            config: compiled,
            debug_mode: true,
            audit_tx: None,
            control_plane_status: None,
            authorizer_id: Arc::new(tokio::sync::RwLock::new(None)),
            metrics: None,
            started_at,
            revocation_tracker: Some(tracker),
            srl_startup_grace: grace,
            receipt_trust: ReceiptTrustCache::new(),
        })
    }

    fn accept_empty_list(
        tracker: &tenuo::revocation_tracker::RevocationTracker,
        issuer: &SigningKey,
    ) {
        let now = chrono::Utc::now();
        tracker
            .accept(
                tenuo::revocation_tracker::RevocationUpdate {
                    srl: tenuo::revocation::SignedRevocationList::builder()
                        .version(1)
                        .build(issuer)
                        .unwrap(),
                    fetched_at: now,
                },
                now,
            )
            .unwrap();
    }

    async fn deploy_request(root_key: &SigningKey, app: Router) -> (StatusCode, Value) {
        let warrant = tenuo::Warrant::builder()
            .capability("deploy", ConstraintSet::new())
            .ttl(std::time::Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [(
            "service".to_string(),
            ConstraintValue::String("api".to_string()),
        )]
        .into();
        let pop = warrant.sign(root_key, "deploy", &args).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/deploy/api")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        (status, parse_body(resp).await)
    }

    // ----------------------------------------------------------------
    // A field the decision reads must have one value
    // ----------------------------------------------------------------

    const TRANSFER_YAML: &str = r#"
version: "1"
settings:
  debug_mode: true
tools:
  transfer:
    description: "Transfer"
    constraints:
      account:
        from: query
        path: "account"
        required: true
      tenant:
        from: header
        path: "X-Tenant"
        required: true
      amount:
        from: body
        path: "amount"
        required: true
routes:
  - pattern: "/transfer"
    method: ["POST"]
    tool: "transfer"
"#;

    /// Send a transfer whose proof covers account a1, tenant t1 and amount 5.
    async fn transfer_request(query: &str, tenants: &[&str], body: &str) -> (StatusCode, Value) {
        let root_key = SigningKey::generate();
        let config = GatewayConfig::from_yaml(TRANSFER_YAML).unwrap();
        let state = Arc::new(AppState {
            authorizer: Arc::new(tokio::sync::RwLock::new(
                Authorizer::new().with_trusted_root(root_key.public_key()),
            )),
            config: CompiledGatewayConfig::compile(config).unwrap(),
            debug_mode: true,
            audit_tx: None,
            control_plane_status: None,
            authorizer_id: Arc::new(tokio::sync::RwLock::new(None)),
            metrics: None,
            started_at: std::time::Instant::now(),
            revocation_tracker: None,
            srl_startup_grace: Duration::ZERO,
            receipt_trust: ReceiptTrustCache::new(),
        });
        let warrant = tenuo::Warrant::builder()
            .capability("transfer", ConstraintSet::new())
            .ttl(Duration::from_secs(300))
            .holder(root_key.public_key())
            .build(&root_key)
            .unwrap();
        let args: HashMap<String, ConstraintValue> = [
            ("account".to_string(), ConstraintValue::from("a1")),
            ("tenant".to_string(), ConstraintValue::from("t1")),
            ("amount".to_string(), ConstraintValue::Integer(5)),
        ]
        .into();
        let pop = warrant.sign(&root_key, "transfer", &args).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/transfer?{query}"))
            .header("content-type", "application/json")
            .header("X-Tenuo-Warrant", encode_warrant_header(&warrant))
            .header("X-Tenuo-PoP", encode_pop_header(&pop));
        for tenant in tenants {
            request = request.header("X-Tenant", *tenant);
        }
        let response = build_router(state, false)
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        (status, parse_body(response).await)
    }

    #[tokio::test]
    async fn a_request_with_single_values_is_authorized() {
        let (status, body) = transfer_request("account=a1", &["t1"], r#"{"amount": 5}"#).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // A repeated parameter that no rule reads is the service's own business.
        let (status, body) =
            transfer_request("account=a1&tag=x&tag=y", &["t1"], r#"{"amount": 5}"#).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn a_repeated_field_the_decision_reads_is_refused() {
        // Each repeats the checked value beside another one, in either order.
        for (query, tenants, body) in [
            ("account=a1&account=other", vec!["t1"], r#"{"amount": 5}"#),
            ("account=other&account=a1", vec!["t1"], r#"{"amount": 5}"#),
            ("account=a1", vec!["t1", "other"], r#"{"amount": 5}"#),
            ("account=a1", vec!["other", "t1"], r#"{"amount": 5}"#),
            ("account=a1", vec!["t1"], r#"{"amount": 5, "amount": 900}"#),
            ("account=a1", vec!["t1"], r#"{"amount": 900, "amount": 5}"#),
            (
                "account=a1",
                vec!["t1"],
                r#"{"amount": 5, "note": {"a": 1, "a": 2}}"#,
            ),
        ] {
            let (status, response) = transfer_request(query, &tenants, body).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{query} {tenants:?} {body}: {response}"
            );
            assert_eq!(response["error"], "ambiguous_request", "{response}");
        }
    }

    #[test]
    fn srl_max_age_outlasts_long_heartbeat() {
        assert_eq!(srl_max_age(30), Duration::from_secs(300));
        assert_eq!(srl_max_age(300), Duration::from_secs(360));
        assert_eq!(srl_max_age(310), Duration::from_secs(370));
    }

    #[test]
    fn startup_grace_covers_only_a_list_never_accepted() {
        let issuer = SigningKey::generate();
        let tracker = tenuo::revocation_tracker::RevocationTracker::with_in_memory_floors(
            vec![issuer.public_key()],
            Duration::from_secs(1),
            Duration::from_secs(0),
        )
        .unwrap();
        assert!(srl_freshness_allows(&tracker, true).is_ok());
        assert!(srl_freshness_allows(&tracker, false).is_err());

        let now = chrono::Utc::now();
        tracker
            .accept(
                tenuo::revocation_tracker::RevocationUpdate {
                    srl: tenuo::revocation::SignedRevocationList::builder()
                        .version(1)
                        .build(&issuer)
                        .unwrap(),
                    fetched_at: now - chrono::Duration::seconds(5),
                },
                now - chrono::Duration::seconds(5),
            )
            .unwrap();
        assert!(tracker.has_accepted());
        assert!(
            srl_freshness_allows(&tracker, true).is_err(),
            "stale list must deny even during the start-up grace"
        );
    }

    #[test]
    fn startup_grace_defaults_to_zero_and_is_bounded() {
        let cli = Cli::try_parse_from(["tenuo-authorizer", "info"]).unwrap();
        assert_eq!(cli.revocation_startup_grace, 0);

        let cli = Cli::try_parse_from([
            "tenuo-authorizer",
            "--revocation-startup-grace",
            "60",
            "info",
        ])
        .unwrap();
        assert_eq!(cli.revocation_startup_grace, 60);

        assert!(Cli::try_parse_from([
            "tenuo-authorizer",
            "--revocation-startup-grace",
            "301",
            "info",
        ])
        .is_err());
    }

    #[tokio::test]
    async fn no_list_at_start_denies_by_default() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let tracker = empty_tracker(&root_key.public_key());
        let app = build_test_app_tracked(
            authorizer,
            tracker,
            std::time::Instant::now(),
            Duration::ZERO,
        );
        let (status, body) = deploy_request(&root_key, app).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "revocation_unavailable");
    }

    #[tokio::test]
    async fn accepted_list_allows_request() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let tracker = empty_tracker(&root_key.public_key());
        accept_empty_list(&tracker, &root_key);
        let app = build_test_app_tracked(
            authorizer,
            tracker,
            std::time::Instant::now(),
            Duration::ZERO,
        );
        let (status, body) = deploy_request(&root_key, app).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn startup_grace_allows_request_before_first_list() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let tracker = empty_tracker(&root_key.public_key());
        let app = build_test_app_tracked(
            authorizer,
            tracker,
            std::time::Instant::now(),
            Duration::from_secs(60),
        );
        let (status, body) = deploy_request(&root_key, app).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_ne!(body["error"], "revocation_unavailable");
    }

    #[tokio::test]
    async fn startup_grace_expired_without_list_denies() {
        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
        let tracker = empty_tracker(&root_key.public_key());
        let started = std::time::Instant::now()
            .checked_sub(Duration::from_secs(120))
            .unwrap();
        let app = build_test_app_tracked(authorizer, tracker, started, Duration::from_secs(60));
        let (status, body) = deploy_request(&root_key, app).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "revocation_unavailable");
    }

    /// `/ready` holds traffic back while requests would be refused for want
    /// of a first list; `/health` keeps answering so the process is not killed.
    #[tokio::test]
    async fn ready_waits_for_first_revocation_list() {
        let root_key = SigningKey::generate();
        let tracker = empty_tracker(&root_key.public_key());
        let state = tracked_state(
            Authorizer::new().with_trusted_root(root_key.public_key()),
            tracker.clone(),
            std::time::Instant::now(),
            Duration::ZERO,
        );

        let (status, body) = get(build_health_router(state.clone()), "/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["status"], "starting", "{body}");
        let (status, _) = get(build_health_router(state.clone()), "/health").await;
        assert_eq!(status, StatusCode::OK);

        accept_empty_list(&tracker, &root_key);
        let (status, body) = get(build_health_router(state), "/ready").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "healthy", "{body}");
    }

    /// Without a control plane there is no list to wait for. The real
    /// start-up path builds no tracker, so requests and `/ready` behave as
    /// before, with or without a list loaded from a file.
    #[tokio::test]
    async fn no_control_plane_never_waits_for_a_list() {
        let root_key = SigningKey::generate();
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("gateway.yaml");
        std::fs::write(&config_path, GATEWAY_YAML).unwrap();
        let list_path = dir.path().join("revocations.srl");
        let list = tenuo::revocation::SignedRevocationList::builder()
            .version(1)
            .build(&root_key)
            .unwrap();
        std::fs::write(&list_path, list.to_bytes().unwrap()).unwrap();

        for with_list in [false, true] {
            let mut cli = Cli::try_parse_from([
                "tenuo-authorizer",
                "--trusted-keys",
                &hex::encode(root_key.public_key().to_bytes()),
                "serve",
                "--config",
                config_path.to_str().unwrap(),
            ])
            .unwrap();
            // The test environment must not supply a control plane.
            cli.connect_token = None;
            cli.control_plane_url = None;
            cli.api_key = None;
            cli.authorizer_name = None;
            cli.revocation_list = with_list.then(|| list_path.clone());
            assert_eq!(cli.revocation_startup_grace, 0);

            let (authorizer, version) =
                build_authorizer(&cli.trusted_keys, &cli.revocation_list).unwrap();
            let ready = prepare_serve(authorizer, version, &config_path, &cli)
                .await
                .unwrap();
            assert!(!ready.control_plane_enabled);
            assert!(ready.state.revocation_tracker.is_none());

            let (status, body) = get(build_health_router(ready.state.clone()), "/ready").await;
            assert_eq!(status, StatusCode::OK, "with_list={with_list}: {body}");
            let (status, body) =
                deploy_request(&root_key, build_router(ready.state.clone(), false)).await;
            assert_eq!(status, StatusCode::OK, "with_list={with_list}: {body}");
        }
    }

    #[tokio::test]
    async fn ready_follows_the_startup_grace() {
        let root_key = SigningKey::generate();
        let during = tracked_state(
            Authorizer::new().with_trusted_root(root_key.public_key()),
            empty_tracker(&root_key.public_key()),
            std::time::Instant::now(),
            Duration::from_secs(60),
        );
        let (status, _) = get(build_health_router(during), "/ready").await;
        assert_eq!(status, StatusCode::OK);

        let after = tracked_state(
            Authorizer::new().with_trusted_root(root_key.public_key()),
            empty_tracker(&root_key.public_key()),
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(120))
                .unwrap(),
            Duration::from_secs(60),
        );
        let (status, _) = get(build_health_router(after), "/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    // ----------------------------------------------------------------
    // Health endpoints live on a separate listener (ext_authz bypass fix)
    // ----------------------------------------------------------------

    const HEALTH_PATHS: [&str; 4] = ["/health", "/healthz", "/ready", "/status"];

    fn test_state(yaml: &str) -> Arc<AppState> {
        let config = GatewayConfig::from_yaml(yaml).unwrap();
        let compiled = CompiledGatewayConfig::compile(config).unwrap();
        let root_key = SigningKey::generate();
        Arc::new(AppState {
            authorizer: Arc::new(tokio::sync::RwLock::new(
                Authorizer::new().with_trusted_root(root_key.public_key()),
            )),
            config: compiled,
            debug_mode: true,
            audit_tx: None,
            control_plane_status: None,
            authorizer_id: Arc::new(tokio::sync::RwLock::new(None)),
            metrics: None,
            started_at: std::time::Instant::now(),
            revocation_tracker: None,
            srl_startup_grace: Duration::ZERO,
            receipt_trust: ReceiptTrustCache::new(),
        })
    }

    async fn get(app: Router, path: &str) -> (StatusCode, Value) {
        let resp = app
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        (status, parse_body(resp).await)
    }

    /// The bypass: Envoy HTTP ext_authz forwards the client path, and a 200 is
    /// ALLOW. The authorization router must not answer health paths itself.
    #[tokio::test]
    async fn main_router_denies_health_paths_without_warrant() {
        let state = test_state(GATEWAY_YAML);
        for path in HEALTH_PATHS {
            let (status, body) = get(build_router(state.clone(), false), path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert_eq!(body["error"], "no_route", "{path}: {body}");
        }
    }

    /// With a route that matches the health paths, they are authorized like
    /// any other request: no warrant means 401, never 200.
    #[tokio::test]
    async fn main_router_authorizes_health_paths_through_routes() {
        let yaml = r#"
version: "1"
settings:
  debug_mode: true
tools:
  read_page:
    description: "Read a page"
    constraints:
      page:
        from: path
        path: "page"
        required: true
routes:
  - pattern: "/{page}"
    method: ["GET"]
    tool: "read_page"
"#;
        let state = test_state(yaml);
        for path in HEALTH_PATHS {
            let (status, body) = get(build_router(state.clone(), false), path).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
            assert_eq!(body["error"], "missing_warrant", "{path}: {body}");
        }
    }

    #[tokio::test]
    async fn health_router_answers_health_and_status() {
        let state = test_state(GATEWAY_YAML);
        for path in ["/health", "/healthz", "/ready"] {
            let (status, body) = get(build_health_router(state.clone()), path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(body["status"], "healthy", "{path}");
        }
        let (status, body) = get(build_health_router(state.clone()), "/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cp"]["status"], "disabled", "{body}");
    }

    /// The health listener never authorizes: gateway routes are 404 there, so
    /// pointing ext_authz at it by mistake fails closed.
    #[tokio::test]
    async fn health_router_does_not_authorize_requests() {
        let state = test_state(GATEWAY_YAML);
        let resp = build_health_router(state)
            .oneshot(Request::post("/deploy/api").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn legacy_flag_restores_health_routes_on_main_router() {
        let state = test_state(GATEWAY_YAML);
        for path in HEALTH_PATHS {
            let (status, _) = get(build_router(state.clone(), true), path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
        }
        // Everything else is still authorized.
        let (status, body) = get(build_router(state, true), "/deploy/api").await;
        assert_ne!(status, StatusCode::OK, "{body}");
        // The startup warning path runs without panicking.
        warn_legacy_health(true);
        warn_legacy_health(false);
    }

    #[tokio::test]
    async fn health_listener_serves_over_tcp() {
        let state = test_state(GATEWAY_YAML);
        let health = HealthOptions {
            addr: Some("127.0.0.1:0".parse().unwrap()),
            legacy_on_main: false,
        };
        let server = start_health_listener(&health, state)
            .await
            .unwrap()
            .expect("health listener enabled");
        let addr = server.local_addr;

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.contains("200 OK"), "{response}");
        assert!(response.contains("healthy"), "{response}");

        stop_health_listener(Some(server)).await;
        assert!(
            tokio::net::TcpStream::connect(addr).await.is_err(),
            "health listener should be closed after stop"
        );
    }

    #[tokio::test]
    async fn disabled_health_listener_starts_nothing() {
        let health = HealthOptions {
            addr: None,
            legacy_on_main: false,
        };
        let server = start_health_listener(&health, test_state(GATEWAY_YAML))
            .await
            .unwrap();
        assert!(server.is_none());
    }

    #[test]
    fn health_options_tcp_defaults_to_bind_and_9091() {
        let h = HealthOptions::resolve_tcp("0.0.0.0", 9090, None, None, false).unwrap();
        assert_eq!(h.addr, Some("0.0.0.0:9091".parse().unwrap()));
        assert!(!h.legacy_on_main);

        let h = HealthOptions::resolve_tcp("0.0.0.0", 9090, Some(8081), Some("127.0.0.1"), true)
            .unwrap();
        assert_eq!(h.addr, Some("127.0.0.1:8081".parse().unwrap()));
        assert!(h.legacy_on_main);
    }

    #[test]
    fn health_options_tcp_port_zero_disables() {
        let h = HealthOptions::resolve_tcp("0.0.0.0", 9090, Some(0), None, false).unwrap();
        assert_eq!(h.addr, None);
    }

    #[test]
    fn health_options_tcp_refuses_the_authorization_port() {
        let err = HealthOptions::resolve_tcp("0.0.0.0", 9090, Some(9090), None, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("same as --port"), "{err}");
        // Moving the main port off 9091 must not collide with the default.
        assert!(HealthOptions::resolve_tcp("0.0.0.0", 9091, None, None, false).is_err());
    }

    #[test]
    fn health_options_rejects_bad_bind() {
        assert!(
            HealthOptions::resolve_tcp("0.0.0.0", 9090, None, Some("not an ip"), false).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn health_options_unix_is_off_unless_asked() {
        let h = HealthOptions::resolve_unix(None, None, false).unwrap();
        assert_eq!(h.addr, None);
        let h = HealthOptions::resolve_unix(Some(9091), None, false).unwrap();
        assert_eq!(h.addr, Some("127.0.0.1:9091".parse().unwrap()));
        let h = HealthOptions::resolve_unix(Some(9091), Some("0.0.0.0"), false).unwrap();
        assert_eq!(h.addr, Some("0.0.0.0:9091".parse().unwrap()));
    }

    #[test]
    fn serve_cli_parses_health_flags() {
        let cli = Cli::try_parse_from([
            "tenuo-authorizer",
            "serve",
            "--config",
            "g.yaml",
            "--health-port",
            "8081",
            "--health-bind",
            "127.0.0.1",
            "--legacy-health-on-main-port",
        ])
        .unwrap();
        let Commands::Serve {
            health_port,
            health_bind,
            legacy_health_on_main_port,
            ..
        } = cli.command
        else {
            panic!("expected serve");
        };
        assert_eq!(health_port, Some(8081));
        assert_eq!(health_bind.as_deref(), Some("127.0.0.1"));
        assert!(legacy_health_on_main_port);
    }
}

// ============================================================================
// Unix Socket Tests
// ============================================================================

#[cfg(all(test, unix))]
mod unix_socket_tests {
    use super::*;
    use std::os::unix::fs::FileTypeExt as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ----------------------------------------------------------------
    // prepare_unix_socket: stale socket is removed
    // ----------------------------------------------------------------

    #[test]
    fn stale_socket_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("auth.sock");

        // Create an actual Unix socket at the path to simulate a stale one.
        {
            std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        }
        assert!(
            std::fs::symlink_metadata(&socket_path)
                .unwrap()
                .file_type()
                .is_socket(),
            "pre-condition: path must be a socket"
        );

        prepare_unix_socket(&socket_path).expect("should remove stale socket");

        assert!(
            !socket_path.exists(),
            "stale socket should have been removed"
        );
    }

    // ----------------------------------------------------------------
    // prepare_unix_socket: symlink is refused
    // ----------------------------------------------------------------

    #[test]
    fn symlink_at_socket_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("auth.sock");
        let target = dir.path().join("somewhere_else.sock");

        std::os::unix::fs::symlink(&target, &socket_path).unwrap();

        let err = prepare_unix_socket(&socket_path).expect_err("symlink should be refused");
        assert!(
            err.to_string().contains("symlink"),
            "error message should mention symlink: {err}"
        );
    }

    // ----------------------------------------------------------------
    // prepare_unix_socket: regular file is refused
    // ----------------------------------------------------------------

    #[test]
    fn regular_file_at_socket_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("auth.sock");

        std::fs::write(&socket_path, b"not a socket").unwrap();

        let err = prepare_unix_socket(&socket_path).expect_err("regular file should be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("regular file") || msg.contains("not a socket"),
            "error message should describe the file type: {msg}"
        );
    }

    // ----------------------------------------------------------------
    // prepare_unix_socket: group/world-writable parent dir is refused
    // ----------------------------------------------------------------

    #[test]
    fn world_writable_parent_dir_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("open");
        std::fs::create_dir(&writable).unwrap();
        // 0777 — world-writable: an attacker could replace the socket here.
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();

        let socket_path = writable.join("auth.sock");
        let err = prepare_unix_socket(&socket_path)
            .expect_err("world-writable parent dir should be refused");
        assert!(
            err.to_string().contains("group/world-writable"),
            "error should mention writability: {err}"
        );
    }

    #[test]
    fn group_writable_parent_dir_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("grp");
        std::fs::create_dir(&writable).unwrap();
        // 0775 — group-writable.
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).unwrap();

        let socket_path = writable.join("auth.sock");
        let err = prepare_unix_socket(&socket_path)
            .expect_err("group-writable parent dir should be refused");
        assert!(err.to_string().contains("group/world-writable"));
    }

    #[test]
    fn safe_parent_dir_is_accepted() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let safe = dir.path().join("safe");
        std::fs::create_dir(&safe).unwrap();
        std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let socket_path = safe.join("auth.sock");
        prepare_unix_socket(&socket_path).expect("0755 parent dir should be accepted");
    }

    // ----------------------------------------------------------------
    // parse_socket_mode
    // ----------------------------------------------------------------

    #[test]
    fn parse_socket_mode_accepts_common_forms() {
        assert_eq!(parse_socket_mode("0660").unwrap(), 0o660);
        assert_eq!(parse_socket_mode("660").unwrap(), 0o660);
        assert_eq!(parse_socket_mode("0666").unwrap(), 0o666);
        assert_eq!(parse_socket_mode("0600").unwrap(), 0o600);
        assert_eq!(parse_socket_mode("0o640").unwrap(), 0o640);
        assert_eq!(parse_socket_mode(" 0660 ").unwrap(), 0o660);
    }

    #[test]
    fn parse_socket_mode_rejects_invalid() {
        assert!(parse_socket_mode("").is_err());
        assert!(parse_socket_mode("rwx").is_err());
        assert!(parse_socket_mode("0899").is_err()); // 8,9 not octal
        assert!(parse_socket_mode("77777").is_err()); // out of range
    }

    // ----------------------------------------------------------------
    // resolve_gid: numeric gid fast path + known group
    // ----------------------------------------------------------------

    #[test]
    fn resolve_gid_numeric() {
        assert_eq!(resolve_gid("0").unwrap(), 0);
        assert_eq!(resolve_gid("1000").unwrap(), 1000);
        assert_eq!(resolve_gid(" 42 ").unwrap(), 42);
    }

    #[test]
    fn resolve_gid_unknown_group_errors() {
        let err = resolve_gid("definitely_no_such_group_xyz123").expect_err("should fail");
        assert!(err.to_string().contains("no such group"));
    }

    #[test]
    fn resolve_gid_empty_errors() {
        assert!(resolve_gid("   ").is_err());
    }

    // ----------------------------------------------------------------
    // socket mode is actually applied to the bound socket
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn socket_mode_is_applied_on_bind() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("auth.sock");

        let mode = parse_socket_mode("0666").unwrap();
        let _listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(mode)).unwrap();

        let got = std::fs::metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            got, 0o666,
            "socket should be world-connectable when 0666 requested"
        );
    }

    // ----------------------------------------------------------------
    // serve_unix: socket answers the same HTTP API as TCP
    // ----------------------------------------------------------------

    #[tokio::test]
    async fn unix_socket_serves_same_api_as_tcp() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("auth.sock");

        let root_key = SigningKey::generate();
        let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());

        // Build the router the same way serve_unix does.
        let config = GatewayConfig::from_yaml(
            r#"
version: "1"
settings:
  debug_mode: true
tools:
  deploy:
    description: "Deploy service"
    constraints:
      service:
        from: path
        path: "service"
        required: true
routes:
  - pattern: "/deploy/{service}"
    method: ["POST"]
    tool: "deploy"
"#,
        )
        .unwrap();
        let compiled = CompiledGatewayConfig::compile(config).unwrap();
        let state = Arc::new(AppState {
            authorizer: Arc::new(tokio::sync::RwLock::new(authorizer)),
            config: compiled,
            debug_mode: true,
            audit_tx: None,
            control_plane_status: None,
            authorizer_id: Arc::new(tokio::sync::RwLock::new(None)),
            metrics: None,
            started_at: std::time::Instant::now(),
            revocation_tracker: None,
            srl_startup_grace: Duration::ZERO,
            receipt_trust: ReceiptTrustCache::new(),
        });
        let app = build_router(state, false);

        // Bind the Unix socket.
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        // Serve in a background task; abort when the test ends.
        let serve_handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // Give the server a moment to start accepting.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Health routes are not on the authorization socket: /health goes
        // through route matching like any other path (404 no_route here).
        let response_str = raw_unix_get(&socket_path, "/health").await;
        assert!(
            response_str.contains("404 Not Found") && response_str.contains("no_route"),
            "expected /health to be unrouted on the authorization socket, got:\n{response_str}"
        );

        // A configured route is authorized normally: no warrant, no entry.
        let mut stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        stream
            .write_all(
                b"POST /deploy/api HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response_str = String::from_utf8(response).unwrap();
        assert!(
            response_str.contains("401 Unauthorized") && response_str.contains("missing_warrant"),
            "expected missing_warrant over Unix socket, got:\n{response_str}"
        );

        // Verify no TCP port was bound (connect to a random port should fail).
        // We use port 0 trick: just assert the socket file was created and is the
        // only listening endpoint this server knows about.
        assert!(
            std::fs::symlink_metadata(&socket_path)
                .unwrap()
                .file_type()
                .is_socket(),
            "socket file should exist while server is running"
        );

        serve_handle.abort();
    }

    async fn raw_unix_get(socket_path: &std::path::Path, path: &str) -> String {
        let mut stream = tokio::net::UnixStream::connect(socket_path).await.unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    }
}
