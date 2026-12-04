use std::time::Duration;
use tenuo::*;

// Import constants for verification
// Note: We access these via the public API if exposed, or defining them here if we rely on behavior
// wire::* constants are public.

#[test]
fn test_max_tools_limit() {
    let keypair = SigningKey::generate();
    let mut builder = Warrant::builder()
        .ttl(Duration::from_secs(60))
        .holder(keypair.public_key());

    // Add 257 tools (Limit is 256)
    for i in 0..=wire::MAX_TOOLS_PER_WARRANT {
        // 0 to 256 = 257 items
        builder = builder.capability(format!("tool_{}", i), ConstraintSet::new());
    }

    let result = builder.build(&keypair);
    assert!(result.is_err(), "Should reach validation error");

    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("tools count"),
        "Error should be about tools count: {}",
        err
    );
}

#[test]
fn test_max_constraints_limit() {
    let keypair = SigningKey::generate();

    // Create constraint set with 65 items (Limit is 64)
    let mut constraints = ConstraintSet::new();
    for i in 0..=wire::MAX_CONSTRAINTS_PER_TOOL {
        // 0 to 64 = 65 items
        constraints.insert(
            format!("arg_{}", i),
            tenuo::constraints::Pattern::new("val").unwrap(),
        );
    }

    let builder = Warrant::builder()
        .capability("tool", constraints)
        .ttl(Duration::from_secs(60))
        .holder(keypair.public_key());

    let result = builder.build(&keypair);
    assert!(result.is_err(), "Should reach validation error");

    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("constraints count"),
        "Error should be about constraints count: {}",
        err
    );
}

#[test]
fn test_max_extensions_limit() {
    let keypair = SigningKey::generate();
    let mut builder = Warrant::builder()
        .capability("tool", ConstraintSet::new())
        .ttl(Duration::from_secs(60))
        .holder(keypair.public_key());

    // Add 65 extensions (Limit is 64)
    for i in 0..=wire::MAX_EXTENSION_KEYS {
        // 0 to 64 = 65 items
        builder = builder.extension(format!("ext_{}", i), vec![0u8]);
    }

    let result = builder.build(&keypair);

    // build() validates extensions eagerly; it should fail before signing.
    assert!(result.is_err(), "build() should reject too many extensions");
    assert!(
        result.unwrap_err().to_string().contains("extensions count"),
        "expected extensions count error"
    );
}

#[test]
fn test_max_extension_value_limit() {
    let keypair = SigningKey::generate();

    // Create 9KB value (Limit 8KB)
    let large_val = vec![0u8; wire::MAX_EXTENSION_VALUE_SIZE + 100];

    let builder = Warrant::builder()
        .capability("tool", ConstraintSet::new())
        .ttl(Duration::from_secs(60))
        .holder(keypair.public_key())
        .extension("big_ext", large_val);

    let result = builder.build(&keypair);

    // build() validates extensions eagerly; it should fail before signing.
    assert!(
        result.is_err(),
        "build() should reject oversized extension value"
    );
    assert!(
        result.unwrap_err().to_string().contains("exceeds limit"),
        "expected exceeds limit error"
    );
}

#[test]
fn test_max_extension_key_length() {
    let keypair = SigningKey::generate();

    // Create a key that exceeds MAX_EXTENSION_KEY_SIZE (255 bytes)
    let long_key = "x".repeat(wire::MAX_EXTENSION_KEY_SIZE + 1);

    let result = Warrant::builder()
        .capability("tool", ConstraintSet::new())
        .ttl(Duration::from_secs(60))
        .holder(keypair.public_key())
        .extension(long_key, vec![0u8])
        .build(&keypair);

    assert!(
        result.is_err(),
        "build() should reject oversized extension key"
    );
    assert!(
        result.unwrap_err().to_string().contains("exceeds limit"),
        "expected exceeds limit error for key length"
    );
}

// ---------------------------------------------------------------------------
// Depth ceiling on decoded and verified warrants
// ---------------------------------------------------------------------------

const CEILING_ISSUED_AT: u64 = 1_704_067_200;

/// Sign a hand-built payload, bypassing the builders and their limits.
fn sign_raw_payload(payload: &payload::WarrantPayload, signing_key: &SigningKey) -> Warrant {
    let mut payload_bytes = Vec::new();
    ciborium::ser::into_writer(payload, &mut payload_bytes).expect("serialize payload");

    // SigningKey::sign prepends the warrant context.
    let mut preimage = Vec::with_capacity(1 + payload_bytes.len());
    preimage.push(1); // envelope_version
    preimage.extend_from_slice(&payload_bytes);

    Warrant {
        payload: payload.clone(),
        signature: signing_key.sign(&preimage),
        payload_bytes,
        envelope_version: 1,
    }
}

fn raw_warrant(root: &SigningKey, depth: u32, max_depth: u8) -> Warrant {
    let mut tools = std::collections::BTreeMap::new();
    tools.insert("tool".to_string(), ConstraintSet::new());
    let payload = payload::WarrantPayload {
        version: 1,
        warrant_type: warrant::WarrantType::Execution,
        id: warrant::WarrantId::from_bytes([7u8; 16]),
        tools,
        holder: root.public_key(),
        issuer: root.public_key(),
        issued_at: CEILING_ISSUED_AT,
        expires_at: CEILING_ISSUED_AT + 600,
        max_depth,
        depth,
        parent_hash: None,
        extensions: std::collections::BTreeMap::new(),
        issuable_tools: None,
        max_issue_depth: None,
        constraint_bounds: None,
        clearance: None,
        session_id: None,
        agent_id: None,
        required_approvers: None,
        min_approvals: None,
    };
    sign_raw_payload(&payload, root)
}

fn verify_alone(root: &SigningKey, warrant: &Warrant) -> Result<()> {
    let authorizer = Authorizer::new().with_trusted_root(root.public_key());
    authorizer
        .verify_chain_as_of(
            std::slice::from_ref(warrant),
            (CEILING_ISSUED_AT + 60) as i64,
        )
        .map(|_| ())
}

#[test]
fn test_depth_at_the_ceiling_is_accepted() {
    let root = SigningKey::generate();
    let warrant = raw_warrant(&root, MAX_DELEGATION_DEPTH, MAX_DELEGATION_DEPTH as u8);

    let bytes = wire::encode(&warrant).expect("encode");
    wire::decode(&bytes).expect("depth 64 must decode");
    verify_alone(&root, &warrant).expect("depth 64 must verify");
}

#[test]
fn test_depth_above_the_ceiling_is_rejected() {
    let root = SigningKey::generate();
    let depth = MAX_DELEGATION_DEPTH + 1;
    let warrant = raw_warrant(&root, depth, depth as u8);

    let bytes = wire::encode(&warrant).expect("encode");
    let err = wire::decode(&bytes).expect_err("depth 65 must not decode");
    assert!(
        matches!(err, Error::DepthExceeded(d, max) if d == depth && max == MAX_DELEGATION_DEPTH),
        "unexpected decode error: {err}"
    );

    let err = verify_alone(&root, &warrant).expect_err("depth 65 must not verify");
    assert!(
        err.to_string().contains("depth"),
        "unexpected verification error: {err}"
    );
}

/// A hand-built issuer warrant at `depth`, valid now, so the issuance builder
/// accepts it as a parent.
fn raw_issuer(root: &SigningKey, depth: u32) -> Warrant {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let payload = payload::WarrantPayload {
        version: 1,
        warrant_type: warrant::WarrantType::Issuer,
        id: warrant::WarrantId::from_bytes([8u8; 16]),
        tools: std::collections::BTreeMap::new(),
        holder: root.public_key(),
        issuer: root.public_key(),
        issued_at: now,
        expires_at: now + 600,
        max_depth: MAX_DELEGATION_DEPTH as u8,
        depth,
        parent_hash: None,
        extensions: std::collections::BTreeMap::new(),
        issuable_tools: Some(vec!["tool".to_string()]),
        max_issue_depth: None,
        constraint_bounds: None,
        clearance: None,
        session_id: None,
        agent_id: None,
        required_approvers: None,
        min_approvals: None,
    };
    sign_raw_payload(&payload, root)
}

#[test]
fn test_issuance_stays_within_the_depth_ceiling() {
    let root = SigningKey::generate();
    let worker = SigningKey::generate();
    let issue = |issuer: &Warrant| {
        issuer
            .issue_execution_warrant()
            .expect("issuer warrant")
            .tool("tool", ConstraintSet::new())
            .ttl(Duration::from_secs(60))
            .holder(worker.public_key())
            .build(&root)
    };

    // One below the ceiling: the issued warrant sits at depth 64 and decodes.
    let at_ceiling = issue(&raw_issuer(&root, MAX_DELEGATION_DEPTH - 1)).expect("depth 64 issues");
    assert_eq!(at_ceiling.depth(), MAX_DELEGATION_DEPTH);
    let bytes = wire::encode(&at_ceiling).expect("encode");
    wire::decode(&bytes).expect("an issued depth-64 warrant must decode");

    // At the ceiling: the builder refuses, so it never signs a warrant that
    // would not decode.
    let err = issue(&raw_issuer(&root, MAX_DELEGATION_DEPTH)).expect_err("depth 65 must not issue");
    assert!(
        matches!(err, Error::DepthExceeded(d, max)
            if d == MAX_DELEGATION_DEPTH + 1 && max == MAX_DELEGATION_DEPTH),
        "unexpected issuance error: {err}"
    );
}

#[test]
fn test_issuance_from_an_issuer_at_the_largest_depth_is_refused() {
    let root = SigningKey::generate();
    let worker = SigningKey::generate();
    let issuer = raw_issuer(&root, u32::MAX);

    let err = issuer
        .issue_execution_warrant()
        .expect("issuer warrant")
        .tool("tool", ConstraintSet::new())
        .ttl(Duration::from_secs(60))
        .holder(worker.public_key())
        .build(&root)
        .expect_err("must not issue");
    assert!(
        matches!(err, Error::DepthExceeded(_, max) if max == MAX_DELEGATION_DEPTH),
        "unexpected issuance error: {err}"
    );
}
