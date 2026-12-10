//! A child never matches more than its parent: URL paths, numeric ranges with
//! large integers, and the depth an issuer warrant allows. Each rule is checked
//! where a child is built and where a chain is verified.
#![allow(deprecated)]

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;
use tenuo::constraints::{Constraint, ConstraintSet, ConstraintValue, Exact, Range, UrlPattern};
use tenuo::crypto::SigningKey;
use tenuo::payload::WarrantPayload;
use tenuo::planes::{Authorizer, DataPlane};
use tenuo::warrant::{Warrant, WarrantId, WarrantType};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn forge(payload: WarrantPayload, key: &SigningKey) -> Warrant {
    let mut payload_bytes = Vec::new();
    ciborium::ser::into_writer(&payload, &mut payload_bytes).unwrap();
    let mut preimage = Vec::with_capacity(1 + payload_bytes.len());
    preimage.push(1u8);
    preimage.extend_from_slice(&payload_bytes);
    let signature = key.sign(&preimage);
    Warrant {
        payload,
        signature,
        payload_bytes,
        envelope_version: 1,
    }
}

/// One hand-signed link, as a holder who skips the builder would make it.
struct Link<'a> {
    id: u8,
    kind: WarrantType,
    holder: &'a SigningKey,
    issuer: &'a SigningKey,
    parent: Option<&'a Warrant>,
    tools: BTreeMap<String, ConstraintSet>,
    max_depth: u8,
    max_issue_depth: Option<u32>,
}

fn link(l: Link<'_>) -> Warrant {
    let depth = l.parent.map_or(0, |p| p.payload.depth + 1);
    let issuer_type = l.kind == WarrantType::Issuer;
    let mut id = [0u8; 16];
    id[15] = l.id;
    let payload = WarrantPayload {
        version: 1,
        warrant_type: l.kind,
        id: WarrantId::from_bytes(id),
        tools: l.tools,
        holder: l.holder.public_key(),
        issuer: l.issuer.public_key(),
        issued_at: now() - 60 + u64::from(depth),
        expires_at: now() + 3600 - 60 * u64::from(depth),
        max_depth: l.max_depth,
        depth,
        parent_hash: l.parent.map(|w| Sha256::digest(&w.payload_bytes).into()),
        extensions: BTreeMap::new(),
        issuable_tools: issuer_type.then(|| vec!["fetch".to_string()]),
        max_issue_depth: l.max_issue_depth,
        constraint_bounds: None,
        clearance: None,
        session_id: None,
        agent_id: None,
        required_approvers: None,
        min_approvals: None,
    };
    forge(payload, l.issuer)
}

fn accepted(root_key: &SigningKey, chain: &[Warrant]) -> bool {
    let authorizer = Authorizer::new().with_trusted_root(root_key.public_key());
    let mut data_plane = DataPlane::new();
    data_plane.trust_issuer("cp", root_key.public_key());
    let a = authorizer.verify_chain(chain).is_ok();
    let b = data_plane.verify_chain(chain).is_ok();
    assert_eq!(a, b, "Authorizer and DataPlane disagree");
    a
}

fn fetch(constraint: impl Into<Constraint>) -> BTreeMap<String, ConstraintSet> {
    let mut set = ConstraintSet::new();
    set.insert("target", constraint);
    BTreeMap::from([("fetch".to_string(), set)])
}

fn url(path: &str) -> UrlPattern {
    UrlPattern::new(&format!("https://api.example.com{path}")).unwrap()
}

fn narrows(parent: &str, child: &str) -> bool {
    url(parent).validate_attenuation(&url(child)).is_ok()
}

// --- URL paths --------------------------------------------------------------

#[test]
fn an_exact_url_path_admits_only_itself() {
    assert!(narrows("/api", "/api"));
    for wider in ["/api/*", "/api/admin", "/api/", "/api*", "/apix", "/*"] {
        assert!(!narrows("/api", wider), "/api must not narrow to {wider}");
    }
}

#[test]
fn a_wildcard_url_path_admits_what_it_matches() {
    for inside in [
        "/api/*",
        "/api/admin",
        "/api/admin/*",
        "/api/v1/users",
        "/api/",
    ] {
        assert!(
            narrows("/api/*", inside),
            "/api/* should narrow to {inside}"
        );
    }
    for outside in ["/api", "/apix/*", "/other/*", "/*"] {
        assert!(
            !narrows("/api/*", outside),
            "/api/* must not narrow to {outside}"
        );
    }
    // A wildcard that is not a trailing "/*" admits the single paths it matches, and itself.
    assert!(narrows("/files/*-report", "/files/q3-report"));
    assert!(narrows("/files/*-report", "/files/*-report"));
    assert!(narrows("/api/*/users", "/api/v1/users"));
    for outside in ["/files/q3-notes", "/files/*-report/more", "/files/*"] {
        assert!(
            !narrows("/files/*-report", outside),
            "/files/*-report must not narrow to {outside}"
        );
    }
}

#[test]
fn every_accepted_url_child_matches_no_more_than_its_parent() {
    let patterns = [
        "/api",
        "/api/",
        "/api/*",
        "/api/admin",
        "/api/admin/*",
        "/api*",
        "/apix",
        "/files/*-report",
        "/files/q3-report",
        "/files/*",
        "/api/*/users",
        "/api/v1/users",
        "/*",
    ];
    let paths = [
        "/api",
        "/api/",
        "/api/admin",
        "/api/admin/x",
        "/api/secrets",
        "/apix",
        "/apix/y",
        "/files/q3-report",
        "/files/q3-notes",
        "/files/q3-report/more",
        "/api/v1/users",
        "/api/v1/groups",
        "/",
    ];
    for parent in patterns {
        for child in patterns {
            if !narrows(parent, child) {
                continue;
            }
            for path in paths {
                let target = format!("https://api.example.com{path}");
                if url(child).matches_url(&target).unwrap() {
                    assert!(
                        url(parent).matches_url(&target).unwrap(),
                        "{child} was accepted under {parent} but also matches {path}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_verifier_refuses_a_hand_signed_wider_url_path() {
    let [cp, a, b] = std::array::from_fn(|_| SigningKey::generate());
    let execution = |id, holder, issuer, parent, path: &str| {
        link(Link {
            id,
            kind: WarrantType::Execution,
            holder,
            issuer,
            parent,
            tools: fetch(url(path)),
            max_depth: 5,
            max_issue_depth: None,
        })
    };
    let root = execution(1, &a, &cp, None, "/api");
    assert!(accepted(
        &cp,
        &[root.clone(), execution(2, &b, &a, Some(&root), "/api")]
    ));
    for wider in ["/api/*", "/api/admin"] {
        let child = execution(3, &b, &a, Some(&root), wider);
        assert!(
            !accepted(&cp, &[root.clone(), child]),
            "{wider} was accepted under /api"
        );
    }
    let open = execution(4, &a, &cp, None, "/api/*");
    assert!(accepted(
        &cp,
        &[
            open.clone(),
            execution(5, &b, &a, Some(&open), "/api/admin/*")
        ]
    ));
}

// --- ranges and large integers ----------------------------------------------

const TWO_53: i64 = 1 << 53;

fn in_range(range: &Range, value: i64) -> bool {
    range.matches(&ConstraintValue::Integer(value)).unwrap()
}

#[test]
fn a_range_compares_large_integers_exactly() {
    let upto = Range::max(TWO_53 as f64).unwrap();
    assert!(in_range(&upto, TWO_53));
    assert!(in_range(&upto, TWO_53 - 1));
    for above in [TWO_53 + 1, TWO_53 + 2, i64::MAX] {
        assert!(!in_range(&upto, above), "{above} is above 2^53");
    }
    assert!(!in_range(
        &Range::max(TWO_53 as f64).unwrap().max_exclusive(),
        TWO_53
    ));

    let from = Range::min(-(TWO_53 as f64)).unwrap();
    assert!(in_range(&from, -TWO_53));
    for below in [-TWO_53 - 1, -TWO_53 - 2, i64::MIN] {
        assert!(!in_range(&from, below), "{below} is below -2^53");
    }
    assert!(!in_range(
        &Range::min(-(TWO_53 as f64)).unwrap().min_exclusive(),
        -TWO_53
    ));

    // A bound beyond every 64-bit integer admits all of them on that side.
    assert!(in_range(&Range::max(1e30).unwrap(), i64::MAX));
    assert!(in_range(&Range::min(-1e30).unwrap(), i64::MIN));
    assert!(!in_range(&Range::max(-1e30).unwrap(), i64::MIN));
}

#[test]
fn a_range_still_orders_integers_against_fractional_bounds() {
    let range = Range::between(0.5, 2.5).unwrap();
    assert!(!in_range(&range, 0));
    assert!(in_range(&range, 1));
    assert!(in_range(&range, 2));
    assert!(!in_range(&range, 3));
    let negative = Range::between(-2.5, -0.5).unwrap();
    assert!(!in_range(&negative, 0));
    assert!(in_range(&negative, -1));
    assert!(in_range(&negative, -2));
    assert!(!in_range(&negative, -3));
    assert!(range.matches(&ConstraintValue::Float(2.5)).unwrap());
    assert!(!range.matches(&ConstraintValue::Float(2.500001)).unwrap());
    assert!(!range.matches(&ConstraintValue::Float(f64::NAN)).unwrap());
    assert!(!range.matches(&ConstraintValue::from("1")).unwrap());

    // NaN is in no range, including one with no bounds or with one bound.
    for range in [
        Range::new(None, None).unwrap(),
        Range::min(0.0).unwrap(),
        Range::max(0.0).unwrap(),
    ] {
        assert!(!range.matches(&ConstraintValue::Float(f64::NAN)).unwrap());
        assert!(!range.contains_value(f64::NAN));
    }
    let unbounded = Range::new(None, None).unwrap();
    assert!(unbounded.matches(&ConstraintValue::Float(1.5)).unwrap());
    assert!(unbounded.contains_value(-1e300));
    assert!(in_range(&unbounded, i64::MIN) && in_range(&unbounded, i64::MAX));
}

#[test]
fn a_range_does_not_narrow_to_an_exact_integer_outside_it() {
    let parent = Constraint::Range(Range::between(0.0, TWO_53 as f64).unwrap());
    let exact = |value: i64| Constraint::Exact(Exact::new(value));
    assert!(parent.validate_attenuation(&exact(TWO_53)).is_ok());
    // The refusal names the integer itself, not the float it would round to.
    let refused = parent.validate_attenuation(&exact(TWO_53 + 1)).unwrap_err();
    assert!(
        matches!(refused, tenuo::Error::IntegerNotInRange { value, .. } if value == TWO_53 + 1),
        "{refused:?}"
    );
    assert!(
        refused.to_string().contains("9007199254740993"),
        "{refused}"
    );
    // An integer a float holds exactly keeps the existing error.
    let refused = parent.validate_attenuation(&exact(-1)).unwrap_err();
    assert!(
        matches!(refused, tenuo::Error::ValueNotInRange { .. }),
        "{refused:?}"
    );

    let [cp, a, b] = std::array::from_fn(|_| SigningKey::generate());
    let execution = |id, holder, issuer, parent, constraint: Constraint| {
        link(Link {
            id,
            kind: WarrantType::Execution,
            holder,
            issuer,
            parent,
            tools: fetch(constraint),
            max_depth: 5,
            max_issue_depth: None,
        })
    };
    let root = execution(1, &a, &cp, None, parent);
    let inside = execution(2, &b, &a, Some(&root), exact(TWO_53));
    assert!(accepted(&cp, &[root.clone(), inside]));
    let outside = execution(3, &b, &a, Some(&root), exact(TWO_53 + 1));
    assert!(!accepted(&cp, &[root, outside]));
}

// --- the depth an issuer warrant allows --------------------------------------

fn issuer_warrant(key: &SigningKey, holder: &SigningKey, max_issue_depth: u32) -> Warrant {
    Warrant::builder()
        .r#type(WarrantType::Issuer)
        .issuable_tools(vec!["fetch".to_string()])
        .max_depth(8)
        .max_issue_depth(max_issue_depth)
        .ttl(Duration::from_secs(3600))
        .holder(holder.public_key())
        .build(key)
        .unwrap()
}

#[test]
fn an_issued_warrant_inherits_no_more_depth_than_the_issue_limit() {
    let [cp, planner, worker, helper] = std::array::from_fn(|_| SigningKey::generate());
    let issuer = issuer_warrant(&cp, &planner, 1);
    let issue = || {
        issuer
            .issue_execution_warrant()
            .unwrap()
            .tool("fetch", ConstraintSet::new())
            .ttl(Duration::from_secs(60))
            .holder(worker.public_key())
    };

    // Left unset, the child's max_depth is the issuer's, held to the limit.
    let issued = issue().build(&planner).unwrap();
    assert_eq!(issued.effective_max_depth(), 1);
    assert!(accepted(&cp, &[issuer.clone(), issued.clone()]));
    // So it cannot be delegated past that depth.
    let further = issued
        .attenuate()
        .capability("fetch", ConstraintSet::new())
        .ttl(Duration::from_secs(30))
        .holder(helper.public_key())
        .build(&worker);
    assert!(further.is_err());

    assert!(issue().max_depth(1).build(&planner).is_ok());
    assert!(issue().max_depth(2).build(&planner).is_err());

    // Without a lower limit the issuer's own max_depth is inherited as before.
    let roomy = issuer_warrant(&cp, &planner, 8);
    let issued = roomy
        .issue_execution_warrant()
        .unwrap()
        .tool("fetch", ConstraintSet::new())
        .ttl(Duration::from_secs(60))
        .holder(worker.public_key())
        .build(&planner)
        .unwrap();
    assert_eq!(issued.effective_max_depth(), 8);
}

#[test]
fn the_verifier_holds_issued_warrants_to_the_issue_limit() {
    let [cp, planner, worker, deputy] = std::array::from_fn(|_| SigningKey::generate());
    let issuer = |id, holder, issuer, parent, limit| {
        link(Link {
            id,
            kind: WarrantType::Issuer,
            holder,
            issuer,
            parent,
            tools: BTreeMap::new(),
            max_depth: 8,
            max_issue_depth: limit,
        })
    };
    // A function, not a closure: each call borrows its own parent.
    fn issued(
        worker: &SigningKey,
        issuer_key: &SigningKey,
        parent: &Warrant,
        max_depth: u8,
    ) -> Warrant {
        link(Link {
            id: 9,
            kind: WarrantType::Execution,
            holder: worker,
            issuer: issuer_key,
            parent: Some(parent),
            tools: fetch(url("/api")),
            max_depth,
            max_issue_depth: None,
        })
    }
    let execution = |issuer_key: &SigningKey, parent: &Warrant, max_depth: u8| {
        issued(&worker, issuer_key, parent, max_depth)
    };
    let root = issuer(1, &planner, &cp, None, Some(3));

    // At the limit passes; above it does not, whatever the issuer's own max_depth is.
    assert!(accepted(
        &cp,
        &[root.clone(), execution(&planner, &root, 3)]
    ));
    assert!(accepted(
        &cp,
        &[root.clone(), execution(&planner, &root, 2)]
    ));
    for over in [4, 8] {
        assert!(
            !accepted(&cp, &[root.clone(), execution(&planner, &root, over)]),
            "max_depth {over} was accepted under max_issue_depth 3"
        );
    }

    // A child issuer warrant may keep or lower the limit, never raise or drop it.
    for kept in [Some(3), Some(2)] {
        let child = issuer(2, &deputy, &planner, Some(&root), kept);
        assert!(
            accepted(&cp, &[root.clone(), child]),
            "limit {kept:?} should pass"
        );
    }
    for widened in [Some(4), None] {
        let child = issuer(3, &deputy, &planner, Some(&root), widened);
        assert!(
            !accepted(&cp, &[root.clone(), child.clone()]),
            "limit {widened:?} was accepted under 3"
        );
        assert!(!accepted(
            &cp,
            &[root.clone(), child.clone(), execution(&deputy, &child, 8)]
        ));
    }
    // A lowered limit is the one that applies to what the child issues.
    let lowered = issuer(4, &deputy, &planner, Some(&root), Some(2));
    assert!(accepted(
        &cp,
        &[
            root.clone(),
            lowered.clone(),
            execution(&deputy, &lowered, 2)
        ]
    ));
    assert!(!accepted(
        &cp,
        &[
            root.clone(),
            lowered.clone(),
            execution(&deputy, &lowered, 3)
        ]
    ));

    // An issuer warrant with no limit keeps accepting any child within its max_depth.
    let open = issuer(5, &planner, &cp, None, None);
    assert!(accepted(
        &cp,
        &[open.clone(), execution(&planner, &open, 8)]
    ));
    let open_child = issuer(6, &deputy, &planner, Some(&open), Some(3));
    assert!(accepted(&cp, &[open, open_child]));
}
