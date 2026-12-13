//! Constraint types for Tenuo warrants.
//!
//! Constraints restrict what argument values are allowed when a tool is invoked.
//! The key invariant is **monotonicity**: child constraints can only be stricter
//! than parent constraints, never looser.
//!
//! ## Constraint Types
//!
//! | Type | Description | Example |
//! |------|-------------|---------|
//! | `Wildcard` | Matches anything | `*` (unconstrained) |
//! | `Pattern` | Glob matching | `staging-*` |
//! | `Regex` | Regular expression | `^prod-[a-z]+$` |
//! | `Exact` | Exact value | `"staging-web"` or `42` |
//! | `OneOf` | Value in set | `["a", "b", "c"]` |
//! | `NotOneOf` | Value NOT in set | `!["prod", "secure"]` |
//! | `Range` | Numeric/date bounds | `0..10000` |
//! | `Contains` | List contains value | `["admin"] ⊆ roles` |
//! | `Subset` | List is subset | `requested ⊆ allowed` |
//! | `All` | All constraints must match | `AND(a, b, c)` |
//! | `Any` | At least one must match | `OR(a, b, c)` |
//! | `Not` | Negation (unsafe) | `NOT(pattern)` - avoid |
//! | `Cel` | CEL expression | `amount < 10000` |
//!
//! ## Security: Constraint Depth Limit
//!
//! Recursive constraint types (`All`, `Any`, `Not`) are limited to a maximum
//! nesting depth of [`MAX_CONSTRAINT_DEPTH`] (32) to prevent stack overflow
//! attacks from maliciously crafted warrants.

use crate::error::{Error, Result};
use ipnetwork::IpNetwork;
use std::net::IpAddr;

/// Maximum allowed nesting depth for recursive constraints (All, Any, Not).
///
/// This prevents stack overflow attacks from deeply nested constraints like
/// `Not(Not(Not(...)))` or `All([All([All([...])])])`.
///
/// Depth 32 allows for complex real-world policies (especially machine-generated) while preventing abuse.
pub const MAX_CONSTRAINT_DEPTH: u32 = 32;
use glob::Pattern as GlobPattern;
use regex::Regex as RegexPattern;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

thread_local! {
    static DESERIALIZATION_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct DepthGuard;

impl DepthGuard {
    fn new<E: serde::de::Error>() -> std::result::Result<Self, E> {
        DESERIALIZATION_DEPTH.with(|depth| {
            let d = depth.get();
            if d > MAX_CONSTRAINT_DEPTH as usize {
                return Err(E::custom(format!(
                    "constraint recursion depth exceeded maximum of {}",
                    MAX_CONSTRAINT_DEPTH
                )));
            }
            depth.set(d + 1);
            Ok(DepthGuard)
        })
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        DESERIALIZATION_DEPTH.with(|depth| {
            depth.set(depth.get() - 1);
        });
    }
}

/// Wire format type IDs for constraints (per wire-format-spec.md §6).
///
/// These IDs are used for compact CBOR serialization as `[type_id, value]`.
pub mod constraint_type_id {
    pub const EXACT: u8 = 1;
    pub const PATTERN: u8 = 2;
    /// Range constraint with f64 bounds. Note: i64 values > 2^53 lose precision.
    pub const RANGE: u8 = 3;
    pub const ONE_OF: u8 = 4;
    pub const REGEX: u8 = 5;
    /// Reserved for future IntRange with i64 bounds (not implemented).
    pub const RESERVED_INT_RANGE: u8 = 6;
    pub const NOT_ONE_OF: u8 = 7;
    pub const CIDR: u8 = 8;
    pub const URL_PATTERN: u8 = 9;
    pub const CONTAINS: u8 = 10;
    pub const SUBSET: u8 = 11;
    pub const ALL: u8 = 12;
    pub const ANY: u8 = 13;
    pub const NOT: u8 = 14;
    pub const CEL: u8 = 15;
    pub const WILDCARD: u8 = 16;
    /// Secure path containment (prevents path traversal attacks).
    /// Wire format: `[17, { "root": string, "case_sensitive": bool }]`
    pub const SUBPATH: u8 = 17;
    /// SSRF-safe URL validation (blocks private IPs, metadata endpoints, etc.).
    /// Wire format: `[18, { "schemes": [string], "block_private": bool, ... }]`
    pub const URL_SAFE: u8 = 18;
    // 19-127: Future standard types

    // Experimental / extension constraints (128-255)
    /// Shell command safety (binary allowlist + POSIX tokenization).
    /// Wire format: `[128, { "allow": ["npm", "docker"] }]`
    pub const SHLEX: u8 = 128;
}

/// A constraint on an argument value.
///
/// **Wire format**: Serialized as CBOR array `[type_id, value]` for compactness.
///
/// **Security**: Custom deserialization validates nesting depth to prevent
/// stack overflow attacks from maliciously nested constraints like `Not(Not(Not(...)))`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Constraint {
    /// Wildcard - matches anything. The universal superset.
    /// Can be attenuated to any other constraint type.
    /// Wire type ID: 16
    Wildcard(Wildcard),

    /// Glob-style pattern matching (e.g., "staging-*").
    /// Wire type ID: 2
    Pattern(Pattern),

    /// Regular expression matching.
    /// Wire type ID: 5
    Regex(RegexConstraint),

    /// Exact value match (works for strings, numbers, bools).
    /// Wire type ID: 1
    Exact(Exact),

    /// One of a set of allowed values.
    /// Wire type ID: 4
    OneOf(OneOf),

    /// Value must NOT be in the excluded set ("carving holes").
    ///
    /// Use this to exclude specific values from a broader allowlist.
    /// Must be combined with a positive constraint (Wildcard, Pattern, etc.)
    /// in a parent warrant.
    ///
    /// **Security Rule**: Never start with negation! Always start with
    /// a positive allowlist and use NotOneOf to "carve holes" in children.
    /// Wire type ID: 7
    NotOneOf(NotOneOf),

    /// Numeric range constraint.
    /// Wire type ID: 3
    Range(Range),

    /// CIDR network constraint (IP address must be in network).
    /// Wire type ID: 8
    Cidr(Cidr),

    /// URL pattern constraint (validates URL scheme, host, port, path).
    /// Wire type ID: 9
    UrlPattern(UrlPattern),

    /// List must contain specified values.
    /// Wire type ID: 10
    Contains(Contains),

    /// List must be a subset of allowed values.
    /// Wire type ID: 11
    Subset(Subset),

    /// All nested constraints must match (AND).
    /// Wire type ID: 12
    All(All),

    /// At least one nested constraint must match (OR).
    /// Wire type ID: 13
    Any(Any),

    /// Negation of a constraint.
    /// Wire type ID: 14
    Not(Not),

    /// CEL expression for complex logic.
    /// Wire type ID: 15
    Cel(CelConstraint),

    /// Secure path containment constraint.
    /// Validates that paths are safely contained within a root directory.
    /// Wire type ID: 17
    Subpath(Subpath),

    /// SSRF-safe URL constraint.
    /// Validates URLs to prevent Server-Side Request Forgery attacks.
    /// Wire type ID: 18
    UrlSafe(UrlSafe),

    /// Shell command safety constraint (extension).
    /// Validates commands use allowed binaries and contain no shell metacharacters.
    /// Wire type ID: 128 (extension range)
    Shlex(Shlex),

    /// Unknown constraint type (deserialized but not understood).
    /// Used for forward compatibility. Always fails authorization.
    /// `payload` contains the CBOR encoding of the unknown value.
    Unknown { type_id: u8, payload: Vec<u8> },
}

// Custom Serialize: outputs [type_id, value] array
impl Serialize for Constraint {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use constraint_type_id::*;
        use serde::ser::SerializeTuple;

        let mut tup = serializer.serialize_tuple(2)?;

        match self {
            Constraint::Exact(v) => {
                tup.serialize_element(&EXACT)?;
                tup.serialize_element(v)?;
            }
            Constraint::Pattern(v) => {
                tup.serialize_element(&PATTERN)?;
                tup.serialize_element(v)?;
            }
            Constraint::Range(v) => {
                tup.serialize_element(&RANGE)?;
                tup.serialize_element(v)?;
            }
            Constraint::OneOf(v) => {
                tup.serialize_element(&ONE_OF)?;
                tup.serialize_element(v)?;
            }
            Constraint::Regex(v) => {
                tup.serialize_element(&REGEX)?;
                tup.serialize_element(v)?;
            }
            Constraint::NotOneOf(v) => {
                tup.serialize_element(&NOT_ONE_OF)?;
                tup.serialize_element(v)?;
            }
            Constraint::Cidr(v) => {
                tup.serialize_element(&CIDR)?;
                tup.serialize_element(v)?;
            }
            Constraint::UrlPattern(v) => {
                tup.serialize_element(&URL_PATTERN)?;
                tup.serialize_element(v)?;
            }
            Constraint::Contains(v) => {
                tup.serialize_element(&CONTAINS)?;
                tup.serialize_element(v)?;
            }
            Constraint::Subset(v) => {
                tup.serialize_element(&SUBSET)?;
                tup.serialize_element(v)?;
            }
            Constraint::All(v) => {
                tup.serialize_element(&ALL)?;
                tup.serialize_element(v)?;
            }
            Constraint::Any(v) => {
                tup.serialize_element(&ANY)?;
                tup.serialize_element(v)?;
            }
            Constraint::Not(v) => {
                tup.serialize_element(&NOT)?;
                tup.serialize_element(v)?;
            }
            Constraint::Cel(v) => {
                tup.serialize_element(&CEL)?;
                tup.serialize_element(v)?;
            }
            Constraint::Wildcard(v) => {
                tup.serialize_element(&WILDCARD)?;
                tup.serialize_element(v)?;
            }
            Constraint::Subpath(v) => {
                tup.serialize_element(&SUBPATH)?;
                tup.serialize_element(v)?;
            }
            Constraint::UrlSafe(v) => {
                tup.serialize_element(&URL_SAFE)?;
                tup.serialize_element(v)?;
            }
            Constraint::Shlex(v) => {
                tup.serialize_element(&SHLEX)?;
                tup.serialize_element(v)?;
            }
            Constraint::Unknown { type_id, payload } => {
                let mut reader = std::io::Cursor::new(payload.as_slice());
                let value: ciborium::value::Value =
                    ciborium::de::from_reader(&mut reader).map_err(serde::ser::Error::custom)?;
                if reader.position() != payload.len() as u64 {
                    return Err(serde::ser::Error::custom(
                        "unknown constraint payload contains trailing CBOR data",
                    ));
                }
                tup.serialize_element(type_id)?;
                tup.serialize_element(&value)?;
            }
        }

        tup.end()
    }
}

// Custom Deserialize: reads [type_id, value] array format.
// Every payload struct denies unknown fields: a member this version does not know
// may restrict the constraint, so dropping it would fail open (wire-format-v1.md,
// "Fail closed"). Unknown type IDs still decode to `Unknown` and deny at evaluation.
impl<'de> serde::Deserialize<'de> for Constraint {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use constraint_type_id::*;
        use serde::de::{Error as DeError, SeqAccess, Visitor};

        let _guard = DepthGuard::new::<D::Error>()?;

        struct ConstraintVisitor;

        impl<'de> Visitor<'de> for ConstraintVisitor {
            type Value = Constraint;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a constraint array [type_id, value]")
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let type_id: u8 = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;

                let constraint = match type_id {
                    EXACT => {
                        let v: Exact = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Exact(v)
                    }
                    PATTERN => {
                        let v: Pattern = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Pattern(v)
                    }
                    RANGE => {
                        let v: Range = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Range(v)
                    }
                    ONE_OF => {
                        let v: OneOf = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::OneOf(v)
                    }
                    REGEX => {
                        let v: RegexConstraint = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Regex(v)
                    }
                    NOT_ONE_OF => {
                        let v: NotOneOf = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::NotOneOf(v)
                    }
                    CIDR => {
                        let v: Cidr = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Cidr(v)
                    }
                    URL_PATTERN => {
                        let v: UrlPattern = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::UrlPattern(v)
                    }
                    CONTAINS => {
                        let v: Contains = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Contains(v)
                    }
                    SUBSET => {
                        let v: Subset = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Subset(v)
                    }
                    ALL => {
                        let v: All = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::All(v)
                    }
                    ANY => {
                        let v: Any = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Any(v)
                    }
                    NOT => {
                        let v: Not = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Not(v)
                    }
                    CEL => {
                        let v: CelConstraint = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Cel(v)
                    }
                    WILDCARD => {
                        let v: Wildcard = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Wildcard(v)
                    }
                    SUBPATH => {
                        let v: Subpath = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Subpath(v)
                    }
                    URL_SAFE => {
                        let v: UrlSafe = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::UrlSafe(v)
                    }
                    SHLEX => {
                        let v: Shlex = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        Constraint::Shlex(v)
                    }
                    // Unknown type ID (ID 6 reserved for future IntRange with i64 bounds)
                    _ => {
                        // Preserve any future payload shape as encoded CBOR. This
                        // lets older verifiers fail authorization without making
                        // warrants containing new constraint types undecodable.
                        let value: ciborium::value::Value = seq
                            .next_element()?
                            .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                        let mut payload = Vec::new();
                        ciborium::ser::into_writer(&value, &mut payload)
                            .map_err(A::Error::custom)?;
                        Constraint::Unknown { type_id, payload }
                    }
                };

                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(3, &self));
                }

                Ok(constraint)
            }
        }

        let constraint = deserializer.deserialize_seq(ConstraintVisitor)?;

        // Validate depth after full deserialization
        constraint
            .validate_depth()
            .map_err(serde::de::Error::custom)?;

        Ok(constraint)
    }
}

impl Constraint {
    /// Calculate the maximum nesting depth of this constraint.
    ///
    /// Non-recursive constraints have depth 0.
    /// `All`, `Any`, and `Not` add 1 to their children's depth.
    ///
    /// This is used to prevent stack overflow attacks from deeply nested
    /// constraints like `Not(Not(Not(...)))`.
    pub fn depth(&self) -> u32 {
        match self {
            // Non-recursive types have depth 0
            Constraint::Wildcard(_)
            | Constraint::Pattern(_)
            | Constraint::Regex(_)
            | Constraint::Exact(_)
            | Constraint::OneOf(_)
            | Constraint::NotOneOf(_)
            | Constraint::Range(_)
            | Constraint::Cidr(_)
            | Constraint::UrlPattern(_)
            | Constraint::Contains(_)
            | Constraint::Subset(_)
            | Constraint::Cel(_)
            | Constraint::Subpath(_)
            | Constraint::UrlSafe(_)
            | Constraint::Shlex(_)
            | Constraint::Unknown { .. } => 0,

            // Recursive types: 1 + max child depth
            Constraint::All(all) => {
                1 + all.constraints.iter().map(|c| c.depth()).max().unwrap_or(0)
            }
            Constraint::Any(any) => {
                1 + any.constraints.iter().map(|c| c.depth()).max().unwrap_or(0)
            }
            Constraint::Not(not) => 1 + not.constraint.depth(),
        }
    }

    /// Validate that this constraint's nesting depth doesn't exceed the limit.
    ///
    /// Returns `Ok(())` if depth <= `MAX_CONSTRAINT_DEPTH`.
    /// Returns `Err(ConstraintDepthExceeded)` if depth exceeds the limit.
    ///
    /// Call this after deserializing or before using untrusted constraints.
    pub fn validate_depth(&self) -> Result<()> {
        let depth = self.depth();
        if depth > MAX_CONSTRAINT_DEPTH {
            Err(Error::ConstraintDepthExceeded {
                depth,
                max: MAX_CONSTRAINT_DEPTH,
            })
        } else {
            Ok(())
        }
    }

    /// The kinds of value this constraint can judge.
    ///
    /// A value of any other kind is rejected by the constraint for being the
    /// wrong kind, not for failing the rule. `Not` and `NotOneOf` use this so
    /// that negating a rule never admits values the rule could not judge.
    pub(crate) fn value_kinds(&self) -> Result<ValueKinds> {
        Ok(match self {
            Constraint::Wildcard(_) => ValueKinds::ALL,
            Constraint::Cel(c) => {
                c.validate()?;
                ValueKinds::ALL
            }
            Constraint::Pattern(p) => {
                p.get_compiled()?;
                ValueKinds::STRING
            }
            Constraint::Regex(r) => {
                r.get_compiled()?;
                ValueKinds::STRING
            }
            Constraint::Cidr(_)
            | Constraint::UrlPattern(_)
            | Constraint::Shlex(_)
            // A list satisfies Subpath only when every item does, so the
            // negation of a list match is not "no item is under the root".
            | Constraint::Subpath(_) => ValueKinds::STRING,
            Constraint::UrlSafe(u) => {
                u.validate()?;
                ValueKinds::STRING
            }
            Constraint::Range(_) => ValueKinds::NUMBER,
            Constraint::Contains(_) | Constraint::Subset(_) => ValueKinds::LIST,
            Constraint::Exact(e) => ValueKinds::of(&e.value),
            Constraint::OneOf(o) => ValueKinds::of_all(&o.values),
            Constraint::NotOneOf(n) => n.value_kinds(),
            Constraint::All(a) => {
                if a.constraints.is_empty() {
                    return Err(Error::Validation(
                        "All constraint with an empty constraints array is invalid".to_string(),
                    ));
                }
                a.constraints.iter().try_fold(ValueKinds::ALL, |acc, c| {
                    Ok::<_, Error>(acc.intersection(c.value_kinds()?))
                })?
            }
            Constraint::Any(a) => a.constraints.iter().try_fold(ValueKinds::NONE, |acc, c| {
                Ok::<_, Error>(acc.union(c.value_kinds()?))
            })?,
            Constraint::Not(n) => n.constraint.value_kinds()?,
            Constraint::Unknown { type_id, .. } => {
                return Err(Error::ConstraintNotSatisfied {
                    field: "constraint".to_string(),
                    reason: format!("unknown constraint type ID {}", type_id),
                });
            }
        })
    }

    /// Check if this constraint is satisfied by the given value.
    ///
    /// **Note**: This method does not check depth limits. Call `validate_depth()`
    /// first on untrusted constraints to prevent stack overflow.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        match self {
            Constraint::Wildcard(_) => Ok(true), // Wildcard matches everything
            Constraint::Pattern(p) => p.matches(value),
            Constraint::Regex(r) => r.matches(value),
            Constraint::Exact(e) => e.matches(value),
            Constraint::OneOf(o) => o.matches(value),
            Constraint::NotOneOf(n) => n.matches(value),
            Constraint::Range(r) => r.matches(value),
            Constraint::Cidr(c) => c.matches(value),
            Constraint::UrlPattern(u) => u.matches(value),
            Constraint::Contains(c) => c.matches(value),
            Constraint::Subset(s) => s.matches(value),
            Constraint::All(a) => a.matches(value),
            Constraint::Any(a) => a.matches(value),
            Constraint::Not(n) => n.matches(value),
            Constraint::Cel(c) => c.matches(value),
            Constraint::Subpath(s) => s.matches(value),
            Constraint::UrlSafe(u) => u.matches(value),
            Constraint::Shlex(sh) => sh.matches(value),
            Constraint::Unknown { type_id, .. } => Err(Error::ConstraintNotSatisfied {
                field: "constraint".to_string(),
                reason: format!("unknown constraint type ID {}", type_id),
            }),
        }
    }

    /// Absence must not bypass an unsupported predicate, including one hidden
    /// inside a short-circuiting composite. No argument value is needed here.
    fn validate_optional_support(&self) -> Result<()> {
        match self {
            Self::Unknown { type_id, .. } => Err(Error::ConstraintNotSatisfied {
                field: "constraint".to_string(),
                reason: format!("unknown constraint type ID {}", type_id),
            }),
            Self::All(a) => a
                .constraints
                .iter()
                .try_for_each(Self::validate_optional_support),
            Self::Any(a) => a
                .constraints
                .iter()
                .try_for_each(Self::validate_optional_support),
            Self::Not(n) => n.constraint.validate_optional_support(),
            #[cfg(not(feature = "cel"))]
            Self::Cel(_) => Err(Error::FeatureNotEnabled { feature: "cel" }),
            _ => Ok(()),
        }
    }

    /// Approval gates must not turn an out-of-kind negation into a bypass.
    pub(crate) fn has_off_kind_negation(&self, value: &ConstraintValue) -> Result<bool> {
        Ok(match self {
            Self::Not(n) => {
                !n.constraint.value_kinds()?.accepts(value)
                    || n.constraint.has_off_kind_negation(value)?
            }
            Self::NotOneOf(n) => !n.value_kinds().accepts(value),
            Self::All(a) => a.constraints.iter().try_fold(false, |found, c| {
                Ok::<_, Error>(found | c.has_off_kind_negation(value)?)
            })?,
            Self::Any(a) => a.constraints.iter().try_fold(false, |found, c| {
                Ok::<_, Error>(found | c.has_off_kind_negation(value)?)
            })?,
            _ => false,
        })
    }

    /// Do not let typed negation suppress a parser error in an approval gate.
    pub(crate) fn approval_gate_matches(
        &self,
        value: &ConstraintValue,
        eager: bool,
    ) -> Result<(bool, bool)> {
        if !eager {
            // The caller uses ordered evaluation for positive-only gate maps.
            // Do not inspect a branch that the matcher intentionally skips.
            return Ok((self.matches(value)?, false));
        }
        self.value_kinds()?;
        let off_kind = self.has_off_kind_negation(value)?;
        Ok((self.matches_for_negation(value)?, off_kind))
    }

    /// Preserve every source of off-kind approval requirements across delegation.
    pub(crate) fn preserves_gate_negations_of(&self, parent: &Constraint) -> bool {
        self.preserves_gate_negation_nodes(parent)
            && (!parent.has_negation() || self.preserves_negation_errors_of(parent))
    }

    pub(crate) fn preserves_gate_errors_of(&self, parent: &Constraint) -> bool {
        self.preserves_negation_errors_of(parent)
    }

    pub(crate) fn has_fallible_gate_negation(&self) -> bool {
        self.has_negation() && self.can_fail()
    }

    pub(crate) fn has_negation(&self) -> bool {
        match self {
            Self::Not(_) | Self::NotOneOf(_) => true,
            Self::All(a) => a.constraints.iter().any(Self::has_negation),
            Self::Any(a) => a.constraints.iter().any(Self::has_negation),
            _ => false,
        }
    }

    fn preserves_gate_negation_nodes(&self, parent: &Constraint) -> bool {
        match parent {
            Self::Not(_) | Self::NotOneOf(_) => self.contains_gate_negation(parent),
            Self::All(a) => a
                .constraints
                .iter()
                .all(|c| self.preserves_gate_negation_nodes(c)),
            Self::Any(a) => a
                .constraints
                .iter()
                .all(|c| self.preserves_gate_negation_nodes(c)),
            _ => true,
        }
    }

    fn contains_gate_negation(&self, rule: &Constraint) -> bool {
        if self == rule {
            return true;
        }
        match self {
            Self::Not(n) => n.constraint.contains_gate_negation(rule),
            Self::All(a) => a.constraints.iter().any(|c| c.contains_gate_negation(rule)),
            Self::Any(a) => a.constraints.iter().any(|c| c.contains_gate_negation(rule)),
            _ => false,
        }
    }

    /// Evaluate composites under negation without hiding errors behind a
    /// branch whose result changed due to kind-scoped negation. The caller
    /// first validates availability and structure with `value_kinds()`.
    fn matches_for_negation(&self, value: &ConstraintValue) -> Result<bool> {
        match self {
            Constraint::All(all) => {
                let mut matched = true;
                for clause in &all.constraints {
                    matched &= clause.matches_for_negation(value)?;
                }
                Ok(matched)
            }
            Constraint::Any(any) => {
                let mut matched = false;
                for clause in &any.constraints {
                    matched |= clause.matches_for_negation(value)?;
                }
                Ok(matched)
            }
            _ => self.matches(value),
        }
    }

    /// Every potentially failing leaf in the parent must still run under
    /// negation. Reversed positive attenuation only compares boolean match
    /// sets, so it cannot prove that removing a parser preserves denials.
    fn preserves_negation_errors_of(&self, parent: &Constraint) -> bool {
        if !parent.can_fail() {
            return true;
        }
        match parent {
            Constraint::All(all) if all.constraints.is_empty() => {
                self.contains_negation_leaf(parent)
            }
            Constraint::All(all) => all
                .constraints
                .iter()
                .all(|c| self.preserves_negation_errors_of(c)),
            Constraint::Any(any) => any
                .constraints
                .iter()
                .all(|c| self.preserves_negation_errors_of(c)),
            Constraint::Not(not) => self.preserves_negation_errors_of(&not.constraint),
            Constraint::Wildcard(_)
            | Constraint::Exact(_)
            | Constraint::OneOf(_)
            | Constraint::NotOneOf(_)
            | Constraint::Range(_)
            | Constraint::Contains(_)
            | Constraint::Subset(_)
            | Constraint::Shlex(_) => true,
            _ => self.contains_negation_leaf(parent),
        }
    }

    fn contains_negation_leaf(&self, leaf: &Constraint) -> bool {
        if self == leaf {
            return true;
        }
        match self {
            Constraint::All(all) => all
                .constraints
                .iter()
                .any(|c| c.contains_negation_leaf(leaf)),
            Constraint::Any(any) => any
                .constraints
                .iter()
                .any(|c| c.contains_negation_leaf(leaf)),
            Constraint::Not(not) => not.constraint.contains_negation_leaf(leaf),
            _ => self == leaf,
        }
    }

    pub(crate) fn can_fail(&self) -> bool {
        match self {
            Constraint::Wildcard(_)
            | Constraint::Exact(_)
            | Constraint::OneOf(_)
            | Constraint::NotOneOf(_)
            | Constraint::Range(_)
            | Constraint::Contains(_)
            | Constraint::Subset(_)
            | Constraint::Shlex(_)
            | Constraint::Subpath(_) => false,
            Constraint::Pattern(p) => p.get_compiled().is_err(),
            Constraint::Regex(r) => r.get_compiled().is_err(),
            Constraint::UrlSafe(u) => u.validate().is_err(),
            Constraint::All(a) => {
                a.constraints.is_empty() || a.constraints.iter().any(Self::can_fail)
            }
            Constraint::Any(a) => a.constraints.iter().any(Self::can_fail),
            Constraint::Not(n) => n.constraint.can_fail(),
            _ => true,
        }
    }

    /// Check if `child` is a valid attenuation of `self` (parent).
    ///
    /// Returns `Ok(())` if the child is strictly narrower or equal.
    /// Returns `Err` if the child would expand capabilities.
    pub fn validate_attenuation(&self, child: &Constraint) -> Result<()> {
        // An invalid conjunction grants no authority. The cross-type
        // All-to-Exact proof must not succeed by iterating zero clauses.
        if matches!(self, Constraint::All(all) if all.constraints.is_empty()) {
            return Err(Error::MonotonicityViolation(
                "cannot attenuate an invalid empty All constraint".to_string(),
            ));
        }
        // Positive Any short-circuits. Removing or reordering a potentially
        // failing alternative can expose a later allow that the parent never
        // reaches, even when boolean match sets appear to narrow.
        if let Constraint::Any(parent) = self {
            if parent.constraints.iter().any(Constraint::can_fail) && self != child {
                return Err(Error::MonotonicityViolation(
                    "Any attenuation must preserve ordered alternatives that can fail".to_string(),
                ));
            }
        }
        match (self, child) {
            // Wildcard can attenuate to ANYTHING (it's the universal superset)
            (Constraint::Wildcard(_), _) => Ok(()),

            // Nothing can attenuate TO Wildcard (would expand permissions)
            (_, Constraint::Wildcard(_)) => Err(Error::WildcardExpansion {
                parent_type: self.type_name().to_string(),
            }),

            // Pattern can narrow to Pattern or Exact
            (Constraint::Pattern(parent), Constraint::Pattern(child_pat)) => {
                parent.validate_attenuation(child_pat)
            }
            (Constraint::Pattern(parent), Constraint::Exact(child_exact)) => {
                if parent.matches(&child_exact.value)? {
                    Ok(())
                } else {
                    Err(Error::ValueNotInParentSet {
                        value: format!("{:?}", child_exact.value),
                    })
                }
            }

            // Regex can narrow to Regex or Exact
            (Constraint::Regex(parent), Constraint::Regex(child_regex)) => {
                parent.validate_attenuation(child_regex)
            }
            (Constraint::Regex(parent), Constraint::Exact(child_exact)) => {
                if parent.matches(&child_exact.value)? {
                    Ok(())
                } else {
                    Err(Error::ValueNotInParentSet {
                        value: format!("{:?}", child_exact.value),
                    })
                }
            }

            // Exact can only stay Exact with same value
            (Constraint::Exact(parent), Constraint::Exact(child)) => {
                if parent.value == child.value {
                    Ok(())
                } else {
                    Err(Error::ExactValueMismatch {
                        parent: format!("{:?}", parent.value),
                        child: format!("{:?}", child.value),
                    })
                }
            }

            // OneOf can narrow to smaller OneOf or Exact
            (Constraint::OneOf(parent), Constraint::OneOf(child)) => {
                parent.validate_attenuation(child)
            }
            (Constraint::OneOf(parent), Constraint::Exact(child)) => {
                if parent.contains(&child.value) {
                    Ok(())
                } else {
                    Err(Error::ValueNotInParentSet {
                        value: format!("{:?}", child.value),
                    })
                }
            }
            // OneOf -> NotOneOf is FORBIDDEN: NotOneOf matches any value not in
            // its exclusion set, which includes values outside the parent's
            // allowlist. Since only the leaf constraint is checked at verification
            // time, this would be a privilege escalation.
            // Use OneOf(subset) instead to narrow an allowlist.
            (Constraint::OneOf(_), Constraint::NotOneOf(_)) => {
                Err(Error::IncompatibleConstraintTypes {
                    parent_type: "OneOf".to_string(),
                    child_type: "NotOneOf".to_string(),
                })
            }

            // NotOneOf can add more exclusions (carving more holes)
            (Constraint::NotOneOf(parent), Constraint::NotOneOf(child)) => {
                parent.validate_attenuation(child)
            }

            // Range can narrow to smaller Range
            (Constraint::Range(parent), Constraint::Range(child)) => {
                parent.validate_attenuation(child)
            }
            // Range can narrow to Exact if value is within range
            (Constraint::Range(parent), Constraint::Exact(child_exact)) => {
                // Checked as the value is held, so a large integer is not rounded into range.
                match child_exact.value.as_number() {
                    Some(_) if parent.matches(&child_exact.value)? => Ok(()),
                    // Report an integer a float cannot hold as the integer it is.
                    Some(n) if matches!(child_exact.value, ConstraintValue::Integer(i) if n as i128 != i128::from(i)) =>
                    {
                        let ConstraintValue::Integer(value) = child_exact.value else {
                            unreachable!("guarded by the match above")
                        };
                        Err(Error::IntegerNotInRange {
                            value,
                            min: parent.min,
                            max: parent.max,
                        })
                    }
                    Some(n) => Err(Error::ValueNotInRange {
                        value: n,
                        min: parent.min,
                        max: parent.max,
                    }),
                    None => Err(Error::IncompatibleConstraintTypes {
                        parent_type: "Range".to_string(),
                        child_type: "Exact (non-numeric)".to_string(),
                    }),
                }
            }

            // Cidr can narrow to smaller Cidr (subnet)
            (Constraint::Cidr(parent), Constraint::Cidr(child)) => {
                parent.validate_attenuation(child)
            }
            // Cidr can narrow to Exact IP address
            (Constraint::Cidr(parent), Constraint::Exact(child_exact)) => {
                match child_exact.value.as_str() {
                    Some(ip_str) => {
                        if parent.contains_ip(ip_str)? {
                            Ok(())
                        } else {
                            Err(Error::IpNotInCidr {
                                ip: ip_str.to_string(),
                                cidr: parent.network.to_string(),
                            })
                        }
                    }
                    None => Err(Error::IncompatibleConstraintTypes {
                        parent_type: "Cidr".to_string(),
                        child_type: "Exact (non-string)".to_string(),
                    }),
                }
            }

            // UrlPattern can narrow to UrlPattern or Exact
            (Constraint::UrlPattern(parent), Constraint::UrlPattern(child)) => {
                parent.validate_attenuation(child)
            }
            (Constraint::UrlPattern(parent), Constraint::Exact(child_exact)) => {
                match child_exact.value.as_str() {
                    Some(url_str) => {
                        if parent.matches_url(url_str)? {
                            Ok(())
                        } else {
                            Err(Error::UrlMismatch {
                                reason: format!(
                                    "URL '{}' does not match pattern '{}'",
                                    url_str, parent
                                ),
                            })
                        }
                    }
                    None => Err(Error::IncompatibleConstraintTypes {
                        parent_type: "UrlPattern".to_string(),
                        child_type: "Exact (non-string)".to_string(),
                    }),
                }
            }

            // Contains can add more required values
            (Constraint::Contains(parent), Constraint::Contains(child)) => {
                parent.validate_attenuation(child)
            }

            // Subset can narrow the allowed set
            (Constraint::Subset(parent), Constraint::Subset(child)) => {
                parent.validate_attenuation(child)
            }

            // All can add more constraints, or collapse to a single Exact value
            // that every conjunct already admits.
            (Constraint::All(parent), Constraint::All(child)) => parent.validate_attenuation(child),
            (Constraint::All(parent), Constraint::Exact(child_exact)) => {
                for conjunct in &parent.constraints {
                    if !conjunct.matches(&child_exact.value)? {
                        return Err(Error::MonotonicityViolation(format!(
                            "exact value is rejected by the parent's {} constraint",
                            conjunct.type_name()
                        )));
                    }
                }
                Ok(())
            }

            // Any: every child branch must be covered by some parent branch
            (Constraint::Any(parent), Constraint::Any(child)) => parent.validate_attenuation(child),

            // Not: direction is inverted — child inner must be at least as permissive as parent inner
            (Constraint::Not(parent), Constraint::Not(child)) => parent.validate_attenuation(child),

            // CEL follows conjunction rule
            (Constraint::Cel(parent), Constraint::Cel(child)) => parent.validate_attenuation(child),

            // Subpath can narrow to Subpath (narrower root), Subset (all paths contained), or Exact
            (Constraint::Subpath(parent), Constraint::Subpath(child)) => {
                parent.validate_attenuation(child)
            }
            (Constraint::Subpath(parent), Constraint::Subset(child_subset)) => {
                for item in &child_subset.allowed {
                    match item.as_str() {
                        Some(path_str) => {
                            if !parent.contains_path(path_str)? {
                                return Err(Error::PathNotContained {
                                    path: path_str.to_string(),
                                    root: parent.root.clone(),
                                });
                            }
                        }
                        None => {
                            return Err(Error::IncompatibleConstraintTypes {
                                parent_type: "Subpath".to_string(),
                                child_type: "Subset (non-string)".to_string(),
                            });
                        }
                    }
                }
                Ok(())
            }
            (Constraint::Subpath(parent), Constraint::Exact(child_exact)) => {
                match &child_exact.value {
                    ConstraintValue::String(path_str) => {
                        if parent.contains_path(path_str)? {
                            Ok(())
                        } else {
                            Err(Error::PathNotContained {
                                path: path_str.clone(),
                                root: parent.root.clone(),
                            })
                        }
                    }
                    ConstraintValue::List(items) => {
                        for item in items {
                            match item.as_str() {
                                Some(path_str) => {
                                    if !parent.contains_path(path_str)? {
                                        return Err(Error::PathNotContained {
                                            path: path_str.to_string(),
                                            root: parent.root.clone(),
                                        });
                                    }
                                }
                                None => {
                                    return Err(Error::IncompatibleConstraintTypes {
                                        parent_type: "Subpath".to_string(),
                                        child_type: "Exact (non-string list item)".to_string(),
                                    });
                                }
                            }
                        }
                        Ok(())
                    }
                    _ => Err(Error::IncompatibleConstraintTypes {
                        parent_type: "Subpath".to_string(),
                        child_type: "Exact (non-string)".to_string(),
                    }),
                }
            }

            // UrlSafe can narrow to UrlSafe (more restrictive) or Exact
            (Constraint::UrlSafe(parent), Constraint::UrlSafe(child)) => {
                parent.validate_attenuation(child)
            }
            (Constraint::UrlSafe(parent), Constraint::Exact(child_exact)) => {
                match child_exact.value.as_str() {
                    Some(url_str) => {
                        if parent.is_safe(url_str)? {
                            Ok(())
                        } else {
                            Err(Error::UrlNotSafe {
                                url: url_str.to_string(),
                                reason: "URL blocked by UrlSafe constraint".to_string(),
                            })
                        }
                    }
                    None => Err(Error::IncompatibleConstraintTypes {
                        parent_type: "UrlSafe".to_string(),
                        child_type: "Exact (non-string)".to_string(),
                    }),
                }
            }

            // Shlex can narrow to Shlex (fewer binaries) or Exact
            (Constraint::Shlex(parent), Constraint::Shlex(child)) => {
                parent.validate_attenuation(child)
            }
            (Constraint::Shlex(parent), Constraint::Exact(child_exact)) => {
                match child_exact.value.as_str() {
                    Some(cmd_str) => {
                        if parent.matches(&ConstraintValue::String(cmd_str.to_string()))? {
                            Ok(())
                        } else {
                            Err(Error::ConstraintNotSatisfied {
                                field: "command".to_string(),
                                reason: format!(
                                    "command '{}' rejected by Shlex constraint",
                                    cmd_str
                                ),
                            })
                        }
                    }
                    None => Err(Error::IncompatibleConstraintTypes {
                        parent_type: "Shlex".to_string(),
                        child_type: "Exact (non-string)".to_string(),
                    }),
                }
            }

            // Any other combination is invalid
            _ => Err(Error::IncompatibleConstraintTypes {
                parent_type: self.type_name().to_string(),
                child_type: child.type_name().to_string(),
            }),
        }
    }

    /// Get the type name of this constraint for error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Constraint::Wildcard(_) => "Wildcard",
            Constraint::Pattern(_) => "Pattern",
            Constraint::Regex(_) => "Regex",
            Constraint::Exact(_) => "Exact",
            Constraint::OneOf(_) => "OneOf",
            Constraint::Cidr(_) => "Cidr",
            Constraint::UrlPattern(_) => "UrlPattern",
            Constraint::NotOneOf(_) => "NotOneOf",
            Constraint::Range(_) => "Range",
            Constraint::Contains(_) => "Contains",
            Constraint::Subset(_) => "Subset",
            Constraint::All(_) => "All",
            Constraint::Any(_) => "Any",
            Constraint::Not(_) => "Not",
            Constraint::Cel(_) => "Cel",
            Constraint::Subpath(_) => "Subpath",
            Constraint::UrlSafe(_) => "UrlSafe",
            Constraint::Shlex(_) => "Shlex",
            Constraint::Unknown { .. } => "Unknown",
        }
    }
}

// ============================================================================
// Constraint Values
// ============================================================================

/// Value that can be matched against constraints.
///
/// Note: Object uses BTreeMap for deterministic serialization order.
/// This ensures canonical CBOR encoding for consistent warrant IDs.
///
/// Equality is numeric across `Integer` and `Float`: `Integer(1)` equals
/// `Float(1.0)`, the same number rule the signed argument map uses. Every
/// value-equality constraint (`Exact`, `OneOf`, `NotOneOf`, `Contains`,
/// `Subset`) and every approval gate compares through this, so the spelling
/// of an integral number cannot change a decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConstraintValue {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
    List(Vec<ConstraintValue>),
    Object(BTreeMap<String, ConstraintValue>),
    Null,
}

/// A set of [`ConstraintValue`] kinds. Integers and finite floats are one kind;
/// non-finite floats have no admissible kind for negation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValueKinds(u8);

impl ValueKinds {
    pub(crate) const NONE: Self = Self(0);
    pub(crate) const STRING: Self = Self(1);
    pub(crate) const NUMBER: Self = Self(1 << 1);
    pub(crate) const BOOLEAN: Self = Self(1 << 2);
    pub(crate) const LIST: Self = Self(1 << 3);
    pub(crate) const OBJECT: Self = Self(1 << 4);
    pub(crate) const NULL: Self = Self(1 << 5);
    pub(crate) const ALL: Self = Self(0b11_1111);

    pub(crate) fn of(value: &ConstraintValue) -> Self {
        match value {
            ConstraintValue::String(_) => Self::STRING,
            ConstraintValue::Integer(_) => Self::NUMBER,
            ConstraintValue::Float(number) if number.is_finite() => Self::NUMBER,
            ConstraintValue::Float(_) => Self::NONE,
            ConstraintValue::Boolean(_) => Self::BOOLEAN,
            ConstraintValue::List(_) => Self::LIST,
            ConstraintValue::Object(_) => Self::OBJECT,
            ConstraintValue::Null => Self::NULL,
        }
    }

    pub(crate) fn of_all(values: &[ConstraintValue]) -> Self {
        values
            .iter()
            .fold(Self::NONE, |acc, v| acc.union(Self::of(v)))
    }

    pub(crate) fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub(crate) fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether a value has a supported kind in this domain. NONE is a valid
    /// empty set in subset comparisons, but must never admit an invalid value.
    pub(crate) fn accepts(self, value: &ConstraintValue) -> bool {
        let kind = Self::of(value);
        kind != Self::NONE && self.contains(kind)
    }
}

impl PartialEq for ConstraintValue {
    fn eq(&self, other: &Self) -> bool {
        use ConstraintValue::*;
        match (self, other) {
            (String(a), String(b)) => a == b,
            (Integer(a), Integer(b)) => a == b,
            (Float(a), Float(b)) => a == b,
            (Integer(i), Float(f)) | (Float(f), Integer(i)) => {
                crate::meta_envelope::integral_i64(*f) == Some(*i)
            }
            (Boolean(a), Boolean(b)) => a == b,
            (List(a), List(b)) => a == b,
            (Object(a), Object(b)) => a == b,
            (Null, Null) => true,
            _ => false,
        }
    }
}

impl ConstraintValue {
    /// Get as string if this is a String variant.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ConstraintValue::String(s) => Some(s),
            _ => None,
        }
    }

    /// Get as number (f64) if this is numeric.
    ///
    /// # Precision Note
    ///
    /// Converting `i64` to `f64` can lose precision for integers larger than 2^53
    /// (9,007,199,254,740,992). For very large integers (e.g., snowflake IDs),
    /// consider using the integer directly or converting to string.
    pub fn as_number(&self) -> Option<f64> {
        match self {
            ConstraintValue::Integer(i) => Some(*i as f64),
            ConstraintValue::Float(f) => Some(*f),
            _ => None,
        }
    }

    /// This value with every integral `Float` written as `Integer`, recursively.
    ///
    /// Equal values (under the numeric `PartialEq`) map to one representation,
    /// for code that orders or hashes values rather than comparing them.
    pub(crate) fn with_integral_floats_folded(&self) -> ConstraintValue {
        match self {
            ConstraintValue::Float(f) => crate::meta_envelope::integral_i64(*f)
                .map_or(ConstraintValue::Float(*f), ConstraintValue::Integer),
            ConstraintValue::List(l) => {
                ConstraintValue::List(l.iter().map(Self::with_integral_floats_folded).collect())
            }
            ConstraintValue::Object(m) => ConstraintValue::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), v.with_integral_floats_folded()))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// Get as list if this is a List variant.
    pub fn as_list(&self) -> Option<&Vec<ConstraintValue>> {
        match self {
            ConstraintValue::List(l) => Some(l),
            _ => None,
        }
    }
}

impl From<&str> for ConstraintValue {
    fn from(s: &str) -> Self {
        ConstraintValue::String(s.to_string())
    }
}

impl From<String> for ConstraintValue {
    fn from(s: String) -> Self {
        ConstraintValue::String(s)
    }
}

impl From<i64> for ConstraintValue {
    fn from(n: i64) -> Self {
        ConstraintValue::Integer(n)
    }
}

impl From<i32> for ConstraintValue {
    fn from(n: i32) -> Self {
        ConstraintValue::Integer(n as i64)
    }
}

impl From<f64> for ConstraintValue {
    fn from(n: f64) -> Self {
        ConstraintValue::Float(n)
    }
}

impl From<bool> for ConstraintValue {
    fn from(b: bool) -> Self {
        ConstraintValue::Boolean(b)
    }
}

impl<T: Into<ConstraintValue>> From<Vec<T>> for ConstraintValue {
    fn from(v: Vec<T>) -> Self {
        ConstraintValue::List(v.into_iter().map(Into::into).collect())
    }
}

impl std::fmt::Display for ConstraintValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConstraintValue::String(s) => write!(f, "{}", s),
            ConstraintValue::Integer(i) => write!(f, "{}", i),
            ConstraintValue::Float(n) => write!(f, "{}", n),
            ConstraintValue::Boolean(b) => write!(f, "{}", b),
            ConstraintValue::Null => write!(f, "null"),
            ConstraintValue::List(l) => {
                write!(f, "[")?;
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}", v)?;
                }
                write!(f, "]")
            }
            ConstraintValue::Object(m) => {
                write!(f, "{{")?;
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}: {}", k, v)?;
                }
                write!(f, "}}")
            }
        }
    }
}

// ============================================================================
// Wildcard Constraint (Universal Superset)
// ============================================================================

/// Wildcard constraint - matches any value.
///
/// This is the universal superset. It can be attenuated to ANY other
/// constraint type, making it ideal for root warrants where you want
/// to leave a field unconstrained but allow children to restrict it.
///
/// # Example
///
/// ```rust,ignore
/// // Root warrant: allow any action
/// .constraint("action", Wildcard)
///
/// // Child warrant: narrow to specific actions
/// .constraint("action", OneOf::new(vec!["upgrade", "restart"]))
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Wildcard;

impl Wildcard {
    /// Create a new wildcard constraint.
    pub fn new() -> Self {
        Self
    }

    /// Wildcard matches any value.
    pub fn matches(&self, _value: &ConstraintValue) -> Result<bool> {
        Ok(true)
    }
}

impl From<Wildcard> for Constraint {
    fn from(w: Wildcard) -> Self {
        Constraint::Wildcard(w)
    }
}

// ============================================================================
// Pattern Constraint (Glob)
// ============================================================================

/// Glob-style pattern constraint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    pub pattern: String,
    #[serde(skip)]
    compiled: Option<GlobPattern>,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Pattern {
    /// Create a new pattern constraint.
    pub fn new(pattern: &str) -> Result<Self> {
        let compiled =
            GlobPattern::new(pattern).map_err(|e| Error::InvalidPattern(e.to_string()))?;
        Ok(Self {
            pattern: pattern.to_string(),
            compiled: Some(compiled),
        })
    }

    /// Get the pattern string.
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    fn get_compiled(&self) -> Result<GlobPattern> {
        if let Some(ref compiled) = self.compiled {
            Ok(compiled.clone())
        } else {
            GlobPattern::new(&self.pattern).map_err(|e| Error::InvalidPattern(e.to_string()))
        }
    }

    /// Check if a value matches this pattern.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        let compiled = self.get_compiled()?;
        match value {
            ConstraintValue::String(s) => Ok(compiled.matches(s)),
            _ => Ok(false),
        }
    }

    /// Validate that `child` is a valid attenuation of this pattern.
    ///
    /// Tenuo supports **single-wildcard patterns** only:
    /// - **Prefix patterns**: `"staging-*"` (wildcard at end)
    /// - **Suffix patterns**: `"*-safe"` (wildcard at start)
    /// - **Exact patterns**: `"staging-web"` (no wildcard)
    ///
    /// For attenuation to be valid, child must match a **subset** of parent:
    /// - `"staging-*"` → `"staging-web-*"` ✓ (prefix extended)
    /// - `"staging-*"` → `"staging-web"` ✓ (wildcard removed)
    /// - `"*-safe"` → `"*-extra-safe"` ✓ (suffix extended)
    /// - `"*-safe"` → `"image-safe"` ✓ (wildcard removed)
    /// - `"*-safe"` → `"*"` ✗ (suffix removed, expands match set)
    ///
    /// Patterns with wildcard in the middle or multiple wildcards require
    /// exact equality (conservative for security).
    pub fn validate_attenuation(&self, child: &Pattern) -> Result<()> {
        // Equal patterns always valid
        if self.pattern == child.pattern {
            return Ok(());
        }

        let parent_type = self.pattern_type();
        let child_type = child.pattern_type();

        match (parent_type, child_type) {
            // Exact parent: child must be equal (already checked above)
            (PatternType::Exact, _) => Err(Error::PatternExpanded {
                parent: self.pattern.clone(),
                child: child.pattern.clone(),
            }),

            // Prefix pattern: "staging-*"
            (PatternType::Prefix(parent_prefix), PatternType::Prefix(child_prefix)) => {
                // Child prefix must extend parent prefix
                if child_prefix.starts_with(parent_prefix) {
                    Ok(())
                } else {
                    Err(Error::PatternExpanded {
                        parent: self.pattern.clone(),
                        child: child.pattern.clone(),
                    })
                }
            }
            (PatternType::Prefix(parent_prefix), PatternType::Exact) => {
                // Child is exact, must match parent's prefix
                if child.pattern.starts_with(parent_prefix) {
                    Ok(())
                } else {
                    Err(Error::PatternExpanded {
                        parent: self.pattern.clone(),
                        child: child.pattern.clone(),
                    })
                }
            }

            // Suffix pattern: "*-safe"
            (PatternType::Suffix(parent_suffix), PatternType::Suffix(child_suffix)) => {
                // Child suffix must extend parent suffix
                if child_suffix.ends_with(parent_suffix) {
                    Ok(())
                } else {
                    Err(Error::PatternExpanded {
                        parent: self.pattern.clone(),
                        child: child.pattern.clone(),
                    })
                }
            }
            (PatternType::Suffix(parent_suffix), PatternType::Exact) => {
                // Child is exact, must match parent's suffix
                if child.pattern.ends_with(parent_suffix) {
                    Ok(())
                } else {
                    Err(Error::PatternExpanded {
                        parent: self.pattern.clone(),
                        child: child.pattern.clone(),
                    })
                }
            }

            // Complex patterns (infix, multiple wildcards): require equality
            (PatternType::Complex, _) | (_, PatternType::Complex) => Err(Error::PatternExpanded {
                parent: self.pattern.clone(),
                child: child.pattern.clone(),
            }),

            // Prefix cannot attenuate to suffix or vice versa
            _ => Err(Error::PatternExpanded {
                parent: self.pattern.clone(),
                child: child.pattern.clone(),
            }),
        }
    }

    /// Classify the pattern type for attenuation validation.
    fn pattern_type(&self) -> PatternType<'_> {
        let star_count = self.pattern.matches('*').count();

        match star_count {
            0 => PatternType::Exact,
            1 => {
                if self.pattern.ends_with('*') {
                    // "prefix-*" → Prefix pattern
                    PatternType::Prefix(&self.pattern[..self.pattern.len() - 1])
                } else if self.pattern.starts_with('*') {
                    // "*-suffix" → Suffix pattern
                    PatternType::Suffix(&self.pattern[1..])
                } else {
                    // "pre-*-suf" → Complex (not supported for attenuation)
                    PatternType::Complex
                }
            }
            _ => PatternType::Complex,
        }
    }
}

/// Pattern classification for attenuation validation.
#[derive(Debug)]
enum PatternType<'a> {
    /// No wildcards: exact match only
    Exact,
    /// Single `*` at end: `"staging-*"`
    Prefix(&'a str),
    /// Single `*` at start: `"*-safe"`
    Suffix(&'a str),
    /// Wildcard in middle or multiple wildcards
    Complex,
}

impl From<Pattern> for Constraint {
    fn from(p: Pattern) -> Self {
        Constraint::Pattern(p)
    }
}

// ============================================================================
// Regex Constraint
// ============================================================================

/// Regular expression constraint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegexConstraint {
    pub pattern: String,
    #[serde(skip)]
    compiled: Option<RegexPattern>,
}

impl PartialEq for RegexConstraint {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl RegexConstraint {
    /// Create a new regex constraint.
    pub fn new(pattern: &str) -> Result<Self> {
        let compiled = RegexPattern::new(pattern)
            .map_err(|e| Error::InvalidPattern(format!("invalid regex: {}", e)))?;
        Ok(Self {
            pattern: pattern.to_string(),
            compiled: Some(compiled),
        })
    }

    fn get_compiled(&self) -> Result<RegexPattern> {
        if let Some(ref compiled) = self.compiled {
            Ok(compiled.clone())
        } else {
            RegexPattern::new(&self.pattern)
                .map_err(|e| Error::InvalidPattern(format!("invalid regex: {}", e)))
        }
    }

    /// Check if a value matches this regex.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        let compiled = self.get_compiled()?;
        match value {
            ConstraintValue::String(s) => Ok(compiled.is_match(s)),
            _ => Ok(false),
        }
    }

    /// Validate attenuation (conservative: patterns must be equal or child more specific).
    pub fn validate_attenuation(&self, child: &RegexConstraint) -> Result<()> {
        // For regex, we can only safely allow equal patterns
        // (regex subset checking is undecidable in general)
        if self.pattern == child.pattern {
            return Ok(());
        }

        // Conservative: reject different patterns
        // In practice, users should switch to Exact for attenuation
        Err(Error::MonotonicityViolation(
            "regex attenuation requires pattern match; use Exact for specific values".to_string(),
        ))
    }
}

impl From<RegexConstraint> for Constraint {
    fn from(r: RegexConstraint) -> Self {
        Constraint::Regex(r)
    }
}

// ============================================================================
// Exact Constraint
// ============================================================================

/// Exact value constraint (works for any value type).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Exact {
    pub value: ConstraintValue,
}

impl Exact {
    /// Create a new exact value constraint.
    pub fn new(value: impl Into<ConstraintValue>) -> Self {
        Self {
            value: value.into(),
        }
    }

    /// Check if a value matches exactly.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        Ok(&self.value == value)
    }
}

impl From<Exact> for Constraint {
    fn from(e: Exact) -> Self {
        Constraint::Exact(e)
    }
}

// ============================================================================
// OneOf Constraint
// ============================================================================

/// One-of constraint (value must be in allowed set).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OneOf {
    pub values: Vec<ConstraintValue>,
}

impl OneOf {
    /// Create a new one-of constraint from strings.
    pub fn new<S: Into<String>>(values: impl IntoIterator<Item = S>) -> Self {
        Self {
            values: values
                .into_iter()
                .map(|s| ConstraintValue::String(s.into()))
                .collect(),
        }
    }

    /// Create a one-of constraint from any values.
    pub fn from_values(values: impl IntoIterator<Item = impl Into<ConstraintValue>>) -> Self {
        Self {
            values: values.into_iter().map(Into::into).collect(),
        }
    }

    /// Check if this set contains a value.
    pub fn contains(&self, value: &ConstraintValue) -> bool {
        self.values.contains(value)
    }

    /// Check if a value is in the allowed set.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        Ok(self.contains(value))
    }

    /// Validate that `child` is a valid attenuation (subset of parent values).
    pub fn validate_attenuation(&self, child: &OneOf) -> Result<()> {
        for v in &child.values {
            if !self.contains(v) {
                return Err(Error::ValueNotInParentSet {
                    value: format!("{:?}", v),
                });
            }
        }
        Ok(())
    }
}

impl From<OneOf> for Constraint {
    fn from(o: OneOf) -> Self {
        Constraint::OneOf(o)
    }
}

// ============================================================================
// NotOneOf Constraint (Exclusion / "Carving Holes")
// ============================================================================

/// Exclusion constraint - value must NOT be in the excluded set.
///
/// This is the safe way to do negation. Use it to "carve holes" from a
/// broader allowlist defined in a parent warrant.
///
/// # Security Rule: Never Start with Negation
///
/// **Bad (Blacklisting)**:
/// ```rust,ignore
/// // Root: Exclude prod-db
/// .constraint("cluster", NotOneOf::new(vec!["prod-db"]))
/// // Risk: New cluster "secure-vault" is automatically allowed!
/// ```
///
/// **Good (Whitelisting with Exceptions)**:
/// ```rust,ignore
/// // Root: Allow all staging clusters
/// .constraint("cluster", Pattern::new("staging-*")?)
///
/// // Child: Exclude the DB cluster
/// .constraint("cluster", NotOneOf::new(vec!["staging-db"]))
/// // Safety: Only staging clusters are ever considered
/// ```
///
/// # Attenuation
///
/// Child can exclude MORE values (grow the exclusion set).
/// This shrinks the effective allowed set, maintaining monotonicity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NotOneOf {
    /// Values to exclude.
    pub excluded: Vec<ConstraintValue>,
}

impl NotOneOf {
    /// Create a new exclusion constraint.
    pub fn new(excluded: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            excluded: excluded
                .into_iter()
                .map(|s| ConstraintValue::String(s.into()))
                .collect(),
        }
    }

    /// Create from any constraint values.
    pub fn from_values(excluded: impl IntoIterator<Item = impl Into<ConstraintValue>>) -> Self {
        Self {
            excluded: excluded.into_iter().map(Into::into).collect(),
        }
    }

    /// Check if a value is excluded.
    pub fn is_excluded(&self, value: &ConstraintValue) -> bool {
        self.excluded.contains(value)
    }

    /// The kinds of value this exclusion list can judge: the kinds of its
    /// entries, or every kind when the list is empty.
    pub(crate) fn value_kinds(&self) -> ValueKinds {
        if self.excluded.is_empty() {
            ValueKinds::ALL
        } else {
            ValueKinds::of_all(&self.excluded)
        }
    }

    /// Check if a value passes (is NOT excluded).
    ///
    /// A value whose kind differs from every excluded entry does not pass:
    /// `NotOneOf(["prod"])` rejects `["prod"]` and `5` as well as `"prod"`.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        Ok(self.value_kinds().accepts(value) && !self.is_excluded(value))
    }

    /// Validate attenuation: child can exclude MORE values.
    ///
    /// More exclusions = smaller allowed set = valid attenuation. The added
    /// values must be of kinds the parent already judges, since a new kind
    /// would admit values of that kind the parent rejects.
    pub fn validate_attenuation(&self, child: &NotOneOf) -> Result<()> {
        if !self.value_kinds().contains(child.value_kinds()) {
            return Err(Error::MonotonicityViolation(
                "child NotOneOf excludes a kind of value the parent does not accept".to_string(),
            ));
        }
        // Child must exclude everything parent excludes (can add more)
        for v in &self.excluded {
            if !child.excluded.contains(v) {
                return Err(Error::ExclusionRemoved {
                    value: format!("{:?}", v),
                });
            }
        }
        Ok(())
    }
}

impl From<NotOneOf> for Constraint {
    fn from(n: NotOneOf) -> Self {
        Constraint::NotOneOf(n)
    }
}

// ============================================================================
// Range Constraint
// ============================================================================

fn deserialize_finite_optional_f64<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<f64>::deserialize(deserializer)?;
    if value.is_some_and(|bound| !bound.is_finite()) {
        return Err(serde::de::Error::custom("range bound must be finite"));
    }
    Ok(value)
}

fn serialize_finite_optional_f64<S>(
    value: &Option<f64>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if value.is_some_and(|bound| !bound.is_finite()) {
        return Err(serde::ser::Error::custom("range bound must be finite"));
    }
    value.serialize(serializer)
}

/// Numeric range constraint.
///
/// **Precision Warning**: Bounds are stored as `f64`. Integers larger than 2^53
/// (9,007,199,254,740,992) will lose precision.
///
/// **For Snowflake IDs or 64-bit integers**: Use String comparison or Exact matching
/// to avoid precision loss. Do NOT use `Range` for IDs > 2^53.
///
/// Wire type ID: 3
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    #[serde(
        default,
        deserialize_with = "deserialize_finite_optional_f64",
        serialize_with = "serialize_finite_optional_f64"
    )]
    pub min: Option<f64>,
    #[serde(
        default,
        deserialize_with = "deserialize_finite_optional_f64",
        serialize_with = "serialize_finite_optional_f64"
    )]
    pub max: Option<f64>,
    pub min_inclusive: bool,
    pub max_inclusive: bool,
}

impl Range {
    /// Create a new range constraint with inclusive bounds.
    ///
    /// # Errors
    /// Returns `InvalidRange` if min or max is not finite.
    pub fn new(min: Option<f64>, max: Option<f64>) -> Result<Self> {
        if let Some(m) = min {
            if !m.is_finite() {
                return Err(Error::InvalidRange("min must be finite".to_string()));
            }
        }
        if let Some(m) = max {
            if !m.is_finite() {
                return Err(Error::InvalidRange("max must be finite".to_string()));
            }
        }
        Ok(Self {
            min,
            max,
            min_inclusive: true,
            max_inclusive: true,
        })
    }

    /// Create a range with only a maximum value.
    ///
    /// # Errors
    /// Returns `InvalidRange` if max is not finite.
    pub fn max(max: f64) -> Result<Self> {
        Self::new(None, Some(max))
    }

    /// Create a range with only a minimum value.
    ///
    /// # Errors
    /// Returns `InvalidRange` if min is not finite.
    pub fn min(min: f64) -> Result<Self> {
        Self::new(Some(min), None)
    }

    /// Create a range between min and max.
    ///
    /// # Errors
    /// Returns `InvalidRange` if min or max is not finite.
    pub fn between(min: f64, max: f64) -> Result<Self> {
        Self::new(Some(min), Some(max))
    }

    /// Set whether the minimum bound is inclusive.
    pub fn min_exclusive(mut self) -> Self {
        self.min_inclusive = false;
        self
    }

    /// Set whether the maximum bound is inclusive.
    pub fn max_exclusive(mut self) -> Self {
        self.max_inclusive = false;
        self
    }

    /// Check if a value is within the range.
    ///
    /// Returns `Ok(false)` for non-numeric values or NaN.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        Ok(match value {
            // An integer is compared as an integer: converting it to a float first
            // would round one above 2^53 onto its neighbour.
            ConstraintValue::Integer(i) => self.within(|bound| compare_integer_to_float(*i, bound)),
            // NaN never matches any range, an unbounded one included.
            ConstraintValue::Float(f) => !f.is_nan() && self.within(|bound| f.partial_cmp(&bound)),
            _ => false,
        })
    }

    /// Whether a value lies within the bounds, given how it orders against a bound.
    fn within(&self, order: impl Fn(f64) -> Option<std::cmp::Ordering>) -> bool {
        use std::cmp::Ordering::{Equal, Greater, Less};

        let min_ok = match self.min {
            None => true,
            Some(min) => match order(min) {
                Some(Greater) => true,
                Some(Equal) => self.min_inclusive,
                _ => false,
            },
        };
        let max_ok = match self.max {
            None => true,
            Some(max) => match order(max) {
                Some(Less) => true,
                Some(Equal) => self.max_inclusive,
                _ => false,
            },
        };
        min_ok && max_ok
    }

    /// Validate that `child` is a valid attenuation (subset of parent range).
    ///
    /// Checks both numeric bounds AND inclusivity flags:
    /// - Child min must be >= parent min
    /// - Child max must be <= parent max
    /// - If parent bound is exclusive, child cannot make it inclusive (would widen)
    pub fn validate_attenuation(&self, child: &Range) -> Result<()> {
        // Child min must be >= parent min
        match (self.min, child.min) {
            (Some(parent_min), Some(child_min)) => {
                // Check numeric bound
                if child_min < parent_min {
                    return Err(Error::RangeExpanded {
                        bound: "min".to_string(),
                        parent_value: parent_min,
                        child_value: child_min,
                    });
                }
                // Check inclusivity: if parent is exclusive, child at same value cannot be inclusive
                // (that would include the boundary value parent excluded)
                if child_min == parent_min && !self.min_inclusive && child.min_inclusive {
                    return Err(Error::RangeInclusivityExpanded {
                        bound: "min".to_string(),
                        value: parent_min,
                        parent_inclusive: false,
                        child_inclusive: true,
                    });
                }
            }
            (Some(parent_min), None) => {
                return Err(Error::RangeExpanded {
                    bound: "min".to_string(),
                    parent_value: parent_min,
                    child_value: f64::NEG_INFINITY,
                });
            }
            _ => {}
        }

        // Child max must be <= parent max
        match (self.max, child.max) {
            (Some(parent_max), Some(child_max)) => {
                // Check numeric bound
                if child_max > parent_max {
                    return Err(Error::RangeExpanded {
                        bound: "max".to_string(),
                        parent_value: parent_max,
                        child_value: child_max,
                    });
                }
                // Check inclusivity: if parent is exclusive, child at same value cannot be inclusive
                if child_max == parent_max && !self.max_inclusive && child.max_inclusive {
                    return Err(Error::RangeInclusivityExpanded {
                        bound: "max".to_string(),
                        value: parent_max,
                        parent_inclusive: false,
                        child_inclusive: true,
                    });
                }
            }
            (Some(parent_max), None) => {
                return Err(Error::RangeExpanded {
                    bound: "max".to_string(),
                    parent_value: parent_max,
                    child_value: f64::INFINITY,
                });
            }
            _ => {}
        }

        Ok(())
    }

    /// Check if an exact value is within the range.
    ///
    /// Used for Range -> Exact attenuation validation.
    pub fn contains_value(&self, value: f64) -> bool {
        !value.is_nan() && self.within(|bound| value.partial_cmp(&bound))
    }
}

/// Order an integer against a float exactly, without converting the integer.
///
/// `None` when the float is NaN.
fn compare_integer_to_float(integer: i64, float: f64) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering::{Equal, Greater, Less};

    if float.is_nan() {
        return None;
    }
    // 2^63: every i64 is below it, and every i64 is at or above its negative.
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    if float >= LIMIT {
        return Some(Less);
    }
    if float < -LIMIT {
        return Some(Greater);
    }
    // In range, so the whole part converts exactly; the fraction breaks a tie.
    let whole = float.trunc();
    Some(match integer.cmp(&(whole as i64)) {
        Equal if float > whole => Less,
        Equal if float < whole => Greater,
        ordering => ordering,
    })
}

impl From<Range> for Constraint {
    fn from(r: Range) -> Self {
        Constraint::Range(r)
    }
}

// ============================================================================
// Cidr Constraint (IP address must be in network)
// ============================================================================

/// CIDR network constraint - validates that an IP address is within a network range.
///
/// Supports both IPv4 and IPv6 addresses.
///
/// # Example
///
/// ```rust,ignore
/// use tenuo::Cidr;
///
/// let cidr = Cidr::new("10.0.0.0/8")?;
/// assert!(cidr.contains_ip("10.1.2.3")?);
/// assert!(!cidr.contains_ip("192.168.1.1")?);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Cidr {
    /// The network in CIDR notation (stored as parsed IpNetwork).
    pub network: IpNetwork,
    /// Original string representation for serialization.
    pub cidr_string: String,
}

impl Serialize for Cidr {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.cidr_string.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Cidr::new(&s).map_err(serde::de::Error::custom)
    }
}

impl Cidr {
    /// Create a new CIDR constraint from a string like "10.0.0.0/8" or "2001:db8::/32".
    ///
    /// # Errors
    /// Returns error if the CIDR notation is invalid.
    pub fn new(cidr: &str) -> Result<Self> {
        let network = cidr.parse::<IpNetwork>().map_err(|e| Error::InvalidCidr {
            cidr: cidr.to_string(),
            reason: e.to_string(),
        })?;
        Ok(Self {
            network,
            cidr_string: cidr.to_string(),
        })
    }

    /// Check if an IP address string is within this CIDR network.
    pub fn contains_ip(&self, ip_str: &str) -> Result<bool> {
        let ip = ip_str
            .parse::<IpAddr>()
            .map_err(|e| Error::InvalidIpAddress {
                ip: ip_str.to_string(),
                reason: e.to_string(),
            })?;
        Ok(self.network.contains(ip))
    }

    /// Check if a value satisfies the CIDR constraint.
    ///
    /// The value must be a string containing an IP address.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        match value.as_str() {
            Some(ip_str) => self.contains_ip(ip_str),
            None => Ok(false),
        }
    }

    /// Validate that `child` is a valid attenuation (child network is subnet of parent).
    ///
    /// A child CIDR is valid if it's completely contained within the parent CIDR.
    pub fn validate_attenuation(&self, child: &Cidr) -> Result<()> {
        // Child network must be a subnet of parent
        // This means: child's first IP >= parent's first IP
        //         and child's last IP <= parent's last IP
        let parent_net = self.network;
        let child_net = child.network;

        // Check if child network address is within parent
        if !parent_net.contains(child_net.network()) {
            return Err(Error::CidrNotSubnet {
                parent: self.cidr_string.clone(),
                child: child.cidr_string.clone(),
            });
        }

        // Check if child broadcast address is within parent
        if !parent_net.contains(child_net.broadcast()) {
            return Err(Error::CidrNotSubnet {
                parent: self.cidr_string.clone(),
                child: child.cidr_string.clone(),
            });
        }

        Ok(())
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cidr({})", self.cidr_string)
    }
}

impl From<Cidr> for Constraint {
    fn from(c: Cidr) -> Self {
        Constraint::Cidr(c)
    }
}

// ============================================================================
// URL Pattern Constraint (validates URL scheme, host, port, path)
// ============================================================================

/// URL pattern constraint - validates URLs against scheme, host, port, and path patterns.
///
/// This provides structured URL validation with proper parsing and normalization,
/// safer than using Pattern or Regex for URL matching.
///
/// # Example
///
/// ```rust,ignore
/// use tenuo::UrlPattern;
///
/// // Match any HTTPS URL to api.example.com
/// let pattern = UrlPattern::new("https://api.example.com/*")?;
/// assert!(pattern.matches_url("https://api.example.com/v1/users")?);
/// assert!(!pattern.matches_url("http://api.example.com/v1/users")?);  // Wrong scheme
///
/// // Match any subdomain of example.com
/// let pattern = UrlPattern::new("https://*.example.com/*")?;
/// assert!(pattern.matches_url("https://api.example.com/v1")?);
/// assert!(pattern.matches_url("https://www.example.com/")?);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct UrlPattern {
    /// Original pattern string for display/serialization.
    pub pattern: String,
    /// Allowed schemes (e.g., ["https"]). Empty means any scheme.
    pub schemes: Vec<String>,
    /// Host pattern (supports wildcards like "*.example.com").
    pub host_pattern: Option<String>,
    /// Required port. None means any port (or default for scheme).
    pub port: Option<u16>,
    /// Path pattern (glob-style, e.g., "/api/v1/*").
    ///
    /// Note: `https://example.com/` (trailing slash) parses as "Any Path" (Wildcard).
    /// To enforce a root path, use `https://example.com/*`.
    pub path_pattern: Option<String>,
}

impl Serialize for UrlPattern {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.pattern.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for UrlPattern {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let human_readable = deserializer.is_human_readable();
        let s = String::deserialize(deserializer)?;
        if human_readable {
            // JSON/YAML are authoring surfaces, so new inputs must get the same
            // validation as the public constructor.
            UrlPattern::new(&s).map_err(serde::de::Error::custom)
        } else {
            // Signed CBOR warrants issued before bare wildcard hosts were
            // rejected still decode; such a pattern matches no URL, as always.
            UrlPattern::parse(&s, false).map_err(serde::de::Error::custom)
        }
    }
}

impl UrlPattern {
    /// Create a new URL pattern from a pattern string.
    ///
    /// Pattern format: `scheme://host[:port][/path]`
    ///
    /// - Scheme: Required. Use `*` for any scheme.
    /// - Host: Required. Supports wildcards (`*.example.com`).
    /// - Port: Optional. Omit for default port.
    /// - Path: Optional. Supports glob patterns (`/api/*`).
    ///
    /// # Examples
    ///
    /// - `https://api.example.com/*` - HTTPS only, specific host, any path
    /// - `*://example.com/api/v1/*` - Any scheme, specific host/path
    /// - `https://*.example.com:8443/api/*` - HTTPS, any subdomain, specific port
    ///
    /// Warning: omitting the path implies a wildcard (any path allowed).
    /// `https://example.com/` parses as "any path". Use `https://example.com/*` to restrict to root.
    ///
    /// # Errors
    /// Returns error if the pattern is not a valid URL pattern, including a
    /// bare wildcard host such as `https://*` or `https://*/*`.
    pub fn new(pattern: &str) -> Result<Self> {
        Self::parse(pattern, true)
    }

    fn parse(pattern: &str, reject_bare_wildcard_host: bool) -> Result<Self> {
        // Internal placeholders for URL parsing
        const HOST_PLACEHOLDER: &str = "__tenuo_host_wildcard__";
        const PATH_PLACEHOLDER: &str = "__tenuo_path_wildcard__";

        // Reject patterns containing our internal placeholders (security: prevent collision attacks)
        if pattern.contains(HOST_PLACEHOLDER) || pattern.contains(PATH_PLACEHOLDER) {
            return Err(Error::InvalidUrl {
                url: pattern.to_string(),
                reason: "pattern contains reserved internal sequence".to_string(),
            });
        }

        // SECURITY: We intentionally do not support bare wildcard hosts (https://*/*)
        // This prevents accidentally creating overly permissive URL constraints that
        // would bypass SSRF protection. Users must explicitly specify trusted domains
        // or use UrlSafe() for SSRF-protected wildcards.

        // Handle wildcard scheme
        let (schemes, url_str) = if pattern.starts_with("*://") {
            (vec![], pattern.replacen("*://", "https://", 1))
        } else {
            // Extract scheme(s)
            let scheme_end = pattern.find("://").ok_or_else(|| Error::InvalidUrl {
                url: pattern.to_string(),
                reason: "missing scheme (expected 'scheme://')".to_string(),
            })?;
            let scheme = &pattern[..scheme_end];
            (vec![scheme.to_lowercase()], pattern.to_string())
        };

        // Parse with url crate (replace wildcards temporarily for parsing)
        let parse_str = url_str
            .replace("*.", &format!("{}.", HOST_PLACEHOLDER))
            .replace("/*", &format!("/{}", PATH_PLACEHOLDER));

        let parsed = url::Url::parse(&parse_str).map_err(|e| Error::InvalidUrl {
            url: pattern.to_string(),
            reason: e.to_string(),
        })?;

        // Extract host pattern (restore wildcards)
        let host_pattern = parsed
            .host_str()
            .map(|h| h.replace(&format!("{}.", HOST_PLACEHOLDER), "*."));

        // A `*` host is parsed as the path placeholder (the `/*` in `//*`), so
        // it would otherwise match no URL at all without any error.
        if reject_bare_wildcard_host {
            if let Some(host) = &host_pattern {
                let rest = host.strip_prefix("*.").unwrap_or(host);
                if rest.contains(PATH_PLACEHOLDER)
                    || rest.contains(HOST_PLACEHOLDER)
                    || rest.contains('*')
                {
                    return Err(Error::InvalidUrl {
                        url: pattern.to_string(),
                        reason: "wildcard host is not supported; name the host, use *.example.com, or use UrlSafe"
                            .to_string(),
                    });
                }
            }
        }

        // Extract port (None means default for scheme)
        let port = parsed.port();

        // Extract path pattern (restore wildcards)
        let path = parsed.path();
        let path_pattern = if path.is_empty() || path == "/" {
            None
        } else {
            Some(path.replace(PATH_PLACEHOLDER, "*"))
        };

        Ok(Self {
            pattern: pattern.to_string(),
            schemes,
            host_pattern,
            port,
            path_pattern,
        })
    }

    /// Check if a URL string matches this pattern.
    pub fn matches_url(&self, url_str: &str) -> Result<bool> {
        // The host checked here must be the host any client would fetch.
        if has_ambiguous_url_syntax(url_str) {
            return Ok(false);
        }
        let parsed = url::Url::parse(url_str).map_err(|e| Error::InvalidUrl {
            url: url_str.to_string(),
            reason: e.to_string(),
        })?;

        // Check scheme
        if !self.schemes.is_empty() && !self.schemes.contains(&parsed.scheme().to_lowercase()) {
            return Ok(false);
        }

        // Check host
        if let Some(host_pattern) = &self.host_pattern {
            let host = parsed.host_str().unwrap_or("");
            if !Self::matches_host_pattern(host_pattern, host) {
                return Ok(false);
            }
        }

        // Check port
        if let Some(required_port) = self.port {
            let actual_port = parsed.port().unwrap_or_else(|| match parsed.scheme() {
                "https" => 443,
                "http" => 80,
                _ => 0,
            });
            if actual_port != required_port {
                return Ok(false);
            }
        }

        // Check path
        if let Some(path_pattern) = &self.path_pattern {
            let path = parsed.path();
            if !Self::matches_path_pattern(path_pattern, path) {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Match host against pattern (supports wildcards).
    fn matches_host_pattern(pattern: &str, host: &str) -> bool {
        if pattern == "*" {
            return true;
        }

        if let Some(suffix) = pattern.strip_prefix("*.") {
            // Wildcard subdomain: *.example.com matches api.example.com, www.example.com
            host == suffix || host.ends_with(&format!(".{}", suffix))
        } else {
            // Exact match (case-insensitive for domains)
            pattern.eq_ignore_ascii_case(host)
        }
    }

    /// Match path against pattern (glob-style).
    fn matches_path_pattern(pattern: &str, path: &str) -> bool {
        if pattern == "*" || pattern == "/*" {
            return true;
        }

        // Use glob matching
        if let Ok(glob) = GlobPattern::new(pattern) {
            glob.matches(path)
        } else {
            pattern == path
        }
    }

    /// Check if a ConstraintValue matches this URL pattern.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        match value.as_str() {
            Some(url_str) => self.matches_url(url_str),
            None => Ok(false),
        }
    }

    /// Validate that `child` is a valid attenuation (narrower or equal).
    ///
    /// Rules:
    /// - Scheme: Can narrow (any → https) but not widen (https → http)
    /// - Host: Can narrow (*.example.com → api.example.com) but not widen
    /// - Port: Can add restriction but not remove
    /// - Path: Can narrow (/api/* → /api/v1/*) but not widen
    pub fn validate_attenuation(&self, child: &UrlPattern) -> Result<()> {
        // Check scheme narrowing
        if !self.schemes.is_empty() {
            // Parent restricts schemes; child with empty schemes (= any) would widen
            if child.schemes.is_empty() {
                return Err(Error::UrlSchemeExpanded {
                    parent: self.schemes.join(","),
                    child: "*".to_string(),
                });
            }
            // Each child scheme must be in parent's set
            for child_scheme in &child.schemes {
                if !self.schemes.contains(child_scheme) {
                    return Err(Error::UrlSchemeExpanded {
                        parent: self.schemes.join(","),
                        child: child_scheme.clone(),
                    });
                }
            }
        }
        // If parent allows any scheme (empty), child can restrict to any

        // Check host narrowing
        if let Some(parent_host) = &self.host_pattern {
            if let Some(child_host) = &child.host_pattern {
                if !Self::is_host_subset(parent_host, child_host) {
                    return Err(Error::UrlHostExpanded {
                        parent: parent_host.clone(),
                        child: child_host.clone(),
                    });
                }
            }
            // Child has no host pattern = allows any, which would expand
            else {
                return Err(Error::UrlHostExpanded {
                    parent: parent_host.clone(),
                    child: "*".to_string(),
                });
            }
        }

        // Check port
        if let Some(parent_port) = self.port {
            match child.port {
                Some(child_port) if child_port != parent_port => {
                    return Err(Error::UrlPortExpanded {
                        parent: Some(parent_port),
                        child: Some(child_port),
                    });
                }
                None => {
                    return Err(Error::UrlPortExpanded {
                        parent: Some(parent_port),
                        child: None,
                    });
                }
                _ => {}
            }
        }

        // Check path narrowing
        if let Some(parent_path) = &self.path_pattern {
            if let Some(child_path) = &child.path_pattern {
                if !Self::is_path_subset(parent_path, child_path) {
                    return Err(Error::UrlPathExpanded {
                        parent: parent_path.clone(),
                        child: child_path.clone(),
                    });
                }
            }
            // Child has no path pattern = allows any path, which would expand
            else {
                return Err(Error::UrlPathExpanded {
                    parent: parent_path.clone(),
                    child: "*".to_string(),
                });
            }
        }

        Ok(())
    }

    /// Check if child_host is a subset of parent_host.
    fn is_host_subset(parent: &str, child: &str) -> bool {
        if parent == "*" {
            return true; // Parent allows any host
        }

        if let Some(parent_suffix) = parent.strip_prefix("*.") {
            // Child must be either:
            // 1. Exact match to the suffix (e.g., "example.com" matches "*.example.com")
            // 2. A subdomain of the suffix (e.g., "api.example.com")
            // 3. A more specific wildcard (e.g., "*.api.example.com")
            if child == parent_suffix {
                return true;
            }
            if child.ends_with(&format!(".{}", parent_suffix)) {
                return true;
            }
            if let Some(child_suffix) = child.strip_prefix("*.") {
                // *.api.example.com is subset of *.example.com
                return child_suffix.ends_with(&format!(".{}", parent_suffix))
                    || child_suffix == parent_suffix;
            }
            false
        } else {
            // Parent is exact: child must match exactly
            parent.eq_ignore_ascii_case(child)
        }
    }

    /// Check if child_path is a subset of parent_path.
    ///
    /// Decided with the matcher that enforces the path, so a child is accepted
    /// only when every path it matches is one the parent matches.
    fn is_path_subset(parent: &str, child: &str) -> bool {
        if parent == "*" || parent == "/*" {
            return true; // Parent allows any path
        }
        if parent == child {
            return true;
        }

        // A child with no wildcard matches one path: it is inside the parent
        // exactly when the parent matches that path. A parent with no wildcard
        // therefore admits only itself.
        let has_wildcard = |pattern: &str| pattern.contains(['*', '?', '[', ']']);
        if !has_wildcard(child) {
            return Self::matches_path_pattern(parent, child);
        }

        // A wildcard child is inside a "prefix/*" parent when it keeps that prefix.
        if parent.ends_with("/*") {
            let parent_prefix = &parent[..parent.len() - 1]; // Remove trailing *
            return child.starts_with(parent_prefix);
        }

        false
    }
}

impl std::fmt::Display for UrlPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UrlPattern({})", self.pattern)
    }
}

impl From<UrlPattern> for Constraint {
    fn from(u: UrlPattern) -> Self {
        Constraint::UrlPattern(u)
    }
}

// ============================================================================
// Subpath Constraint (Secure Path Containment)
// ============================================================================

/// Secure path containment constraint.
///
/// Validates that paths are safely contained within a root directory,
/// preventing path traversal attacks. This is a **lexical** check only -
/// it normalizes `.` and `..` components but does NOT access the filesystem.
///
/// # Security Features
///
/// - Normalizes `.` and `..` components (lexically, not via filesystem)
/// - Rejects null bytes (C string terminator attack)
/// - Requires absolute paths
/// - Optional case-sensitive matching (Windows compatibility)
/// - Does NOT follow symlinks (stateless validation)
///
/// # Example
///
/// ```rust,ignore
/// use tenuo::Subpath;
///
/// let constraint = Subpath::new("/data")?;
///
/// // These are allowed:
/// assert!(constraint.contains_path("/data/file.txt")?);
/// assert!(constraint.contains_path("/data/subdir/file.txt")?);
///
/// // These are BLOCKED:
/// assert!(!constraint.contains_path("/data/../etc/passwd")?);  // Normalized to /etc/passwd
/// assert!(!constraint.contains_path("/etc/passwd")?);          // Not under /data
/// ```
///
/// # Design Rationale: Stateless Validation
///
/// This constraint does NOT resolve symlinks or access the filesystem.
/// This is intentional for distributed systems where:
///
/// 1. The file may be on a different machine than the validator
/// 2. The filesystem state may change between validation and access
/// 3. Stateless validation enables caching and parallelization
///
/// For symlink-aware validation, use `path_jail` at the execution layer.
///
/// # Wire Format
///
/// ```text
/// [17, { "root": "/data", "case_sensitive": true }]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Subpath {
    /// Root directory path (must be absolute).
    pub root: String,
    /// Whether to match case-sensitively. Default: true.
    /// Set to false for Windows paths.
    #[serde(default = "default_true")]
    pub case_sensitive: bool,
    /// Whether to allow path == root. Default: true.
    /// Set to false to require strictly under root.
    #[serde(default = "default_true")]
    pub allow_equal: bool,
}

fn default_true() -> bool {
    true
}

impl Subpath {
    /// Create a new Subpath constraint.
    ///
    /// # Arguments
    ///
    /// * `root` - The root directory path (must be absolute)
    ///
    /// # Errors
    ///
    /// Returns error if `root` is not an absolute path.
    pub fn new(root: impl Into<String>) -> Result<Self> {
        let root = root.into();
        if !Self::is_absolute(&root) {
            return Err(Error::InvalidPath {
                path: root,
                reason: "root must be an absolute path".to_string(),
            });
        }
        Ok(Self {
            root: Self::normalize_path(&root),
            case_sensitive: true,
            allow_equal: true,
        })
    }

    /// Create a new Subpath constraint with options.
    pub fn with_options(
        root: impl Into<String>,
        case_sensitive: bool,
        allow_equal: bool,
    ) -> Result<Self> {
        let root = root.into();
        if !Self::is_absolute(&root) {
            return Err(Error::InvalidPath {
                path: root,
                reason: "root must be an absolute path".to_string(),
            });
        }
        let mut normalized = Self::normalize_path(&root);
        if !case_sensitive {
            normalized = normalized.to_lowercase();
        }
        Ok(Self {
            root: normalized,
            case_sensitive,
            allow_equal,
        })
    }

    /// Check if a path is absolute.
    ///
    /// Accepts both Unix-style (`/foo`) and Windows-style (`C:\foo`) paths.
    fn is_absolute(path: &str) -> bool {
        // Unix-style absolute
        if path.starts_with('/') {
            return true;
        }
        // Windows-style absolute (e.g., C:\)
        if path.len() >= 3 {
            let bytes = path.as_bytes();
            if bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
            {
                return true;
            }
        }
        false
    }

    /// Normalize a path lexically (resolve . and ..).
    ///
    /// This is a pure string operation - no filesystem access.
    fn normalize_path(path: &str) -> String {
        let mut components: Vec<&str> = Vec::new();

        // Preserve leading slash or drive letter
        let (prefix, rest) = if let Some(stripped) = path.strip_prefix('/') {
            ("/", stripped)
        } else if path.len() >= 2 && path.as_bytes()[1] == b':' {
            // Windows drive letter (e.g., "C:")
            let sep_pos =
                if path.len() > 2 && (path.as_bytes()[2] == b'\\' || path.as_bytes()[2] == b'/') {
                    3
                } else {
                    2
                };
            (&path[..sep_pos], &path[sep_pos..])
        } else {
            ("", path)
        };

        // Process path components
        for component in rest.split(['/', '\\']) {
            match component {
                "" | "." => continue, // Skip empty and current dir
                ".." => {
                    // Go up one level (but don't go above root)
                    components.pop();
                }
                _ => components.push(component),
            }
        }

        // Reconstruct path
        let mut result = prefix.to_string();
        for (i, component) in components.iter().enumerate() {
            if (i > 0 || !prefix.is_empty()) && !result.ends_with('/') && !result.ends_with('\\') {
                result.push('/');
            }
            result.push_str(component);
        }

        // Ensure root paths end correctly
        if result.is_empty() {
            result = prefix.to_string();
        }

        result
    }

    /// `true` when `path` is already the spelling [`Self::contains_path`] uses.
    ///
    /// `Pattern` and `NotOneOf` see the raw argument. The filesystem open uses
    /// the normalized spelling, so a difference would let `//`, `.`, `..`,
    /// `\`, or a trailing slash name a file those checks did not see.
    #[cfg(feature = "filesystem")]
    pub(crate) fn spelling_is_normalized(path: &str) -> bool {
        path == Self::normalize_path(path)
    }

    /// Lexical path of `path` relative to this root.
    ///
    /// Uses the same normalization as [`Self::contains_path`]. `Ok(None)` means
    /// `path` is not contained. `Ok(Some(""))` means `path` is the root itself.
    /// Case-insensitive roots have no remainder: folding can change string length,
    /// so a byte strip would not be the path the kernel should open.
    #[cfg(feature = "filesystem")]
    pub(crate) fn lexical_remainder(&self, path: &str) -> Result<Option<String>> {
        if !self.case_sensitive {
            return Err(Error::InvalidPath {
                path: path.to_string(),
                reason: "case-insensitive Subpath has no filesystem remainder".to_string(),
            });
        }
        if path.contains('\0') || !Self::is_absolute(path) {
            return Ok(None);
        }
        let normalized = Self::normalize_path(path);
        if self.allow_equal && normalized == self.root {
            return Ok(Some(String::new()));
        }
        let root_with_sep = format!("{}/", self.root.trim_end_matches('/'));
        Ok(normalized
            .strip_prefix(&root_with_sep)
            .map(ToString::to_string))
    }

    /// Check if a path is safely contained within root.
    ///
    /// # Security
    ///
    /// - Rejects null bytes
    /// - Rejects relative paths
    /// - Normalizes `.` and `..` components
    /// - Checks prefix containment after normalization
    pub fn contains_path(&self, path: &str) -> Result<bool> {
        // Reject null bytes (C string terminator attack)
        if path.contains('\0') {
            return Ok(false);
        }

        // Require absolute paths
        if !Self::is_absolute(path) {
            return Ok(false);
        }

        // Normalize the path
        let mut normalized = Self::normalize_path(path);
        if !self.case_sensitive {
            normalized = normalized.to_lowercase();
        }

        // Check containment
        if self.allow_equal && normalized == self.root {
            return Ok(true);
        }

        // Check if normalized starts with root + separator
        let root_with_sep = format!("{}/", self.root.trim_end_matches('/'));
        Ok(normalized.starts_with(&root_with_sep))
    }

    /// Check if a value satisfies the Subpath constraint.
    ///
    /// The value must be a string containing an absolute path, or a list of
    /// strings where every element is an absolute path contained within `root`.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        match value {
            ConstraintValue::String(path_str) => self.contains_path(path_str),
            ConstraintValue::List(list) => {
                for item in list {
                    let Some(path_str) = item.as_str() else {
                        return Ok(false);
                    };
                    if !self.contains_path(path_str)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Validate that `child` is a valid attenuation (child root is under parent root).
    ///
    /// A child Subpath is valid if its root is contained within the parent's root.
    pub fn validate_attenuation(&self, child: &Subpath) -> Result<()> {
        // Child root must be under parent root
        if !self.contains_path(&child.root)? {
            return Err(Error::PathNotContained {
                path: child.root.clone(),
                root: self.root.clone(),
            });
        }

        // Child cannot be less restrictive on case sensitivity.
        // A case-sensitive parent accepts fewer values than a case-insensitive one.
        // Allowing the child to become case-insensitive would widen acceptance.
        if self.case_sensitive && !child.case_sensitive {
            return Err(Error::MonotonicityViolation(
                "cannot attenuate case-sensitive to case-insensitive".to_string(),
            ));
        }

        // Child cannot allow_equal if parent doesn't
        if !self.allow_equal && child.allow_equal {
            return Err(Error::MonotonicityViolation(
                "cannot attenuate allow_equal=false to allow_equal=true".to_string(),
            ));
        }

        Ok(())
    }
}

impl std::fmt::Display for Subpath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.case_sensitive && self.allow_equal {
            write!(f, "Subpath({})", self.root)
        } else {
            write!(
                f,
                "Subpath({}, case_sensitive={}, allow_equal={})",
                self.root, self.case_sensitive, self.allow_equal
            )
        }
    }
}

impl From<Subpath> for Constraint {
    fn from(s: Subpath) -> Self {
        Constraint::Subpath(s)
    }
}

// ============================================================================
// UrlSafe Constraint (SSRF Protection)
// ============================================================================

/// SSRF-safe URL constraint.
///
/// Validates URLs to prevent Server-Side Request Forgery attacks by blocking:
/// - Private IP ranges (RFC 1918, RFC 6598, fc00::/7, fe80::/10, ...)
/// - Loopback and unspecified addresses (127.x, ::1, 0.0.0.0, ::, localhost)
/// - Reserved ranges the IANA special-purpose registries mark as not
///   globally reachable
/// - Cloud metadata endpoints (169.254.169.254, etc.)
/// - Dangerous schemes (file://, gopher://, etc.)
/// - IP encoding bypasses (decimal, hex, octal, IPv6-mapped, URL-encoded)
///
/// # Security Features
///
/// - Validates URL scheme (default: only http, https)
/// - Blocks private IPs (RFC1918) by default
/// - Blocks loopback (127.x, ::1) by default
/// - Blocks cloud metadata endpoints by default
/// - Normalizes IP representations (catches 0x7f000001, etc.)
/// - Decodes URL-encoded hostnames
/// - Optional domain allowlist for maximum restriction
///
/// # Design Rationale: Stateless Validation
///
/// This constraint does NOT perform DNS resolution. This is intentional:
///
/// 1. DNS resolution is I/O (blocks, can fail, changes over time)
/// 2. Attacker-controlled domains can resolve to internal IPs (DNS rebinding)
/// 3. Stateless validation enables caching and cross-language compatibility
///
/// `UrlSafe` therefore protects literal IPs and URL/host policy, but is not by
/// itself a complete defense against DNS rebinding. The HTTP execution layer
/// must validate every resolved address (including redirects) and connect to
/// that validated address without resolving the hostname again. For Python,
/// `url_jail` is one execution-layer option.
///
/// # Example
///
/// ```rust,ignore
/// use tenuo::UrlSafe;
///
/// // Secure defaults - blocks known SSRF vectors
/// let constraint = UrlSafe::new();
/// assert!(constraint.is_safe("https://api.github.com/repos")?);
/// assert!(!constraint.is_safe("http://169.254.169.254/")?);  // Metadata
/// assert!(!constraint.is_safe("http://127.0.0.1/")?);         // Loopback
///
/// // Domain allowlist - only specific domains allowed
/// let constraint = UrlSafe::with_domains(vec!["api.github.com", "*.googleapis.com"]);
/// ```
///
/// # Wire Format
///
/// ```text
/// [18, { "schemes": ["http", "https"], "block_private": true, ... }]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UrlSafe {
    /// Allowed URL schemes. Default: ["http", "https"]
    #[serde(default = "default_schemes")]
    pub schemes: Vec<String>,
    /// If set, only these domains are allowed (supports *.example.com)
    #[serde(default)]
    pub allow_domains: Option<Vec<String>>,
    /// If set, these domains/IPs are explicitly blocked (supports *.evil.com).
    /// Checked after all other validation. Applies to both hostnames and IP
    /// addresses (matched as strings), so `deny_domains: ["169.254.169.254"]`
    /// blocks that IP even though it would also be caught by `block_metadata`.
    /// A host in both `allow_domains` and `deny_domains` is blocked (deny wins).
    #[serde(default)]
    pub deny_domains: Option<Vec<String>>,
    /// If set, only these ports are allowed
    #[serde(default)]
    pub allow_ports: Option<Vec<u16>>,
    /// Block private IPs (RFC 1918, RFC 6598 shared space, benchmarking,
    /// fc00::/7, fe80::/10, fec0::/10). Default: true
    #[serde(default = "default_true")]
    pub block_private: bool,
    /// Block loopback (127.x, ::1, localhost), and the unspecified addresses
    /// when `block_reserved` is off. Default: true
    #[serde(default = "default_true")]
    pub block_loopback: bool,
    /// Block cloud metadata endpoints (169.254.169.254, etc.). Default: true
    #[serde(default = "default_true")]
    pub block_metadata: bool,
    /// Block other ranges that are not globally reachable (unspecified,
    /// multicast, broadcast, documentation, class E, ...). Default: true
    #[serde(default = "default_true")]
    pub block_reserved: bool,
    /// Block internal TLDs (.internal, .local, .localhost). Default: false
    #[serde(default)]
    pub block_internal_tlds: bool,
}

/// Why [`UrlSafe`] rejected a URL. Codes are stable for diagnostics and logs;
/// messages are intended for local operator-facing explanations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlSafeRejection {
    NullByte,
    Malformed,
    Scheme,
    MissingHost,
    Port,
    Loopback,
    InternalHostname,
    Metadata,
    AmbiguousIp,
    DomainAllowList,
    DomainDenyList,
    PrivateNetwork,
    ReservedAddress,
}

impl UrlSafeRejection {
    pub fn code(self) -> &'static str {
        match self {
            Self::NullByte => "url_null_byte",
            Self::Malformed => "url_malformed",
            Self::Scheme => "url_scheme_not_allowed",
            Self::MissingHost => "url_missing_host",
            Self::Port => "url_port_not_allowed",
            Self::Loopback => "url_loopback_blocked",
            Self::InternalHostname => "url_internal_hostname_blocked",
            Self::Metadata => "url_metadata_blocked",
            Self::AmbiguousIp => "url_ambiguous_ip_blocked",
            Self::DomainAllowList => "url_domain_not_allowed",
            Self::DomainDenyList => "url_domain_denied",
            Self::PrivateNetwork => "url_private_network_blocked",
            Self::ReservedAddress => "url_reserved_address_blocked",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::NullByte => "URL contains a null byte",
            Self::Malformed => "URL is malformed",
            Self::Scheme => "URL scheme is not allowed",
            Self::MissingHost => "URL has no host",
            Self::Port => "URL port is not allowed",
            Self::Loopback => "loopback hosts and addresses are blocked",
            Self::InternalHostname => "internal hostnames are blocked",
            Self::Metadata => "cloud metadata hosts and addresses are blocked",
            Self::AmbiguousIp => "ambiguous IP address notation is blocked",
            Self::DomainAllowList => "host is not in the domain allow list",
            Self::DomainDenyList => "host is in the domain deny list",
            Self::PrivateNetwork => "private network addresses are blocked",
            Self::ReservedAddress => "reserved addresses are blocked",
        }
    }
}

fn default_schemes() -> Vec<String> {
    vec!["http".to_string(), "https".to_string()]
}

/// Cloud metadata endpoint hostnames.
const METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",          // AWS, Azure, DigitalOcean
    "metadata.google.internal", // GCP
    "metadata.goog",            // GCP alternate
    "100.100.100.200",          // Alibaba Cloud
];

/// Internal TLDs that may indicate private infrastructure.
const INTERNAL_TLDS: &[&str] = &[
    ".internal",
    ".local",
    ".localhost",
    ".lan",
    ".corp",
    ".home",
    ".svc",     // Kubernetes service names (e.g., my-service.namespace.svc)
    ".default", // Kubernetes default namespace (e.g., kubernetes.default)
];

impl UrlSafe {
    fn canonical_domain_pattern(pattern: &str) -> Result<String> {
        use url::Host;

        if pattern.is_empty() {
            return Err(Error::InvalidUrl {
                url: pattern.to_string(),
                reason: "domain pattern must not be empty".to_string(),
            });
        }

        let (wildcard, host_pattern) = match pattern.strip_prefix("*.") {
            Some(suffix) => (true, suffix),
            None => (false, pattern),
        };
        if host_pattern.is_empty() || host_pattern.contains('*') {
            return Err(Error::InvalidUrl {
                url: pattern.to_string(),
                reason: "domain pattern must be a host name or *.host name".to_string(),
            });
        }

        let host = Host::parse(host_pattern).map_err(|error| Error::InvalidUrl {
            url: pattern.to_string(),
            reason: format!("invalid domain pattern: {error}"),
        })?;
        let canonical = match host {
            Host::Domain(domain) if !wildcard || !domain.starts_with('.') => domain,
            _ if wildcard => {
                return Err(Error::InvalidUrl {
                    url: pattern.to_string(),
                    reason: "wildcards require a domain name suffix".to_string(),
                });
            }
            host => host.to_string(),
        }
        .to_lowercase();
        // Host::parse percent-decodes domains. Re-check the canonical value so
        // an encoded `*` cannot become wildcard syntax after raw validation.
        if canonical.contains('*') {
            return Err(Error::InvalidUrl {
                url: pattern.to_string(),
                reason: "domain pattern must be a host name or *.host name".to_string(),
            });
        }
        // Match the root-label handling in `rejection_reason`.
        let canonical = match canonical.strip_suffix('.') {
            Some(name) if name.is_empty() || name.ends_with('.') => {
                return Err(Error::InvalidUrl {
                    url: pattern.to_string(),
                    reason: "invalid domain pattern: empty label".to_string(),
                });
            }
            Some(name) => name.to_string(),
            None => canonical,
        };
        Ok(if wildcard {
            format!("*.{canonical}")
        } else {
            canonical
        })
    }

    /// Return whether every host matched by `candidate` is also matched by
    /// `covering`. Both patterns are canonicalized before comparison.
    fn domain_pattern_covers(covering: &str, candidate: &str) -> Result<bool> {
        let covering = Self::canonical_domain_pattern(covering)?;
        let candidate = Self::canonical_domain_pattern(candidate)?;

        let Some(covering_suffix) = covering.strip_prefix("*.") else {
            return Ok(covering == candidate);
        };
        let candidate_suffix = candidate.strip_prefix("*.").unwrap_or(&candidate);

        Ok(candidate_suffix == covering_suffix
            || candidate_suffix.ends_with(&format!(".{covering_suffix}")))
    }

    /// Validate domain allow- and deny-list configuration.
    pub fn validate(&self) -> Result<()> {
        for pattern in self
            .allow_domains
            .iter()
            .flatten()
            .chain(self.deny_domains.iter().flatten())
        {
            Self::canonical_domain_pattern(pattern)?;
        }
        Ok(())
    }

    /// Create a new UrlSafe constraint with secure defaults.
    ///
    /// Blocks private IPs, loopback, metadata endpoints, and dangerous schemes.
    pub fn new() -> Self {
        Self {
            schemes: default_schemes(),
            allow_domains: None,
            deny_domains: None,
            allow_ports: None,
            block_private: true,
            block_loopback: true,
            block_metadata: true,
            block_reserved: true,
            block_internal_tlds: false,
        }
    }

    /// Create a UrlSafe constraint with domain allowlist.
    ///
    /// Only URLs to these domains will be allowed.
    /// Supports wildcard subdomains: `*.example.com`
    pub fn with_domains(domains: Vec<impl Into<String>>) -> Self {
        Self {
            schemes: default_schemes(),
            allow_domains: Some(domains.into_iter().map(Into::into).collect()),
            deny_domains: None,
            allow_ports: None,
            block_private: true,
            block_loopback: true,
            block_metadata: true,
            block_reserved: true,
            block_internal_tlds: false,
        }
    }

    /// Return a stable, operator-facing reason when a URL is rejected.
    ///
    /// This is intentionally separate from the public authorization error:
    /// callers can use it in local diagnostics without turning remote denials
    /// into a policy oracle.
    pub fn rejection_reason(&self, url: &str) -> Result<Option<UrlSafeRejection>> {
        use url::Url;

        self.validate()?;

        // Reject null bytes
        if url.contains('\0') {
            return Ok(Some(UrlSafeRejection::NullByte));
        }

        // Text that HTTP clients may resolve to a different host than the
        // one checked below (backslashes, repeated `@`, stripped characters).
        if has_ambiguous_url_syntax(url) {
            return Ok(Some(UrlSafeRejection::Malformed));
        }

        // Parse URL
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(Some(UrlSafeRejection::Malformed)),
        };

        // Check scheme
        let scheme = parsed.scheme().to_lowercase();
        if !self.schemes.iter().any(|s| s.to_lowercase() == scheme) {
            return Ok(Some(UrlSafeRejection::Scheme));
        }

        // Extract host
        let host = match parsed.host_str() {
            Some(h) if !h.is_empty() => h,
            _ => return Ok(Some(UrlSafeRejection::MissingHost)),
        };

        // Decode percent-encoded hostname (SSRF bypass prevention)
        let host = urlencoding_decode(host).to_lowercase();
        // `localhost.` and `localhost` are the same DNS name: strip the root
        // label so every name policy sees one spelling. Further dots are not
        // a valid name, so fail closed rather than guess.
        let host = match host.strip_suffix('.') {
            Some(name) if name.is_empty() || name.ends_with('.') => {
                return Ok(Some(UrlSafeRejection::Malformed));
            }
            Some(name) => name.to_string(),
            None => host,
        };

        // Check port
        // Note: url::Url::port() returns None for default ports (80 for http, 443 for https)
        // Use port_or_known_default() to get the actual port
        if let Some(ref allowed_ports) = self.allow_ports {
            if let Some(port) = parsed.port_or_known_default() {
                if !allowed_ports.contains(&port) {
                    return Ok(Some(UrlSafeRejection::Port));
                }
            }
        }

        // Check for localhost names
        if self.block_loopback && (host == "localhost" || host == "localhost.localdomain") {
            return Ok(Some(UrlSafeRejection::Loopback));
        }

        // Check internal TLDs
        if self.block_internal_tlds {
            for tld in INTERNAL_TLDS {
                if host.ends_with(tld) || host == tld[1..] {
                    return Ok(Some(UrlSafeRejection::InternalHostname));
                }
            }
        }

        // Check metadata hosts
        if self.block_metadata && METADATA_HOSTS.contains(&host.as_str()) {
            return Ok(Some(UrlSafeRejection::Metadata));
        }

        // Try to parse as IP address
        if let Some(ip) = self.parse_ip(&host) {
            if let Some(reason) = self.ip_rejection_reason(&ip) {
                return Ok(Some(reason));
            }
        } else {
            // It's a hostname - additional security checks

            // SECURITY: Block ambiguous IP-like hostnames with leading zeros.
            // Different parsers interpret these inconsistently:
            // - WHATWG (url crate): "010.0.0.1" treated as hostname (needs DNS)
            // - POSIX libc: "010.0.0.1" parsed as octal IP = 8.0.0.1
            // - Some browsers: "010.0.0.1" parsed as decimal IP = 10.0.0.1
            //
            // This inconsistency creates SSRF bypass risk. Fail closed.
            if self.looks_like_ambiguous_ip(&host) {
                return Ok(Some(UrlSafeRejection::AmbiguousIp));
            }
        }

        // An allowlist constrains every host, including public IP literals.
        if let Some(ref domains) = self.allow_domains {
            if !self.check_domain_allowed(&host, domains) {
                return Ok(Some(UrlSafeRejection::DomainAllowList));
            }
        }

        // Check domain denylist AFTER all other checks.
        // Runs for both IPs (as string) and hostnames so that
        // deny_domains: ["169.254.169.254"] works as expected.
        if let Some(ref denied) = self.deny_domains {
            if self.check_domain_allowed(&host, denied) {
                return Ok(Some(UrlSafeRejection::DomainDenyList));
            }
        }

        Ok(None)
    }

    /// Check if a URL is safe to fetch.
    ///
    /// Returns `Ok(true)` if the URL passes all SSRF checks.
    /// Returns `Ok(false)` for any security violation or malformed URL.
    pub fn is_safe(&self, url: &str) -> Result<bool> {
        Ok(self.rejection_reason(url)?.is_none())
    }

    /// Parse host as IP address, handling various representations.
    fn parse_ip(&self, host: &str) -> Option<IpAddr> {
        // Strip brackets from IPv6
        let host = host.trim_start_matches('[').trim_end_matches(']');

        // Try standard parsing first
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(ip);
        }

        // Try decimal notation (e.g., 2130706433 = 127.0.0.1)
        if host.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(int_val) = host.parse::<u32>() {
                return Some(IpAddr::V4(std::net::Ipv4Addr::from(int_val)));
            }
        }

        // Try hex notation (e.g., 0x7f000001 = 127.0.0.1)
        if host.to_lowercase().starts_with("0x") {
            if let Ok(int_val) = u32::from_str_radix(&host[2..], 16) {
                return Some(IpAddr::V4(std::net::Ipv4Addr::from(int_val)));
            }
        }

        // SECURITY: Handle ambiguous IP notation with leading zeros.
        // Different parsers interpret "010.0.0.1" inconsistently:
        // - POSIX libc: octal, so 010.0.0.1 = 8.0.0.1
        // - WHATWG (browsers): decimal with leading zeros, so 010.0.0.1 = 10.0.0.1
        // - Some libraries: reject as invalid
        //
        // OLD BEHAVIOR: We used to parse as octal (POSIX style).
        // NEW BEHAVIOR: We return None for ambiguous IPs, causing them to be
        // rejected by the looks_like_ambiguous_ip check in the hostname path.
        //
        // Exception: 0177.0.0.1 is clearly octal notation (digits > 7 would fail),
        // so we handle that case specifically.
        if host.starts_with('0') && host.contains('.') {
            let parts: Vec<&str> = host.split('.').collect();
            if parts.len() == 4 {
                let all_numeric = parts
                    .iter()
                    .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));

                if all_numeric {
                    // Check if any part has leading zeros (ambiguous)
                    let has_leading_zeros = parts.iter().any(|p| p.len() > 1 && p.starts_with('0'));

                    if has_leading_zeros {
                        // Check if it's clearly octal (contains only 0-7)
                        let is_clear_octal = parts
                            .iter()
                            .all(|p| p.chars().all(|c| ('0'..='7').contains(&c)));

                        // Even for clear octals (0177.0.0.1), check if the octal result
                        // is different from decimal - that's a bypass risk
                        if is_clear_octal {
                            let mut octets = [0u8; 4];
                            let mut octal_valid = true;
                            let mut decimal_same = true;

                            for (i, part) in parts.iter().enumerate() {
                                let octal_val = if part.starts_with('0') && part.len() > 1 {
                                    u8::from_str_radix(part, 8).ok()
                                } else {
                                    part.parse::<u8>().ok()
                                };

                                let decimal_val = part.parse::<u8>().ok();

                                if let Some(ov) = octal_val {
                                    octets[i] = ov;
                                    // Check if octal and decimal give different results
                                    if decimal_val != Some(ov) {
                                        decimal_same = false;
                                    }
                                } else {
                                    octal_valid = false;
                                    break;
                                }
                            }

                            if octal_valid {
                                if !decimal_same {
                                    // Results differ - this is ambiguous!
                                    // Example: 010.0.0.1 -> octal 8.0.0.1, decimal 10.0.0.1
                                    // We can't know which interpretation the HTTP client will use.
                                    // Return None to block via ambiguous check.
                                    return None;
                                }
                                // Results are same - safe to return the IP
                                return Some(IpAddr::V4(std::net::Ipv4Addr::from(octets)));
                            }
                        }

                        // Has leading zeros but not valid octal (e.g., 08, 09)
                        // or different interpretations - return None to block via ambiguous check
                        return None;
                    }
                }
            }
        }

        None
    }

    /// Classify an IP literal. Ranges follow the IANA IPv4 and IPv6
    /// Special-Purpose Address Registries: anything not globally reachable
    /// falls under one of the `block_*` flags, and IPv6 forms that carry an
    /// IPv4 address are judged by that address too.
    fn ip_rejection_reason(&self, ip: &IpAddr) -> Option<UrlSafeRejection> {
        match ip {
            IpAddr::V4(v4) => self.ipv4_rejection_reason(*v4),
            IpAddr::V6(v6) => self.ipv6_rejection_reason(*v6),
        }
    }

    fn ipv4_rejection_reason(&self, ip: std::net::Ipv4Addr) -> Option<UrlSafeRejection> {
        let [a, b, c, d] = ip.octets();

        // 0.0.0.0 connects to the local host.
        if ip.is_unspecified() {
            if self.block_reserved {
                return Some(UrlSafeRejection::ReservedAddress);
            }
            if self.block_loopback {
                return Some(UrlSafeRejection::Loopback);
            }
        }
        if self.block_loopback && a == 127 {
            return Some(UrlSafeRejection::Loopback);
        }
        // 169.254.0.0/16 (link-local, including 169.254.169.254) and the
        // Alibaba Cloud endpoint.
        if self.block_metadata && ((a == 169 && b == 254) || ip.octets() == [100, 100, 100, 200]) {
            return Some(UrlSafeRejection::Metadata);
        }
        if self.block_private {
            match (a, b) {
                // RFC 1918, RFC 6598 shared address space, RFC 2544 benchmarking
                (10, _) | (172, 16..=31) | (192, 168) | (100, 64..=127) | (198, 18..=19) => {
                    return Some(UrlSafeRejection::PrivateNetwork);
                }
                _ => {}
            }
        }
        if self.block_reserved {
            let reserved = match (a, b, c) {
                (0, _, _) => true,                                    // "this network"
                (192, 0, 0) => d != 9 && d != 10,                     // IETF assignments
                (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => true, // documentation
                (192, 88, 99) => true,                                // 6to4 relay anycast
                (224..=255, _, _) => true, // multicast, class E, broadcast
                _ => false,
            };
            if reserved {
                return Some(UrlSafeRejection::ReservedAddress);
            }
        }
        None
    }

    fn ipv6_rejection_reason(&self, ip: std::net::Ipv6Addr) -> Option<UrlSafeRejection> {
        let s = ip.segments();

        // :: connects to the local host, like 0.0.0.0.
        if ip.is_unspecified() {
            return self.ipv4_rejection_reason(std::net::Ipv4Addr::UNSPECIFIED);
        }
        if self.block_loopback && ip.is_loopback() {
            return Some(UrlSafeRejection::Loopback);
        }

        if let Some(v4) = Self::embedded_ipv4(ip) {
            if let Some(reason) = self.ipv4_rejection_reason(v4) {
                return Some(reason);
            }
        }
        // The local-use NAT64 prefix (RFC 8215) puts the IPv4 address wherever
        // the operator's prefix length places it, so it cannot be extracted.
        if self.block_private && s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 {
            return Some(UrlSafeRejection::PrivateNetwork);
        }

        // AWS IPv6 metadata endpoint
        if self.block_metadata && u128::from(ip) == 0xfd00_0ec2_0000_0000_0000_0000_0000_0254 {
            return Some(UrlSafeRejection::Metadata);
        }
        if self.block_private
            && ((s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (s[0] & 0xffc0) == 0xfec0)
        // fec0::/10 deprecated site-local
        {
            return Some(UrlSafeRejection::PrivateNetwork);
        }
        if self.block_reserved {
            let reserved = match s {
                [0x100, 0, 0, 0 | 1, ..] => true,      // discard-only, dummy prefix
                [0x2001, 0xdb8, ..] => true,           // documentation
                [0x3fff, b, ..] if b < 0x1000 => true, // documentation
                [0x2001, b, ..] if b < 0x200 => !Self::is_global_ietf_assignment(ip),
                [0x5f00, ..] => true,                    // segment routing SIDs
                [a, ..] if a & 0xff00 == 0xff00 => true, // multicast
                _ => false,
            };
            if reserved {
                return Some(UrlSafeRejection::ReservedAddress);
            }
        }
        None
    }

    /// The IPv4 address an IPv6 address carries and routes to: IPv4-mapped
    /// (`::ffff:0:0/96`), IPv4-compatible (`::/96`), 6to4 (`2002::/16`),
    /// NAT64 well-known (`64:ff9b::/96`) and Teredo (`2001::/32`).
    fn embedded_ipv4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
        use std::net::Ipv4Addr;

        let s = ip.segments();
        let low = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        if let Some(mapped) = ip.to_ipv4_mapped() {
            return Some(mapped);
        }
        // ::1 is IPv6 loopback, handled by the caller.
        if s[..6] == [0; 6] {
            return Some(low);
        }
        if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
            return Some(low);
        }
        if s[0] == 0x2002 {
            return Some(Ipv4Addr::new(
                (s[1] >> 8) as u8,
                s[1] as u8,
                (s[2] >> 8) as u8,
                s[2] as u8,
            ));
        }
        // Teredo stores the client's IPv4 bit-inverted (RFC 4380).
        if s[0] == 0x2001 && s[1] == 0 {
            return Some(Ipv4Addr::from(!u32::from(low)));
        }
        None
    }

    /// The globally reachable exceptions inside 2001::/23.
    fn is_global_ietf_assignment(ip: std::net::Ipv6Addr) -> bool {
        let s = ip.segments();
        let bits = u128::from(ip);
        bits == 0x2001_0001_0000_0000_0000_0000_0000_0001 // PCP anycast
            || bits == 0x2001_0001_0000_0000_0000_0000_0000_0002 // TURN anycast
            || bits == 0x2001_0001_0000_0000_0000_0000_0000_0003 // DNS-SD SRP anycast
            || s[1] == 3 // AMT
            || (s[1] == 4 && s[2] == 0x112) // AS112-v6
            || (0x20..=0x3f).contains(&s[1]) // ORCHIDv2, DRIP
    }

    /// Check if hostname matches domain allowlist.
    fn check_domain_allowed(&self, host: &str, domains: &[String]) -> bool {
        for pattern in domains {
            let Ok(pattern) = Self::canonical_domain_pattern(pattern) else {
                continue;
            };
            if pattern.starts_with("*.") {
                // Wildcard subdomain: *.example.com matches sub.example.com
                let suffix = &pattern[1..]; // .example.com
                if host.ends_with(suffix) || host == &pattern[2..] {
                    return true;
                }
            } else if host == pattern {
                return true;
            }
        }
        false
    }

    /// Check if hostname looks like an ambiguous IP address.
    ///
    /// Some hostnames look like IP addresses but have leading zeros that
    /// different parsers interpret inconsistently:
    /// - "010.0.0.1": WHATWG sees hostname, POSIX sees octal 8.0.0.1, browsers see 10.0.0.1
    /// - "00000010.0.0.1": Similar ambiguity
    ///
    /// This function returns true if the hostname looks like an IP with
    /// leading zeros, which we block to fail closed against parser confusion.
    fn looks_like_ambiguous_ip(&self, host: &str) -> bool {
        // Check if it looks like a dotted-decimal IPv4 with leading zeros
        let parts: Vec<&str> = host.split('.').collect();

        // Must have exactly 4 parts to look like IPv4
        if parts.len() != 4 {
            return false;
        }

        // Check if all parts are numeric (could be ambiguous IP)
        let all_numeric = parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));

        if !all_numeric {
            return false;
        }

        // Check for leading zeros in any octet (ambiguous notation)
        for part in &parts {
            if part.len() > 1 && part.starts_with('0') {
                // This is ambiguous: "010" could be octal 8 or decimal 10
                return true;
            }
        }

        false
    }

    /// Check if a value satisfies the UrlSafe constraint.
    ///
    /// The value must be a string containing a URL.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        match value.as_str() {
            Some(url_str) => self.is_safe(url_str),
            None => Ok(false),
        }
    }

    /// Validate that `child` is a valid attenuation (child is more restrictive).
    ///
    /// A child UrlSafe is valid if it is at least as restrictive as the parent.
    pub fn validate_attenuation(&self, child: &UrlSafe) -> Result<()> {
        // Attenuation is only meaningful for well-formed policies. Validate
        // here as well as at authorization time so malformed wire-decoded Rust
        // values cannot be delegated and fail later in a surprising place.
        self.validate()?;
        child.validate()?;

        // Child schemes must be subset of parent
        for scheme in &child.schemes {
            if !self
                .schemes
                .iter()
                .any(|s| s.to_lowercase() == scheme.to_lowercase())
            {
                return Err(Error::MonotonicityViolation(format!(
                    "child scheme '{}' not in parent schemes",
                    scheme
                )));
            }
        }

        // Child cannot disable blocking if parent enables it
        if self.block_private && !child.block_private {
            return Err(Error::MonotonicityViolation(
                "cannot disable block_private".to_string(),
            ));
        }
        if self.block_loopback && !child.block_loopback {
            return Err(Error::MonotonicityViolation(
                "cannot disable block_loopback".to_string(),
            ));
        }
        if self.block_metadata && !child.block_metadata {
            return Err(Error::MonotonicityViolation(
                "cannot disable block_metadata".to_string(),
            ));
        }
        if self.block_reserved && !child.block_reserved {
            return Err(Error::MonotonicityViolation(
                "cannot disable block_reserved".to_string(),
            ));
        }
        if self.block_internal_tlds && !child.block_internal_tlds {
            return Err(Error::MonotonicityViolation(
                "cannot disable block_internal_tlds".to_string(),
            ));
        }

        // If parent has port allowlist, child must have it too (and be a subset).
        // A child with allow_ports: None is unrestricted — it must not widen a parent
        // that is restricted to specific ports.
        if let Some(ref parent_ports) = self.allow_ports {
            match &child.allow_ports {
                None => {
                    return Err(Error::MonotonicityViolation(
                        "child must have port allowlist if parent does".to_string(),
                    ));
                }
                Some(child_ports) => {
                    for cp in child_ports {
                        if !parent_ports.contains(cp) {
                            return Err(Error::MonotonicityViolation(format!(
                                "child port {} not in parent port allowlist",
                                cp
                            )));
                        }
                    }
                }
            }
        }

        // If parent has domain allowlist, child must have it too (and be subset)
        if let Some(ref parent_domains) = self.allow_domains {
            match &child.allow_domains {
                None => {
                    return Err(Error::MonotonicityViolation(
                        "child must have domain allowlist if parent does".to_string(),
                    ));
                }
                Some(child_domains) => {
                    // Each child domain must be covered by a parent domain pattern
                    for cd in child_domains {
                        let covered = parent_domains.iter().try_fold(false, |covered, pd| {
                            Ok::<_, Error>(covered || Self::domain_pattern_covers(pd, cd)?)
                        })?;
                        if !covered {
                            return Err(Error::MonotonicityViolation(format!(
                                "child domain '{}' not covered by parent allowlist",
                                cd
                            )));
                        }
                    }
                }
            }
        }

        // Child must preserve all parent deny_domains (can only add more)
        if let Some(ref parent_denied) = self.deny_domains {
            match &child.deny_domains {
                None => {
                    return Err(Error::MonotonicityViolation(
                        "child must have deny_domains if parent does".to_string(),
                    ));
                }
                Some(child_denied) => {
                    for pd in parent_denied {
                        // A child may preserve a parent denial with an equivalent
                        // canonical spelling or a broader wildcard denial.
                        let preserved = child_denied.iter().try_fold(false, |preserved, cd| {
                            Ok::<_, Error>(preserved || Self::domain_pattern_covers(cd, pd)?)
                        })?;
                        if !preserved {
                            return Err(Error::MonotonicityViolation(format!(
                                "child removes denied domain '{}' from parent",
                                pd
                            )));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

impl Default for UrlSafe {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for UrlSafe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut opts = Vec::new();
        if self.schemes != default_schemes() {
            opts.push(format!("schemes={:?}", self.schemes));
        }
        if let Some(ref domains) = self.allow_domains {
            opts.push(format!("allow_domains={:?}", domains));
        }
        if let Some(ref domains) = self.deny_domains {
            opts.push(format!("deny_domains={:?}", domains));
        }
        if !self.block_private {
            opts.push("block_private=false".to_string());
        }
        if !self.block_loopback {
            opts.push("block_loopback=false".to_string());
        }
        if !self.block_metadata {
            opts.push("block_metadata=false".to_string());
        }
        if self.block_internal_tlds {
            opts.push("block_internal_tlds=true".to_string());
        }

        if opts.is_empty() {
            write!(f, "UrlSafe()")
        } else {
            write!(f, "UrlSafe({})", opts.join(", "))
        }
    }
}

impl From<UrlSafe> for Constraint {
    fn from(u: UrlSafe) -> Self {
        Constraint::UrlSafe(u)
    }
}

// ============================================================================
// Shlex Constraint (Shell command safety)
// ============================================================================

/// Shell command safety constraint.
///
/// Validates that a command string is one allowlisted binary plus literal
/// arguments. Words follow POSIX shell rules: they end at unquoted spaces,
/// tabs, and operators, and `#` is an ordinary word character so operators
/// after `#` are still rejected. A quoted or escaped operator character is a
/// literal argument. `$` and backticks are rejected anywhere in the raw
/// command, including inside quotes and escapes.
///
/// Each `allow` entry matches the command word literally: `ls` matches `ls`
/// only (not `/usr/bin/ls`, `./ls`, or `/tmp/attacker/ls`), and any command
/// word containing `..` is rejected.
///
/// Every SDK calls [`crate::shell_words::check`]. There is no second evaluator.
///
/// # Wire Format
///
/// ```text
/// [128, { "allow": ["npm", "docker"] }]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Shlex {
    /// Allowed binary names or full paths. Literal strings only (no globs).
    pub allow: Vec<String>,
}

impl Shlex {
    /// Create a new Shlex constraint with the given binary allowlist.
    pub fn new(allow: Vec<impl Into<String>>) -> Self {
        Self {
            allow: allow.into_iter().map(Into::into).collect(),
        }
    }

    /// Whether `value` is a single allowlisted command with no shell operators.
    ///
    /// Non-strings, parse errors, control characters, and `$` / backticks
    /// return `Ok(false)`. See [`crate::shell_words::command_allowed`].
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        let Some(cmd) = value.as_str() else {
            return Ok(false);
        };
        Ok(crate::shell_words::command_allowed(&self.allow, cmd))
    }

    /// Validate that `child` is a valid attenuation (child is more restrictive).
    ///
    /// Pure set operation: child `allow` must be a subset of parent `allow`.
    pub fn validate_attenuation(&self, child: &Shlex) -> Result<()> {
        for bin in &child.allow {
            if !self.allow.contains(bin) {
                return Err(Error::MonotonicityViolation(format!(
                    "child allows binary '{}' not in parent allowlist",
                    bin
                )));
            }
        }

        Ok(())
    }
}

impl std::fmt::Display for Shlex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Shlex(allow={:?})", self.allow)
    }
}

impl From<Shlex> for Constraint {
    fn from(s: Shlex) -> Self {
        Constraint::Shlex(s)
    }
}

/// Whether URL text may be read with a different host by other URL parsers.
///
/// Constraints check the host the WHATWG parser (`url` crate) sees, while
/// the tool fetches with whatever client it uses. Those disagree on
/// backslashes (WHATWG treats `\` as `/` in special URLs; RFC 3986 clients
/// keep it in the authority), on characters WHATWG silently strips (tab,
/// CR, LF, leading and trailing C0 and space), on slash counts after the
/// scheme, and on which of several `@` ends the userinfo. Text with any of
/// these is refused rather than guessed at. A single `@` is unambiguous.
fn has_ambiguous_url_syntax(raw: &str) -> bool {
    if raw
        .chars()
        .any(|c| c == '\\' || c == ' ' || c.is_ascii_control())
    {
        return true;
    }
    let Some(scheme_end) = raw.find(':') else {
        return true;
    };
    let Some(rest) = raw[scheme_end + 1..].strip_prefix("//") else {
        return true;
    };
    if rest.starts_with('/') {
        return true;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..authority_end].matches('@').count() > 1
}

/// Simple URL decoding (handles percent-encoded characters).
fn urlencoding_decode(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '%' {
            // Try to read two hex digits
            let hex: String = chars.by_ref().take(2).collect();
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    result.push(byte as char);
                    continue;
                }
            }
            // Invalid encoding, keep as-is
            result.push('%');
            result.push_str(&hex);
        } else {
            result.push(c);
        }
    }

    result
}

// ============================================================================
// Contains Constraint (List must contain specified values)
// ============================================================================

/// Constraint that a list value must contain specified values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Contains {
    /// Values that must be present in the list.
    pub required: Vec<ConstraintValue>,
}

impl Contains {
    /// Create a new contains constraint.
    pub fn new(required: impl IntoIterator<Item = impl Into<ConstraintValue>>) -> Self {
        Self {
            required: required.into_iter().map(Into::into).collect(),
        }
    }

    /// Check if a list value contains all required values.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        let list = match value.as_list() {
            Some(l) => l,
            None => return Ok(false),
        };

        Ok(self.required.iter().all(|r| list.contains(r)))
    }

    /// Validate attenuation: child can require MORE values (stricter).
    pub fn validate_attenuation(&self, child: &Contains) -> Result<()> {
        // Child must contain all parent's required values (can add more)
        for v in &self.required {
            if !child.required.contains(v) {
                return Err(Error::RequiredValueRemoved {
                    value: format!("{:?}", v),
                });
            }
        }
        Ok(())
    }
}

impl From<Contains> for Constraint {
    fn from(c: Contains) -> Self {
        Constraint::Contains(c)
    }
}

// ============================================================================
// Subset Constraint (List must be subset of allowed values)
// ============================================================================

/// Constraint that a list value must be a subset of allowed values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Subset {
    /// Allowed values (superset).
    pub allowed: Vec<ConstraintValue>,
}

impl Subset {
    /// Create a new subset constraint.
    pub fn new(allowed: impl IntoIterator<Item = impl Into<ConstraintValue>>) -> Self {
        Self {
            allowed: allowed.into_iter().map(Into::into).collect(),
        }
    }

    /// Check if a list value is a subset of allowed values.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        let list = match value.as_list() {
            Some(l) => l,
            None => return Ok(false),
        };

        Ok(list.iter().all(|v| self.allowed.contains(v)))
    }

    /// Validate attenuation: child's allowed set must be ⊆ parent's allowed set.
    pub fn validate_attenuation(&self, child: &Subset) -> Result<()> {
        for v in &child.allowed {
            if !self.allowed.contains(v) {
                return Err(Error::MonotonicityViolation(format!(
                    "child allows {:?} which parent does not allow",
                    v
                )));
            }
        }
        Ok(())
    }
}

impl From<Subset> for Constraint {
    fn from(s: Subset) -> Self {
        Constraint::Subset(s)
    }
}

// ============================================================================
// Composite Constraints: All, Any, Not
// ============================================================================

/// All constraints must match (AND).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct All {
    pub constraints: Vec<Constraint>,
}

impl All {
    /// Create a new All constraint.
    pub fn new(constraints: impl IntoIterator<Item = Constraint>) -> Self {
        Self {
            constraints: constraints.into_iter().collect(),
        }
    }

    /// Check if all constraints match.
    ///
    /// An empty conjunction is invalid rather than vacuously true: it would
    /// accept every value while appearing to constrain the argument.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        if self.constraints.is_empty() {
            return Err(Error::Validation(
                "All constraint with an empty constraints array is invalid".to_string(),
            ));
        }
        for c in &self.constraints {
            if !c.matches(value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Validate attenuation: every parent clause must be subsumed by at least
    /// one child clause. A single child clause may cover several parent clauses;
    /// extra child clauses only narrow further. An empty `constraints` array is
    /// invalid in either position because an empty `All` is not a constraint.
    pub fn validate_attenuation(&self, child: &All) -> Result<()> {
        if self.constraints.is_empty() || child.constraints.is_empty() {
            return Err(Error::MonotonicityViolation(
                "All constraint with an empty constraints array is invalid".to_string(),
            ));
        }
        // Every parent constraint must appear in child
        for parent_c in &self.constraints {
            let found = child
                .constraints
                .iter()
                .any(|child_c| parent_c.validate_attenuation(child_c).is_ok());
            if !found {
                return Err(Error::MonotonicityViolation(
                    "child All must include all parent constraints".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl From<All> for Constraint {
    fn from(a: All) -> Self {
        Constraint::All(a)
    }
}

/// At least one constraint must match (OR).
///
/// Prefer the [`AnyOf`] alias in new code; it matches Python and TypeScript.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Any {
    pub constraints: Vec<Constraint>,
}

/// Canonical OR combinator name shared with Python `AnyOf` and TypeScript `anyOf`.
pub type AnyOf = Any;

impl Any {
    /// Create a new Any constraint.
    pub fn new(constraints: impl IntoIterator<Item = Constraint>) -> Self {
        Self {
            constraints: constraints.into_iter().collect(),
        }
    }

    /// Check if any constraint matches.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        for c in &self.constraints {
            if c.matches(value)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Validate attenuation: child's allowed set must be a subset of parent's.
    ///
    /// Every child branch must be coverable by at least one parent branch.
    /// This is the dual of `All::validate_attenuation`: `All` requires the
    /// child to preserve (and optionally add) all parent constraints, whereas
    /// `Any` requires the child to only retain alternatives the parent already
    /// permits.
    pub fn validate_attenuation(&self, child: &Any) -> Result<()> {
        if self.constraints.iter().any(Constraint::can_fail) && self != child {
            return Err(Error::MonotonicityViolation(
                "Any attenuation must preserve ordered alternatives that can fail".to_string(),
            ));
        }
        for child_c in &child.constraints {
            let covered = self
                .constraints
                .iter()
                .any(|parent_c| parent_c.validate_attenuation(child_c).is_ok());
            if !covered {
                return Err(Error::MonotonicityViolation(
                    "each Any branch in child must be a valid attenuation of some Any branch in parent".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl From<Any> for Constraint {
    fn from(a: Any) -> Self {
        Constraint::Any(a)
    }
}

/// Negation of a constraint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Not {
    pub constraint: Box<Constraint>,
}

impl Not {
    /// Create a new Not constraint.
    pub fn new(constraint: Constraint) -> Self {
        Self {
            constraint: Box::new(constraint),
        }
    }

    /// Check if the inner constraint does NOT match.
    ///
    /// A value of a kind the inner constraint cannot judge does not pass:
    /// `Not(Regex("rm"))` rejects a list or a number as well as `"rm -rf"`.
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        let kinds = self.constraint.value_kinds()?;
        // Even off-kind values must not hide an evaluation error that an
        // enclosing negation could otherwise turn into an allow.
        let matched = self.constraint.matches_for_negation(value)?;
        Ok(kinds.accepts(value) && !matched)
    }

    /// Validate attenuation for `Not` constraints.
    ///
    /// `Not(child_inner)` is a valid attenuation of `Not(parent_inner)` when the
    /// child's accepted set is a subset of the parent's:
    ///
    ///   accepted(Not(X)) = kinds(X) \ accepted(X)
    ///
    /// A sufficient condition for child ⊆ parent is:
    ///
    ///   kinds(child_inner) ⊆ kinds(parent_inner), and
    ///   accepted(parent_inner) ⊆ accepted(child_inner).
    ///
    /// The child inner constraint must be at least as permissive within the
    /// parent's kinds, without adding a new kind under negation. The positive
    /// attenuation check therefore runs in the reverse direction.
    ///
    /// Examples:
    ///   Not(Exact("admin")) → Not(Exact("admin"))           — identity, valid
    ///   Not(Exact("admin")) → Not(OneOf(["admin","root"]))  — child inner is wider → valid
    ///   Not(OneOf(["admin","root"])) → Not(Exact("admin"))  — child inner is narrower → invalid
    pub fn validate_attenuation(&self, child: &Not) -> Result<()> {
        // A negation only admits values of kinds its inner constraint can
        // judge, so a child whose inner constraint judges more kinds would
        // admit values the parent rejects. `Not(Wildcard)` admits nothing.
        if !matches!(*child.constraint, Constraint::Wildcard(_))
            && !self
                .constraint
                .value_kinds()?
                .contains(child.constraint.value_kinds()?)
        {
            return Err(Error::MonotonicityViolation(
                "Not attenuation requires the child inner constraint to judge only kinds of \
                 value the parent inner constraint judges"
                    .to_string(),
            ));
        }
        if !matches!(*child.constraint, Constraint::Wildcard(_))
            && !child
                .constraint
                .preserves_negation_errors_of(&self.constraint)
        {
            return Err(Error::MonotonicityViolation(
                "Not attenuation must preserve potentially failing inner rules".to_string(),
            ));
        }
        // Direction is inverted: child_inner must be at least as permissive as parent_inner.
        child
            .constraint
            .validate_attenuation(&self.constraint)
            .map_err(|_| {
                Error::MonotonicityViolation(
                    "Not attenuation requires child inner constraint to be at least as permissive \
                     as parent inner (direction is inverted for negation)"
                        .to_string(),
                )
            })
    }
}

impl From<Not> for Constraint {
    fn from(n: Not) -> Self {
        Constraint::Not(n)
    }
}

// ============================================================================
// CEL Expression Constraint
// ============================================================================

/// CEL (Common Expression Language) constraint.
///
/// CEL allows complex, composable expressions for authorization logic.
/// Expressions are compiled and cached for performance.
///
/// # Optional Feature
///
/// Requires the `cel` feature flag. Without this feature, expressions can be
/// deserialized but will fail verification with `FeatureNotEnabled`.
///
/// ```toml
/// tenuo = { version = "0.1", features = ["cel"] }
/// ```
///
/// # Example
///
/// ```rust,ignore
/// // Simple comparison
/// CelConstraint::new("amount < 10000")
///
/// // Complex logic with approval
/// CelConstraint::new("amount < 10000 || (amount < 100000 && approver != '')")
///
/// // List membership
/// CelConstraint::new("'admin' in roles")
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CelConstraint {
    /// The CEL expression as a string.
    pub expression: String,
    /// Optional parent expression for attenuation tracking.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_expression: Option<String>,
}

impl CelConstraint {
    /// Create a new CEL constraint.
    ///
    /// The expression will be compiled and validated on first use.
    pub fn new(expression: impl Into<String>) -> Self {
        Self {
            expression: expression.into(),
            parent_expression: None,
        }
    }

    /// Create an attenuated CEL constraint from a parent.
    ///
    /// The child expression is automatically formatted as:
    /// `(parent_expression) && (new_predicate)`
    ///
    /// The additional predicate is wrapped in parentheses to prevent
    /// operator precedence attacks with `||`.
    pub fn attenuate(parent: &CelConstraint, additional_predicate: &str) -> Self {
        Self {
            expression: format!("({}) && ({})", parent.expression, additional_predicate),
            parent_expression: Some(parent.expression.clone()),
        }
    }

    /// Validate the CEL expression syntax.
    ///
    /// This compiles the expression without evaluating it.
    pub fn validate(&self) -> Result<()> {
        crate::cel::compile(&self.expression)?;
        Ok(())
    }

    /// Check if a value satisfies the CEL expression.
    ///
    /// For object values, each field becomes a top-level variable.
    /// For primitive values, the value is available as `value`.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let cel = CelConstraint::new("amount < 10000");
    /// let value = ConstraintValue::Object(/* {"amount": 5000} */);
    /// assert!(cel.matches(&value)?);
    /// ```
    pub fn matches(&self, value: &ConstraintValue) -> Result<bool> {
        crate::cel::evaluate_with_value_context(&self.expression, value)
    }

    /// Evaluate with additional context variables.
    pub fn matches_with_context(
        &self,
        value: &ConstraintValue,
        context: &HashMap<String, ConstraintValue>,
    ) -> Result<bool> {
        crate::cel::evaluate(&self.expression, value, context)
    }

    /// Validate that `child` is a valid attenuation.
    ///
    /// Child CEL constraints must take the form: `(parent_expression) && (new_predicate)`
    ///
    /// This ensures monotonicity: the child can only add restrictions, not remove them.
    /// Whitespace variations are allowed (e.g., `&&` vs ` && `).
    ///
    /// The remainder after `&&` MUST be wrapped in parentheses to prevent
    /// operator precedence attacks. Without parens, `(parent) && x || y`
    /// parses as `((parent) && x) || y`, which is NOT a subset of `parent`.
    ///
    /// # Security Note on Monotonicity
    /// Tenuo currently enforces **Syntactic Monotonicity** for CEL, not Semantic Monotonicity.
    ///
    /// - **Allowed**: `(parent) && (new_check)` (Syntactically stricter)
    /// - **Rejected**: `stricter_check` (Semantically stricter but not syntactically derived)
    /// - **Rejected**: `(parent) && x || y` (Precedence bypass: `||` escapes conjunction)
    ///
    /// Example:
    /// - Parent: `net.in_cidr(ip, '10.0.0.0/8')`
    /// - Child: `net.in_cidr(ip, '10.1.0.0/16')` -> **REJECTED** (cannot prove subset)
    /// - Child: `(net.in_cidr(ip, '10.0.0.0/8')) && (net.in_cidr(ip, '10.1.0.0/16'))` -> **ALLOWED**
    /// - Child: `(net.in_cidr(ip, '10.0.0.0/8')) && true || false` -> **REJECTED** (no parens)
    ///
    /// The textual shape check below ignores whitespace everywhere, including
    /// inside string literals, so on its own it would accept a child whose
    /// parent clause has different literals. The parsed-expression check is
    /// what proves the child's left operand is the parent expression.
    pub fn validate_attenuation(&self, child: &CelConstraint) -> Result<()> {
        if child.expression == self.expression {
            return Ok(());
        }
        let shape_error = || {
            Error::MonotonicityViolation(format!(
                "child CEL must be '({}) && (<predicate>)', got '{}'",
                self.expression, child.expression
            ))
        };

        // Same expression up to formatting is valid.
        if normalize_cel_whitespace(&child.expression) == normalize_cel_whitespace(&self.expression)
        {
            return if crate::cel::is_conjunctive_attenuation(&self.expression, &child.expression)? {
                Ok(())
            } else {
                Err(shape_error())
            };
        }

        // Child must be a conjunction with parent: (parent) && (extra)
        let child_normalized = normalize_cel_whitespace(&child.expression);
        let parent_normalized = normalize_cel_whitespace(&self.expression);
        let expected_prefix = format!("({})&&", parent_normalized);

        if !child_normalized.starts_with(&expected_prefix) {
            return Err(shape_error());
        }

        // Extract the remainder after "(parent)&&"
        let remainder = &child_normalized[expected_prefix.len()..];

        // The remainder MUST be wrapped in balanced parentheses.
        // Without this, `(parent) && x || y` parses as `((parent) && x) || y`
        // due to && binding tighter than ||, which is NOT a subset of parent.
        if !has_balanced_outer_parens(remainder) {
            return Err(Error::MonotonicityViolation(format!(
                "child CEL predicate must be parenthesized: '({}) && (<predicate>)', got '({}) && {}'",
                self.expression, self.expression, remainder
            )));
        }

        // Validate the child expression compiles
        child.validate()?;

        // The left operand must be the parent expression itself, compared as
        // parsed CEL rather than as whitespace-stripped text.
        if !crate::cel::is_conjunctive_attenuation(&self.expression, &child.expression)? {
            return Err(shape_error());
        }

        Ok(())
    }
}

/// Normalize CEL expression whitespace for comparison.
/// Removes spaces around operators to allow flexible formatting.
fn normalize_cel_whitespace(expr: &str) -> String {
    expr.split_whitespace().collect::<Vec<_>>().join("")
}

/// Check that a string is wrapped in balanced outer parentheses.
///
/// Returns true if `s` starts with `(`, ends with `)`, and the opening
/// paren's matching close is the final character (not an inner group).
///
/// Examples:
/// - `"(x>0)"` -> true
/// - `"(x>0)&&(y<10)"` -> false (closing paren of first group is not at end)
/// - `"x>0"` -> false (no outer parens)
/// - `"(x>0)||(y<10)"` -> false
fn has_balanced_outer_parens(s: &str) -> bool {
    if !s.starts_with('(') || !s.ends_with(')') {
        return false;
    }
    let mut depth = 0i32;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && i != s.len() - 1 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

impl From<CelConstraint> for Constraint {
    fn from(c: CelConstraint) -> Self {
        Constraint::Cel(c)
    }
}

// ============================================================================
// Constraint Set
// ============================================================================

// Identify the error actually returned by evaluation, rather than any invalid
// configuration in an unreached branch. UrlSafe domain validation produces
// configuration-specific reasons; UrlPattern runtime parsing does not. Compare
// both fields exactly, keeping them out of the rendered diagnostic. Only policy
// validation is repeated here, never matching or CEL evaluation.
fn is_url_configuration_error(constraint: &Constraint, url: &str, reason: &str) -> bool {
    match constraint {
        Constraint::UrlSafe(rule) => matches!(
            rule.validate(),
            Err(Error::InvalidUrl { url: config_url, reason: config_reason })
                if config_url == url && config_reason == reason
        ),
        Constraint::All(all) => all
            .constraints
            .iter()
            .any(|rule| is_url_configuration_error(rule, url, reason)),
        Constraint::Any(any) => any
            .constraints
            .iter()
            .any(|rule| is_url_configuration_error(rule, url, reason)),
        Constraint::Not(not) => is_url_configuration_error(&not.constraint, url, reason),
        _ => false,
    }
}

/// Why `value` fails `constraint`, in words that name neither the value nor
/// the constraint's settings. Diagnostics reach logs, audit events and remote
/// callers, so this says which rule failed, never what the limits are.
fn mismatch_reason(constraint: &Constraint, value: &ConstraintValue) -> &'static str {
    use std::cmp::Ordering::{Equal, Greater, Less};

    // Negations use a deliberately narrower domain than their positive rule.
    // In particular, Subpath accepts lists positively but Not(Subpath) does not.
    // Keep these diagnostics separate from the authorization domain calculation.
    if matches!(constraint, Constraint::Not(_) | Constraint::NotOneOf(_)) {
        if matches!(value, ConstraintValue::Float(f) if !f.is_finite()) {
            return "value is not a finite number";
        }
        if let Ok(kinds) = constraint.value_kinds() {
            if !kinds.accepts(value) {
                return "value is the wrong type";
            }
        }
    }
    if let (Constraint::Subpath(_), ConstraintValue::List(items)) = (constraint, value) {
        return if items
            .iter()
            .any(|item| !matches!(item, ConstraintValue::String(_)))
        {
            "value contains an item of the wrong type"
        } else {
            "value is not a path inside the allowed directory"
        };
    }

    // Positive equality compares non-finite floats too. Diagnostic shapes
    // describe the value's type, not the admissible domain of a negation.
    let shape = |value: &ConstraintValue| match value {
        ConstraintValue::Float(_) => ValueKinds::NUMBER,
        _ => ValueKinds::of(value),
    };
    let kinds = match constraint {
        Constraint::Exact(exact) => Some(shape(&exact.value)),
        Constraint::OneOf(one_of) => {
            if one_of.values.is_empty() {
                return "value is not one of the allowed values";
            }
            Some(
                one_of
                    .values
                    .iter()
                    .fold(ValueKinds::NONE, |kinds, value| kinds.union(shape(value))),
            )
        }
        Constraint::Pattern(_)
        | Constraint::Regex(_)
        | Constraint::Cidr(_)
        | Constraint::UrlPattern(_)
        | Constraint::UrlSafe(_)
        | Constraint::Subpath(_)
        | Constraint::Shlex(_) => Some(ValueKinds::STRING),
        Constraint::Contains(_) | Constraint::Subset(_) => Some(ValueKinds::LIST),
        _ => None,
    };
    if let Some(kinds) = kinds {
        if !kinds.contains(shape(value)) {
            return "value is the wrong type";
        }
    }

    match constraint {
        Constraint::Range(r) => {
            // Positive ranges compare infinities against their bounds. The
            // finite-only negation domain must not classify them as off-kind.
            if !matches!(
                value,
                ConstraintValue::Integer(_) | ConstraintValue::Float(_)
            ) {
                return "value is the wrong type";
            }
            let order = |bound: f64| match value {
                ConstraintValue::Integer(i) => compare_integer_to_float(*i, bound),
                ConstraintValue::Float(f) => f.partial_cmp(&bound),
                _ => None,
            };
            if let Some(min) = r.min {
                match order(min) {
                    Some(Less) => return "value is below the allowed minimum",
                    Some(Equal) if !r.min_inclusive => return "value equals the excluded minimum",
                    None => return "value is not a number",
                    _ => {}
                }
            }
            if let Some(max) = r.max {
                match order(max) {
                    Some(Greater) => return "value is above the allowed maximum",
                    Some(Equal) if !r.max_inclusive => return "value equals the excluded maximum",
                    None => return "value is not a number",
                    _ => {}
                }
            }
            "value is not a number"
        }
        Constraint::Exact(_) => "value is not the allowed value",
        Constraint::OneOf(_) => "value is not one of the allowed values",
        Constraint::NotOneOf(_) => "value is one of the excluded values",
        Constraint::Pattern(_) | Constraint::Regex(_) => "value does not match the allowed pattern",
        Constraint::Cidr(_) => "value is not an address in the allowed network",
        Constraint::UrlPattern(_) => "value is not a URL the pattern allows",
        Constraint::UrlSafe(_) => "value is not a URL the safety rules allow",
        Constraint::Subpath(_) => "value is not a path inside the allowed directory",
        Constraint::Shlex(_) => "value is not a command the rules allow",
        Constraint::Contains(_) => "value is missing a required item",
        Constraint::Subset(_) => "value has an item that is not allowed",
        Constraint::All(_) => "value fails one of the combined constraints",
        Constraint::Any(_) => "value matches none of the allowed alternatives",
        Constraint::Not(_) => "value matches an excluded constraint",
        Constraint::Cel(_) => "value is rejected by the CEL expression",
        Constraint::Wildcard(_) | Constraint::Unknown { .. } => "value does not match constraint",
    }
}

/// Stable category for a constraint diagnostic.
///
/// Diagnostics are non-authoritative explanations. Authorization continues to
/// use [`ConstraintSet::matches`], which consumes the same diagnostic result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintViolationKind {
    /// The warrant does not authorize the requested tool.
    ToolNotAuthorized,
    /// Closed-world checking rejected an undeclared argument field.
    UnknownField,
    /// A field declared by the capability was absent.
    MissingRequired,
    /// A supplied value did not satisfy its declared constraint.
    ConstraintMismatch,
}

impl ConstraintViolationKind {
    /// Stable machine-readable name used by SDK bindings.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolNotAuthorized => "tool_not_authorized",
            Self::UnknownField => "unknown_field",
            Self::MissingRequired => "missing_required",
            Self::ConstraintMismatch => "constraint_mismatch",
        }
    }
}

/// One field-level constraint diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConstraintViolation {
    /// Argument field, or `"tool"` for a tool-level denial.
    pub field: String,
    /// Stable machine-readable category.
    pub kind: ConstraintViolationKind,
    /// Human-readable explanation. Callers should branch on [`Self::kind`].
    pub reason: String,
}

/// Structured, deterministic result of non-authoritative constraint preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConstraintDiagnostics {
    /// Whether the evaluated constraint set rejects undeclared fields.
    pub closed_world: bool,
    /// All violations, ordered deterministically by category and field name.
    pub violations: Vec<ConstraintViolation>,
}

impl ConstraintDiagnostics {
    /// True when no constraint violations were found.
    pub fn is_satisfied(&self) -> bool {
        self.violations.is_empty()
    }

    pub(crate) fn tool_not_authorized(tool: &str) -> Self {
        Self {
            closed_world: false,
            violations: vec![ConstraintViolation {
                field: "tool".to_string(),
                kind: ConstraintViolationKind::ToolNotAuthorized,
                reason: format!("warrant does not authorize tool '{tool}'"),
            }],
        }
    }
}

/// Helper for serde skip_serializing_if
fn is_false(b: &bool) -> bool {
    !*b
}

/// A set of constraints keyed by field name.
///
/// Uses BTreeMap for deterministic serialization order (canonical CBOR).
/// This ensures consistent warrant IDs regardless of insertion order.
///
/// # Zero-Trust Unknown Fields
///
/// When any constraint is defined, the constraint set operates in "closed-world"
/// mode by default: arguments not explicitly constrained are rejected.
///
/// - No constraints (empty set) -> OPEN: any arguments allowed
/// - Any constraint defined -> CLOSED: unknown fields rejected
/// - `allow_unknown=true` -> Explicit opt-out from closed-world
///
/// Use `Wildcard` constraint to allow any value for a specific field while
/// still operating in closed-world mode for other fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(try_from = "ConstraintSetWire")]
pub struct ConstraintSet {
    constraints: BTreeMap<String, Constraint>,
    /// When true, arguments not listed in constraints are allowed.
    /// When false (default), unknown arguments are rejected if any constraints exist.
    #[serde(default, skip_serializing_if = "is_false")]
    allow_unknown: bool,
    /// Declared arguments that may be absent. Present values are still constrained.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    optional_fields: BTreeSet<String>,
}

// Keep malformed optional declarations out of the engine, including declarations
// naming fields absent from the constraint map. All nested constraints retain
// their own strict deserializers.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConstraintSetWire {
    constraints: BTreeMap<String, Constraint>,
    #[serde(default)]
    allow_unknown: bool,
    #[serde(default)]
    optional_fields: BTreeSet<String>,
}

impl TryFrom<ConstraintSetWire> for ConstraintSet {
    type Error = String;

    fn try_from(wire: ConstraintSetWire) -> std::result::Result<Self, Self::Error> {
        for field in &wire.optional_fields {
            if !wire.constraints.contains_key(field) {
                return Err(format!("optional field '{field}' has no constraint"));
            }
        }
        Ok(Self {
            constraints: wire.constraints,
            allow_unknown: wire.allow_unknown,
            optional_fields: wire.optional_fields,
        })
    }
}

impl ConstraintSet {
    /// Create a new empty constraint set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a constraint for a field.
    pub fn insert(&mut self, field: impl Into<String>, constraint: impl Into<Constraint>) {
        let field = field.into();
        self.optional_fields.remove(&field);
        self.constraints.insert(field, constraint.into());
    }

    /// Add an argument that may be absent, but must satisfy `constraint` when present.
    ///
    /// Explicit null is a present value. This does not validate tool defaults:
    /// normalize defaults before authorization if the policy must constrain them.
    pub fn insert_optional(&mut self, field: impl Into<String>, constraint: impl Into<Constraint>) {
        let field = field.into();
        self.optional_fields.insert(field.clone());
        self.constraints.insert(field, constraint.into());
    }

    /// Whether a declared argument may be absent.
    pub fn is_optional(&self, field: &str) -> bool {
        self.optional_fields.contains(field)
    }

    /// Iterate over declared optional argument names in deterministic order.
    pub fn optional_fields(&self) -> impl Iterator<Item = &str> {
        self.optional_fields.iter().map(String::as_str)
    }

    /// Get a constraint for a field.
    pub fn get(&self, field: &str) -> Option<&Constraint> {
        self.constraints.get(field)
    }

    /// Check if unknown arguments are allowed.
    ///
    /// When `false` (default) and constraints exist, unknown arguments are rejected.
    /// When `true`, unknown arguments pass through even when constraints exist.
    pub fn allow_unknown(&self) -> bool {
        self.allow_unknown
    }

    /// Set whether unknown arguments are allowed.
    ///
    /// Use this to explicitly opt-out of zero-trust mode when you want to
    /// constrain some fields but allow others to pass through unchecked.
    pub fn set_allow_unknown(&mut self, allow: bool) {
        self.allow_unknown = allow;
    }

    /// Validate that all constraints in this set have acceptable nesting depth.
    ///
    /// Call this after deserialization to prevent stack overflow attacks
    /// from deeply nested constraints.
    pub fn validate_depth(&self) -> Result<()> {
        for constraint in self.constraints.values() {
            constraint.validate_depth()?;
        }
        Ok(())
    }

    /// Check if all constraints are satisfied by the given arguments.
    ///
    /// # Zero-Trust Behavior
    ///
    /// - If no constraints exist: all arguments are allowed (open-world)
    /// - If any constraint exists and `allow_unknown=false`: unknown arguments rejected
    /// - If any constraint exists and `allow_unknown=true`: unknown arguments allowed
    pub fn matches(&self, args: &HashMap<String, ConstraintValue>) -> Result<()> {
        let diagnostics = self.diagnose(args)?;
        if let Some(violation) = diagnostics.violations.into_iter().next() {
            return Err(Error::ConstraintNotSatisfied {
                field: violation.field,
                reason: violation.reason,
            });
        }
        Ok(())
    }

    /// Diagnose all constraint failures without performing authorization.
    ///
    /// This is intended for developer-facing preflight and error rendering.
    /// It does not verify signatures, expiry, revocation, approvals, or PoP and
    /// must never be treated as an authorization verdict.
    ///
    /// Results contain field names but never argument values. Unknown fields
    /// are reported first in lexical order, followed by declared fields in the
    /// constraint set's canonical order.
    pub fn diagnose(
        &self,
        args: &HashMap<String, ConstraintValue>,
    ) -> Result<ConstraintDiagnostics> {
        let closed_world = !self.constraints.is_empty() && !self.allow_unknown;
        let mut violations = Vec::new();

        if closed_world {
            let mut unknown_fields: Vec<_> = args
                .keys()
                .filter(|field| !self.constraints.contains_key(*field))
                .cloned()
                .collect();
            unknown_fields.sort();
            violations.extend(unknown_fields.into_iter().map(|field| ConstraintViolation {
                field,
                kind: ConstraintViolationKind::UnknownField,
                reason: "unknown field not allowed (zero-trust mode)".to_string(),
            }));
        }

        for (field, constraint) in &self.constraints {
            if self.is_optional(field) {
                constraint.validate_optional_support()?;
            }
            let Some(value) = args.get(field) else {
                if self.is_optional(field) {
                    continue;
                }
                violations.push(ConstraintViolation {
                    field: field.clone(),
                    kind: ConstraintViolationKind::MissingRequired,
                    reason: "missing required argument".to_string(),
                });
                continue;
            };

            let reason = match constraint.matches(value) {
                Ok(true) => continue,
                Ok(false) => mismatch_reason(constraint, value),
                // Preserve parser failure context, including under negation:
                // an invalid input did not match an excluded rule. Never copy
                // the parser error's argument value into diagnostics.
                Err(Error::InvalidIpAddress { .. }) => "value is not a valid IP address",
                Err(Error::InvalidUrl { url, reason }) => {
                    if is_url_configuration_error(constraint, &url, &reason) {
                        "constraint has invalid URL configuration"
                    } else {
                        "value is not a valid URL"
                    }
                }
                Err(error) => return Err(error),
            };
            violations.push(ConstraintViolation {
                field: field.clone(),
                kind: ConstraintViolationKind::ConstraintMismatch,
                reason: reason.to_string(),
            });
        }

        Ok(ConstraintDiagnostics {
            closed_world,
            violations,
        })
    }

    /// True when arguments this set does not declare are admitted: it is
    /// empty, or `allow_unknown` is set.
    fn admits_undeclared(&self) -> bool {
        self.constraints.is_empty() || self.allow_unknown
    }

    /// Validate that `child` is a valid attenuation of this constraint set:
    /// every invocation `child` admits is one this set admits.
    ///
    /// # Monotonicity Rules
    ///
    /// - A child admits undeclared arguments only if the parent does.
    /// - Each argument the child declares is one the parent declares, with a
    ///   constraint at least as narrow, or one the parent leaves undeclared
    ///   and admits.
    /// - Optional arguments may become required; required arguments cannot
    ///   become optional.
    /// - The child declares every argument the parent requires. It may leave
    ///   out one the parent marks optional, provided the child admits no
    ///   undeclared arguments: the child then refuses that argument, which
    ///   the parent allowed to be absent.
    pub fn validate_attenuation(&self, child: &ConstraintSet) -> Result<()> {
        if child.admits_undeclared() && !self.admits_undeclared() {
            return Err(Error::MonotonicityViolation(
                "child cannot admit undeclared arguments when the parent does not".to_string(),
            ));
        }

        for (field, parent_constraint) in &self.constraints {
            if self.is_optional(field) {
                // Neither requiring the argument nor leaving it out may revive
                // a parent policy that refuses every invocation because its
                // predicate is unsupported.
                parent_constraint.validate_optional_support()?;
            }
            let Some(child_constraint) = child.constraints.get(field) else {
                if self.is_optional(field) && !child.admits_undeclared() {
                    continue;
                }
                return Err(Error::MonotonicityViolation(format!(
                    "child is missing constraint for field '{}' that parent has",
                    field
                )));
            };

            if !self.is_optional(field) && child.is_optional(field) {
                return Err(Error::MonotonicityViolation(format!(
                    "child cannot make required argument '{field}' optional"
                )));
            }
            parent_constraint.validate_attenuation(child_constraint)?;
        }

        // A parent that admits no undeclared arguments refuses any the child
        // adds, so the child would admit invocations the parent does not.
        if !self.admits_undeclared() {
            for key in child.constraints.keys() {
                if !self.constraints.contains_key(key) {
                    return Err(Error::MonotonicityViolation(format!(
                        "child adds argument key '{}' not present in parent's \
                         non-empty constraint map (keyset identity, I4)",
                        key
                    )));
                }
            }
        }

        Ok(())
    }

    /// Iterate over all constraints.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Constraint)> {
        self.constraints.iter()
    }

    /// Check if the constraint set is empty.
    pub fn is_empty(&self) -> bool {
        self.constraints.is_empty()
    }

    /// Get the number of constraints.
    pub fn len(&self) -> usize {
        self.constraints.len()
    }
}

/// Validate that a child's tool map attenuates its parent's.
///
/// A tool resolves to its own entry, or to the `*` entry when it has none.
/// So a child's `*` entry governs every tool the child does not name, and
/// must stay within what the parent allows for each of those tools.
///
/// `noun` names the parent map in errors ("tools" or "capabilities").
pub(crate) fn validate_tool_map_attenuation(
    parent: &BTreeMap<String, ConstraintSet>,
    child: &BTreeMap<String, ConstraintSet>,
    noun: &str,
) -> Result<()> {
    for (tool, child_constraints) in child {
        let parent_constraints = parent
            .get(tool)
            .or_else(|| parent.get("*"))
            .ok_or_else(|| {
                Error::MonotonicityViolation(format!("tool '{}' not in parent's {}", tool, noun))
            })?;
        parent_constraints.validate_attenuation(child_constraints)?;
    }

    if let Some(child_wildcard) = child.get("*") {
        for (tool, parent_constraints) in parent {
            if tool == "*" || child.contains_key(tool) {
                continue;
            }
            parent_constraints
                .validate_attenuation(child_wildcard)
                .map_err(|e| {
                    Error::MonotonicityViolation(format!(
                        "the child's '*' entry would widen tool '{}': {}",
                        tool, e
                    ))
                })?;
        }
    }

    Ok(())
}

impl FromIterator<(String, Constraint)> for ConstraintSet {
    fn from_iter<T: IntoIterator<Item = (String, Constraint)>>(iter: T) -> Self {
        Self {
            constraints: iter.into_iter().collect(),
            allow_unknown: false,
            optional_fields: BTreeSet::new(),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // -------------------------------------------------------------------------
    // Pattern (Glob) Tests - Comprehensive
    // -------------------------------------------------------------------------

    #[test]
    fn test_pattern_suffix_wildcard() {
        // Suffix wildcard: staging-*
        let pattern = Pattern::new("staging-*").unwrap();
        assert!(pattern.matches(&"staging-web".into()).unwrap());
        assert!(pattern.matches(&"staging-api".into()).unwrap());
        assert!(pattern.matches(&"staging-".into()).unwrap()); // Empty suffix ok
        assert!(!pattern.matches(&"prod-web".into()).unwrap());
        assert!(!pattern.matches(&"Staging-web".into()).unwrap()); // Case sensitive
    }

    #[test]
    fn test_pattern_prefix_wildcard() {
        // Prefix wildcard: *@company.com
        let pattern = Pattern::new("*@company.com").unwrap();
        assert!(pattern.matches(&"cfo@company.com".into()).unwrap());
        assert!(pattern.matches(&"alice@company.com".into()).unwrap());
        assert!(pattern.matches(&"@company.com".into()).unwrap()); // Empty prefix ok
        assert!(!pattern.matches(&"hacker@evil.com".into()).unwrap());
        assert!(!pattern.matches(&"cfo@company.com.evil.com".into()).unwrap());
    }

    #[test]
    fn test_pattern_middle_wildcard() {
        // Middle wildcard: /data/*/file.txt
        let pattern = Pattern::new("/data/*/file.txt").unwrap();
        assert!(pattern.matches(&"/data/reports/file.txt".into()).unwrap());
        assert!(pattern.matches(&"/data/x/file.txt".into()).unwrap());
        assert!(!pattern.matches(&"/data/reports/other.txt".into()).unwrap());
        assert!(!pattern.matches(&"/data/file.txt".into()).unwrap()); // Missing middle segment
    }

    #[test]
    fn test_pattern_multiple_wildcards() {
        // Multiple wildcards: /*/reports/*.pdf
        let pattern = Pattern::new("/*/reports/*.pdf").unwrap();
        assert!(pattern.matches(&"/data/reports/q3.pdf".into()).unwrap());
        assert!(pattern.matches(&"/home/reports/annual.pdf".into()).unwrap());
        assert!(!pattern.matches(&"/data/reports/q3.txt".into()).unwrap());
        assert!(!pattern.matches(&"/data/other/q3.pdf".into()).unwrap());
    }

    #[test]
    fn test_pattern_bidirectional_wildcard() {
        // Bidirectional wildcard: *mid*
        let pattern = Pattern::new("*-prod-*").unwrap();
        assert!(pattern.matches(&"db-prod-primary".into()).unwrap());
        assert!(pattern.matches(&"cache-prod-replica".into()).unwrap());
        assert!(pattern.matches(&"-prod-".into()).unwrap()); // Minimal match
        assert!(!pattern.matches(&"db-staging-primary".into()).unwrap());
        assert!(!pattern.matches(&"prod-only".into()).unwrap()); // Missing prefix wildcard match

        // Another example: *safe*
        let pattern = Pattern::new("*safe*").unwrap();
        assert!(pattern.matches(&"unsafe".into()).unwrap());
        assert!(pattern.matches(&"safeguard".into()).unwrap());
        assert!(pattern.matches(&"is-safe-mode".into()).unwrap());
        assert!(!pattern.matches(&"danger".into()).unwrap());
    }

    #[test]
    fn test_pattern_bidirectional_attenuation() {
        let parent = Pattern::new("*-prod-*").unwrap();

        // Same pattern: OK (equality)
        let child_same = Pattern::new("*-prod-*").unwrap();
        assert!(parent.validate_attenuation(&child_same).is_ok());

        // Different pattern: REJECTED (even if logically narrower)
        // This is conservative behavior - subset checking is undecidable
        let child_prefix = Pattern::new("db-prod-*").unwrap();
        assert!(parent.validate_attenuation(&child_prefix).is_err());

        let child_suffix = Pattern::new("*-prod-primary").unwrap();
        assert!(parent.validate_attenuation(&child_suffix).is_err());

        let child_exact = Pattern::new("db-prod-primary").unwrap();
        assert!(parent.validate_attenuation(&child_exact).is_err());
    }

    #[test]
    fn test_pattern_complex_attenuation() {
        // Test middle wildcard (Complex type)
        let parent = Pattern::new("/data/*/file.txt").unwrap();

        // Same pattern: OK
        let child_same = Pattern::new("/data/*/file.txt").unwrap();
        assert!(parent.validate_attenuation(&child_same).is_ok());

        // Different pattern: REJECTED
        let child_different = Pattern::new("/data/reports/file.txt").unwrap();
        assert!(parent.validate_attenuation(&child_different).is_err());
    }

    #[test]
    fn test_pattern_single_wildcard() {
        // Single wildcard matches anything
        let pattern = Pattern::new("*").unwrap();
        assert!(pattern.matches(&"anything".into()).unwrap());
        assert!(pattern.matches(&"".into()).unwrap());
        assert!(pattern.matches(&"foo/bar/baz".into()).unwrap());
    }

    #[test]
    fn test_pattern_question_mark() {
        // ? matches single character
        let pattern = Pattern::new("file?.txt").unwrap();
        assert!(pattern.matches(&"file1.txt".into()).unwrap());
        assert!(pattern.matches(&"fileA.txt".into()).unwrap());
        assert!(!pattern.matches(&"file12.txt".into()).unwrap());
        assert!(!pattern.matches(&"file.txt".into()).unwrap());
    }

    #[test]
    fn test_pattern_character_class() {
        // Character class [abc]
        let pattern = Pattern::new("env-[psd]*").unwrap(); // prod, staging, dev
        assert!(pattern.matches(&"env-prod".into()).unwrap());
        assert!(pattern.matches(&"env-staging".into()).unwrap());
        assert!(pattern.matches(&"env-dev".into()).unwrap());
        assert!(!pattern.matches(&"env-test".into()).unwrap()); // t not in [psd]
    }

    #[test]
    fn test_pattern_no_wildcard() {
        // No wildcard = exact match
        let pattern = Pattern::new("/data/file.txt").unwrap();
        assert!(pattern.matches(&"/data/file.txt".into()).unwrap());
        assert!(!pattern.matches(&"/data/other.txt".into()).unwrap());
    }

    #[test]
    fn test_regex_matches() {
        let regex = RegexConstraint::new(r"^prod-[a-z]+$").unwrap();
        assert!(regex.matches(&"prod-web".into()).unwrap());
        assert!(regex.matches(&"prod-api".into()).unwrap());
        assert!(!regex.matches(&"prod-123".into()).unwrap());
        assert!(!regex.matches(&"staging-web".into()).unwrap());
    }

    #[test]
    fn test_exact_matches_various_types() {
        // String
        let exact = Exact::new("hello");
        assert!(exact.matches(&"hello".into()).unwrap());
        assert!(!exact.matches(&"world".into()).unwrap());

        // Number
        let exact = Exact::new(42i64);
        assert!(exact.matches(&42i64.into()).unwrap());
        assert!(!exact.matches(&43i64.into()).unwrap());

        // Boolean
        let exact = Exact::new(true);
        assert!(exact.matches(&true.into()).unwrap());
        assert!(!exact.matches(&false.into()).unwrap());
    }

    #[test]
    fn test_range_matches() {
        let range = Range::between(10.0, 100.0).unwrap();
        assert!(range.matches(&50i64.into()).unwrap());
        assert!(range.matches(&10i64.into()).unwrap());
        assert!(range.matches(&100i64.into()).unwrap());
        assert!(!range.matches(&5i64.into()).unwrap());
        assert!(!range.matches(&150i64.into()).unwrap());
    }

    #[test]
    fn test_range_rejects_non_finite_bounds() {
        // NaN in min
        let result = Range::min(f64::NAN);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("finite"));

        // NaN in max
        let result = Range::max(f64::NAN);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("finite"));

        // NaN in between
        let result = Range::between(f64::NAN, 100.0);
        assert!(result.is_err());

        let result = Range::between(0.0, f64::NAN);
        assert!(result.is_err());

        // Valid values still work
        assert!(Range::max(100.0).is_ok());
        assert!(Range::min(0.0).is_ok());
        assert!(Range::between(0.0, 100.0).is_ok());

        assert!(Range::max(f64::INFINITY).is_err());
        assert!(Range::min(f64::NEG_INFINITY).is_err());

        // Public fields cannot bypass the invariant during serialization.
        let invalid = Range {
            min: Some(f64::INFINITY),
            max: None,
            min_inclusive: true,
            max_inclusive: true,
        };
        assert!(serde_json::to_string(&invalid).is_err());
    }

    #[test]
    fn test_contains_constraint() {
        let contains = Contains::new(["admin", "write"]);

        let has_both: ConstraintValue = vec!["admin", "write", "read"]
            .into_iter()
            .map(|s| ConstraintValue::String(s.to_string()))
            .collect::<Vec<_>>()
            .into();
        assert!(contains.matches(&has_both).unwrap());

        let missing_one: ConstraintValue = vec!["admin", "read"]
            .into_iter()
            .map(|s| ConstraintValue::String(s.to_string()))
            .collect::<Vec<_>>()
            .into();
        assert!(!contains.matches(&missing_one).unwrap());
    }

    #[test]
    fn test_subset_constraint() {
        let subset = Subset::new(["read", "write", "admin"]);

        let valid: ConstraintValue = vec!["read", "write"]
            .into_iter()
            .map(|s| ConstraintValue::String(s.to_string()))
            .collect::<Vec<_>>()
            .into();
        assert!(subset.matches(&valid).unwrap());

        let invalid: ConstraintValue = vec!["read", "delete"]
            .into_iter()
            .map(|s| ConstraintValue::String(s.to_string()))
            .collect::<Vec<_>>()
            .into();
        assert!(!subset.matches(&invalid).unwrap());
    }

    #[test]
    fn test_all_constraint() {
        let all = All::new([
            Range::min(0.0).unwrap().into(),
            Range::max(100.0).unwrap().into(),
        ]);

        assert!(all.matches(&50i64.into()).unwrap());
        assert!(!all.matches(&(-10i64).into()).unwrap());
        assert!(!all.matches(&150i64.into()).unwrap());
    }

    #[test]
    fn test_all_attenuates_to_exact() {
        // A path glob: contained under a root *and* matching a filename shape.
        let parent: Constraint = All::new([
            Subpath::new("/workspace").unwrap().into(),
            Pattern::new("*.json").unwrap().into(),
        ])
        .into();

        // A delegatee may pin the argument to one concrete value that every
        // conjunct already admits.
        parent
            .validate_attenuation(&Exact::new("/workspace/reports/q3.json").into())
            .unwrap();

        // Escaping the root is still refused, even though the glob matches.
        assert!(parent
            .validate_attenuation(&Exact::new("/etc/passwd.json").into())
            .is_err());

        // Staying under the root is not enough if the glob rejects the value.
        assert!(parent
            .validate_attenuation(&Exact::new("/workspace/secrets.env").into())
            .is_err());

        // Traversal out of the root is refused after normalization.
        assert!(parent
            .validate_attenuation(&Exact::new("/workspace/../etc/passwd.json").into())
            .is_err());
    }

    #[test]
    fn test_any_constraint() {
        let any = Any::new([Exact::new("admin").into(), Exact::new("superuser").into()]);

        assert!(any.matches(&"admin".into()).unwrap());
        assert!(any.matches(&"superuser".into()).unwrap());
        assert!(!any.matches(&"user".into()).unwrap());
    }

    #[test]
    fn test_not_constraint() {
        let not = Not::new(Exact::new("blocked").into());

        assert!(not.matches(&"allowed".into()).unwrap());
        assert!(!not.matches(&"blocked".into()).unwrap());
    }

    #[test]
    fn test_range_attenuation() {
        let parent = Range::max(10000.0).unwrap();
        let valid_child = Range::max(5000.0).unwrap();
        assert!(parent.validate_attenuation(&valid_child).is_ok());

        let invalid_child = Range::max(15000.0).unwrap();
        assert!(parent.validate_attenuation(&invalid_child).is_err());
    }

    // =========================================================================
    // Security Tests: Range Inclusivity (Finding 1)
    // =========================================================================

    #[test]
    fn test_range_inclusivity_cannot_expand() {
        // Parent: (0, 10) exclusive bounds - values must be > 0 and < 10
        let parent = Range::between(0.0, 10.0)
            .unwrap()
            .min_exclusive()
            .max_exclusive();

        // Child: [0, 10] inclusive bounds - would include 0 and 10
        let child_inclusive = Range::between(0.0, 10.0).unwrap(); // Default is inclusive

        // This MUST fail - child would expand permissions to include boundary values
        let result = parent.validate_attenuation(&child_inclusive);
        assert!(
            result.is_err(),
            "Should reject: exclusive->inclusive at same bound expands permissions"
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("inclusivity expanded"));
    }

    #[test]
    fn test_range_inclusivity_can_narrow() {
        // Parent: [0, 10] inclusive bounds
        let parent = Range::between(0.0, 10.0).unwrap();

        // Child: (0, 10) exclusive bounds - more restrictive
        let child_exclusive = Range::between(0.0, 10.0)
            .unwrap()
            .min_exclusive()
            .max_exclusive();

        // This MUST succeed - child is more restrictive
        assert!(
            parent.validate_attenuation(&child_exclusive).is_ok(),
            "Should allow: inclusive->exclusive is valid narrowing"
        );
    }

    #[test]
    fn test_range_inclusivity_stricter_value_ok() {
        // Parent: (0, 10) exclusive - values > 0 and < 10
        let parent = Range::between(0.0, 10.0)
            .unwrap()
            .min_exclusive()
            .max_exclusive();

        // Child: [1, 9] inclusive at DIFFERENT values - doesn't include parent's boundaries
        let child = Range::between(1.0, 9.0).unwrap();

        // This is OK - child's bounds are strictly inside parent's exclusive range
        assert!(
            parent.validate_attenuation(&child).is_ok(),
            "Should allow: child bounds strictly inside parent exclusive range"
        );
    }

    // =========================================================================
    // Security Tests: Range -> Exact (Finding 2)
    // =========================================================================

    #[test]
    fn test_range_to_exact_valid() {
        let parent = Constraint::Range(Range::between(0.0, 100.0).unwrap());

        // Valid: Exact(50) is within [0, 100]
        let child = Constraint::Exact(Exact::new(50));
        assert!(
            parent.validate_attenuation(&child).is_ok(),
            "Should allow: Exact(50) is within Range(0, 100)"
        );

        // Valid: Exact at boundary (inclusive)
        let child_at_min = Constraint::Exact(Exact::new(0));
        assert!(
            parent.validate_attenuation(&child_at_min).is_ok(),
            "Should allow: Exact(0) at inclusive min bound"
        );

        let child_at_max = Constraint::Exact(Exact::new(100));
        assert!(
            parent.validate_attenuation(&child_at_max).is_ok(),
            "Should allow: Exact(100) at inclusive max bound"
        );
    }

    #[test]
    fn test_range_to_exact_invalid() {
        let parent = Constraint::Range(Range::between(0.0, 100.0).unwrap());

        // Invalid: Exact(-1) is below range
        let child_below = Constraint::Exact(Exact::new(-1));
        assert!(
            parent.validate_attenuation(&child_below).is_err(),
            "Should reject: Exact(-1) below Range(0, 100)"
        );

        // Invalid: Exact(150) is above range
        let child_above = Constraint::Exact(Exact::new(150));
        assert!(
            parent.validate_attenuation(&child_above).is_err(),
            "Should reject: Exact(150) above Range(0, 100)"
        );
    }

    #[test]
    fn test_range_exclusive_to_exact_boundary() {
        // Parent: (0, 100) exclusive bounds
        let parent = Constraint::Range(
            Range::between(0.0, 100.0)
                .unwrap()
                .min_exclusive()
                .max_exclusive(),
        );

        // Invalid: Exact(0) at exclusive min bound
        let child_at_min = Constraint::Exact(Exact::new(0));
        assert!(
            parent.validate_attenuation(&child_at_min).is_err(),
            "Should reject: Exact(0) at exclusive min bound"
        );

        // Invalid: Exact(100) at exclusive max bound
        let child_at_max = Constraint::Exact(Exact::new(100));
        assert!(
            parent.validate_attenuation(&child_at_max).is_err(),
            "Should reject: Exact(100) at exclusive max bound"
        );

        // Valid: Exact(50) inside exclusive range
        let child_inside = Constraint::Exact(Exact::new(50));
        assert!(
            parent.validate_attenuation(&child_inside).is_ok(),
            "Should allow: Exact(50) inside exclusive range"
        );
    }

    #[test]
    fn test_subset_attenuation() {
        let parent = Subset::new(["a", "b", "c"]);
        let valid_child = Subset::new(["a", "b"]); // Smaller allowed set
        assert!(parent.validate_attenuation(&valid_child).is_ok());

        let invalid_child = Subset::new(["a", "d"]); // 'd' not in parent
        assert!(parent.validate_attenuation(&invalid_child).is_err());
    }

    #[test]
    fn test_constraint_set_validation() {
        let mut parent = ConstraintSet::new();
        parent.insert("cluster", Pattern::new("staging-*").unwrap());
        parent.insert("version", Pattern::new("1.28.*").unwrap());

        let mut child = ConstraintSet::new();
        child.insert("cluster", Exact::new("staging-web"));
        child.insert("version", Pattern::new("1.28.5").unwrap());

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cross_type_attenuation_pattern_to_exact() {
        // Valid: Pattern can narrow to Exact if value matches
        let parent = Constraint::Pattern(Pattern::new("staging-*").unwrap());
        let child = Constraint::Exact(Exact::new("staging-web"));
        assert!(parent.validate_attenuation(&child).is_ok());

        // Invalid: Exact value doesn't match pattern
        let invalid_child = Constraint::Exact(Exact::new("prod-web"));
        assert!(parent.validate_attenuation(&invalid_child).is_err());
    }

    #[test]
    fn test_cross_type_attenuation_oneof_to_exact() {
        // Valid: OneOf can narrow to Exact if value is in set
        let parent = Constraint::OneOf(OneOf::new(vec!["upgrade", "restart", "scale"]));
        let child = Constraint::Exact(Exact::new("upgrade"));
        assert!(parent.validate_attenuation(&child).is_ok());

        // Invalid: Exact value not in OneOf set
        let invalid_child = Constraint::Exact(Exact::new("delete"));
        assert!(parent.validate_attenuation(&invalid_child).is_err());
    }

    #[test]
    fn test_cross_type_attenuation_incompatible_types() {
        // Pattern cannot narrow to OneOf (different types)
        let parent = Constraint::Pattern(Pattern::new("*").unwrap());
        let child = Constraint::OneOf(OneOf::new(vec!["upgrade", "restart"]));
        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("incompatible constraint types"));

        // Range cannot narrow to Pattern
        let parent = Constraint::Range(Range::max(1000.0).unwrap());
        let child = Constraint::Pattern(Pattern::new("*").unwrap());
        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
    }

    #[test]
    fn test_adding_key_to_nonempty_parent_rejected() {
        // Keyset identity (I4): when parent has a non-empty constraint
        // map, child cannot add new argument keys. Under closed-world
        // semantics, the added key produces a different invocation shape.
        let mut parent = ConstraintSet::new();
        parent.insert("cluster", Pattern::new("staging-*").unwrap());

        let mut child = ConstraintSet::new();
        child.insert("cluster", Exact::new("staging-web"));
        child.insert("action", OneOf::new(vec!["upgrade", "restart"]));

        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_adding_key_to_empty_parent_allowed() {
        // Open-world to closed-world transition: when parent has no
        // constraints, child may introduce any keys.
        let parent = ConstraintSet::new();

        let mut child = ConstraintSet::new();
        child.insert("cluster", Exact::new("staging-web"));
        child.insert("action", OneOf::new(vec!["upgrade", "restart"]));

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_wildcard_matches_everything() {
        let wildcard = Wildcard::new();

        assert!(wildcard
            .matches(&ConstraintValue::String("anything".to_string()))
            .unwrap());
        assert!(wildcard.matches(&ConstraintValue::Integer(42)).unwrap());
        assert!(wildcard.matches(&ConstraintValue::Float(3.5)).unwrap());
        assert!(wildcard.matches(&ConstraintValue::Boolean(true)).unwrap());
        assert!(wildcard.matches(&ConstraintValue::List(vec![])).unwrap());
    }

    #[test]
    fn test_wildcard_can_attenuate_to_anything() {
        let parent = Constraint::Wildcard(Wildcard::new());

        // Wildcard -> Pattern
        let child = Constraint::Pattern(Pattern::new("staging-*").unwrap());
        assert!(parent.validate_attenuation(&child).is_ok());

        // Wildcard -> OneOf
        let child = Constraint::OneOf(OneOf::new(vec!["upgrade", "restart"]));
        assert!(parent.validate_attenuation(&child).is_ok());

        // Wildcard -> Range
        let child = Constraint::Range(Range::max(1000.0).unwrap());
        assert!(parent.validate_attenuation(&child).is_ok());

        // Wildcard -> Exact
        let child = Constraint::Exact(Exact::new("specific"));
        assert!(parent.validate_attenuation(&child).is_ok());

        // Wildcard -> Contains
        let child = Constraint::Contains(Contains::new(vec!["admin"]));
        assert!(parent.validate_attenuation(&child).is_ok());

        // Wildcard -> Wildcard (same, OK)
        let child = Constraint::Wildcard(Wildcard::new());
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cannot_attenuate_to_wildcard() {
        // Nothing can attenuate TO Wildcard (would expand permissions)

        let parent = Constraint::Pattern(Pattern::new("staging-*").unwrap());
        let child = Constraint::Wildcard(Wildcard::new());
        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("cannot attenuate to Wildcard"));

        let parent = Constraint::OneOf(OneOf::new(vec!["a", "b"]));
        let child = Constraint::Wildcard(Wildcard::new());
        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_wildcard_in_constraint_set() {
        // Parent has Wildcard for action
        let mut parent = ConstraintSet::new();
        parent.insert("cluster", Pattern::new("staging-*").unwrap());
        parent.insert("action", Wildcard::new());

        // Child narrows Wildcard -> OneOf (should work!)
        let mut child = ConstraintSet::new();
        child.insert("cluster", Exact::new("staging-web"));
        child.insert("action", OneOf::new(vec!["upgrade", "restart"]));

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    // =========================================================================
    // NotOneOf Tests
    // =========================================================================

    #[test]
    fn test_notoneof_matches() {
        let constraint = NotOneOf::new(vec!["prod", "secure"]);

        // Values NOT in the excluded set should match
        assert!(constraint
            .matches(&ConstraintValue::String("staging".to_string()))
            .unwrap());
        assert!(constraint
            .matches(&ConstraintValue::String("dev".to_string()))
            .unwrap());

        // Values IN the excluded set should NOT match
        assert!(!constraint
            .matches(&ConstraintValue::String("prod".to_string()))
            .unwrap());
        assert!(!constraint
            .matches(&ConstraintValue::String("secure".to_string()))
            .unwrap());
    }

    #[test]
    fn test_notoneof_attenuation_can_add_exclusions() {
        // Child can exclude MORE values (stricter)
        let parent = NotOneOf::new(vec!["prod"]);
        let child = NotOneOf::new(vec!["prod", "secure"]); // Excludes more

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_notoneof_attenuation_cannot_remove_exclusions() {
        // Child cannot exclude FEWER values (would be more permissive)
        let parent = NotOneOf::new(vec!["prod", "secure"]);
        let child = NotOneOf::new(vec!["prod"]); // Missing "secure"

        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("must still exclude"));
    }

    #[test]
    fn test_oneof_to_notoneof_forbidden() {
        // OneOf -> NotOneOf is a privilege escalation: NotOneOf(["b"]) would
        // accept "e" which is outside the parent's OneOf(["a","b","c","d"]).
        // Use OneOf(["a","c","d"]) instead.
        let parent = Constraint::OneOf(OneOf::new(vec!["a", "b", "c", "d"]));
        let child = Constraint::NotOneOf(NotOneOf::new(vec!["b"]));

        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::IncompatibleConstraintTypes {
                parent_type,
                child_type,
            } => {
                assert_eq!(parent_type, "OneOf");
                assert_eq!(child_type, "NotOneOf");
            }
            e => panic!("Expected IncompatibleConstraintTypes, got {:?}", e),
        }
    }

    #[test]
    fn test_oneof_to_notoneof_full_exclusion_also_forbidden() {
        // Even excluding all values is blocked at the type level now.
        let parent = Constraint::OneOf(OneOf::new(vec!["a", "b"]));
        let child = Constraint::NotOneOf(NotOneOf::new(vec!["a", "b"]));

        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
        match result.unwrap_err() {
            Error::IncompatibleConstraintTypes {
                parent_type,
                child_type,
            } => {
                assert_eq!(parent_type, "OneOf");
                assert_eq!(child_type, "NotOneOf");
            }
            e => panic!("Expected IncompatibleConstraintTypes, got {:?}", e),
        }
    }

    #[test]
    fn test_wildcard_to_notoneof() {
        // Wildcard can attenuate to NotOneOf (carving holes from everything)
        let parent = Constraint::Wildcard(Wildcard::new());
        let child = Constraint::NotOneOf(NotOneOf::new(vec!["prod", "secure"]));

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_notoneof_to_notoneof() {
        // NotOneOf -> NotOneOf works if child excludes more
        let parent = Constraint::NotOneOf(NotOneOf::new(vec!["prod"]));
        let child = Constraint::NotOneOf(NotOneOf::new(vec!["prod", "secure"]));

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    // =========================================================================
    // CIDR Constraint Tests
    // =========================================================================

    #[test]
    fn test_cidr_creation_ipv4() {
        let cidr = Cidr::new("10.0.0.0/8").unwrap();
        assert_eq!(cidr.cidr_string, "10.0.0.0/8");
    }

    #[test]
    fn test_cidr_creation_ipv6() {
        let cidr = Cidr::new("2001:db8::/32").unwrap();
        assert_eq!(cidr.cidr_string, "2001:db8::/32");
    }

    #[test]
    fn test_cidr_invalid() {
        assert!(Cidr::new("not-a-cidr").is_err());
        assert!(Cidr::new("10.0.0.0/33").is_err()); // Invalid prefix for IPv4
        assert!(Cidr::new("256.0.0.0/8").is_err()); // Invalid IP
    }

    #[test]
    fn test_cidr_contains_ip() {
        let cidr = Cidr::new("10.0.0.0/8").unwrap();

        // IPs within the network
        assert!(cidr.contains_ip("10.0.0.1").unwrap());
        assert!(cidr.contains_ip("10.255.255.255").unwrap());
        assert!(cidr.contains_ip("10.1.2.3").unwrap());

        // IPs outside the network
        assert!(!cidr.contains_ip("192.168.1.1").unwrap());
        assert!(!cidr.contains_ip("11.0.0.1").unwrap());
    }

    #[test]
    fn test_cidr_contains_ip_ipv6() {
        let cidr = Cidr::new("2001:db8::/32").unwrap();

        assert!(cidr.contains_ip("2001:db8::1").unwrap());
        assert!(cidr
            .contains_ip("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")
            .unwrap());
        assert!(!cidr.contains_ip("2001:db9::1").unwrap());
    }

    #[test]
    fn test_cidr_matches_constraint_value() {
        let cidr = Cidr::new("192.168.0.0/16").unwrap();

        // String IP that matches
        let value = ConstraintValue::String("192.168.1.100".to_string());
        assert!(cidr.matches(&value).unwrap());

        // String IP that doesn't match
        let value = ConstraintValue::String("10.0.0.1".to_string());
        assert!(!cidr.matches(&value).unwrap());

        // Non-string value
        let value = ConstraintValue::Integer(123);
        assert!(!cidr.matches(&value).unwrap());
    }

    #[test]
    fn test_cidr_attenuation_valid_subnet() {
        // Parent: 10.0.0.0/8 (10.0.0.0 - 10.255.255.255)
        // Child: 10.1.0.0/16 (10.1.0.0 - 10.1.255.255) - valid subnet
        let parent = Cidr::new("10.0.0.0/8").unwrap();
        let child = Cidr::new("10.1.0.0/16").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_attenuation_same_network() {
        let parent = Cidr::new("10.0.0.0/8").unwrap();
        let child = Cidr::new("10.0.0.0/8").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_attenuation_narrower_prefix() {
        // /24 is narrower than /16
        let parent = Cidr::new("192.168.0.0/16").unwrap();
        let child = Cidr::new("192.168.1.0/24").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_attenuation_invalid_not_subset() {
        // Child network is outside parent
        let parent = Cidr::new("10.0.0.0/8").unwrap();
        let child = Cidr::new("192.168.0.0/16").unwrap();

        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
    }

    #[test]
    fn test_cidr_attenuation_invalid_wider() {
        // Child is wider than parent (would expand permissions)
        let parent = Cidr::new("10.1.0.0/16").unwrap();
        let child = Cidr::new("10.0.0.0/8").unwrap();

        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
    }

    #[test]
    fn test_cidr_constraint_attenuation() {
        let parent = Constraint::Cidr(Cidr::new("10.0.0.0/8").unwrap());
        let child = Constraint::Cidr(Cidr::new("10.1.0.0/16").unwrap());

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_to_exact_attenuation() {
        // CIDR can attenuate to Exact IP if IP is in network
        let parent = Constraint::Cidr(Cidr::new("10.0.0.0/8").unwrap());
        let child = Constraint::Exact(Exact::new("10.1.2.3"));

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_to_exact_attenuation_invalid() {
        // CIDR to Exact fails if IP not in network
        let parent = Constraint::Cidr(Cidr::new("10.0.0.0/8").unwrap());
        let child = Constraint::Exact(Exact::new("192.168.1.1"));

        let result = parent.validate_attenuation(&child);
        assert!(result.is_err());
    }

    #[test]
    fn test_wildcard_to_cidr_attenuation() {
        // Wildcard can attenuate to CIDR
        let parent = Constraint::Wildcard(Wildcard::new());
        let child = Constraint::Cidr(Cidr::new("10.0.0.0/8").unwrap());

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_single_ip_prefix32() {
        // /32 represents a single IP address
        let cidr = Cidr::new("192.168.1.100/32").unwrap();

        assert!(cidr.contains_ip("192.168.1.100").unwrap());
        assert!(!cidr.contains_ip("192.168.1.101").unwrap());
        assert!(!cidr.contains_ip("192.168.1.99").unwrap());
    }

    #[test]
    fn test_cidr_all_ips_prefix0() {
        // /0 represents all IP addresses
        let cidr = Cidr::new("0.0.0.0/0").unwrap();

        assert!(cidr.contains_ip("192.168.1.1").unwrap());
        assert!(cidr.contains_ip("10.0.0.1").unwrap());
        assert!(cidr.contains_ip("255.255.255.255").unwrap());
    }

    #[test]
    fn test_cidr_ipv4_ipv6_mismatch() {
        // IPv4 CIDR should not match IPv6 addresses
        let ipv4_cidr = Cidr::new("10.0.0.0/8").unwrap();
        assert!(!ipv4_cidr.contains_ip("2001:db8::1").unwrap());

        // IPv6 CIDR should not match IPv4 addresses
        let ipv6_cidr = Cidr::new("2001:db8::/32").unwrap();
        assert!(!ipv6_cidr.contains_ip("10.0.0.1").unwrap());
    }

    #[test]
    fn test_cidr_invalid_ip_string() {
        let cidr = Cidr::new("10.0.0.0/8").unwrap();

        // Invalid IP strings should return error
        assert!(cidr.contains_ip("not-an-ip").is_err());
        assert!(cidr.contains_ip("").is_err());
        assert!(cidr.contains_ip("256.0.0.1").is_err());
        assert!(cidr.contains_ip("10.0.0").is_err());
    }

    #[test]
    fn test_cidr_serialization_roundtrip() {
        let original = Cidr::new("192.168.0.0/16").unwrap();

        // Serialize to JSON
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, "\"192.168.0.0/16\"");

        // Deserialize back
        let deserialized: Cidr = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.cidr_string, original.cidr_string);

        // Verify functionality preserved
        assert!(deserialized.contains_ip("192.168.1.1").unwrap());
        assert!(!deserialized.contains_ip("10.0.0.1").unwrap());
    }

    #[test]
    fn test_cidr_constraint_serialization() {
        let constraint = Constraint::Cidr(Cidr::new("10.0.0.0/8").unwrap());

        // Serialize as CBOR (wire format: [type_id, value])
        let mut cbor_bytes = Vec::new();
        ciborium::ser::into_writer(&constraint, &mut cbor_bytes).unwrap();

        // Verify type ID is CIDR (8)
        // CBOR array starts with 0x82 (2-element array), then type_id byte
        assert!(cbor_bytes.len() > 2);
        // The type ID should be 8 (CIDR)
        assert_eq!(cbor_bytes[1], constraint_type_id::CIDR);

        // Deserialize back
        let deserialized: Constraint = ciborium::de::from_reader(&cbor_bytes[..]).unwrap();
        if let Constraint::Cidr(c) = deserialized {
            assert_eq!(c.cidr_string, "10.0.0.0/8");
        } else {
            panic!("Expected Cidr constraint, got {:?}", deserialized);
        }
    }

    /// Comprehensive test for all constraint type IDs in wire format.
    /// Verifies that each constraint type serializes with the correct type ID
    /// and round-trips correctly through CBOR.
    #[test]
    fn test_all_constraint_type_ids_wire_format() {
        use constraint_type_id::*;

        // Helper to test a constraint's wire format
        fn test_constraint(constraint: Constraint, expected_type_id: u8, name: &str) {
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&constraint, &mut bytes).unwrap();

            // CBOR 2-element array starts with 0x82, then type_id
            assert!(bytes.len() >= 2, "{}: too short", name);
            assert_eq!(bytes[0], 0x82, "{}: not a 2-element array", name);
            assert_eq!(bytes[1], expected_type_id, "{}: wrong type ID", name);

            // Round-trip
            let decoded: Constraint = ciborium::de::from_reader(&bytes[..]).unwrap();
            assert_eq!(
                std::mem::discriminant(&constraint),
                std::mem::discriminant(&decoded),
                "{}: discriminant mismatch after round-trip",
                name
            );
        }

        // Test all standard constraint types
        test_constraint(Constraint::Exact(Exact::new("test")), EXACT, "Exact");
        test_constraint(
            Constraint::Pattern(Pattern::new("test-*").unwrap()),
            PATTERN,
            "Pattern",
        );
        test_constraint(
            Constraint::Range(Range::new(Some(0.0), Some(100.0)).unwrap()),
            RANGE,
            "Range",
        );
        test_constraint(
            Constraint::OneOf(OneOf::new(vec!["a".to_string(), "b".to_string()])),
            ONE_OF,
            "OneOf",
        );
        test_constraint(
            Constraint::Regex(RegexConstraint::new("^test$").unwrap()),
            REGEX,
            "Regex",
        );
        test_constraint(
            Constraint::NotOneOf(NotOneOf::new(vec!["x".to_string()])),
            NOT_ONE_OF,
            "NotOneOf",
        );
        test_constraint(
            Constraint::Cidr(Cidr::new("10.0.0.0/8").unwrap()),
            CIDR,
            "Cidr",
        );
        test_constraint(
            Constraint::UrlPattern(UrlPattern::new("https://example.com/*").unwrap()),
            URL_PATTERN,
            "UrlPattern",
        );
        test_constraint(
            Constraint::Contains(Contains::new(vec!["admin".to_string()])),
            CONTAINS,
            "Contains",
        );
        test_constraint(
            Constraint::Subset(Subset::new(vec!["a".to_string(), "b".to_string()])),
            SUBSET,
            "Subset",
        );
        test_constraint(
            Constraint::All(All {
                constraints: vec![Constraint::Exact(Exact::new("x"))],
            }),
            ALL,
            "All",
        );
        test_constraint(
            Constraint::Any(Any {
                constraints: vec![Constraint::Exact(Exact::new("y"))],
            }),
            ANY,
            "Any",
        );
        test_constraint(
            Constraint::Not(Not {
                constraint: Box::new(Constraint::Exact(Exact::new("z"))),
            }),
            NOT,
            "Not",
        );
        test_constraint(Constraint::Cel(CelConstraint::new("x > 0")), CEL, "Cel");
        test_constraint(Constraint::Wildcard(Wildcard::new()), WILDCARD, "Wildcard");
        test_constraint(
            Constraint::Subpath(Subpath::new("/data").unwrap()),
            SUBPATH,
            "Subpath",
        );
        test_constraint(Constraint::UrlSafe(UrlSafe::new()), URL_SAFE, "UrlSafe");
        // Shlex (type ID 128) tested separately in test_shlex_roundtrip_cbor
        // because the helper assumes single-byte CBOR type IDs (0-23).
    }

    /// Test that unknown type IDs deserialize to Unknown variant and fail closed.
    #[test]
    fn test_unknown_constraint_type_id() {
        // Manually construct CBOR for unknown type ID 200
        let payload_value = ciborium::value::Value::Map(vec![(
            ciborium::value::Value::Text("future".to_string()),
            ciborium::value::Value::Bool(true),
        )]);
        let mut encoded_payload = Vec::new();
        ciborium::ser::into_writer(&payload_value, &mut encoded_payload).unwrap();
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&(200u8, &payload_value), &mut bytes).unwrap();

        let constraint: Constraint = ciborium::de::from_reader(&bytes[..]).unwrap();

        match &constraint {
            Constraint::Unknown { type_id, payload } => {
                assert_eq!(*type_id, 200);
                assert_eq!(payload, &encoded_payload);
                // Unknown constraints always fail authorization (verified in other tests)
            }
            _ => panic!("Expected Unknown variant, got {:?}", constraint),
        }

        let mut round_trip = Vec::new();
        ciborium::ser::into_writer(&constraint, &mut round_trip).unwrap();
        assert_eq!(round_trip, bytes);
    }

    #[test]
    fn test_cidr_attenuation_prefix32_to_prefix32() {
        // /32 can attenuate to same /32
        let parent = Cidr::new("10.1.2.3/32").unwrap();
        let child = Cidr::new("10.1.2.3/32").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_attenuation_to_single_ip() {
        // /8 can attenuate to /32 (single IP)
        let parent = Cidr::new("10.0.0.0/8").unwrap();
        let child = Cidr::new("10.1.2.3/32").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_ipv6_attenuation() {
        // IPv6 attenuation works the same way
        let parent = Cidr::new("2001:db8::/32").unwrap();
        let child = Cidr::new("2001:db8:1::/48").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_cidr_boundary_ips() {
        let cidr = Cidr::new("192.168.1.0/24").unwrap();

        // First IP in range (network address)
        assert!(cidr.contains_ip("192.168.1.0").unwrap());
        // Last IP in range (broadcast address)
        assert!(cidr.contains_ip("192.168.1.255").unwrap());
        // Just outside range
        assert!(!cidr.contains_ip("192.168.0.255").unwrap());
        assert!(!cidr.contains_ip("192.168.2.0").unwrap());
    }

    // =========================================================================
    // URL Pattern Constraint Tests
    // =========================================================================

    #[test]
    fn test_url_pattern_creation() {
        let pattern = UrlPattern::new("https://api.example.com/*").unwrap();
        assert_eq!(pattern.schemes, vec!["https"]);
        assert_eq!(pattern.host_pattern, Some("api.example.com".to_string()));
        assert_eq!(pattern.path_pattern, Some("/*".to_string()));
    }

    #[test]
    fn test_url_pattern_wildcard_scheme() {
        let pattern = UrlPattern::new("*://example.com/api/*").unwrap();
        assert!(pattern.schemes.is_empty()); // Empty means any scheme
        assert_eq!(pattern.host_pattern, Some("example.com".to_string()));
    }

    #[test]
    fn test_url_pattern_with_port() {
        let pattern = UrlPattern::new("https://api.example.com:8443/api/*").unwrap();
        assert_eq!(pattern.port, Some(8443));
    }

    #[test]
    fn test_url_pattern_wildcard_host() {
        let pattern = UrlPattern::new("https://*.example.com/*").unwrap();
        assert_eq!(pattern.host_pattern, Some("*.example.com".to_string()));
    }

    #[test]
    fn test_url_pattern_bare_wildcard_host_rejected() {
        // SECURITY: Bare wildcard hosts are intentionally unsupported: they would
        // match any domain. Use explicit domains, *.example.com, or UrlSafe().
        for pattern in [
            "https://*",
            "https://*/",
            "https://*/*",
            "*://*/*",
            "https://*:8443/api/*",
            "https://a*b.example.com/*",
            "https://*.*.example.com/*",
        ] {
            let err = UrlPattern::new(pattern).expect_err(pattern);
            assert!(
                err.to_string().contains("wildcard host"),
                "{pattern}: {err}"
            );
        }
        assert!(UrlPattern::new("https://*.example.com/*").is_ok());
        assert!(UrlPattern::new("https://example.com/*").is_ok());
    }

    #[test]
    fn test_url_pattern_bare_wildcard_host_rejected_by_human_readable_deserializers() {
        let err = serde_json::from_str::<UrlPattern>("\"https://*/*\"").unwrap_err();
        assert!(err.to_string().contains("wildcard host"));
    }

    #[test]
    fn test_url_pattern_bare_wildcard_host_still_decodes_from_cbor() {
        // Signed warrants use CBOR. Preserve decode compatibility without
        // reopening JSON/YAML authoring paths for an invalid new pattern.
        let mut encoded = Vec::new();
        ciborium::ser::into_writer("https://*/*", &mut encoded).unwrap();
        let pattern: UrlPattern = ciborium::de::from_reader(encoded.as_slice()).unwrap();
        assert!(!pattern.matches_url("https://example.com/path").unwrap());
        assert!(!pattern.matches_url("https://evil.com/attack").unwrap());
    }

    #[test]
    fn test_url_pattern_invalid() {
        assert!(UrlPattern::new("not-a-url").is_err());
        assert!(UrlPattern::new("missing-scheme.com").is_err());
    }

    #[test]
    fn test_url_pattern_matches_basic() {
        let pattern = UrlPattern::new("https://api.example.com/*").unwrap();

        assert!(pattern
            .matches_url("https://api.example.com/v1/users")
            .unwrap());
        assert!(pattern.matches_url("https://api.example.com/").unwrap());

        // Wrong scheme
        assert!(!pattern.matches_url("http://api.example.com/v1").unwrap());
        // Wrong host
        assert!(!pattern.matches_url("https://other.example.com/v1").unwrap());
    }

    #[test]
    fn test_url_pattern_matches_wildcard_scheme() {
        let pattern = UrlPattern::new("*://api.example.com/*").unwrap();

        assert!(pattern.matches_url("https://api.example.com/v1").unwrap());
        assert!(pattern.matches_url("http://api.example.com/v1").unwrap());
    }

    #[test]
    fn test_url_pattern_matches_wildcard_host() {
        let pattern = UrlPattern::new("https://*.example.com/*").unwrap();

        assert!(pattern.matches_url("https://api.example.com/v1").unwrap());
        assert!(pattern.matches_url("https://www.example.com/v1").unwrap());
        assert!(pattern.matches_url("https://example.com/v1").unwrap());

        // Different domain
        assert!(!pattern.matches_url("https://api.other.com/v1").unwrap());
    }

    #[test]
    fn test_url_pattern_matches_port() {
        let pattern = UrlPattern::new("https://api.example.com:8443/*").unwrap();

        assert!(pattern
            .matches_url("https://api.example.com:8443/v1")
            .unwrap());
        // Wrong port
        assert!(!pattern
            .matches_url("https://api.example.com:443/v1")
            .unwrap());
        assert!(!pattern.matches_url("https://api.example.com/v1").unwrap());
    }

    #[test]
    fn test_url_pattern_matches_path() {
        let pattern = UrlPattern::new("https://api.example.com/api/v1/*").unwrap();

        assert!(pattern
            .matches_url("https://api.example.com/api/v1/users")
            .unwrap());
        assert!(pattern
            .matches_url("https://api.example.com/api/v1/")
            .unwrap());

        // Wrong path prefix
        assert!(!pattern
            .matches_url("https://api.example.com/api/v2/users")
            .unwrap());
        assert!(!pattern
            .matches_url("https://api.example.com/other")
            .unwrap());
    }

    #[test]
    fn test_url_pattern_attenuation_same() {
        let parent = UrlPattern::new("https://api.example.com/*").unwrap();
        let child = UrlPattern::new("https://api.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_pattern_attenuation_narrower_path() {
        let parent = UrlPattern::new("https://api.example.com/*").unwrap();
        let child = UrlPattern::new("https://api.example.com/api/v1/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_pattern_attenuation_narrower_host() {
        let parent = UrlPattern::new("https://*.example.com/*").unwrap();
        let child = UrlPattern::new("https://api.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_pattern_attenuation_add_scheme() {
        // Parent allows any scheme, child restricts to https
        let parent = UrlPattern::new("*://api.example.com/*").unwrap();
        let child = UrlPattern::new("https://api.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_pattern_attenuation_invalid_scheme_expansion() {
        let parent = UrlPattern::new("https://api.example.com/*").unwrap();
        let child = UrlPattern::new("http://api.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_url_pattern_attenuation_wildcard_scheme_widening_blocked() {
        // Parent restricts to HTTPS; child uses *:// (empty schemes = any)
        // This would be a privilege escalation (HTTP downgrade attack)
        let parent = UrlPattern::new("https://api.example.com/*").unwrap();
        let child = UrlPattern::new("*://api.example.com/*").unwrap();
        assert!(child.schemes.is_empty());

        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_url_pattern_attenuation_wildcard_to_specific_allowed() {
        // Parent allows any scheme; child restricts to HTTPS (narrowing)
        let parent = UrlPattern::new("*://api.example.com/*").unwrap();
        let child = UrlPattern::new("https://api.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_pattern_attenuation_invalid_host_expansion() {
        let parent = UrlPattern::new("https://api.example.com/*").unwrap();
        let child = UrlPattern::new("https://*.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_url_pattern_attenuation_invalid_path_expansion() {
        let parent = UrlPattern::new("https://api.example.com/api/v1/*").unwrap();
        let child = UrlPattern::new("https://api.example.com/*").unwrap();

        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_url_constraint_attenuation() {
        let parent = Constraint::UrlPattern(UrlPattern::new("https://*.example.com/*").unwrap());
        let child =
            Constraint::UrlPattern(UrlPattern::new("https://api.example.com/v1/*").unwrap());

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_to_exact_attenuation() {
        let parent = Constraint::UrlPattern(UrlPattern::new("https://api.example.com/*").unwrap());
        let child = Constraint::Exact(Exact::new("https://api.example.com/v1/users"));

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_to_exact_attenuation_invalid() {
        let parent = Constraint::UrlPattern(UrlPattern::new("https://api.example.com/*").unwrap());
        let child = Constraint::Exact(Exact::new("https://other.example.com/v1"));

        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_wildcard_to_url_attenuation() {
        let parent = Constraint::Wildcard(Wildcard::new());
        let child = Constraint::UrlPattern(UrlPattern::new("https://api.example.com/*").unwrap());

        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_url_pattern_serialization_roundtrip() {
        let original = UrlPattern::new("https://api.example.com/v1/*").unwrap();

        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains("https://api.example.com/v1/*"));

        let deserialized: UrlPattern = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.pattern, original.pattern);
    }

    #[test]
    fn test_url_pattern_placeholder_collision_rejected() {
        // Patterns containing our internal placeholder strings should be rejected
        // to prevent collision attacks
        assert!(UrlPattern::new("https://__tenuo_host_wildcard__.evil.com/*").is_err());
        assert!(UrlPattern::new("https://evil.com/__tenuo_path_wildcard__").is_err());

        // Normal patterns should still work
        assert!(UrlPattern::new("https://api.example.com/*").is_ok());
    }

    #[test]
    fn test_unknown_constraint_behavior() {
        // Note: There is no constraint 055. It is not spherical.
        // We do not validate against it because... what were we talking about?
        let unknown = Constraint::Unknown {
            type_id: 55,
            payload: vec![0xa0], // A valid single CBOR item: {}.
        };

        // Unknown constraints always fail matching
        assert!(unknown
            .matches(&ConstraintValue::String("test".into()))
            .is_err());

        // Unknown constraints cannot be attenuated (fail closed)
        assert!(unknown.validate_attenuation(&unknown).is_err());
    }

    // =========================================================================
    // Zero-Trust Unknown Fields Tests
    // =========================================================================
    //
    // Design:
    // - No constraints (empty set) → OPEN: allow any arguments
    // - Any constraint defined → CLOSED: reject unknown fields
    // - Wildcard constraint on a field → allows any value for that specific field
    // - allow_unknown=true → explicit opt-out from closed-world
    // - Attenuation: allow_unknown is NOT inherited (child defaults to closed)

    #[test]
    fn test_zero_trust_empty_constraint_set_allows_unknown_fields() {
        // No constraints defined → fully open, any arguments allowed
        let cs = ConstraintSet::new();

        let mut args = HashMap::new();
        args.insert(
            "url".to_string(),
            ConstraintValue::String("https://example.com".into()),
        );
        args.insert("timeout".to_string(), ConstraintValue::Integer(30));
        args.insert(
            "anything".to_string(),
            ConstraintValue::String("whatever".into()),
        );

        // Should pass - empty constraint set is fully open
        assert!(cs.matches(&args).is_ok());
    }

    #[test]
    fn test_zero_trust_one_constraint_rejects_unknown_fields() {
        // One constraint defined → closed world, unknown fields rejected
        let mut cs = ConstraintSet::new();
        cs.insert("url", Pattern::new("https://*").unwrap());

        // Only url provided - should pass
        let mut args = HashMap::new();
        args.insert(
            "url".to_string(),
            ConstraintValue::String("https://example.com".into()),
        );
        assert!(cs.matches(&args).is_ok());

        // url + unknown field - should FAIL (zero trust)
        args.insert("timeout".to_string(), ConstraintValue::Integer(30));
        let result = cs.matches(&args);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("timeout"));
        assert!(err.to_string().contains("unknown") || err.to_string().contains("not allowed"));
    }

    #[test]
    fn test_zero_trust_wildcard_allows_any_value_for_field() {
        // Wildcard constraint on a field means "any value allowed for this field"
        // but other unknown fields are still rejected
        let mut cs = ConstraintSet::new();
        cs.insert("url", Pattern::new("https://*").unwrap());
        cs.insert("timeout", Wildcard::new()); // Any value for timeout

        let mut args = HashMap::new();
        args.insert(
            "url".to_string(),
            ConstraintValue::String("https://example.com".into()),
        );
        args.insert("timeout".to_string(), ConstraintValue::Integer(9999));

        // Should pass - both fields are constrained (even if timeout is wildcard)
        assert!(cs.matches(&args).is_ok());

        // But an unknown field is still rejected
        args.insert("retries".to_string(), ConstraintValue::Integer(3));
        assert!(cs.matches(&args).is_err());
    }

    #[test]
    fn test_zero_trust_allow_unknown_explicit_opt_out() {
        // allow_unknown=true explicitly opts out of closed-world
        let mut cs = ConstraintSet::new();
        cs.insert("url", Pattern::new("https://*").unwrap());
        cs.set_allow_unknown(true);

        let mut args = HashMap::new();
        args.insert(
            "url".to_string(),
            ConstraintValue::String("https://example.com".into()),
        );
        args.insert("timeout".to_string(), ConstraintValue::Integer(30));
        args.insert(
            "anything".to_string(),
            ConstraintValue::String("whatever".into()),
        );

        // Should pass - allow_unknown=true
        assert!(cs.matches(&args).is_ok());
    }

    #[test]
    fn test_zero_trust_allow_unknown_still_enforces_defined_constraints() {
        // Even with allow_unknown=true, defined constraints must be satisfied
        let mut cs = ConstraintSet::new();
        cs.insert("url", Pattern::new("https://*").unwrap());
        cs.set_allow_unknown(true);

        let mut args = HashMap::new();
        args.insert(
            "url".to_string(),
            ConstraintValue::String("http://insecure.com".into()),
        ); // http, not https
        args.insert(
            "anything".to_string(),
            ConstraintValue::String("allowed".into()),
        );

        // Should FAIL - url doesn't match pattern
        assert!(cs.matches(&args).is_err());
    }

    #[test]
    fn test_constraint_diagnostics_reports_all_failures_deterministically() {
        let mut cs = ConstraintSet::new();
        cs.insert("amount", Range::new(Some(0.0), Some(100.0)).unwrap());
        cs.insert("currency", Exact::new("USD"));
        cs.insert("memo", Wildcard::new());

        let mut args = HashMap::new();
        args.insert("amount".to_string(), ConstraintValue::Float(300.0));
        args.insert("z_extra".to_string(), ConstraintValue::Boolean(true));
        args.insert("a_extra".to_string(), ConstraintValue::Boolean(true));

        let diagnostics = cs.diagnose(&args).unwrap();
        assert!(diagnostics.closed_world);
        assert!(!diagnostics.is_satisfied());
        assert_eq!(
            diagnostics
                .violations
                .iter()
                .map(|violation| (violation.field.as_str(), violation.kind.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("a_extra", "unknown_field"),
                ("z_extra", "unknown_field"),
                ("amount", "constraint_mismatch"),
                ("currency", "missing_required"),
                ("memo", "missing_required"),
            ]
        );
    }

    #[test]
    fn test_constraint_diagnostics_honors_allow_unknown_and_wildcard() {
        let mut cs = ConstraintSet::new();
        cs.insert("payload", Wildcard::new());
        cs.set_allow_unknown(true);

        let mut args = HashMap::new();
        args.insert(
            "payload".to_string(),
            ConstraintValue::String("anything".into()),
        );
        args.insert("extra".to_string(), ConstraintValue::Integer(1));

        let diagnostics = cs.diagnose(&args).unwrap();
        assert!(!diagnostics.closed_world);
        assert!(diagnostics.is_satisfied());
        assert!(cs.matches(&args).is_ok());
    }

    #[test]
    fn test_constraint_diagnostics_and_matches_share_first_failure() {
        let mut cs = ConstraintSet::new();
        cs.insert("required", Exact::new("value"));

        let mut args = HashMap::new();
        args.insert("extra".to_string(), ConstraintValue::Integer(1));

        let diagnostics = cs.diagnose(&args).unwrap();
        let first = diagnostics.violations.first().unwrap();
        let error = cs.matches(&args).unwrap_err();
        match error {
            Error::ConstraintNotSatisfied { field, reason } => {
                assert_eq!(field, first.field);
                assert_eq!(reason, first.reason);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    fn assert_mismatch_reason(constraint: Constraint, value: ConstraintValue, expected: &str) {
        let matched = constraint.matches(&value);
        assert!(
            !matches!(matched, Ok(true)),
            "case must be denied by the original matcher"
        );
        let mut cs = ConstraintSet::new();
        cs.insert("field", constraint);
        let args = HashMap::from([("field".to_string(), value)]);
        let diagnostics = cs.diagnose(&args).unwrap();
        assert_eq!(diagnostics.violations.len(), 1);
        let violation = &diagnostics.violations[0];
        assert_eq!(violation.kind, ConstraintViolationKind::ConstraintMismatch);
        assert_eq!(violation.reason, expected);
        match cs.matches(&args).unwrap_err() {
            Error::ConstraintNotSatisfied { field, reason } => {
                assert_eq!(field, "field");
                assert_eq!(reason, expected);
            }
            other => panic!("unexpected error: {other}"),
        }
        // All settings and inputs in these cases use this marker. Neither the
        // structured diagnostics nor the authorization error may disclose it.
        assert!(!serde_json::to_string(&diagnostics)
            .unwrap()
            .contains("private-marker"));
    }

    #[test]
    fn test_denial_reason_off_kind_negations() {
        let constraints: [Constraint; 4] = [
            NotOneOf::new(["private-marker"]).into(),
            Not::new(Exact::new("private-marker").into()).into(),
            Not::new(RegexConstraint::new("private-marker").unwrap().into()).into(),
            Not::new(Subpath::new("/private-marker").unwrap().into()).into(),
        ];
        for constraint in constraints {
            for value in [ConstraintValue::Integer(7), ConstraintValue::List(vec![])] {
                assert_mismatch_reason(constraint.clone(), value, "value is the wrong type");
            }
        }
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_mismatch_reason(
                Not::new(Range::new(Some(1.0), Some(2.0)).unwrap().into()).into(),
                ConstraintValue::Float(value),
                "value is not a finite number",
            );
        }
    }

    #[test]
    fn test_denial_reason_range_infinities_preserve_positive_matching() {
        for (value, expected) in [
            (f64::INFINITY, "value is above the allowed maximum"),
            (f64::NEG_INFINITY, "value is below the allowed minimum"),
        ] {
            assert_mismatch_reason(
                Range::new(Some(1.0), Some(2.0)).unwrap().into(),
                ConstraintValue::Float(value),
                expected,
            );
            let mut cs = ConstraintSet::new();
            cs.insert("field", Range::new(None, None).unwrap());
            let args = HashMap::from([("field".to_string(), ConstraintValue::Float(value))]);
            assert!(cs.matches(&args).is_ok());
            assert!(cs.diagnose(&args).unwrap().violations.is_empty());
        }
    }

    #[test]
    fn test_denial_reason_subpath_list_domain_differs_from_negation_domain() {
        let subpath = || Constraint::from(Subpath::new("/private-marker").unwrap());
        assert_mismatch_reason(
            subpath(),
            vec!["/outside/private-marker"].into(),
            "value is not a path inside the allowed directory",
        );
        assert_mismatch_reason(
            subpath(),
            ConstraintValue::List(vec![
                "/private-marker/inside".into(),
                ConstraintValue::Integer(7),
            ]),
            "value contains an item of the wrong type",
        );
        assert_mismatch_reason(
            subpath(),
            ConstraintValue::Integer(7),
            "value is the wrong type",
        );
        // List support is positive-only; even valid lists are off-kind for Not.
        assert_mismatch_reason(
            Not::new(subpath()).into(),
            vec!["/private-marker/inside"].into(),
            "value is the wrong type",
        );
        for value in [vec![], vec!["/private-marker/inside"]] {
            let mut cs = ConstraintSet::new();
            cs.insert("field", subpath());
            let args = HashMap::from([("field".to_string(), value.into())]);
            assert!(cs.matches(&args).is_ok());
            assert!(cs.diagnose(&args).unwrap().violations.is_empty());
        }
    }

    #[test]
    fn test_denial_reason_negation_preserves_parser_failure() {
        for (constraint, expected) in [
            (
                Constraint::from(Cidr::new("10.0.0.0/8").unwrap()),
                "value is not a valid IP address",
            ),
            (
                Constraint::from(UrlPattern::new("https://private-marker.example/*").unwrap()),
                "value is not a valid URL",
            ),
        ] {
            for rule in [
                constraint.clone(),
                Not::new(constraint.clone()).into(),
                Not::new(All::new([constraint]).into()).into(),
            ] {
                assert_mismatch_reason(rule, "https://[private-marker".into(), expected);
            }
        }
    }

    #[test]
    fn test_denial_reason_url_error_origin_follows_evaluation_order() {
        let pattern: Constraint = UrlPattern::new("https://example.com/*").unwrap().into();
        let invalid: Constraint = UrlSafe::with_domains(vec!["private-marker.*"]).into();
        let input_error = "value is not a valid URL";
        let config_error = "constraint has invalid URL configuration";
        let cases: [(Constraint, bool, &str); 4] = [
            (
                All::new([pattern.clone(), invalid.clone()]).into(),
                false,
                input_error,
            ),
            (
                Any::new([pattern.clone(), invalid.clone()]).into(),
                true,
                input_error,
            ),
            (
                All::new([invalid.clone(), pattern.clone()]).into(),
                false,
                config_error,
            ),
            (Any::new([invalid, pattern]).into(), false, config_error),
        ];
        for (rule, valid_allowed, malformed_reason) in cases {
            assert_mismatch_reason(
                rule.clone(),
                "https://[private-marker".into(),
                malformed_reason,
            );
            let valid: ConstraintValue = "https://example.com/private-marker".into();
            if valid_allowed {
                let mut cs = ConstraintSet::new();
                cs.insert("field", rule.clone());
                let args = HashMap::from([("field".to_string(), valid.clone())]);
                assert!(cs.matches(&args).is_ok());
                assert!(cs.diagnose(&args).unwrap().violations.is_empty());
                // A valid but nonmatching URL reaches the later configuration.
                assert_mismatch_reason(
                    rule.clone(),
                    "https://other.example/private-marker".into(),
                    config_error,
                );
            } else {
                assert_mismatch_reason(rule.clone(), valid.clone(), config_error);
            }
            // Not validates the entire domain before evaluating its inner
            // rule, so the configuration failure legitimately wins here.
            for value in [valid, "https://[private-marker".into()] {
                assert_mismatch_reason(Not::new(rule.clone()).into(), value, config_error);
            }
        }
    }

    #[test]
    fn test_denial_reason_invalid_url_configuration_is_not_invalid_input() {
        for domain in ["", "private-marker.*"] {
            let invalid: Constraint = UrlSafe::with_domains(vec![domain]).into();
            for rule in [
                invalid.clone(),
                Not::new(invalid.clone()).into(),
                Not::new(Not::new(invalid.clone()).into()).into(),
                All::new([Wildcard::new().into(), invalid.clone()]).into(),
                Any::new([Exact::new("private-marker").into(), invalid.clone()]).into(),
                Not::new(All::new([invalid.clone()]).into()).into(),
                Not::new(Any::new([invalid.clone()]).into()).into(),
            ] {
                assert_mismatch_reason(
                    rule,
                    "https://example.com/private-marker".into(),
                    "constraint has invalid URL configuration",
                );
            }
            // Diagnostic classification must not evaluate an error hidden by
            // the matcher's intentional positive short-circuit behavior.
            let mut cs = ConstraintSet::new();
            cs.insert("field", Any::new([Wildcard::new().into(), invalid.clone()]));
            let args = HashMap::from([("field".to_string(), "https://example.com".into())]);
            assert!(cs.matches(&args).is_ok());
            assert!(cs.diagnose(&args).unwrap().violations.is_empty());
            assert_mismatch_reason(
                All::new([Exact::new("private-marker").into(), invalid]).into(),
                "https://example.com".into(),
                "value fails one of the combined constraints",
            );
        }
    }

    #[test]
    fn test_denial_reason_preserves_non_url_evaluation_errors() {
        for constraint in [
            Constraint::Unknown {
                type_id: 250,
                payload: vec![],
            },
            RegexConstraint {
                pattern: "[".to_string(),
                compiled: None,
            }
            .into(),
        ] {
            let value = ConstraintValue::String("https://example.com".to_string());
            let original = constraint.matches(&value).unwrap_err().to_string();
            let mut cs = ConstraintSet::new();
            cs.insert("field", constraint);
            let args = HashMap::from([("field".to_string(), value)]);
            assert_eq!(cs.diagnose(&args).unwrap_err().to_string(), original);
            assert_eq!(cs.matches(&args).unwrap_err().to_string(), original);
        }
    }

    #[test]
    fn test_denial_reason_empty_allowlist_has_no_allowed_values() {
        for value in [
            ConstraintValue::String("private-marker".into()),
            ConstraintValue::Integer(23),
            ConstraintValue::Float(2.5),
            ConstraintValue::Float(f64::NAN),
            ConstraintValue::Float(f64::INFINITY),
            ConstraintValue::Boolean(true),
            ConstraintValue::Null,
            ConstraintValue::List(vec![]),
            ConstraintValue::Object(BTreeMap::new()),
        ] {
            assert_mismatch_reason(
                OneOf { values: vec![] }.into(),
                value,
                "value is not one of the allowed values",
            );
        }
    }

    #[test]
    fn test_denial_reason_positive_equality_uses_value_shapes() {
        // Numeric variants share a diagnostic shape even when their value is
        // not in the finite-only domain used for negation. Other variants are
        // distinct shapes; matching values must still produce no diagnostic.
        let values = [
            (0, ConstraintValue::String("private-marker".into())),
            (1, ConstraintValue::Integer(23)),
            (1, ConstraintValue::Float(2.5)),
            (1, ConstraintValue::Float(f64::INFINITY)),
            (1, ConstraintValue::Float(f64::NEG_INFINITY)),
            (1, ConstraintValue::Float(f64::NAN)),
            (2, ConstraintValue::Boolean(true)),
            (3, ConstraintValue::Null),
            (4, ConstraintValue::List(vec!["private-marker".into()])),
            (
                5,
                ConstraintValue::Object(BTreeMap::from([("key".into(), "private-marker".into())])),
            ),
        ];
        for (allowed_shape, allowed) in &values {
            for (actual_shape, value) in &values {
                for (constraint, same_type_reason) in [
                    (
                        Constraint::from(Exact::new(allowed.clone())),
                        "value is not the allowed value",
                    ),
                    (
                        Constraint::from(OneOf::from_values([allowed.clone()])),
                        "value is not one of the allowed values",
                    ),
                ] {
                    if allowed == value {
                        let mut cs = ConstraintSet::new();
                        cs.insert("field", constraint);
                        let args = HashMap::from([("field".to_string(), value.clone())]);
                        assert!(cs.matches(&args).is_ok());
                        assert!(cs.diagnose(&args).unwrap().violations.is_empty());
                    } else {
                        assert_mismatch_reason(
                            constraint,
                            value.clone(),
                            if allowed_shape == actual_shape {
                                same_type_reason
                            } else {
                                "value is the wrong type"
                            },
                        );
                    }
                }
            }
        }
        assert_mismatch_reason(
            OneOf::from_values([ConstraintValue::Integer(23), "private-marker".into()]).into(),
            ConstraintValue::Float(f64::INFINITY),
            "value is not one of the allowed values",
        );
    }

    #[test]
    fn test_denial_reason_non_numeric_rules_reject_nan_as_wrong_type() {
        for constraint in [
            Constraint::from(Pattern::new("private-marker*").unwrap()),
            RegexConstraint::new("private-marker").unwrap().into(),
            Cidr::new("10.0.0.0/8").unwrap().into(),
            UrlPattern::new("https://private-marker.example/*")
                .unwrap()
                .into(),
            UrlSafe::new().into(),
            Subpath::new("/private-marker").unwrap().into(),
            Shlex::new(vec!["private-marker"]).into(),
            Contains::new(["private-marker"]).into(),
            Subset::new(["private-marker"]).into(),
        ] {
            assert_mismatch_reason(
                constraint,
                ConstraintValue::Float(f64::NAN),
                "value is the wrong type",
            );
        }
    }

    #[test]
    fn test_denial_reason_remaining_rules_and_types() {
        let cases: Vec<(Constraint, ConstraintValue, &str)> = vec![
            (
                RegexConstraint::new("^private-marker$").unwrap().into(),
                "other-private-marker".into(),
                "value does not match the allowed pattern",
            ),
            (
                UrlPattern::new("https://private-marker.example/*")
                    .unwrap()
                    .into(),
                "https://other-private-marker.example/".into(),
                "value is not a URL the pattern allows",
            ),
            (
                UrlSafe::with_domains(vec!["private-marker.example"]).into(),
                "https://other-private-marker.example/".into(),
                "value is not a URL the safety rules allow",
            ),
            (
                Subpath::new("/private-marker").unwrap().into(),
                "/other-private-marker/file".into(),
                "value is not a path inside the allowed directory",
            ),
            (
                Shlex::new(vec!["echo private-marker"]).into(),
                "rm private-marker".into(),
                "value is not a command the rules allow",
            ),
            (
                Contains::new(["private-marker"]).into(),
                vec!["other-private-marker"].into(),
                "value is missing a required item",
            ),
            (
                Subset::new(["private-marker"]).into(),
                vec!["other-private-marker"].into(),
                "value has an item that is not allowed",
            ),
            (
                All::new([Exact::new("private-marker").into()]).into(),
                "other-private-marker".into(),
                "value fails one of the combined constraints",
            ),
            (
                Any::new([Exact::new("private-marker").into()]).into(),
                "other-private-marker".into(),
                "value matches none of the allowed alternatives",
            ),
            (
                Not::new(Exact::new("private-marker").into()).into(),
                "private-marker".into(),
                "value matches an excluded constraint",
            ),
        ];
        for (constraint, value, expected) in cases {
            assert_mismatch_reason(constraint, value, expected);
        }
        for constraint in [
            RegexConstraint::new("private-marker").unwrap().into(),
            UrlPattern::new("https://private-marker.example/*")
                .unwrap()
                .into(),
            UrlSafe::new().into(),
            Shlex::new(vec!["echo private-marker"]).into(),
            Contains::new(["private-marker"]).into(),
            Subset::new(["private-marker"]).into(),
        ] {
            assert_mismatch_reason(
                constraint,
                ConstraintValue::Boolean(true),
                "value is the wrong type",
            );
        }
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_denial_reason_cel() {
        assert_mismatch_reason(
            CelConstraint::new("value == 'private-marker'").into(),
            "other-private-marker".into(),
            "value is rejected by the CEL expression",
        );
    }

    #[test]
    fn test_constraint_mismatch_reasons_name_the_rule_not_the_values() {
        fn reason(constraint: Constraint, value: ConstraintValue) -> String {
            let mut cs = ConstraintSet::new();
            cs.insert("f", constraint);
            let mut args = HashMap::new();
            args.insert("f".to_string(), value);
            let diagnostics = cs.diagnose(&args).unwrap();
            assert_eq!(diagnostics.violations.len(), 1);
            assert_eq!(
                diagnostics.violations[0].kind.as_str(),
                "constraint_mismatch"
            );
            diagnostics.violations[0].reason.clone()
        }
        let range = || Constraint::from(Range::new(Some(1.0), Some(50.0)).unwrap());
        let exclusive = Range {
            min: Some(1.0),
            max: Some(50.0),
            min_inclusive: false,
            max_inclusive: false,
        };

        let cases: Vec<(Constraint, ConstraintValue, &str)> = vec![
            (
                range(),
                ConstraintValue::Integer(500),
                "value is above the allowed maximum",
            ),
            (
                range(),
                ConstraintValue::Float(0.25),
                "value is below the allowed minimum",
            ),
            (
                range(),
                ConstraintValue::Float(f64::NAN),
                "value is not a number",
            ),
            (
                range(),
                ConstraintValue::String("30".into()),
                "value is the wrong type",
            ),
            (
                exclusive.clone().into(),
                ConstraintValue::Integer(50),
                "value equals the excluded maximum",
            ),
            (
                exclusive.into(),
                ConstraintValue::Integer(1),
                "value equals the excluded minimum",
            ),
            (
                Exact::new("cus_4821").into(),
                ConstraintValue::String("cus_7730".into()),
                "value is not the allowed value",
            ),
            (
                OneOf::new(vec!["usd", "eur"]).into(),
                ConstraintValue::String("gbp".into()),
                "value is not one of the allowed values",
            ),
            (
                NotOneOf::new(vec!["prod"]).into(),
                ConstraintValue::String("prod".into()),
                "value is one of the excluded values",
            ),
            (
                Pattern::new("/data/*").unwrap().into(),
                ConstraintValue::String("/etc/passwd".into()),
                "value does not match the allowed pattern",
            ),
            (
                Cidr::new("10.0.0.0/8").unwrap().into(),
                ConstraintValue::String("192.168.1.9".into()),
                "value is not an address in the allowed network",
            ),
        ];
        for (constraint, value, expected) in cases {
            let rendered = format!("{constraint:?} {value:?}");
            let got = reason(constraint, value);
            assert_eq!(got, expected, "for {rendered}");
            for fixture_fragment in [
                "500", "50", "cus_", "gbp", "usd", "prod", "/data", "/etc", "10.0", "192.",
            ] {
                assert!(
                    !got.contains(fixture_fragment),
                    "diagnostic exposed fixture data"
                );
            }
        }
    }

    #[test]
    fn test_constraint_diagnostics_redacts_and_collects_invalid_network_values() {
        let mut cs = ConstraintSet::new();
        cs.insert("ip", Cidr::new("10.0.0.0/8").unwrap());
        cs.insert("url", UrlPattern::new("https://*.example.com/*").unwrap());
        cs.insert("required", Exact::new("present"));

        let invalid_ip = "secret-invalid-ip";
        let invalid_url = "secret invalid url";
        let mut args = HashMap::new();
        args.insert(
            "ip".to_string(),
            ConstraintValue::String(invalid_ip.to_string()),
        );
        args.insert(
            "url".to_string(),
            ConstraintValue::String(invalid_url.to_string()),
        );

        let diagnostics = cs.diagnose(&args).unwrap();
        assert_eq!(diagnostics.violations.len(), 3);
        assert_eq!(
            diagnostics
                .violations
                .iter()
                .map(|violation| (violation.field.as_str(), violation.kind.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("ip", "constraint_mismatch"),
                ("required", "missing_required"),
                ("url", "constraint_mismatch"),
            ]
        );
        let rendered = format!("{diagnostics:?}");
        assert!(!rendered.contains(invalid_ip));
        assert!(!rendered.contains(invalid_url));
        assert!(cs.matches(&args).is_err());
    }

    #[test]
    fn test_zero_trust_attenuation_allow_unknown_not_inherited() {
        // Parent has allow_unknown=true, child doesn't specify
        // Child should default to allow_unknown=false (closed world)
        let mut parent = ConstraintSet::new();
        parent.insert("url", Pattern::new("https://*").unwrap());
        parent.set_allow_unknown(true);

        let mut child = ConstraintSet::new();
        child.insert("url", Pattern::new("https://api.example.com/*").unwrap());
        // Child does NOT set allow_unknown - defaults to false

        // Attenuation should be valid (child narrows url)
        assert!(parent.validate_attenuation(&child).is_ok());

        // But child should NOT inherit allow_unknown
        assert!(!child.allow_unknown());

        // Child should reject unknown fields
        let mut args = HashMap::new();
        args.insert(
            "url".to_string(),
            ConstraintValue::String("https://api.example.com/v1".into()),
        );
        args.insert("timeout".to_string(), ConstraintValue::Integer(30));
        assert!(child.matches(&args).is_err()); // Rejected!
    }

    #[test]
    fn test_zero_trust_attenuation_child_cannot_enable_allow_unknown() {
        // Parent has allow_unknown=false (or not set)
        // Child cannot enable allow_unknown (that would expand capabilities)
        let mut parent = ConstraintSet::new();
        parent.insert("url", Pattern::new("https://*").unwrap());
        // parent.allow_unknown defaults to false

        let mut child = ConstraintSet::new();
        child.insert("url", Pattern::new("https://api.example.com/*").unwrap());
        child.set_allow_unknown(true); // Child tries to enable

        // Attenuation should FAIL - child is more permissive
        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_zero_trust_attenuation_parent_open_child_can_close() {
        // Parent is fully open (no constraints)
        // Child can add constraints (that's more restrictive)
        let parent = ConstraintSet::new(); // No constraints

        let mut child = ConstraintSet::new();
        child.insert("url", Pattern::new("https://*").unwrap());

        // Should be valid - child is more restrictive
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_zero_trust_serialization_roundtrip() {
        // allow_unknown should survive serialization
        let mut cs = ConstraintSet::new();
        cs.insert("url", Pattern::new("https://*").unwrap());
        cs.set_allow_unknown(true);

        let json = serde_json::to_string(&cs).unwrap();
        let deserialized: ConstraintSet = serde_json::from_str(&json).unwrap();

        assert!(deserialized.allow_unknown());
        assert!(deserialized.get("url").is_some());
    }

    #[test]
    fn test_zero_trust_default_allow_unknown_is_false() {
        let cs = ConstraintSet::new();
        assert!(!cs.allow_unknown());

        let mut cs_with_constraint = ConstraintSet::new();
        cs_with_constraint.insert("url", Pattern::new("https://*").unwrap());
        assert!(!cs_with_constraint.allow_unknown());
    }

    // -------------------------------------------------------------------------
    // Subpath Tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_subpath_basic_containment() {
        let sp = Subpath::new("/data").unwrap();
        assert!(sp.contains_path("/data/file.txt").unwrap());
        assert!(sp.contains_path("/data/subdir/file.txt").unwrap());
        assert!(sp.contains_path("/data").unwrap()); // allow_equal = true by default
        assert!(!sp.contains_path("/etc/passwd").unwrap());
        assert!(!sp.contains_path("/data2/file.txt").unwrap());
    }

    #[test]
    fn test_subpath_traversal_blocking() {
        let sp = Subpath::new("/data").unwrap();
        assert!(!sp.contains_path("/data/../etc/passwd").unwrap());
        assert!(!sp.contains_path("/data/subdir/../../etc/passwd").unwrap());
        assert!(sp.contains_path("/data/subdir/../file.txt").unwrap()); // resolves to /data/file.txt
    }

    #[test]
    fn test_subpath_null_bytes() {
        let sp = Subpath::new("/data").unwrap();
        assert!(!sp.contains_path("/data/file\x00.txt").unwrap());
    }

    #[test]
    fn test_subpath_relative_path_rejected() {
        let sp = Subpath::new("/data").unwrap();
        assert!(!sp.contains_path("data/file.txt").unwrap());
        assert!(!sp.contains_path("./file.txt").unwrap());
    }

    #[test]
    fn test_subpath_matches() {
        let sp = Subpath::new("/data").unwrap();
        assert!(sp.matches(&"/data/file.txt".into()).unwrap());
        assert!(!sp.matches(&"/etc/passwd".into()).unwrap());
        assert!(!sp.matches(&123.into()).unwrap()); // Non-string returns false

        // List of paths: every item must be a contained string
        let ok_list = ConstraintValue::List(vec![
            ConstraintValue::String("/data/a.txt".into()),
            ConstraintValue::String("/data/sub/b.txt".into()),
        ]);
        assert!(sp.matches(&ok_list).unwrap());

        let bad_list = ConstraintValue::List(vec![
            ConstraintValue::String("/data/a.txt".into()),
            ConstraintValue::String("/etc/passwd".into()),
        ]);
        assert!(!sp.matches(&bad_list).unwrap());

        let non_str_list = ConstraintValue::List(vec![ConstraintValue::Integer(1)]);
        assert!(!sp.matches(&non_str_list).unwrap());

        // Subpath -> Subset and Subpath -> Exact(List) attenuation
        let parent = Constraint::Subpath(sp);
        let child_subset = Constraint::Subset(Subset::new(["/data/a.txt", "/data/b.txt"]));
        assert!(parent.validate_attenuation(&child_subset).is_ok());

        let bad_subset = Constraint::Subset(Subset::new(["/data/a.txt", "/etc/passwd"]));
        assert!(parent.validate_attenuation(&bad_subset).is_err());

        let child_exact_list = Constraint::Exact(Exact::new(ok_list));
        assert!(parent.validate_attenuation(&child_exact_list).is_ok());

        let bad_exact_list = Constraint::Exact(Exact::new(bad_list));
        assert!(parent.validate_attenuation(&bad_exact_list).is_err());
    }

    // -------------------------------------------------------------------------
    // UrlSafe Tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_url_safe_basic() {
        let us = UrlSafe::new();
        assert!(us.is_safe("https://api.github.com/repos").unwrap());
        assert!(us.is_safe("http://example.com/path").unwrap());
    }

    #[test]
    fn test_url_safe_blocks_loopback() {
        let us = UrlSafe::new();
        assert!(!us.is_safe("http://127.0.0.1/").unwrap());
        assert!(!us.is_safe("http://localhost/").unwrap());
        assert!(!us.is_safe("http://[::1]/").unwrap());
        assert_eq!(
            us.rejection_reason("http://127.0.0.1/").unwrap(),
            Some(UrlSafeRejection::Loopback)
        );
    }

    /// Each pair names one destination two ways. An alternate spelling must
    /// get the same verdict as the canonical one.
    #[test]
    fn test_url_safe_alternate_spellings_judged_alike() {
        let deny = UrlSafe {
            deny_domains: Some(vec!["evil.example".into(), "*.evil2.example".into()]),
            ..UrlSafe::new()
        };
        let tlds = UrlSafe {
            block_internal_tlds: true,
            ..UrlSafe::new()
        };
        let default = UrlSafe::new();
        let cases: &[(&UrlSafe, &str, &str)] = &[
            (&default, "http://localhost/", "http://localhost./"),
            (&default, "http://localhost/", "http://LOCALHOST./"),
            (&default, "http://localhost/", "http://localhost.:8080/"),
            (
                &default,
                "http://localhost/",
                "http://localhost.localdomain./",
            ),
            (
                &default,
                "http://metadata.google.internal/",
                "http://metadata.google.internal./",
            ),
            (&tlds, "http://foo.internal/", "http://foo.internal./"),
            (&tlds, "http://x.corp/", "http://x.corp./"),
            (&deny, "http://evil.example/", "http://evil.example./"),
            (&deny, "http://a.evil2.example/", "http://a.evil2.example./"),
            (&deny, "http://evil2.example/", "http://evil2.example./"),
            (&default, "http://0.0.0.0/", "http://[::]/"),
            (&default, "http://0.0.0.0/", "http://[::0.0.0.0]/"),
            (
                &default,
                "http://169.254.169.254/",
                "http://[2002:a9fe:a9fe::]/",
            ),
            (
                &default,
                "http://169.254.169.254/",
                "http://[64:ff9b::a9fe:a9fe]/",
            ),
            (
                &default,
                "http://169.254.169.254/",
                "http://[2001:0:4136:e378:8000:63bf:5601:5601]/",
            ),
            (&default, "http://127.0.0.1/", "http://[2002:7f00:1::]/"),
            (&default, "http://10.0.0.1/", "http://[64:ff9b::a00:1]/"),
            (&default, "http://10.0.0.1/", "http://100.64.0.1/"),
            (&default, "http://10.0.0.1/", "http://198.18.0.1/"),
            (&default, "http://10.0.0.1/", "http://[64:ff9b:1::1]/"),
            (&default, "http://[fd00::1]/", "http://[fec0::1]/"),
            (&default, "http://224.0.0.1/", "http://[ff02::1]/"),
            (&default, "http://255.255.255.255/", "http://[ff01::1]/"),
            (&default, "http://255.255.255.255/", "http://240.0.0.1/"),
            (&default, "http://224.0.0.1/", "http://192.0.2.1/"),
            (&default, "http://224.0.0.1/", "http://[2001:db8::1]/"),
        ];
        for (policy, canonical, alternate) in cases {
            assert_eq!(
                policy.rejection_reason(canonical).unwrap(),
                policy.rejection_reason(alternate).unwrap(),
                "{alternate} must be judged like {canonical}"
            );
            assert!(
                !policy.is_safe(canonical).unwrap(),
                "{canonical} must be blocked"
            );
        }
    }

    #[test]
    fn test_url_safe_root_label_edge_cases() {
        let us = UrlSafe::new();
        assert!(us.is_safe("https://api.github.com./").unwrap());
        assert!(!us.is_safe("http://localhost../").unwrap());
        assert!(us.is_safe("http://[2001:4860:4860::8888]/").unwrap());
        assert!(us.is_safe("http://[2002:808:808::]/").unwrap());
        assert!(us.is_safe("http://192.0.0.9/").unwrap());

        // An allowlist accepts the fully-qualified spelling of an allowed name
        // in both directions.
        let allow = UrlSafe::with_domains(vec!["api.github.com", "*.example.com."]);
        assert!(allow.is_safe("https://api.github.com./").unwrap());
        assert!(allow.is_safe("https://a.example.com/").unwrap());
        assert!(!allow.is_safe("https://api.github.com.evil/").unwrap());
    }

    #[test]
    fn test_url_safe_unspecified_blocked_by_loopback_alone() {
        let us = UrlSafe {
            block_reserved: false,
            ..UrlSafe::new()
        };
        assert_eq!(
            us.rejection_reason("http://[::]/").unwrap(),
            Some(UrlSafeRejection::Loopback)
        );
        assert_eq!(
            us.rejection_reason("http://0.0.0.0/").unwrap(),
            Some(UrlSafeRejection::Loopback)
        );
    }

    #[test]
    fn test_url_safe_blocks_private_ips() {
        let us = UrlSafe::new();
        assert!(!us.is_safe("http://10.0.0.1/admin").unwrap());
        assert!(!us.is_safe("http://172.16.0.1/").unwrap());
        assert!(!us.is_safe("http://192.168.1.1/admin").unwrap());
    }

    #[test]
    fn test_url_safe_blocks_metadata() {
        let us = UrlSafe::new();
        assert!(!us
            .is_safe("http://169.254.169.254/latest/meta-data/")
            .unwrap());
        assert!(!us.is_safe("http://metadata.google.internal/").unwrap());
    }

    #[test]
    fn test_url_safe_blocks_decimal_ip() {
        let us = UrlSafe::new();
        // 2130706433 = 127.0.0.1 in decimal
        assert!(!us.is_safe("http://2130706433/").unwrap());
    }

    #[test]
    fn test_url_safe_blocks_hex_ip() {
        let us = UrlSafe::new();
        // 0x7f000001 = 127.0.0.1 in hex
        assert!(!us.is_safe("http://0x7f000001/").unwrap());
    }

    #[test]
    fn test_url_safe_empty_host() {
        let us = UrlSafe::new();

        // WHATWG reads "https:///path" as host "path"; RFC 3986 clients read
        // an empty host. The checked host would not be the fetched one.
        assert!(!us.is_safe("https:///path").unwrap());

        // But "http://" with no path truly has no host
        assert!(!us.is_safe("http://").unwrap());

        // Invalid URL (parse error)
        assert!(!us.is_safe("not-a-url").unwrap());
    }

    #[test]
    fn test_url_safe_null_bytes() {
        let us = UrlSafe::new();
        assert!(!us.is_safe("https://evil.com\x00.trusted.com/").unwrap());
    }

    #[test]
    fn test_url_safe_rejects_parser_differential_syntax() {
        // Reject ambiguous URL forms, including those that the WHATWG parser
        // resolves to an allowed host but another client may read differently.
        let us = UrlSafe::with_domains(vec!["allowed.com"]);
        for url in [
            "http://allowed.com\\@169.254.169.254/latest/meta-data/",
            "http://allowed.com\\@10.0.0.1/",
            "http://a@allowed.com@169.254.169.254/",
            "http://allowed.com@a@169.254.169.254/",
            // The final host is allowed, so only the repeated-`@` guard denies it.
            "http://a@169.254.169.254@allowed.com/",
            "http://allowed.com\t/",
            "http://allowed.com\n/",
            " http://allowed.com/",
            "http://allowed.com/ ",
            "http:/allowed.com/",
            "http:allowed.com/",
            "http:///allowed.com/",
        ] {
            assert!(!us.is_safe(url).unwrap(), "{url:?} must be rejected");
        }
        // Plain URLs, single userinfo and `@` outside the authority still pass.
        for url in [
            "http://allowed.com/latest",
            "https://user:pass@allowed.com/",
            "https://evil.com@allowed.com/",
            "https://allowed.com:443/a/b?q=1#frag",
            "https://allowed.com/users/@me",
            "https://allowed.com/?mention=@me",
        ] {
            assert!(us.is_safe(url).unwrap(), "{url:?} should pass");
        }
    }

    #[test]
    fn test_url_pattern_rejects_parser_differential_syntax() {
        let p = UrlPattern::new("https://*.allowed.com/*").unwrap();
        assert!(p.matches_url("https://api.allowed.com/x").unwrap());
        assert!(!p
            .matches_url("https://api.allowed.com\\@169.254.169.254/x")
            .unwrap());
        assert!(!p
            .matches_url("https://u@api.allowed.com@10.0.0.1/x")
            .unwrap());
        // An allowed final host must not hide ambiguous repeated userinfo.
        assert!(!p
            .matches_url("https://u@10.0.0.1@api.allowed.com/x")
            .unwrap());
    }

    #[test]
    fn test_url_safe_scheme_blocking() {
        let us = UrlSafe::new();
        assert!(!us.is_safe("file:///etc/passwd").unwrap());
        assert!(!us.is_safe("gopher://evil.com/").unwrap());
        assert!(!us.is_safe("ftp://example.com/").unwrap());
    }

    #[test]
    fn test_url_safe_domain_allowlist() {
        let us = UrlSafe::with_domains(vec!["api.github.com", "*.example.com"]);
        assert!(us.is_safe("https://api.github.com/repos").unwrap());
        assert!(us.is_safe("https://sub.example.com/path").unwrap());
        assert!(!us.is_safe("https://other.com/").unwrap());
        assert!(!us.is_safe("https://8.8.8.8/").unwrap());

        let exact_ip = UrlSafe::with_domains(vec!["8.8.8.8"]);
        assert!(exact_ip.is_safe("https://8.8.8.8/").unwrap());
        assert!(!exact_ip.is_safe("https://1.1.1.1/").unwrap());
    }

    #[test]
    fn test_url_safe_rejects_invalid_domain_patterns() {
        for pattern in [
            "",
            "*",
            "*.",
            "*..example.com",
            "foo.*.com",
            "https://example.com",
        ] {
            let us = UrlSafe::with_domains(vec![pattern]);
            assert!(
                us.validate().is_err(),
                "accepted invalid pattern {pattern:?}"
            );
            assert!(
                us.is_safe("https://example.com/").is_err(),
                "evaluated invalid pattern {pattern:?}"
            );
        }
    }

    #[test]
    fn test_url_safe_accepts_hosts_supported_by_url_parser() {
        let us = UrlSafe::with_domains(vec!["_service.internal"]);
        assert!(us.validate().is_ok());
        assert!(us.is_safe("https://_service.internal/").unwrap());
    }

    #[test]
    fn test_url_safe_port_restriction() {
        let us = UrlSafe {
            allow_ports: Some(vec![443, 8443]),
            ..UrlSafe::new()
        };
        assert!(us.is_safe("https://example.com:443/").unwrap());
        assert!(us.is_safe("https://example.com:8443/").unwrap());
        assert!(!us.is_safe("http://example.com:80/").unwrap());
        assert!(!us.is_safe("https://example.com:8080/").unwrap());
    }

    #[test]
    fn test_url_safe_matches() {
        let us = UrlSafe::new();
        assert!(us.matches(&"https://api.github.com/".into()).unwrap());
        assert!(!us.matches(&"http://127.0.0.1/".into()).unwrap());
        assert!(!us.matches(&123.into()).unwrap()); // Non-string returns false
    }

    #[test]
    fn test_url_safe_blocks_ipv4_compatible_ipv6() {
        // IPv4-compatible IPv6 addresses (::x.x.x.x) are deprecated (RFC 4291)
        // but still parsed by many URL libraries. Must block these to prevent bypass.
        let us = UrlSafe::new();

        // Loopback via IPv4-compatible format
        assert!(!us.is_safe("http://[::127.0.0.1]/").unwrap());
        assert!(!us.is_safe("http://[0:0:0:0:0:0:127.0.0.1]/").unwrap());

        // Private IPs via IPv4-compatible format
        assert!(!us.is_safe("http://[::10.0.0.1]/").unwrap());
        assert!(!us.is_safe("http://[::172.16.0.1]/").unwrap());
        assert!(!us.is_safe("http://[::192.168.1.1]/").unwrap());

        // Metadata IP via IPv4-compatible format
        assert!(!us.is_safe("http://[::169.254.169.254]/").unwrap());

        // Verify IPv6-mapped still works too
        assert!(!us.is_safe("http://[::ffff:127.0.0.1]/").unwrap());
        assert!(!us.is_safe("http://[::ffff:10.0.0.1]/").unwrap());

        // But ::1 (IPv6 loopback) is still handled correctly
        assert!(!us.is_safe("http://[::1]/").unwrap());
    }

    #[test]
    fn test_url_safe_octal_ip_normalization() {
        // NOTE: The Rust `url` crate (WHATWG URL Standard) automatically normalizes
        // octal-notation IPs when parsing the URL. By the time we see the host,
        // it's already been converted:
        //
        // - "http://010.0.0.1/" → host_str = "8.0.0.1" (octal 010 = decimal 8)
        // - "http://0177.0.0.1/" → host_str = "127.0.0.1" (octal 0177 = decimal 127)
        //
        // This is consistent with POSIX libc interpretation but may differ from
        // some browsers that treat leading zeros as decimal.
        //
        // SECURITY IMPLICATION:
        // - If an attacker uses "010.0.0.1" hoping to access 10.0.0.1 (private),
        //   the url crate converts it to 8.0.0.1 (public), so the attack fails.
        // - If they use "0177.0.0.1" (127.0.0.1 in octal), it correctly maps to
        //   loopback and is blocked.
        //
        // This is not perfect (relies on url crate behavior), but provides
        // defense in depth. For stricter control, use domain allowlists.

        let us = UrlSafe::new();

        // Octal notation is converted by url crate:
        // 010.0.0.1 → 8.0.0.1 (public, allowed)
        // This is NOT ideal but is the url crate's behavior
        assert!(us.is_safe("http://010.0.0.1/").unwrap()); // → 8.0.0.1 (public)

        // 0177.0.0.1 → 127.0.0.1 (loopback, blocked)
        assert!(!us.is_safe("http://0177.0.0.1/").unwrap()); // → 127.0.0.1 (loopback)

        // 012.0.0.1 → 10.0.0.1 (private, blocked)
        assert!(!us.is_safe("http://012.0.0.1/").unwrap()); // → 10.0.0.1 (private)

        // Valid IPs without leading zeros
        assert!(!us.is_safe("http://10.0.0.1/").unwrap()); // Private IP (blocked)
        assert!(us.is_safe("http://8.0.0.1/").unwrap()); // Public IP (allowed)

        // Regular hostnames still work
        assert!(us.is_safe("https://example.com/").unwrap());
        assert!(us.is_safe("https://10example.com/").unwrap()); // Not an IP pattern
    }

    // ========================================================================
    // UrlSafe deny_domains tests
    // ========================================================================

    #[test]
    fn test_url_safe_deny_domains_basic() {
        let us = UrlSafe {
            deny_domains: Some(vec!["evil.com".to_string(), "*.malware.org".to_string()]),
            ..UrlSafe::new()
        };
        assert!(!us.is_safe("https://evil.com/payload").unwrap());
        assert!(!us.is_safe("https://sub.malware.org/c2").unwrap());
        assert!(us.is_safe("https://example.com/").unwrap());
    }

    #[test]
    fn test_url_safe_deny_domains_blocks_ip_addresses() {
        // deny_domains runs for both hostnames and IPs (matched as strings)
        let us = UrlSafe {
            deny_domains: Some(vec!["169.254.169.254".to_string()]),
            block_metadata: false, // disable block_metadata to isolate the deny test
            ..UrlSafe::new()
        };
        assert!(!us
            .is_safe("http://169.254.169.254/latest/meta-data/")
            .unwrap());
        assert!(us.is_safe("https://example.com/").unwrap());

        // Deny a private IP (with block_private disabled to isolate)
        let us2 = UrlSafe {
            deny_domains: Some(vec!["10.0.0.1".to_string()]),
            block_private: false,
            ..UrlSafe::new()
        };
        assert!(!us2.is_safe("http://10.0.0.1/admin").unwrap());
        assert!(us2.is_safe("http://10.0.0.2/admin").unwrap());
    }

    #[test]
    fn test_url_safe_deny_overrides_allow() {
        let us = UrlSafe {
            allow_domains: Some(vec!["*.example.com".to_string()]),
            deny_domains: Some(vec!["evil.example.com".to_string()]),
            ..UrlSafe::new()
        };
        assert!(us.is_safe("https://good.example.com/").unwrap());
        assert!(!us.is_safe("https://evil.example.com/").unwrap());
    }

    #[test]
    fn test_url_safe_deny_domains_attenuation() {
        let parent = UrlSafe {
            deny_domains: Some(vec!["evil.com".to_string()]),
            ..UrlSafe::new()
        };
        // Child keeps the deny — valid
        let child_ok = UrlSafe {
            deny_domains: Some(vec!["evil.com".to_string(), "also-bad.com".to_string()]),
            ..UrlSafe::new()
        };
        assert!(parent.validate_attenuation(&child_ok).is_ok());

        // Child removes the deny — invalid
        let child_bad = UrlSafe::new();
        assert!(parent.validate_attenuation(&child_bad).is_err());

        // Child has deny but removes a parent entry — invalid
        let child_bad2 = UrlSafe {
            deny_domains: Some(vec!["other.com".to_string()]),
            ..UrlSafe::new()
        };
        assert!(parent.validate_attenuation(&child_bad2).is_err());
    }

    #[test]
    fn test_url_safe_attenuation_canonicalizes_domain_patterns() {
        let parent = UrlSafe::with_domains(vec!["bücher.example", "*.example.com"]);

        // IDNs are compared using the same canonical form as URL matching.
        let idn_child = UrlSafe::with_domains(vec!["xn--bcher-kva.example"]);
        assert!(parent.validate_attenuation(&idn_child).is_ok());

        // Runtime wildcard semantics include both the base domain and nested
        // wildcard policies, so attenuation must recognize both as subsets.
        let base_child = UrlSafe::with_domains(vec!["example.com"]);
        assert!(parent.validate_attenuation(&base_child).is_ok());
        let nested_child = UrlSafe::with_domains(vec!["*.api.example.com"]);
        assert!(parent.validate_attenuation(&nested_child).is_ok());
    }

    #[test]
    fn test_url_safe_attenuation_rejects_malformed_policies() {
        let malformed_parent = UrlSafe::with_domains(vec!["foo.*.example.com"]);
        let valid = UrlSafe::with_domains(vec!["api.example.com"]);
        assert!(malformed_parent.validate_attenuation(&valid).is_err());

        let malformed_child = UrlSafe::with_domains(vec!["https://example.com"]);
        assert!(valid.validate_attenuation(&malformed_child).is_err());

        // Host parsing percent-decodes domains, so encoded wildcards must be
        // rejected after canonicalization as well as in the raw input.
        for pattern in ["%2A.example.com", "*.%2A.example.com"] {
            let encoded_wildcard = UrlSafe::with_domains(vec![pattern]);
            assert!(encoded_wildcard.validate().is_err());
            assert!(encoded_wildcard.validate_attenuation(&valid).is_err());
        }
    }

    #[test]
    fn test_url_safe_deny_attenuation_uses_semantic_coverage() {
        let idn_parent = UrlSafe {
            deny_domains: Some(vec!["bücher.example".to_string()]),
            ..UrlSafe::new()
        };
        let idn_child = UrlSafe {
            deny_domains: Some(vec!["xn--bcher-kva.example".to_string()]),
            ..UrlSafe::new()
        };
        assert!(idn_parent.validate_attenuation(&idn_child).is_ok());

        let parent = UrlSafe {
            deny_domains: Some(vec!["*.api.example.com".to_string()]),
            ..UrlSafe::new()
        };
        let broader_child = UrlSafe {
            deny_domains: Some(vec!["*.example.com".to_string()]),
            ..UrlSafe::new()
        };
        assert!(parent.validate_attenuation(&broader_child).is_ok());

        let narrower_child = UrlSafe {
            deny_domains: Some(vec!["*.v1.api.example.com".to_string()]),
            ..UrlSafe::new()
        };
        assert!(parent.validate_attenuation(&narrower_child).is_err());
    }

    // ========================================================================
    // Shlex tests
    // ========================================================================

    #[test]
    fn test_shlex_basic_allow() {
        let sh = Shlex::new(vec!["npm", "docker"]);
        assert!(sh
            .matches(&ConstraintValue::String("npm install express".into()))
            .unwrap());
        assert!(sh
            .matches(&ConstraintValue::String("docker run alpine".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("rm -rf /".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_rejects_metacharacters() {
        let sh = Shlex::new(vec!["npm"]);
        assert!(!sh
            .matches(&ConstraintValue::String("npm install; rm -rf /".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm install | cat".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm install && echo pwned".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm install $(whoami)".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm install `whoami`".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm > /etc/passwd".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm < /etc/shadow".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_rejects_control_chars() {
        let sh = Shlex::new(vec!["npm"]);
        assert!(!sh
            .matches(&ConstraintValue::String("npm\n rm -rf /".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm\0evil".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("npm\rinstall".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_empty_and_non_string() {
        let sh = Shlex::new(vec!["npm"]);
        assert!(!sh.matches(&ConstraintValue::String("".into())).unwrap());
        assert!(!sh.matches(&ConstraintValue::Integer(42)).unwrap());
        assert!(!sh.matches(&ConstraintValue::Null).unwrap());
    }

    #[test]
    fn test_shlex_path_binary() {
        let sh = Shlex::new(vec!["npm", "/usr/bin/git"]);
        assert!(sh
            .matches(&ConstraintValue::String("/usr/bin/git status".into()))
            .unwrap());
        assert!(sh
            .matches(&ConstraintValue::String("npm install".into()))
            .unwrap());
        // Basename match: "git" matches because /usr/bin/git's basename is "git"
        // but "git" is not in the allowlist, only "/usr/bin/git"
        assert!(!sh
            .matches(&ConstraintValue::String("git status".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_roundtrip_cbor() {
        let sh = Shlex::new(vec!["npm", "docker"]);
        let constraint = Constraint::Shlex(sh.clone());
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&constraint, &mut bytes).unwrap();

        // CBOR 2-element array (0x82), then type ID 128 encoded as 0x18 0x80
        assert_eq!(bytes[0], 0x82);
        assert_eq!(bytes[1], 0x18); // CBOR uint8 prefix
        assert_eq!(bytes[2], 0x80); // 128

        let decoded: Constraint = ciborium::de::from_reader(&bytes[..]).unwrap();
        assert_eq!(constraint, decoded);
    }

    #[test]
    fn test_shlex_attenuation_valid() {
        let parent = Shlex::new(vec!["npm", "docker", "git"]);
        // Child narrows to subset
        let child = Shlex::new(vec!["npm"]);
        assert!(parent.validate_attenuation(&child).is_ok());

        // Equal sets are valid
        let child2 = Shlex::new(vec!["npm", "docker", "git"]);
        assert!(parent.validate_attenuation(&child2).is_ok());
    }

    #[test]
    fn test_shlex_attenuation_invalid_expansion() {
        let parent = Shlex::new(vec!["npm"]);
        // Child adds binary not in parent
        let child = Shlex::new(vec!["npm", "rm"]);
        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[test]
    fn test_shlex_constraint_attenuation_dispatch() {
        let parent = Constraint::Shlex(Shlex::new(vec!["npm", "docker"]));
        let child = Constraint::Shlex(Shlex::new(vec!["npm"]));
        assert!(parent.validate_attenuation(&child).is_ok());

        let bad_child = Constraint::Shlex(Shlex::new(vec!["npm", "rm"]));
        assert!(parent.validate_attenuation(&bad_child).is_err());

        // Shlex can attenuate to Exact if the value matches
        let exact_child = Constraint::Exact(Exact::new("npm install express"));
        assert!(parent.validate_attenuation(&exact_child).is_ok());

        let bad_exact = Constraint::Exact(Exact::new("rm -rf /"));
        assert!(parent.validate_attenuation(&bad_exact).is_err());
    }

    // ========================================================================
    // Shlex quoting
    // ========================================================================

    #[test]
    fn test_shlex_quoted_operators_are_literals() {
        let sh = Shlex::new(vec!["ls", "echo"]);
        assert!(sh
            .matches(&ConstraintValue::String(r#"ls "foo; bar""#.into()))
            .unwrap());
        assert!(sh
            .matches(&ConstraintValue::String("ls 'foo|bar'".into()))
            .unwrap());
        // `$` still expands inside double quotes, so the raw command is refused.
        assert!(!sh
            .matches(&ConstraintValue::String(r#"echo "$(date)""#.into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_whitespace_only() {
        let sh = Shlex::new(vec!["npm"]);
        assert!(!sh.matches(&ConstraintValue::String("   ".into())).unwrap());
        assert!(!sh.matches(&ConstraintValue::String("\t\t".into())).unwrap());
    }

    #[test]
    fn test_shlex_unicode_binary_names() {
        let sh = Shlex::new(vec!["café"]);
        assert!(sh
            .matches(&ConstraintValue::String("café --help".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("evil --help".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_path_traversal_in_binary() {
        let sh = Shlex::new(vec!["npm", "/usr/bin/npm"]);
        // Any command word containing `..` is rejected, and a bare allow entry
        // matches only that bare word.
        assert!(!sh
            .matches(&ConstraintValue::String("/usr/../bin/npm install".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String(
                "/tmp/l/../../usr/bin/npm install".into()
            ))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("../npm install".into()))
            .unwrap());
        assert!(!sh
            .matches(&ConstraintValue::String("/usr/../bin/rm install".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_binary_with_spaces_in_arguments() {
        let sh = Shlex::new(vec!["npm"]);
        // Multiple spaces between args are fine (split_whitespace handles it)
        assert!(sh
            .matches(&ConstraintValue::String("npm   install   express".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_tab_separated() {
        let sh = Shlex::new(vec!["npm"]);
        // Tabs are whitespace, split_whitespace handles them
        assert!(sh
            .matches(&ConstraintValue::String("npm\tinstall\texpress".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_backslash_not_rejected() {
        // A backslash escapes the next character. `ls foo\ bar` is one argument.
        let sh = Shlex::new(vec!["ls"]);
        assert!(sh
            .matches(&ConstraintValue::String(r"ls foo\ bar".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_tilde_not_rejected() {
        // Tilde expansion (~) is shell-specific but not dangerous in the same
        // way as $, `, etc. It expands to a directory, not arbitrary code.
        // Conservative choice: allow it. Document as known gap.
        let sh = Shlex::new(vec!["ls"]);
        assert!(sh
            .matches(&ConstraintValue::String("ls ~/Documents".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_hash_not_rejected() {
        // # starts a comment in shell but is not a command injection vector.
        let sh = Shlex::new(vec!["echo"]);
        assert!(sh
            .matches(&ConstraintValue::String("echo hello #world".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_exclamation_not_rejected() {
        // ! is history expansion in interactive bash, not in sh scripts.
        let sh = Shlex::new(vec!["echo"]);
        assert!(sh
            .matches(&ConstraintValue::String("echo hello!".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_double_dash_not_dangerous() {
        let sh = Shlex::new(vec!["npm"]);
        assert!(sh
            .matches(&ConstraintValue::String("npm install -- --save".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_empty_allow_list() {
        // Empty allow = nothing matches
        let sh = Shlex { allow: vec![] };
        assert!(!sh
            .matches(&ConstraintValue::String("npm install".into()))
            .unwrap());
    }

    #[test]
    fn test_shlex_exact_attenuation_accepts_quoted_operators() {
        let parent = Constraint::Shlex(Shlex::new(vec!["ls"]));
        let child = Constraint::Exact(Exact::new(r#"ls "foo; bar""#));
        assert!(parent.validate_attenuation(&child).is_ok());
        assert!(parent
            .validate_attenuation(&Constraint::Exact(Exact::new(r#"ls "a\"b;c""#)))
            .is_ok());
        assert!(parent
            .validate_attenuation(&Constraint::Exact(Exact::new(r#"ls "a\\b""#)))
            .is_ok());
        assert!(parent
            .validate_attenuation(&Constraint::Exact(Exact::new(r#"ls "a\b""#)))
            .is_ok());
        let chained = Constraint::Exact(Exact::new("ls; rm"));
        assert!(parent.validate_attenuation(&chained).is_err());
        assert!(parent
            .validate_attenuation(&Constraint::Exact(Exact::new(r#"ls "a\""; rm"#)))
            .is_err());
        assert!(parent
            .validate_attenuation(&Constraint::Exact(Exact::new(r#"ls "a\\"; rm"#)))
            .is_err());
        // `#` does not start a comment here, so the shell runs `rm`.
        let hidden = Constraint::Exact(Exact::new("ls foo#; rm -rf /"));
        assert!(parent.validate_attenuation(&hidden).is_err());
    }

    #[test]
    fn test_shlex_shared_vectors() {
        #[derive(serde::Deserialize)]
        struct Suite {
            cases: Vec<Case>,
        }
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            allow: Vec<String>,
            command: String,
            matches: bool,
        }
        let suite: Suite =
            serde_json::from_str(include_str!("../../tests/vectors/shlex.json")).unwrap();
        for case in suite.cases {
            let sh = Shlex::new(case.allow);
            let got = sh
                .matches(&ConstraintValue::String(case.command.clone()))
                .unwrap();
            assert_eq!(got, case.matches, "{}", case.name);
        }
    }

    // ========================================================================
    // CEL Attenuation Tests
    // ========================================================================

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_equal() {
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::new("amount < 10000");
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_valid_conjunction() {
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::new("(amount < 10000) && (amount > 0)");
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_valid_conjunction_whitespace() {
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::new("( amount < 10000 ) && ( amount > 0 )");
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_valid_nested_conjunction() {
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::new("(amount < 10000) && (amount > 0 && currency == 'USD')");
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_or_bypass_blocked() {
        // SECURITY: This is the privilege escalation attack.
        // Without balanced-parens check, (parent) && true || evil
        // parses as ((parent) && true) || evil, which is NOT ⊆ parent.
        let parent = CelConstraint::new("amount < 10000");

        // Unparenthesized remainder with ||
        let child = CelConstraint::new("(amount < 10000) && true || amount < 1000000");
        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_bare_predicate_blocked() {
        // Remainder must be parenthesized
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::new("(amount < 10000) && amount > 0");
        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_or_inside_parens_ok() {
        // (parent) && (x || y) IS safe because the || is inside the conjunction operand
        let parent = CelConstraint::new("amount < 10000");
        let child =
            CelConstraint::new("(amount < 10000) && (currency == 'USD' || currency == 'EUR')");
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_string_literal_whitespace_preserved() {
        // Whitespace inside a string literal is part of the value, so these
        // children do not contain the parent clause.
        let cases = [
            (
                "!value.contains('rm -rf')",
                "(!value.contains('rm-rf')) && (true)",
            ),
            ("value == 'read only'", "(value == 'readonly') && (true)"),
            ("value == 'read only'", "value == 'readonly'"),
            ("value == \"a b\"", "(value == \"a\tb\") && (true)"),
        ];
        for (parent, child) in cases {
            assert!(
                CelConstraint::new(parent)
                    .validate_attenuation(&CelConstraint::new(child))
                    .is_err(),
                "{child} must not attenuate {parent}"
            );
        }

        // Formatting outside literals is still free.
        let parent = CelConstraint::new("value == 'read only'");
        let child = CelConstraint::new("( value=='read only' )  &&  ( size(value) > 0 )");
        assert!(parent.validate_attenuation(&child).is_ok());
        let same = CelConstraint::new("value  ==  'read only'");
        assert!(parent.validate_attenuation(&same).is_ok());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuation_different_expression_rejected() {
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::new("amount < 5000");
        assert!(parent.validate_attenuation(&child).is_err());
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_cel_attenuate_helper_uses_parens() {
        let parent = CelConstraint::new("amount < 10000");
        let child = CelConstraint::attenuate(&parent, "amount > 0");
        assert_eq!(child.expression, "(amount < 10000) && (amount > 0)");
        assert!(parent.validate_attenuation(&child).is_ok());
    }

    #[test]
    fn test_balanced_outer_parens() {
        // Simple cases
        assert!(has_balanced_outer_parens("(x>0)"));
        assert!(has_balanced_outer_parens("(x>0&&y<10)"));

        // || at depth > 0 is contained (safe)
        assert!(has_balanced_outer_parens("(x>0||(y<10&&z==1))"));
        assert!(has_balanced_outer_parens("(f(x)||g(x))"));
        assert!(has_balanced_outer_parens("(f(x,y)||g(a,b)&&h(c))"));

        // Depth drops to 0 before end = outer parens don't wrap everything
        assert!(!has_balanced_outer_parens("(x>0)&&(y<10)"));
        assert!(!has_balanced_outer_parens("(x>0)||evil"));
        assert!(!has_balanced_outer_parens("(x>0)extra"));

        // No outer parens at all
        assert!(!has_balanced_outer_parens("x>0"));
        assert!(!has_balanced_outer_parens(""));
    }

    // ========================================================================
    // Not / Any attenuation tests
    // ========================================================================

    #[test]
    fn test_not_attenuation_identity() {
        let parent = Constraint::Not(Not::new(Constraint::Exact(Exact::new("admin"))));
        let child = Constraint::Not(Not::new(Constraint::Exact(Exact::new("admin"))));
        assert!(
            parent.validate_attenuation(&child).is_ok(),
            "Not -> Not identity must be valid"
        );
    }

    #[test]
    fn test_not_attenuation_wider_inner_valid() {
        // Parent excludes only "admin"; child excludes "admin" AND "root".
        // child accepted set ⊂ parent accepted set → valid attenuation.
        let parent = Constraint::Not(Not::new(Constraint::Exact(Exact::new("admin"))));
        let child = Constraint::Not(Not::new(Constraint::OneOf(OneOf::new(vec![
            "admin", "root",
        ]))));
        assert!(
            parent.validate_attenuation(&child).is_ok(),
            "Not(Exact) -> Not(OneOf[superset]) must be valid"
        );
    }

    #[test]
    fn test_not_attenuation_narrower_inner_rejected() {
        // Parent excludes "admin" AND "root"; child only excludes "admin".
        // child accepted set ⊃ parent accepted set → privilege escalation, must reject.
        let parent = Constraint::Not(Not::new(Constraint::OneOf(OneOf::new(vec![
            "admin", "root",
        ]))));
        let child = Constraint::Not(Not::new(Constraint::Exact(Exact::new("admin"))));
        assert!(
            parent.validate_attenuation(&child).is_err(),
            "Not(OneOf[wider]) -> Not(Exact) must be rejected (child accepts more values)"
        );
    }

    #[test]
    fn test_negation_rejects_values_of_other_kinds() {
        let list = |items: &[&str]| {
            ConstraintValue::List(
                items
                    .iter()
                    .map(|s| ConstraintValue::String(s.to_string()))
                    .collect(),
            )
        };
        let object = ConstraintValue::Object(BTreeMap::from([(
            "v".to_string(),
            ConstraintValue::String("x".to_string()),
        )]));
        let off_kind = [
            list(&["rm -rf /"]),
            list(&["prod"]),
            list(&[]),
            object,
            ConstraintValue::Integer(5),
            ConstraintValue::Float(5.5),
            ConstraintValue::Boolean(false),
            ConstraintValue::Null,
        ];
        let string_rules = [
            Constraint::Not(Not::new(Constraint::Regex(
                RegexConstraint::new("rm").unwrap(),
            ))),
            Constraint::Not(Not::new(Constraint::Pattern(
                Pattern::new("*.exe").unwrap(),
            ))),
            Constraint::Not(Not::new(Constraint::Exact(Exact::new("prod")))),
            Constraint::Not(Not::new(Constraint::Subpath(Subpath::new("/etc").unwrap()))),
            Constraint::Not(Not::new(Constraint::OneOf(OneOf::new(vec!["prod"])))),
            Constraint::NotOneOf(NotOneOf::new(vec!["prod"])),
        ];
        for rule in &string_rules {
            for value in &off_kind {
                assert!(
                    !rule.matches(value).unwrap(),
                    "{rule:?} must reject {value:?}"
                );
            }
            // Strings are still judged by the rule itself.
            assert!(rule.matches(&"staging".into()).unwrap(), "{rule:?}");
        }

        // A numeric rule rejects numeric strings and booleans when negated.
        let not_high = Constraint::Not(Not::new(Constraint::Range(Range::min(1000.0).unwrap())));
        assert!(not_high.matches(&ConstraintValue::Integer(5)).unwrap());
        assert!(!not_high.matches(&ConstraintValue::Integer(5000)).unwrap());
        assert!(!not_high.matches(&"5000".into()).unwrap());
        assert!(!not_high.matches(&ConstraintValue::Boolean(true)).unwrap());

        // Entries of several kinds judge each of those kinds.
        let mixed = NotOneOf::from_values(vec![
            ConstraintValue::String("50".to_string()),
            ConstraintValue::Integer(50),
        ]);
        assert!(!mixed.matches(&ConstraintValue::Integer(50)).unwrap());
        assert!(!mixed.matches(&"50".into()).unwrap());
        assert!(mixed.matches(&ConstraintValue::Integer(49)).unwrap());
        assert!(!mixed.matches(&ConstraintValue::Boolean(true)).unwrap());

        // List rules keep their list semantics under negation.
        let no_admin =
            Constraint::Not(Not::new(Constraint::Contains(Contains::new(vec!["admin"]))));
        assert!(no_admin.matches(&list(&["user"])).unwrap());
        assert!(!no_admin.matches(&list(&["admin"])).unwrap());
        assert!(!no_admin.matches(&"admin".into()).unwrap());
    }

    #[test]
    fn test_negation_attenuation_cannot_add_kinds() {
        // Parent judges strings only, so it rejects every number. A child
        // that also excluded a number would admit the other numbers.
        let parent = NotOneOf::new(vec!["prod"]);
        let widened = NotOneOf::from_values(vec![
            ConstraintValue::String("prod".to_string()),
            ConstraintValue::Integer(5),
        ]);
        assert!(parent.validate_attenuation(&widened).is_err());
        assert!(parent
            .validate_attenuation(&NotOneOf::new(vec!["prod", "staging"]))
            .is_ok());

        let parent = Constraint::Not(Not::new(Constraint::Exact(Exact::new("prod"))));
        let widened = Constraint::Not(Not::new(Constraint::OneOf(OneOf {
            values: vec![
                ConstraintValue::String("prod".to_string()),
                ConstraintValue::Integer(5),
            ],
        })));
        assert!(parent.validate_attenuation(&widened).is_err());
        // Not(Wildcard) admits nothing, so it narrows any negation.
        let nothing = Constraint::Not(Not::new(Constraint::Wildcard(Wildcard::new())));
        assert!(parent.validate_attenuation(&nothing).is_ok());

        // Subpath can positively narrow to these list constraints, but
        // reversing that relation under Not would add string authority.
        let subpath = Constraint::Subpath(Subpath::new("/etc").unwrap());
        let list = vec![ConstraintValue::String("/etc/passwd".to_string())];
        for list_rule in [
            Constraint::Subset(Subset::new(list.clone())),
            Constraint::Exact(Exact::new(ConstraintValue::List(list))),
        ] {
            assert!(subpath.validate_attenuation(&list_rule).is_ok());
            let parent = Constraint::Not(Not::new(list_rule));
            let child = Constraint::Not(Not::new(subpath.clone()));
            let witness = ConstraintValue::String("/tmp/allowed".to_string());
            assert!(!parent.matches(&witness).unwrap());
            assert!(child.matches(&witness).unwrap());
            assert!(parent.validate_attenuation(&child).is_err());
        }
    }

    #[test]
    fn test_negation_rejects_non_finite_numbers() {
        let rules = [
            Constraint::Not(Not::new(Constraint::Range(Range::min(1000.0).unwrap()))),
            Constraint::Not(Not::new(Constraint::Range(Range::max(1000.0).unwrap()))),
            Constraint::Not(Not::new(Constraint::Exact(Exact::new(1000)))),
            Constraint::NotOneOf(NotOneOf::from_values(vec![ConstraintValue::Integer(1000)])),
            Constraint::NotOneOf(NotOneOf::new(Vec::<String>::new())),
            Constraint::NotOneOf(NotOneOf::from_values(vec![ConstraintValue::Float(
                f64::NAN,
            )])),
            Constraint::Not(Not::new(Constraint::Regex(
                RegexConstraint::new("rm").unwrap(),
            ))),
            Constraint::NotOneOf(NotOneOf::new(vec!["prod"])),
        ];
        for rule in &rules {
            for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                let value = ConstraintValue::Float(number);
                assert!(
                    !rule.matches(&value).unwrap(),
                    "{rule:?} must reject {value:?}"
                );
            }
        }
        // Finite values still use the ordinary numeric rule.
        for rule in &rules[..4] {
            assert!(!rule.matches(&ConstraintValue::Float(1000.0)).unwrap());
        }
        assert!(rules[0].matches(&ConstraintValue::Float(999.5)).unwrap());
        assert!(rules[1].matches(&ConstraintValue::Float(1000.5)).unwrap());
    }

    #[test]
    fn test_negation_preserves_unknown_constraint_errors() {
        let unknown = Constraint::Unknown {
            type_id: 200,
            payload: vec![0xf6],
        };
        let negated_unknown = Constraint::Not(Not::new(unknown.clone()));
        for rule in [
            negated_unknown.clone(),
            Constraint::Not(Not::new(negated_unknown.clone())),
            Constraint::Not(Not::new(Constraint::Any(Any::new(vec![
                negated_unknown.clone(),
                Constraint::Exact(Exact::new("blocked")),
            ])))),
            Constraint::Not(Not::new(Constraint::All(All::new(vec![
                negated_unknown,
                Constraint::Exact(Exact::new("blocked")),
            ])))),
        ] {
            for value in [
                ConstraintValue::String("allowed".to_string()),
                ConstraintValue::Integer(5),
            ] {
                let error = rule.matches(&value).unwrap_err();
                assert!(error.to_string().contains("unknown constraint type ID 200"));
            }
        }
    }

    fn nested_negation_with(inner: Constraint) -> Constraint {
        Constraint::Not(Not::new(Constraint::Any(Any::new(vec![
            Constraint::Not(Not::new(Constraint::All(All::new(vec![
                inner,
                Constraint::Exact(Exact::new("blocked")),
            ])))),
            Constraint::Exact(Exact::new(1000)),
        ]))))
    }

    #[test]
    fn test_negation_preserves_invalid_constraint_errors() {
        let invalid = [
            Constraint::All(All::new(Vec::<Constraint>::new())),
            Constraint::Regex(RegexConstraint {
                pattern: "[".to_string(),
                compiled: None,
            }),
            Constraint::Pattern(Pattern {
                pattern: "[".to_string(),
                compiled: None,
            }),
            Constraint::Cel(CelConstraint::new("(")),
        ];
        for inner in invalid {
            let value = ConstraintValue::Integer(5);
            let error = inner.matches(&value).unwrap_err();
            let nested = nested_negation_with(inner).matches(&value).unwrap_err();
            assert_eq!(nested.to_string(), error.to_string());
        }
    }

    #[cfg(not(feature = "cel"))]
    #[test]
    fn test_negation_preserves_disabled_cel_error() {
        let rule = nested_negation_with(Constraint::Cel(CelConstraint::new("false")));
        assert!(matches!(
            rule.matches(&ConstraintValue::Integer(5)),
            Err(Error::FeatureNotEnabled { feature: "cel" })
        ));
    }

    #[cfg(feature = "cel")]
    #[test]
    fn test_negation_preserves_cel_evaluation_errors_for_off_kind_values() {
        let inner = Constraint::Cel(CelConstraint::new("value / 0 == 0"));
        let value = ConstraintValue::Integer(5);
        assert!(inner.matches(&value).is_err());
        assert!(nested_negation_with(inner).matches(&value).is_err());

        let rule = Constraint::Not(Not::new(Constraint::Any(Any::new(vec![
            Constraint::All(All::new(vec![
                Constraint::Not(Not::new(Constraint::Exact(Exact::new("prod")))),
                Constraint::Cel(CelConstraint::new("value / 0 == 0")),
            ])),
            Constraint::Exact(Exact::new(1000)),
        ]))));
        assert!(rule.matches(&value).is_err());
    }

    #[test]
    fn test_negation_keeps_valid_mixed_kind_exclusions() {
        let rule = Constraint::Not(Not::new(Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("prod")),
            Constraint::Exact(Exact::new(1000)),
        ]))));
        assert!(rule.matches(&ConstraintValue::Integer(5)).unwrap());
        assert!(rule
            .matches(&ConstraintValue::String("staging".to_string()))
            .unwrap());
        assert!(!rule.matches(&ConstraintValue::Integer(1000)).unwrap());
        assert!(!rule
            .matches(&ConstraintValue::String("prod".to_string()))
            .unwrap());
    }

    #[test]
    fn test_any_attenuation_identity() {
        let parent = Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("a")),
            Constraint::Exact(Exact::new("b")),
        ]));
        let child = Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("a")),
            Constraint::Exact(Exact::new("b")),
        ]));
        assert!(
            parent.validate_attenuation(&child).is_ok(),
            "Any -> Any identity pass-through must be valid"
        );
    }

    #[test]
    fn test_any_attenuation_subset() {
        let parent = Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("a")),
            Constraint::Exact(Exact::new("b")),
        ]));
        let child = Constraint::Any(Any::new(vec![Constraint::Exact(Exact::new("a"))]));
        assert!(
            parent.validate_attenuation(&child).is_ok(),
            "Any -> Any with subset of branches must be valid"
        );
    }

    #[test]
    fn test_any_attenuation_new_branch_rejected() {
        let parent = Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("a")),
            Constraint::Exact(Exact::new("b")),
        ]));
        // "c" is not in parent — this would expand permissions
        let child = Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("a")),
            Constraint::Exact(Exact::new("c")),
        ]));
        assert!(
            parent.validate_attenuation(&child).is_err(),
            "Any -> Any with a new branch not in parent must be rejected"
        );
    }

    #[test]
    fn test_any_attenuation_superset_rejected() {
        let parent = Constraint::Any(Any::new(vec![Constraint::Exact(Exact::new("a"))]));
        let child = Constraint::Any(Any::new(vec![
            Constraint::Exact(Exact::new("a")),
            Constraint::Exact(Exact::new("b")),
        ]));
        assert!(
            parent.validate_attenuation(&child).is_err(),
            "Any -> Any with superset of branches must be rejected (privilege escalation)"
        );
    }
}
