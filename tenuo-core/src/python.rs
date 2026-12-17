//! Python bindings for Tenuo via PyO3.
//!
//! This module provides Python-friendly wrappers around the core Rust types.

// PyO3 macros generate code that triggers false positive clippy warnings
#![allow(clippy::useless_conversion)]
#![allow(deprecated)]

use crate::approval::{
    ApprovalMetadata as RustApprovalMetadata, ApprovalPayload as RustApprovalPayload,
    SignedApproval as RustSignedApproval,
};
use crate::constraints::{
    All, Any, CelConstraint, Cidr, Constraint, ConstraintValue, Contains, Exact, Not, NotOneOf,
    OneOf, Pattern, Range, RegexConstraint, Subpath, Subset, UrlPattern, UrlSafe, Wildcard,
};
use crate::crypto::{
    PublicKey as RustPublicKey, Signature as RustSignature, SigningKey as RustSigningKey,
};
use crate::diff::{
    ChangeType as RustChangeType, ClearanceDiff as RustClearanceDiff,
    ConstraintDiff as RustConstraintDiff, DelegationDiff as RustDelegationDiff,
    DelegationReceipt as RustDelegationReceipt, DepthDiff as RustDepthDiff,
    ToolsDiff as RustToolsDiff, TtlDiff as RustTtlDiff,
};
use crate::mcp::{CompiledMcpConfig, McpConfig};
use crate::planes::{
    Authorizer as RustAuthorizer, ChainStep as RustChainStep,
    ChainVerificationResult as RustChainVerificationResult,
    VerifiedApproval as RustVerifiedApproval,
};
use crate::warrant::{
    Clearance, OwnedAttenuationBuilder, OwnedIssuanceBuilder, Warrant as RustWarrant, WarrantType,
};
use crate::wire;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{
    PyByteArray, PyBytes, PyDict, PyFloat, PyInt, PyList, PySequence, PyString, PyTuple,
};
use pyo3::IntoPyObjectExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn to_py_err(e: crate::error::Error) -> PyErr {
    Python::attach(|py| {
        let exceptions = match py.import("tenuo.exceptions") {
            Ok(m) => m,
            Err(e) => return e,
        };

        let (exc_name, args) = match &e {
            // Crypto
            crate::error::Error::SignatureInvalid(m) => {
                ("SignatureInvalid", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::MissingSignature(m) => {
                ("MissingSignature", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::CryptoError(m) => ("CryptoError", PyTuple::new(py, [m.as_str()])),

            // Lifecycle
            crate::error::Error::WarrantRevoked(id) => {
                ("RevokedError", PyTuple::new(py, [id.as_str()]))
            }
            crate::error::Error::SRLVersionRollback { current, attempted } => (
                "SrlVersionRollback",
                PyTuple::new(py, [*current, *attempted]),
            ),
            crate::error::Error::SRLContentChanged { version } => {
                ("SrlContentChanged", PyTuple::new(py, [*version]))
            }
            crate::error::Error::WarrantExpired {
                warrant_id,
                expired_at,
            } => (
                "ExpiredError",
                PyTuple::new(py, [warrant_id.as_str(), expired_at.to_rfc3339().as_str()]),
            ),
            crate::error::Error::DepthExceeded(d, m) => {
                ("DepthExceeded", PyTuple::new(py, [*d, *m]))
            }
            crate::error::Error::InvalidWarrantId(m) => {
                ("InvalidWarrantId", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::InvalidTtl(m) => ("InvalidTtl", PyTuple::new(py, [m.as_str()])),
            crate::error::Error::ConstraintDepthExceeded { depth, max } => {
                ("ConstraintDepthExceeded", PyTuple::new(py, [*depth, *max]))
            }
            crate::error::Error::PayloadTooLarge { size, max } => {
                ("PayloadTooLarge", PyTuple::new(py, [*size, *max]))
            }
            crate::error::Error::ParentRequired => ("ParentRequired", Ok(PyTuple::empty(py))),
            crate::error::Error::ToolMismatch { parent, child } => (
                "ToolMismatch",
                PyTuple::new(py, [parent.as_str(), child.as_str()]),
            ),

            // Monotonicity
            crate::error::Error::MonotonicityViolation(m) => {
                ("MonotonicityError", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::IncompatibleConstraintTypes {
                parent_type,
                child_type,
            } => (
                "IncompatibleConstraintTypes",
                PyTuple::new(py, [parent_type.as_str(), child_type.as_str()]),
            ),
            crate::error::Error::WildcardExpansion { parent_type } => (
                "WildcardExpansion",
                PyTuple::new(py, [parent_type.as_str()]),
            ),
            crate::error::Error::EmptyResultSet { parent_type, count } => (
                "EmptyResultSet",
                PyTuple::new(py, [parent_type.as_str(), &count.to_string()]),
            ), // count is usize, convert to string or int? Python expects int? Let's check.
            // EmptyResultSet(parent_type: str, count: int)
            // But PyTuple::new takes ToPyObject. usize implements it.
            crate::error::Error::ExclusionRemoved { value } => {
                ("ExclusionRemoved", PyTuple::new(py, [value.as_str()]))
            }
            crate::error::Error::ValueNotInParentSet { value } => {
                ("ValueNotInParentSet", PyTuple::new(py, [value.as_str()]))
            }
            crate::error::Error::RangeExpanded {
                bound,
                parent_value,
                child_value,
            } => (
                "RangeExpanded",
                PyTuple::new(
                    py,
                    [
                        bound.as_str(),
                        &parent_value.to_string(),
                        &child_value.to_string(),
                    ],
                ),
            ), // float to string to avoid precision issues? Or pass float? Python expects float.

            crate::error::Error::PatternExpanded { parent, child } => (
                "PatternExpanded",
                PyTuple::new(py, [parent.as_str(), child.as_str()]),
            ),
            crate::error::Error::RequiredValueRemoved { value } => {
                ("RequiredValueRemoved", PyTuple::new(py, [value.as_str()]))
            }
            crate::error::Error::ExactValueMismatch { parent, child } => (
                "ExactValueMismatch",
                PyTuple::new(py, [parent.as_str(), child.as_str()]),
            ),

            // Temporal
            crate::error::Error::IssuedInFuture => (
                "ValidationError",
                PyTuple::new(py, ["Warrant issued in the future (check system clock)"]),
            ),
            crate::error::Error::InvalidEvaluationInstant(ts) => (
                "ValidationError",
                PyTuple::new(py, [&format!("evaluation instant {ts} is out of range")]),
            ),

            // Constraints
            crate::error::Error::ToolNotAuthorized { tool } => {
                ("ToolNotAuthorized", PyTuple::new(py, [tool.as_str()]))
            }
            crate::error::Error::ConstraintNotSatisfied { field, reason } => (
                "ConstraintViolation",
                PyTuple::new(py, [field.as_str(), reason.as_str()]),
            ),

            // Python InvalidPattern(pattern, reason="") — pass full message as pattern
            // since the Rust error carries a single combined string. The reason field
            // defaults to empty so callers testing `exc.details["pattern"]` still work.
            crate::error::Error::InvalidPattern(m) => {
                ("InvalidPattern", PyTuple::new(py, [m.as_str(), ""]))
            }
            crate::error::Error::InvalidRange(m) => {
                ("InvalidRange", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::InvalidRegex(m) => {
                ("InvalidRegex", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::CelError(m) => ("CelError", PyTuple::new(py, [m.as_str()])),

            // Serialization
            crate::error::Error::SerializationError(m) => {
                ("SerializationError", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::DeserializationError(m) => {
                ("DeserializationError", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::UnsupportedVersion(v) => {
                ("UnsupportedVersion", PyTuple::new(py, [*v]))
            }

            // General
            crate::error::Error::MissingField(m) => {
                ("MissingField", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::ChainVerificationFailed(m) => {
                ("ChainError", PyTuple::new(py, [m.as_str()]))
            } // ChainError takes message? Yes.
            crate::error::Error::UntrustedRoot => ("UntrustedRoot", Ok(PyTuple::empty(py))),
            crate::error::Error::Validation(m) => {
                ("ValidationError", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::Unauthorized(m) => {
                ("Unauthorized", PyTuple::new(py, [m.as_str()]))
            }

            // Approval
            crate::error::Error::ApprovalExpired {
                approved_at,
                expired_at,
            } => (
                "ApprovalExpired",
                PyTuple::new(
                    py,
                    [
                        approved_at.to_rfc3339().as_str(),
                        expired_at.to_rfc3339().as_str(),
                    ],
                ),
            ),
            crate::error::Error::InsufficientApprovals {
                required,
                received,
                ref detail,
            } => {
                let detail_str = detail.as_deref().unwrap_or("");
                let req = match required.into_py_any(py) {
                    Ok(v) => v,
                    Err(e) => return py_validation_err(e.to_string()),
                };
                let rec = match received.into_py_any(py) {
                    Ok(v) => v,
                    Err(e) => return py_validation_err(e.to_string()),
                };
                let det = match detail_str.into_py_any(py) {
                    Ok(v) => v,
                    Err(e) => return py_validation_err(e.to_string()),
                };
                let elements = vec![req, rec, det];
                ("InsufficientApprovals", PyTuple::new(py, elements))
            }
            crate::error::Error::InvalidApproval(m) => {
                ("InvalidApproval", PyTuple::new(py, [m.as_str()]))
            }
            crate::error::Error::ApprovalRequired {
                ref tool,
                ref request,
            } => {
                let request_hash_hex = hex::encode(request.request_hash);
                let request_id_hex = hex::encode(request.request_id);
                (
                    "ApprovalGateTriggered",
                    PyTuple::new(
                        py,
                        [
                            tool.as_str(),
                            request_id_hex.as_str(),
                            request_hash_hex.as_str(),
                            &request.min_approvals.to_string(),
                        ],
                    ),
                )
            }
            crate::error::Error::UnknownProvider(m) => {
                ("UnknownProvider", PyTuple::new(py, [m.as_str()]))
            }

            // Issuance errors
            crate::error::Error::ClearanceLevelExceeded { requested, limit } => (
                "ClearanceLevelExceeded",
                PyTuple::new(py, [requested.as_str(), limit.as_str()]),
            ),
            crate::error::Error::UnauthorizedToolIssuance { tool, allowed } => (
                "UnauthorizedToolIssuance",
                PyTuple::new(
                    py,
                    [
                        tool.as_str(),
                        &format!("{:?}", allowed), // Convert Vec<String> to string repr
                    ],
                ),
            ),
            crate::error::Error::SelfIssuanceProhibited { reason } => (
                "SelfIssuanceProhibited",
                PyTuple::new(py, [reason.as_str()]),
            ),
            crate::error::Error::IssueDepthExceeded { depth, max } => {
                ("IssueDepthExceeded", PyTuple::new(py, [*depth, *max]))
            }
            crate::error::Error::InvalidWarrantType { message } => {
                ("InvalidWarrantType", PyTuple::new(py, [message.as_str()]))
            }
            crate::error::Error::IssuerChainTooLong { length, max } => {
                ("IssuerChainTooLong", PyTuple::new(py, [*length, *max]))
            }

            // Range security errors
            crate::error::Error::RangeInclusivityExpanded {
                bound,
                value,
                parent_inclusive: _,
                child_inclusive: _,
            } => (
                "RangeInclusivityExpanded",
                PyTuple::new(
                    py,
                    [
                        bound.as_str(),
                        &format!("{} (inclusivity)", value),
                        &format!("{} (inclusive)", value),
                    ],
                ),
            ),
            crate::error::Error::ValueNotInRange { value, min, max } => (
                "ValueNotInRange",
                PyTuple::new(
                    py,
                    ["value", &format!("{:?}-{:?}", min, max), &value.to_string()],
                ),
            ),
            crate::error::Error::IntegerNotInRange { value, min, max } => (
                "ValueNotInRange",
                PyTuple::new(
                    py,
                    ["value", &format!("{:?}-{:?}", min, max), &value.to_string()],
                ),
            ),

            // CIDR errors
            crate::error::Error::InvalidCidr { cidr, reason } => (
                "ValidationError",
                PyTuple::new(py, [&format!("Invalid CIDR '{}': {}", cidr, reason)]),
            ),
            crate::error::Error::InvalidIpAddress { ip, reason } => (
                "ValidationError",
                PyTuple::new(py, [&format!("Invalid IP address '{}': {}", ip, reason)]),
            ),
            crate::error::Error::IpNotInCidr { ip, cidr } => (
                "ConstraintViolation",
                PyTuple::new(
                    py,
                    ["source_ip", &format!("IP '{}' not in CIDR '{}'", ip, cidr)],
                ),
            ),
            crate::error::Error::CidrNotSubnet { parent, child } => (
                "MonotonicityError",
                PyTuple::new(
                    py,
                    [&format!("CIDR '{}' is not a subnet of '{}'", child, parent)],
                ),
            ),

            // URL errors
            crate::error::Error::InvalidUrl { url, reason } => (
                "ValidationError",
                PyTuple::new(py, [&format!("Invalid URL '{}': {}", url, reason)]),
            ),
            crate::error::Error::UrlSchemeExpanded { parent, child } => (
                "MonotonicityError",
                PyTuple::new(
                    py,
                    [&format!(
                        "URL scheme '{}' not allowed by parent scheme '{}'",
                        child, parent
                    )],
                ),
            ),
            crate::error::Error::UrlHostExpanded { parent, child } => (
                "MonotonicityError",
                PyTuple::new(
                    py,
                    [&format!(
                        "URL host '{}' not allowed by parent host '{}'",
                        child, parent
                    )],
                ),
            ),
            crate::error::Error::UrlPortExpanded { parent, child } => (
                "MonotonicityError",
                PyTuple::new(
                    py,
                    [&format!(
                        "URL port '{:?}' not allowed by parent port '{:?}'",
                        child, parent
                    )],
                ),
            ),
            crate::error::Error::UrlPathExpanded { parent, child } => (
                "MonotonicityError",
                PyTuple::new(
                    py,
                    [&format!(
                        "URL path '{}' not allowed by parent path '{}'",
                        child, parent
                    )],
                ),
            ),
            crate::error::Error::UrlMismatch { reason } => (
                "ConstraintViolation",
                PyTuple::new(py, ["url", reason.as_str()]),
            ),
            crate::error::Error::DelegationAuthorityError { expected, actual } => (
                "DelegationAuthorityError",
                PyTuple::new(py, [expected.as_str(), actual.as_str()]),
            ),
            crate::error::Error::InsufficientClearance {
                tool,
                required,
                actual,
            } => (
                "Unauthorized",
                PyTuple::new(
                    py,
                    [&format!(
                        "insufficient clearance for tool '{}': requires {}, has {}",
                        tool, required, actual
                    )],
                ),
            ),
            crate::error::Error::ConfigurationError(msg) => {
                ("ConfigurationError", PyTuple::new(py, [msg.as_str()]))
            }
            crate::error::Error::InvalidReceipt(msg) => {
                ("InvalidReceipt", PyTuple::new(py, [msg.as_str()]))
            }
            crate::error::Error::FeatureNotEnabled { feature } => {
                ("FeatureNotEnabled", PyTuple::new(py, [feature]))
            }
            crate::error::Error::PathNotContained { path, root } => (
                "ConstraintViolation",
                PyTuple::new(
                    py,
                    [
                        "path",
                        &format!("path '{}' not contained in root '{}'", path, root),
                    ],
                ),
            ),
            crate::error::Error::InvalidPath { path, reason } => {
                // Use Python's built-in ValueError directly since it's not in tenuo.exceptions
                return py_validation_err(format!("invalid path '{}': {}", path, reason));
            }
            crate::error::Error::UrlNotSafe { url, reason } => (
                "ConstraintViolation",
                PyTuple::new(py, ["url", &format!("URL '{}' blocked: {}", url, reason)]),
            ),
        };

        // Unwrap the args Result (PyTuple::new can fail on conversion)
        let args = match args {
            Ok(a) => a,
            Err(e) => return py_validation_err(format!("Failed to create args tuple: {}", e)),
        };

        match exceptions.getattr(exc_name) {
            Ok(cls) => {
                // Call constructor with the tuple of arguments
                // Note: call1 takes a tuple of arguments. Our 'args' IS that tuple.
                let value = cls.call1(args).unwrap_or_else(|e| {
                    // Fallback if constructor fails
                    py_validation_err(e.to_string()).value(py).as_any().clone()
                });
                // Keep the ApprovalGateTriggered 4-tuple (positional unpack). Overlay
                // the resolved display message after construct.
                if let crate::error::Error::ApprovalRequired { ref request, .. } = e {
                    if !request.message.is_empty() {
                        let _ = value.setattr("message", request.message.as_str());
                        if let Ok(details) = value.getattr("details") {
                            if let Ok(dict) = details.cast::<PyDict>() {
                                let _ = dict.set_item("message", request.message.as_str());
                            }
                        }
                        if let Ok(new_args) = PyTuple::new(py, [request.message.as_str()]) {
                            let _ = value.setattr("args", new_args);
                        }
                    }
                }
                PyErr::from_value(value)
            }
            Err(e) => py_validation_err(e.to_string()),
        }
    })
}

/// Seconds to a chrono tolerance without panicking: chrono's range is
/// narrower than i64 seconds, so out-of-range values saturate.
fn clock_tolerance_from_secs(seconds: i64) -> chrono::Duration {
    chrono::Duration::try_seconds(seconds).unwrap_or(if seconds < 0 {
        chrono::Duration::zero()
    } else {
        chrono::Duration::MAX
    })
}

fn py_validation_err(message: impl Into<String>) -> PyErr {
    to_py_err(crate::error::Error::Validation(message.into()))
}

/// Convert a ConfigError to a Python exception.
fn config_err_to_py(e: crate::gateway_config::ConfigError) -> PyErr {
    Python::attach(|py| match py.import("tenuo.exceptions") {
        Ok(m) => {
            match m.getattr("ConfigurationError") {
                Ok(cls) => PyErr::from_value(cls.call1((e.to_string(),)).unwrap_or_else(|_| {
                    py_validation_err(e.to_string()).value(py).as_any().clone()
                })),
                Err(_) => py_validation_err(e.to_string()),
            }
        }
        Err(_) => py_validation_err(e.to_string()),
    })
}

/// Python wrapper for Pattern constraint.
#[pyclass(name = "Pattern")]
#[derive(Clone)]
pub struct PyPattern {
    inner: Pattern,
}

#[pymethods]
impl PyPattern {
    #[new]
    fn new(pattern: &str) -> PyResult<Self> {
        let inner = Pattern::new(pattern).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Validate that another Pattern is a valid attenuation (narrowing) of this one.
    ///
    /// A child Pattern is valid if it matches a subset of what parent matches.
    ///
    /// Args:
    ///     child: The child Pattern to validate.
    ///
    /// Raises:
    ///     MonotonicityError: If child would expand capabilities.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Pattern(self.inner.clone()), child)
    }

    /// Check if a value matches this glob pattern.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Value to check against the pattern
    ///
    /// Returns:
    ///     True if value matches the glob pattern
    ///
    /// Example:
    ///     >>> p = Pattern("staging-*")
    ///     >>> p.matches("staging-web")
    ///     True
    ///     >>> p.matches("production-web")
    ///     False
    fn matches(&self, value: &str) -> PyResult<bool> {
        let cv = ConstraintValue::String(value.to_string());
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    ///
    /// This is the preferred method for runtime authorization checks.
    /// It provides a consistent API across all constraint types.
    ///
    /// Args:
    ///     value: Value to check (will be converted to appropriate type)
    ///
    /// Returns:
    ///     True if value satisfies the constraint
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let value = PyString::new(py, &self.inner.pattern)
            .repr()?
            .extract::<String>()?;
        Ok(format!("Pattern({})", value))
    }

    #[getter]
    fn pattern(&self) -> String {
        self.inner.pattern.clone()
    }
}

/// Python wrapper for Exact constraint.
#[pyclass(name = "Exact")]
#[derive(Clone)]
pub struct PyExact {
    inner: Exact,
}

#[pymethods]
impl PyExact {
    #[new]
    fn new(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            inner: Exact::new(py_to_literal_value(value)?),
        })
    }

    /// Check if a value matches this exact constraint.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Typed value to check, without string coercion.
    ///
    /// Returns:
    ///     True if value matches exactly, False otherwise
    ///
    /// Example:
    ///     >>> e = Exact("production")
    ///     >>> e.matches("production")
    ///     True
    ///     >>> e.matches("staging")
    ///     False
    fn matches(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.satisfies(value)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let value = constraint_value_to_py(py, &self.inner.value)?;
        Ok(format!(
            "Exact({})",
            value.bind(py).repr()?.extract::<String>()?
        ))
    }

    /// Validate narrowing using the core's generic constraint rules.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Exact(self.inner.clone()), child)
    }

    #[getter]
    fn value(&self) -> PyResult<Py<PyAny>> {
        Python::attach(|py| constraint_value_to_py(py, &self.inner.value))
    }
}

/// Python wrapper for OneOf constraint.
#[pyclass(name = "OneOf")]
#[derive(Clone)]
pub struct PyOneOf {
    inner: OneOf,
}

#[pymethods]
impl PyOneOf {
    #[new]
    fn new(values: Vec<Bound<'_, PyAny>>) -> PyResult<Self> {
        let values = values
            .iter()
            .map(py_to_literal_value)
            .collect::<PyResult<Vec<_>>>()?;
        Ok(Self {
            inner: OneOf::from_values(values),
        })
    }

    /// Validate a child constraint using the core's generic narrowing rules.
    ///
    /// A child OneOf is valid if its values are a subset of parent's values.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::OneOf(self.inner.clone()), child)
    }

    /// Check if a value is in the allowed set.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Value to check
    ///
    /// Returns:
    ///     True if value is in the allowed set, False otherwise
    ///
    /// Example:
    ///     >>> o = OneOf(["staging", "production"])
    ///     >>> o.contains("staging")
    ///     True
    ///     >>> o.contains("development")
    ///     False
    fn contains(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.satisfies(value)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "OneOf({})",
            self.values()?.bind(py).repr()?.extract::<String>()?
        ))
    }

    #[getter]
    fn values(&self) -> PyResult<Py<PyAny>> {
        Python::attach(|py| {
            let list = pyo3::types::PyList::empty(py);
            for v in &self.inner.values {
                list.append(constraint_value_to_py(py, v)?)?;
            }
            Ok(list.into())
        })
    }
}

/// Python wrapper for NotOneOf constraint.
#[pyclass(name = "NotOneOf")]
#[derive(Clone)]
pub struct PyNotOneOf {
    inner: NotOneOf,
}

#[pymethods]
impl PyNotOneOf {
    #[new]
    fn new(values: Vec<Bound<'_, PyAny>>) -> PyResult<Self> {
        let values = values
            .iter()
            .map(py_to_literal_value)
            .collect::<PyResult<Vec<_>>>()?;
        Ok(Self {
            inner: NotOneOf::from_values(values),
        })
    }

    /// Validate a child constraint using the core's generic narrowing rules.
    ///
    /// Within the parent's judged value kinds, a child must exclude at least
    /// everything the parent excludes. Adding a new judged kind is forbidden.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::NotOneOf(self.inner.clone()), child)
    }

    /// Check whether a typed value passes the core exclusion constraint.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Value to check
    ///
    /// Returns:
    ///     True if the value's kind is covered by the exclusion list and the
    ///     value is not excluded. An empty list covers every supported kind.
    ///
    /// Example:
    ///     >>> n = NotOneOf(["admin", "root"])
    ///     >>> n.allows("user")
    ///     True
    ///     >>> n.allows("admin")
    ///     False
    fn allows(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.satisfies(value)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Get the excluded values.
    #[getter]
    fn excluded(&self) -> PyResult<Vec<Py<PyAny>>> {
        Python::attach(|py| {
            self.inner
                .excluded
                .iter()
                .map(|v| constraint_value_to_py(py, v))
                .collect()
        })
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let values = self.excluded()?.into_py_any(py)?;
        Ok(format!(
            "NotOneOf({})",
            values.bind(py).repr()?.extract::<String>()?
        ))
    }
}

/// Python wrapper for Contains constraint.
#[pyclass(name = "Contains")]
#[derive(Clone)]
pub struct PyContains {
    inner: Contains,
}

#[pymethods]
impl PyContains {
    #[new]
    fn new(values: Vec<Py<PyAny>>) -> PyResult<Self> {
        let rust_values = Python::attach(|py| -> PyResult<Vec<ConstraintValue>> {
            let mut vec = Vec::new();
            for obj in values {
                let bound = obj.into_bound(py);
                vec.push(py_to_constraint_value(&bound)?);
            }
            Ok(vec)
        })?;
        Ok(Self {
            inner: Contains::new(rust_values),
        })
    }

    /// Validate that another Contains is a valid attenuation (narrowing) of this one.
    ///
    /// A child Contains is valid if it requires at least everything parent requires.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Contains(self.inner.clone()), child)
    }

    /// Check if a list contains all required values.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: List to check (must contain all required values)
    ///
    /// Returns:
    ///     True if value contains all required values
    ///
    /// Example:
    ///     >>> c = Contains(["admin"])
    ///     >>> c.matches(["admin", "user"])
    ///     True
    ///     >>> c.matches(["user"])
    ///     False
    fn matches(&self, value: Vec<Py<PyAny>>) -> PyResult<bool> {
        let rust_values = Python::attach(|py| -> PyResult<Vec<ConstraintValue>> {
            let mut vec = Vec::new();
            for obj in value {
                let bound = obj.into_bound(py);
                vec.push(py_to_constraint_value(&bound)?);
            }
            Ok(vec)
        })?;
        let cv = ConstraintValue::List(rust_values);
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Get the required values.
    #[getter]
    fn required(&self) -> PyResult<Vec<Py<PyAny>>> {
        Python::attach(|py| {
            self.inner
                .required
                .iter()
                .map(|v| constraint_value_to_py(py, v))
                .collect()
        })
    }

    fn __repr__(&self) -> String {
        format!("Contains({:?})", self.inner.required)
    }
}

/// Python wrapper for Subset constraint.
#[pyclass(name = "Subset")]
#[derive(Clone)]
pub struct PySubset {
    inner: Subset,
}

#[pymethods]
impl PySubset {
    #[new]
    fn new(values: Vec<Py<PyAny>>) -> PyResult<Self> {
        let rust_values = Python::attach(|py| -> PyResult<Vec<ConstraintValue>> {
            let mut vec = Vec::new();
            for obj in values {
                let bound = obj.into_bound(py);
                vec.push(py_to_constraint_value(&bound)?);
            }
            Ok(vec)
        })?;
        Ok(Self {
            inner: Subset::new(rust_values),
        })
    }

    /// Validate that another Subset is a valid attenuation (narrowing) of this one.
    ///
    /// A child Subset is valid if its allowed values are a subset of parent's.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Subset(self.inner.clone()), child)
    }

    /// Check if all values in a list are within the allowed set.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: List to check (all elements must be in allowed set)
    ///
    /// Returns:
    ///     True if value is a subset of allowed values
    ///
    /// Example:
    ///     >>> s = Subset(["read", "write", "delete"])
    ///     >>> s.matches(["read", "write"])
    ///     True
    ///     >>> s.matches(["read", "admin"])
    ///     False
    fn matches(&self, value: Vec<Py<PyAny>>) -> PyResult<bool> {
        let rust_values = Python::attach(|py| -> PyResult<Vec<ConstraintValue>> {
            let mut vec = Vec::new();
            for obj in value {
                let bound = obj.into_bound(py);
                vec.push(py_to_constraint_value(&bound)?);
            }
            Ok(vec)
        })?;
        let cv = ConstraintValue::List(rust_values);
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Get the allowed values.
    #[getter]
    fn allowed(&self) -> PyResult<Vec<Py<PyAny>>> {
        Python::attach(|py| {
            self.inner
                .allowed
                .iter()
                .map(|v| constraint_value_to_py(py, v))
                .collect()
        })
    }

    fn __repr__(&self) -> String {
        format!("Subset({:?})", self.inner.allowed)
    }
}

/// Python wrapper for All constraint.
#[pyclass(name = "All")]
#[derive(Clone)]
pub struct PyAll {
    inner: All,
}

#[pymethods]
impl PyAll {
    #[new]
    fn new(constraints: Vec<Py<PyAny>>) -> PyResult<Self> {
        let rust_constraints = Python::attach(|py| -> PyResult<Vec<Constraint>> {
            let mut vec = Vec::new();
            for obj in constraints {
                let bound = obj.into_bound(py);
                vec.push(py_to_constraint(&bound)?);
            }
            Ok(vec)
        })?;
        Ok(Self {
            inner: All::new(rust_constraints),
        })
    }

    /// Validate a child constraint using the core's generic narrowing rules.
    ///
    /// A child All is valid if it has all parent's constraints plus optionally more.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::All(self.inner.clone()), child)
    }

    /// Check if a value matches ALL constraints in this set.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Value to check against all constraints
    ///
    /// Returns:
    ///     True if value matches all constraints
    fn matches(&self, value: &str) -> PyResult<bool> {
        let cv = ConstraintValue::String(value.to_string());
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let children = self
            .inner
            .constraints
            .iter()
            .map(|constraint| {
                constraint_to_py(py, constraint)?
                    .bind(py)
                    .repr()?
                    .extract::<String>()
            })
            .collect::<PyResult<Vec<_>>>()?;
        Ok(format!("All([{}])", children.join(", ")))
    }
}

/// Python wrapper for AnyOf constraint.
#[pyclass(name = "AnyOf")]
#[derive(Clone)]
pub struct PyAnyOf {
    inner: Any,
}

#[pymethods]
impl PyAnyOf {
    #[new]
    fn new(constraints: Vec<Py<PyAny>>) -> PyResult<Self> {
        let rust_constraints = Python::attach(|py| -> PyResult<Vec<Constraint>> {
            let mut vec = Vec::new();
            for obj in constraints {
                let bound = obj.into_bound(py);
                vec.push(py_to_constraint(&bound)?);
            }
            Ok(vec)
        })?;
        Ok(Self {
            inner: Any::new(rust_constraints),
        })
    }

    /// Check if a value matches ANY constraint in this set.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Value to check against constraints
    ///
    /// Returns:
    ///     True if value matches at least one constraint
    fn matches(&self, value: &str) -> PyResult<bool> {
        let cv = ConstraintValue::String(value.to_string());
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Validate narrowing using the core's generic constraint rules.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Any(self.inner.clone()), child)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let children = self
            .inner
            .constraints
            .iter()
            .map(|constraint| {
                constraint_to_py(py, constraint)?
                    .bind(py)
                    .repr()?
                    .extract::<String>()
            })
            .collect::<PyResult<Vec<_>>>()?;
        Ok(format!("AnyOf([{}])", children.join(", ")))
    }
}

/// Python wrapper for Not constraint.
#[pyclass(name = "Not")]
#[derive(Clone)]
pub struct PyNot {
    inner: Not,
}

#[pymethods]
impl PyNot {
    #[new]
    fn new(constraint: Py<PyAny>) -> PyResult<Self> {
        let rust_constraint = Python::attach(|py| -> PyResult<Constraint> {
            let bound = constraint.into_bound(py);
            py_to_constraint(&bound)
        })?;
        Ok(Self {
            inner: Not::new(rust_constraint),
        })
    }

    /// Check if a value does NOT match the inner constraint.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Value to check
    ///
    /// Returns:
    ///     True if value does NOT match the inner constraint
    fn matches(&self, value: &str) -> PyResult<bool> {
        let cv = ConstraintValue::String(value.to_string());
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Validate narrowing using the core's generic constraint rules.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Not(self.inner.clone()), child)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let child = constraint_to_py(py, &self.inner.constraint)?;
        Ok(format!(
            "Not({})",
            child.bind(py).repr()?.extract::<String>()?
        ))
    }
}

/// Python wrapper for Range constraint.
#[pyclass(name = "Range")]
#[derive(Clone)]
pub struct PyRange {
    inner: Range,
}

#[pymethods]
impl PyRange {
    #[new]
    #[pyo3(signature = (min=None, max=None))]
    fn new(min: Option<f64>, max: Option<f64>) -> PyResult<Self> {
        Ok(Self {
            inner: Range::new(min, max).map_err(to_py_err)?,
        })
    }

    #[staticmethod]
    fn max_value(max: f64) -> PyResult<Self> {
        Ok(Self {
            inner: Range::max(max).map_err(to_py_err)?,
        })
    }

    #[staticmethod]
    fn min_value(min: f64) -> PyResult<Self> {
        Ok(Self {
            inner: Range::min(min).map_err(to_py_err)?,
        })
    }

    /// Validate that another Range is a valid attenuation (narrowing) of this one.
    ///
    /// A child Range is valid if its bounds are within parent's bounds.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Range(self.inner.clone()), child)
    }

    /// Check if a value is within this range.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Args:
    ///     value: Numeric value to check
    ///
    /// Returns:
    ///     True if value is within [min, max], False otherwise
    ///
    /// Example:
    ///     >>> r = Range(1, 10)
    ///     >>> r.contains(5)
    ///     True
    ///     >>> r.contains(100)
    ///     False
    fn contains(&self, value: f64) -> bool {
        self.inner.contains_value(value)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self) -> String {
        format!(
            "Range(min={:?}, max={:?}, min_inclusive={}, max_inclusive={})",
            self.inner.min, self.inner.max, self.inner.min_inclusive, self.inner.max_inclusive
        )
    }

    #[getter]
    fn min(&self) -> Option<f64> {
        self.inner.min
    }

    #[getter]
    fn max(&self) -> Option<f64> {
        self.inner.max
    }
}

/// Python wrapper for CIDR constraint.
///
/// Validates that an IP address is within a network range.
///
/// Example (Python):
///
/// ```text
/// cidr = Cidr("10.0.0.0/8")
/// cidr = Cidr("192.168.1.0/24")
/// cidr = Cidr("2001:db8::/32")  # IPv6
/// ```
#[pyclass(name = "Cidr")]
#[derive(Clone)]
pub struct PyCidr {
    inner: Cidr,
}

#[pymethods]
impl PyCidr {
    /// Create a new CIDR constraint.
    ///
    /// Args:
    ///     cidr: CIDR notation string (e.g., "10.0.0.0/8", "192.168.1.0/24")
    ///
    /// Raises:
    ///     ValueError: If the CIDR notation is invalid.
    #[new]
    fn new(cidr: &str) -> PyResult<Self> {
        Ok(Self {
            inner: Cidr::new(cidr).map_err(to_py_err)?,
        })
    }

    /// Check if an IP address is within this CIDR network.
    ///
    /// Args:
    ///     ip: IP address string (e.g., "10.1.2.3", "192.168.1.100")
    ///
    /// Returns:
    ///     True if the IP is within the network, False otherwise.
    fn contains(&self, ip: &str) -> PyResult<bool> {
        self.inner.contains_ip(ip).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Validate that another Cidr is a valid attenuation (narrowing) of this one.
    ///
    /// A child Cidr is valid if its network is a subnet of parent's network.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Cidr(self.inner.clone()), child)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let value = PyString::new(py, &self.inner.cidr_string)
            .repr()?
            .extract::<String>()?;
        Ok(format!("Cidr({})", value))
    }

    fn __str__(&self) -> String {
        self.inner.cidr_string.clone()
    }

    /// The CIDR string representation.
    #[getter]
    fn network(&self) -> String {
        self.inner.cidr_string.clone()
    }
}

/// Python wrapper for URL pattern constraint.
///
/// Validates URLs against scheme, host, port, and path patterns.
/// Safer than using Pattern or Regex for URL matching.
///
/// Example (Python):
///
/// ```text
/// url_pattern = UrlPattern("https://api.example.com/*")
/// url_pattern = UrlPattern("*://*.example.com/api/v1/*")
/// ```
#[pyclass(name = "UrlPattern")]
#[derive(Clone)]
pub struct PyUrlPattern {
    inner: UrlPattern,
}

#[pymethods]
impl PyUrlPattern {
    /// Create a new URL pattern constraint.
    ///
    /// Pattern format: `scheme://host[:port][/path]`
    ///
    /// - Scheme: Required. Use `*` for any scheme.
    /// - Host: Required. Supports wildcards (`*.example.com`).
    /// - Port: Optional. Omit for default port.
    /// - Path: Optional. Supports glob patterns (`/api/*`).
    ///
    /// Examples:
    ///     UrlPattern("https://api.example.com/*")  # HTTPS, specific host, any path
    ///     UrlPattern("*://example.com/api/v1/*")   # Any scheme, specific host/path
    ///     UrlPattern("https://*.example.com:8443/api/*")  # Subdomain wildcard
    ///
    /// Args:
    ///     pattern: URL pattern string.
    ///
    /// Raises:
    ///     ValueError: If the pattern is not a valid URL pattern.
    #[new]
    fn new(pattern: &str) -> PyResult<Self> {
        Ok(Self {
            inner: UrlPattern::new(pattern).map_err(to_py_err)?,
        })
    }

    /// Check if a URL matches this pattern.
    ///
    /// Args:
    ///     url: URL string to check.
    ///
    /// Returns:
    ///     True if the URL matches the pattern, False otherwise.
    fn matches(&self, url: &str) -> PyResult<bool> {
        self.inner.matches_url(url).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Validate that another UrlPattern is a valid attenuation (narrowing) of this one.
    ///
    /// A child UrlPattern is valid if it matches a subset of URLs that parent matches.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::UrlPattern(self.inner.clone()), child)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let value = PyString::new(py, &self.inner.pattern)
            .repr()?
            .extract::<String>()?;
        Ok(format!("UrlPattern({})", value))
    }

    fn __str__(&self) -> String {
        self.inner.pattern.clone()
    }

    /// The pattern string.
    #[getter]
    fn pattern(&self) -> String {
        self.inner.pattern.clone()
    }

    /// Allowed schemes (empty means any).
    #[getter]
    fn schemes(&self) -> Vec<String> {
        self.inner.schemes.clone()
    }

    /// Host pattern (may include wildcards).
    #[getter]
    fn host_pattern(&self) -> Option<String> {
        self.inner.host_pattern.clone()
    }

    /// Required port (None means any/default).
    #[getter]
    fn port(&self) -> Option<u16> {
        self.inner.port
    }

    /// Path pattern (may include globs).
    #[getter]
    fn path_pattern(&self) -> Option<String> {
        self.inner.path_pattern.clone()
    }
}

/// Python wrapper for CEL constraint.
#[pyclass(name = "CEL")]
#[derive(Clone)]
pub struct PyCel {
    inner: CelConstraint,
}

#[pymethods]
impl PyCel {
    #[new]
    fn new(expression: &str) -> Self {
        Self {
            inner: CelConstraint::new(expression),
        }
    }

    /// Validate that another CEL is a valid attenuation (narrowing) of this one.
    ///
    /// CEL attenuation is conservative: requires exact match or logical AND extension.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Cel(self.inner.clone()), child)
    }

    /// Check if a value matches this CEL expression.
    ///
    /// Note: CEL evaluation requires a CEL engine. This method evaluates
    /// the expression with the value bound to the "value" variable.
    ///
    /// Args:
    ///     value: Value to check (bound as "value" in CEL context)
    ///
    /// Returns:
    ///     True if CEL expression evaluates to true
    ///
    /// Example:
    ///     >>> c = CEL("value < 100")
    ///     >>> c.matches(50)
    ///     True
    fn matches(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.matches(value)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let value = PyString::new(py, &self.inner.expression)
            .repr()?
            .extract::<String>()?;
        Ok(format!("CEL({})", value))
    }

    #[getter]
    fn expression(&self) -> String {
        self.inner.expression.clone()
    }
}

/// Python wrapper for Regex constraint.
#[pyclass(name = "Regex")]
#[derive(Clone)]
pub struct PyRegex {
    inner: RegexConstraint,
}

#[pymethods]
impl PyRegex {
    #[new]
    fn new(pattern: &str) -> PyResult<Self> {
        let inner = RegexConstraint::new(pattern).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Validate that another Regex is a valid attenuation (narrowing) of this one.
    ///
    /// Regex attenuation is conservative: requires exact pattern match.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Regex(self.inner.clone()), child)
    }

    /// Check if a value matches this regex pattern.
    ///
    /// This is the runtime check used for Tier 1 authorization.
    /// Uses fullmatch semantics (entire string must match).
    ///
    /// Args:
    ///     value: Value to check against the regex
    ///
    /// Returns:
    ///     True if value matches the regex pattern
    ///
    /// Example:
    ///     >>> r = Regex("^prod-[a-z]+$")
    ///     >>> r.matches("prod-web")
    ///     True
    ///     >>> r.matches("staging-web")
    ///     False
    fn matches(&self, value: &str) -> PyResult<bool> {
        let cv = ConstraintValue::String(value.to_string());
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let value = PyString::new(py, &self.inner.pattern)
            .repr()?
            .extract::<String>()?;
        Ok(format!("Regex({})", value))
    }

    #[getter]
    fn pattern(&self) -> String {
        self.inner.pattern.clone()
    }
}

/// Python wrapper for Wildcard constraint.
///
/// Wildcard matches ANY value - it is the universal superset.
/// Use this in root warrants for fields you want to leave unconstrained
/// but allow children to restrict.
///
/// SECURITY INVARIANTS (enforced by Rust core):
/// 1. Wildcard can attenuate TO anything (it's the superset)
/// 2. NOTHING can attenuate TO Wildcard (would expand permissions)
///    - Attempting this raises WildcardExpansion error
/// 3. Runtime check always returns True (matches everything)
///
/// Example:
///     >>> from tenuo_core import Wildcard
///     >>> w = Wildcard()
///     >>> w.matches("anything")  # Always True
///     True
///     >>> w.matches(12345)  # Any type
///     True
#[pyclass(name = "Wildcard")]
#[derive(Clone)]
pub struct PyWildcard {
    inner: Wildcard,
}

#[pymethods]
impl PyWildcard {
    #[new]
    fn new() -> Self {
        Self { inner: Wildcard }
    }

    /// Check if a value matches this constraint.
    ///
    /// Wildcard ALWAYS returns True - it matches any value.
    /// This is the runtime check used for Tier 1 authorization.
    ///
    /// Note: The security is in the ATTENUATION check, not here.
    /// You cannot attenuate TO a Wildcard from any other constraint.
    ///
    /// Args:
    ///     value: Value to check (ignored - always matches)
    ///
    /// Returns:
    ///     True (always)
    #[pyo3(signature = (_value=None))]
    fn matches(&self, _value: Option<&str>) -> bool {
        // Wildcard matches everything - this is by design.
        // Security is enforced via validate_attenuation which
        // prevents any constraint from attenuating TO Wildcard.
        true
    }

    /// Validate that a child constraint is a valid narrowing.
    ///
    /// Wildcard can attenuate TO any constraint (it's the universal superset).
    /// This method always succeeds because Wildcard is the top of the lattice.
    ///
    /// Args:
    ///     child: Any constraint (will always be valid)
    ///
    /// Returns:
    ///     None (always succeeds)
    ///
    /// Example:
    ///     >>> from tenuo_core import Wildcard, Exact
    ///     >>> w = Wildcard()
    ///     >>> w.validate_attenuation(Exact("specific"))  # OK
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        // Convert Python constraint to Rust
        let child_constraint = py_to_constraint(child)?;

        // Wildcard can attenuate to anything - the Rust core validates this
        Constraint::Wildcard(self.inner.clone())
            .validate_attenuation(&child_constraint)
            .map_err(to_py_err)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    /// Wildcard always returns True.
    fn satisfies(&self, _value: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(true)
    }

    fn __repr__(&self) -> String {
        "Wildcard()".to_string()
    }
}

/// Secure path containment constraint.
///
/// Validates that paths are safely contained within a root directory,
/// preventing path traversal attacks. This is a lexical check only -
/// it normalizes `.` and `..` components but does NOT access the filesystem.
///
/// Example (Python):
///
/// ```text
/// subpath = Subpath("/data")
/// subpath.contains("/data/file.txt")  # True
/// subpath.contains("/data/../etc/passwd")  # False (normalized to /etc/passwd)
/// subpath.contains("/etc/passwd")  # False (not under /data)
/// ```
#[pyclass(name = "Subpath")]
#[derive(Clone)]
pub struct PySubpath {
    inner: Subpath,
}

#[pymethods]
impl PySubpath {
    /// Create a new Subpath constraint.
    ///
    /// Args:
    ///     root: The root directory path (must be absolute).
    ///     case_sensitive: Whether to match case-sensitively. Default: True.
    ///         Set to False for Windows paths.
    ///     allow_equal: Whether to allow path == root. Default: True.
    ///         Set to False to require strictly under root.
    ///
    /// Raises:
    ///     ValueError: If root is not an absolute path.
    ///
    /// Example:
    ///     >>> from tenuo import Subpath
    ///     >>> subpath = Subpath("/data")
    ///     >>> subpath.contains("/data/file.txt")
    ///     True
    ///     >>> subpath.contains("/etc/passwd")
    ///     False
    #[new]
    #[pyo3(signature = (root, case_sensitive=true, allow_equal=true))]
    fn new(root: &str, case_sensitive: bool, allow_equal: bool) -> PyResult<Self> {
        Ok(Self {
            inner: Subpath::with_options(root, case_sensitive, allow_equal).map_err(to_py_err)?,
        })
    }

    /// Check if a path is safely contained within root.
    ///
    /// Args:
    ///     path: The path to check.
    ///
    /// Returns:
    ///     True if the path is safely contained, False otherwise.
    ///
    /// The check:
    ///     - Rejects null bytes
    ///     - Rejects relative paths
    ///     - Normalizes `.` and `..` components
    ///     - Checks prefix containment after normalization
    fn contains(&self, path: &str) -> PyResult<bool> {
        self.inner.contains_path(path).map_err(to_py_err)
    }

    /// Alias for contains() for consistency with other constraints.
    ///
    /// Args:
    ///     path: The path string or list of path strings to check.
    ///
    /// Returns:
    ///     True if the path(s) are safely contained, False otherwise.
    fn matches(&self, path: &Bound<'_, PyAny>) -> PyResult<bool> {
        if let Ok(s) = path.extract::<String>() {
            return self.contains(&s);
        }
        if let Ok(list) = path.extract::<Vec<String>>() {
            let cv = ConstraintValue::List(list.into_iter().map(ConstraintValue::String).collect());
            return self.inner.matches(&cv).map_err(to_py_err);
        }
        Err(pyo3::exceptions::PyTypeError::new_err(
            "path must be a string or list of strings",
        ))
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let root = PyString::new(py, &self.inner.root)
            .repr()?
            .extract::<String>()?;
        if self.inner.case_sensitive && self.inner.allow_equal {
            Ok(format!("Subpath({})", root))
        } else {
            Ok(format!(
                "Subpath({}, case_sensitive={}, allow_equal={})",
                root,
                if self.inner.case_sensitive {
                    "True"
                } else {
                    "False"
                },
                if self.inner.allow_equal {
                    "True"
                } else {
                    "False"
                }
            ))
        }
    }

    fn __str__(&self) -> String {
        // Include type name for better error messages
        format!("Subpath('{}')", self.inner.root)
    }

    /// The root directory path.
    #[getter]
    fn root(&self) -> String {
        self.inner.root.clone()
    }

    /// Whether matching is case-sensitive.
    #[getter]
    fn case_sensitive(&self) -> bool {
        self.inner.case_sensitive
    }

    /// Whether path == root is allowed.
    #[getter]
    fn allow_equal(&self) -> bool {
        self.inner.allow_equal
    }

    /// Validate that another Subpath is a valid attenuation (narrowing) of this one.
    ///
    /// A child Subpath is valid if its root is contained within this parent's root.
    ///
    /// Args:
    ///     child: The child Subpath to validate.
    ///
    /// Raises:
    ///     MonotonicityError: If child would expand capabilities.
    ///
    /// Example:
    ///     >>> parent = Subpath("/data")
    ///     >>> child = Subpath("/data/reports")
    ///     >>> parent.validate_attenuation(child)  # OK
    ///     >>> parent = Subpath("/data/reports")
    ///     >>> child = Subpath("/data")
    ///     >>> parent.validate_attenuation(child)  # Raises MonotonicityError
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Subpath(self.inner.clone()), child)
    }
}

/// SSRF-safe URL constraint.
///
/// Validates URLs to prevent Server-Side Request Forgery attacks by blocking:
/// - Private IP ranges (RFC1918: 10.x, 172.16.x, 192.168.x)
/// - Loopback addresses (127.x, ::1, localhost)
/// - Cloud metadata endpoints (169.254.169.254, etc.)
/// - Dangerous schemes (file://, gopher://, etc.)
/// - IP encoding bypasses (decimal, hex, octal, IPv6-mapped, URL-encoded)
///
/// Example (Python):
///
/// ```text
/// url_safe = UrlSafe()  # Secure defaults
/// url_safe.is_safe("https://api.github.com/repos")  # True
/// url_safe.is_safe("http://169.254.169.254/")  # False (metadata)
/// url_safe.is_safe("http://127.0.0.1/")  # False (loopback)
///
/// # Domain allowlist - only specific domains allowed:
/// url_safe = UrlSafe(allow_domains=["api.github.com", "*.googleapis.com"])
/// ```
#[pyclass(name = "UrlSafe")]
#[derive(Clone)]
pub struct PyUrlSafe {
    inner: UrlSafe,
}

#[pymethods]
impl PyUrlSafe {
    /// Create a new UrlSafe constraint.
    ///
    /// Args:
    ///     allow_schemes: Allowed URL schemes. Default: ["http", "https"]
    ///     allow_domains: If set, only these domains are allowed.
    ///         Supports wildcards: "*.example.com"
    ///     allow_ports: If set, only these ports are allowed.
    ///     block_private: Block private IPs (RFC 1918, RFC 6598, fc00::/7, ...). Default: True.
    ///     block_loopback: Block loopback (127.x, ::1). Default: True.
    ///     block_metadata: Block cloud metadata endpoints. Default: True.
    ///     block_reserved: Block reserved IP ranges. Default: True.
    ///     block_internal_tlds: Block internal TLDs (.internal, .local). Default: False.
    ///
    /// Example:
    ///     >>> from tenuo import UrlSafe
    ///     >>> url_safe = UrlSafe()  # Secure defaults
    ///     >>> url_safe.is_safe("https://api.github.com/repos")
    ///     True
    ///     >>> url_safe.is_safe("http://169.254.169.254/")
    ///     False
    #[new]
    #[pyo3(signature = (
        allow_schemes=None,
        allow_domains=None,
        deny_domains=None,
        allow_ports=None,
        block_private=true,
        block_loopback=true,
        block_metadata=true,
        block_reserved=true,
        block_internal_tlds=false
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        allow_schemes: Option<Vec<String>>,
        allow_domains: Option<Vec<String>>,
        deny_domains: Option<Vec<String>>,
        allow_ports: Option<Vec<u16>>,
        block_private: bool,
        block_loopback: bool,
        block_metadata: bool,
        block_reserved: bool,
        block_internal_tlds: bool,
    ) -> PyResult<Self> {
        let inner = UrlSafe {
            schemes: allow_schemes.unwrap_or_else(|| vec!["http".into(), "https".into()]),
            allow_domains,
            deny_domains,
            allow_ports,
            block_private,
            block_loopback,
            block_metadata,
            block_reserved,
            block_internal_tlds,
        };
        inner.validate().map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Check if a URL is safe to fetch.
    ///
    /// Args:
    ///     url: URL string to check.
    ///
    /// Returns:
    ///     True if the URL passes stateless URL and literal-IP checks, False
    ///     otherwise. Hostname DNS results must also be validated and pinned
    ///     by the HTTP execution layer to prevent DNS rebinding.
    fn is_safe(&self, url: &str) -> PyResult<bool> {
        self.inner.is_safe(url).map_err(to_py_err)
    }

    /// Alias for is_safe() for consistency with other constraints.
    ///
    /// Args:
    ///     url: URL string to check.
    ///
    /// Returns:
    ///     True if the URL passes stateless URL and literal-IP checks, False
    ///     otherwise. See ``is_safe`` for the DNS-rebinding limitation.
    fn matches(&self, url: &str) -> PyResult<bool> {
        self.is_safe(url)
    }

    /// Unified constraint check - returns True if value satisfies this constraint.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let cv = py_to_constraint_value(value)?;
        self.inner.matches(&cv).map_err(to_py_err)
    }

    fn __repr__(&self) -> String {
        // Python-style repr
        let mut opts = Vec::new();

        let default_schemes = vec!["http".to_string(), "https".to_string()];
        if self.inner.schemes != default_schemes {
            opts.push(format!("allow_schemes={:?}", self.inner.schemes));
        }
        if let Some(ref domains) = self.inner.allow_domains {
            opts.push(format!("allow_domains={:?}", domains));
        }
        if let Some(ref domains) = self.inner.deny_domains {
            opts.push(format!("deny_domains={:?}", domains));
        }
        if let Some(ref ports) = self.inner.allow_ports {
            opts.push(format!("allow_ports={:?}", ports));
        }
        if !self.inner.block_private {
            opts.push("block_private=False".to_string());
        }
        if !self.inner.block_loopback {
            opts.push("block_loopback=False".to_string());
        }
        if !self.inner.block_metadata {
            opts.push("block_metadata=False".to_string());
        }
        if !self.inner.block_reserved {
            opts.push("block_reserved=False".to_string());
        }
        if self.inner.block_internal_tlds {
            opts.push("block_internal_tlds=True".to_string());
        }

        if opts.is_empty() {
            "UrlSafe()".to_string()
        } else {
            format!("UrlSafe({})", opts.join(", "))
        }
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }

    /// Allowed URL schemes.
    #[getter]
    fn schemes(&self) -> Vec<String> {
        self.inner.schemes.clone()
    }

    /// Allowed domains (if set).
    #[getter]
    fn allow_domains(&self) -> Option<Vec<String>> {
        self.inner.allow_domains.clone()
    }

    /// Denied domains (if set).
    #[getter]
    fn deny_domains(&self) -> Option<Vec<String>> {
        self.inner.deny_domains.clone()
    }

    /// Allowed ports (if set).
    #[getter]
    fn allow_ports(&self) -> Option<Vec<u16>> {
        self.inner.allow_ports.clone()
    }

    /// Whether private IPs are blocked.
    #[getter]
    fn block_private(&self) -> bool {
        self.inner.block_private
    }

    /// Whether loopback is blocked.
    #[getter]
    fn block_loopback(&self) -> bool {
        self.inner.block_loopback
    }

    /// Whether metadata endpoints are blocked.
    #[getter]
    fn block_metadata(&self) -> bool {
        self.inner.block_metadata
    }

    /// Whether reserved ranges are blocked.
    #[getter]
    fn block_reserved(&self) -> bool {
        self.inner.block_reserved
    }

    /// Whether internal TLDs are blocked.
    #[getter]
    fn block_internal_tlds(&self) -> bool {
        self.inner.block_internal_tlds
    }

    /// Validate that another UrlSafe is a valid attenuation (narrowing) of this one.
    ///
    /// A child UrlSafe is valid if it is at least as restrictive as this parent:
    /// - Child schemes must be subset of parent schemes
    /// - Child cannot disable blocking flags that parent enables
    /// - If parent has domain allowlist, child must too (and be subset)
    ///
    /// Args:
    ///     child: The child UrlSafe to validate.
    ///
    /// Raises:
    ///     MonotonicityError: If child would expand capabilities.
    ///
    /// Example:
    ///     >>> parent = UrlSafe(allow_domains=["*.example.com"])
    ///     >>> child = UrlSafe(allow_domains=["api.example.com"])
    ///     >>> parent.validate_attenuation(child)  # OK
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::UrlSafe(self.inner.clone()), child)
    }
}

/// Python `repr` of a string, using single quotes. Binary names in `Shlex`
/// reprs are ordinary path text; control characters are escaped so the result
/// stays a single line.
fn python_single_quoted(value: &str) -> String {
    let mut out = String::from("'");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 || ch == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", u32::from(ch)));
            }
            ch => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// Shell command safety constraint.
///
/// One POSIX tokenizer for every SDK. Quoted operators are literal arguments.
/// ``$`` and backticks are rejected anywhere in the command, including inside
/// double quotes. Unquoted operator runs (``|``, ``&&``, ``;``, ``<>``, …) are
/// rejected.
///
/// Example (Python):
///
/// ```text
/// shlex = Shlex(allow=["npm", "docker"])
/// shlex.matches("npm install express")   # True
/// shlex.matches("npm install; rm -rf /") # False (semicolon)
/// shlex.matches('npm install "a;b"')     # True (quoted semicolon)
/// shlex.matches("bash -c 'evil'")        # False (not in allowlist)
/// ```
#[pyclass(name = "Shlex")]
#[derive(Clone)]
pub struct PyShlex {
    pub(crate) inner: crate::constraints::Shlex,
}

#[pymethods]
impl PyShlex {
    /// Create a new Shlex constraint.
    ///
    /// Args:
    ///     allow: List of allowed binary names or full paths (literal strings, no globs).
    ///
    /// Example:
    ///     >>> from tenuo import Shlex
    ///     >>> shlex = Shlex(allow=["npm", "docker"])
    ///     >>> shlex.matches("npm install express")
    ///     True
    ///     >>> shlex.matches("rm -rf /")
    ///     False
    #[new]
    #[pyo3(signature = (allow))]
    fn new(allow: Vec<String>) -> PyResult<Self> {
        if allow.is_empty() {
            return Err(PyValueError::new_err(
                "Shlex requires at least one allowed binary",
            ));
        }
        Ok(Self {
            inner: crate::constraints::Shlex { allow },
        })
    }

    /// Check if a command string is safe to execute.
    ///
    /// Non-strings return False. Parse errors, control characters, ``$``,
    /// backticks, and unquoted operators return False.
    ///
    /// Args:
    ///     command: Shell command string to validate.
    ///
    /// Returns:
    ///     True if the command is one allowlisted binary with literal arguments.
    fn matches(&self, command: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(command) = command.extract::<String>() else {
            return Ok(false);
        };
        let cv = ConstraintValue::String(command);
        self.inner.matches(&cv).map_err(to_py_err)
    }

    /// The core's decision for `command`.
    ///
    /// Returns a dict with `allowed`, `reason`, `tokens`, `operators`,
    /// `expansion`, `controls`, and `binary_allowed`. A non-string is not
    /// allowed. Explanations should use this instead of a second parser.
    fn check<'py>(
        &self,
        py: Python<'py>,
        command: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        let Ok(command) = command.extract::<String>() else {
            dict.set_item("allowed", false)?;
            dict.set_item("reason", "value is not a string")?;
            dict.set_item("tokens", Vec::<String>::new())?;
            dict.set_item("operators", Vec::<String>::new())?;
            dict.set_item("expansion", Vec::<String>::new())?;
            dict.set_item("controls", Vec::<String>::new())?;
            dict.set_item("binary_allowed", false)?;
            return Ok(dict);
        };
        let report = crate::shell_words::check(&self.inner.allow, &command);
        dict.set_item("allowed", report.allowed)?;
        dict.set_item("reason", &report.reason)?;
        dict.set_item("tokens", report.tokens)?;
        dict.set_item("operators", report.operators)?;
        dict.set_item("expansion", report.expansion)?;
        dict.set_item("controls", report.controls)?;
        dict.set_item("binary_allowed", report.binary_allowed)?;
        Ok(dict)
    }

    /// Split a command the way [`matches`](Self::matches) does.
    ///
    /// Raises:
    ///     ValueError: Unbalanced quotes or a trailing backslash.
    #[staticmethod]
    fn tokenize(command: &str) -> PyResult<Vec<String>> {
        crate::shell_words::tokenize(command)
            .map(|tokens| tokens.into_iter().map(|token| token.text).collect())
            .map_err(|err| PyValueError::new_err(err.to_string()))
    }

    /// Unified constraint check.
    fn satisfies(&self, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.matches(value)
    }

    fn __repr__(&self) -> String {
        let mut allow = self.inner.allow.clone();
        allow.sort();
        let parts: Vec<String> = allow
            .iter()
            .map(|item| python_single_quoted(item))
            .collect();
        format!("Shlex(allow=[{}])", parts.join(", "))
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }

    /// Allowed binaries, in the order they were given.
    #[getter]
    fn allow(&self) -> Vec<String> {
        self.inner.allow.clone()
    }

    /// Allowed binaries. Same list as ``allow``, kept for callers that read
    /// the previous Python attribute.
    #[getter]
    fn allowed_bins(&self) -> Vec<String> {
        self.inner.allow.clone()
    }

    /// Validate that another Shlex is a valid attenuation (narrowing) of this one.
    ///
    /// Args:
    ///     child: The child Shlex to validate.
    ///
    /// Raises:
    ///     MonotonicityError: If child would expand capabilities.
    fn validate_attenuation(&self, child: &Bound<'_, PyAny>) -> PyResult<()> {
        validate_child_attenuation(Constraint::Shlex(self.inner.clone()), child)
    }
}

/// Python wrapper for SigningKey.
#[pyclass(name = "SigningKey")]
pub struct PySigningKey {
    pub(crate) inner: RustSigningKey,
}

#[pymethods]
impl PySigningKey {
    #[new]
    fn new() -> Self {
        Self {
            inner: RustSigningKey::generate(),
        }
    }

    #[staticmethod]
    fn generate() -> Self {
        Self {
            inner: RustSigningKey::generate(),
        }
    }

    #[staticmethod]
    fn from_bytes(bytes: &[u8]) -> PyResult<Self> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| py_validation_err("secret key must be exactly 32 bytes"))?;
        Ok(Self {
            inner: RustSigningKey::from_bytes(&arr),
        })
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key().to_bytes().to_vec()
    }

    /// Get the secret key bytes.
    ///
    /// # Security Warning
    ///
    /// This method creates a copy of the secret key in Python's managed memory.
    /// Python's garbage collector does not guarantee secure erasure of secrets.
    /// The secret key may persist in memory until garbage collection occurs.
    ///
    /// **Recommendations:**
    /// - Only call this method when absolutely necessary (e.g., for key backup/export)
    /// - Minimize the lifetime of SigningKey objects
    /// - Avoid storing the returned bytes in long-lived variables
    /// - Consider using Rust directly for production key management
    ///
    /// For most use cases, you should not need to access the secret key bytes directly.
    /// Use the SigningKey object for signing operations instead.
    fn secret_key_bytes(&self) -> Vec<u8> {
        self.inner.secret_key_bytes().to_vec()
    }

    /// Get the public key as a PublicKey object.
    #[getter]
    fn public_key(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.public_key(),
        }
    }

    /// Create a SigningKey from a PEM string.
    #[staticmethod]
    fn from_pem(pem: &str) -> PyResult<Self> {
        let inner = RustSigningKey::from_pem(pem).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Convert the SigningKey to a PEM string.
    fn to_pem(&self) -> String {
        self.inner.to_pem()
    }

    /// Sign raw bytes with Ed25519 (no Tenuo warrant context prefix).
    ///
    /// Use when the byte string already includes domain separation
    /// (e.g. :func:`build_approval_context_attestation`). For warrants and PoP,
    /// use higher-level APIs.
    fn sign_raw(&self, data: &[u8]) -> Vec<u8> {
        self.inner.sign_raw(data).to_bytes().to_vec()
    }

    /// Redacted repr — secret key bytes are NEVER rendered.
    ///
    /// Surfaces the derived public-key prefix so ``repr(sk)`` stays
    /// distinguishable across keys for logs without ever exposing the
    /// 32-byte Ed25519 secret. This guards against accidental leaks via
    /// ``logger.info(f"{sk}")``, ``repr(resolver.__dict__)``,
    /// ``ApplicationError(str(sk))`` in Temporal workers, and pytest
    /// failure repr dumps.
    fn __repr__(&self) -> String {
        let pk = self.inner.public_key().to_bytes();
        format!(
            "SigningKey(public_key={:02x}{:02x}{:02x}{:02x}..., secret=[REDACTED])",
            pk[0], pk[1], pk[2], pk[3]
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}

/// Convert a Rust Constraint to a Python constraint object.
fn constraint_to_py(py: Python<'_>, constraint: &Constraint) -> PyResult<Py<PyAny>> {
    match constraint {
        Constraint::Pattern(p) =>
        {
            #[allow(deprecated)]
            Ok(PyPattern { inner: p.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Exact(e) =>
        {
            #[allow(deprecated)]
            Ok(PyExact { inner: e.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::OneOf(o) =>
        {
            #[allow(deprecated)]
            Ok(PyOneOf { inner: o.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::NotOneOf(n) =>
        {
            #[allow(deprecated)]
            Ok(PyNotOneOf { inner: n.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Unknown { .. } => Err(py_validation_err(
            "Unknown constraint type encountered (not supported in Python bindings)",
        )),
        Constraint::Range(r) =>
        {
            #[allow(deprecated)]
            Ok(PyRange { inner: r.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Cidr(c) =>
        {
            #[allow(deprecated)]
            Ok(PyCidr { inner: c.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::UrlPattern(u) =>
        {
            #[allow(deprecated)]
            Ok(PyUrlPattern { inner: u.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Contains(c) =>
        {
            #[allow(deprecated)]
            Ok(PyContains { inner: c.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Subset(s) =>
        {
            #[allow(deprecated)]
            Ok(PySubset { inner: s.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::All(a) => {
            let py_constraints = Python::attach(|py| -> PyResult<Vec<Py<PyAny>>> {
                let mut vec = Vec::new();
                for c in &a.constraints {
                    vec.push(constraint_to_py(py, c)?);
                }
                Ok(vec)
            })?;
            #[allow(deprecated)]
            Ok(PyAll::new(py_constraints)?
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Any(a) => {
            let py_constraints = Python::attach(|py| -> PyResult<Vec<Py<PyAny>>> {
                let mut vec = Vec::new();
                for c in &a.constraints {
                    vec.push(constraint_to_py(py, c)?);
                }
                Ok(vec)
            })?;
            #[allow(deprecated)]
            Ok(PyAnyOf::new(py_constraints)?
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Not(n) => {
            let py_constraint = Python::attach(|py| -> PyResult<Py<PyAny>> {
                constraint_to_py(py, &n.constraint)
            })?;
            #[allow(deprecated)]
            Ok(PyNot::new(py_constraint)?
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Cel(c) =>
        {
            #[allow(deprecated)]
            Ok(PyCel { inner: c.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Wildcard(w) =>
        {
            #[allow(deprecated)]
            Ok(PyWildcard { inner: w.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Regex(r) =>
        {
            #[allow(deprecated)]
            Ok(PyRegex { inner: r.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Subpath(s) =>
        {
            #[allow(deprecated)]
            Ok(PySubpath { inner: s.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::UrlSafe(u) =>
        {
            #[allow(deprecated)]
            Ok(PyUrlSafe { inner: u.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        Constraint::Shlex(sh) =>
        {
            #[allow(deprecated)]
            Ok(PyShlex { inner: sh.clone() }
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
    }
}

/// Validate constraint narrowing without issuing or verifying a warrant.
///
/// Returns None when Rust can establish that child narrows or equals parent;
/// otherwise raises the core's typed exception. Checking is conservative:
/// rejection can mean that containment cannot be established. Signatures,
/// trusted roots, expiry, revocation, approvals, and PoP are not checked here.
/// Actual delegation and authorization must still verify the complete warrant.
#[pyfunction(name = "validate_attenuation")]
fn py_validate_attenuation(parent: &Bound<'_, PyAny>, child: &Bound<'_, PyAny>) -> PyResult<()> {
    validate_child_attenuation(py_to_constraint(parent)?, child)
}

fn validate_child_attenuation(parent: Constraint, child: &Bound<'_, PyAny>) -> PyResult<()> {
    parent
        .validate_attenuation(&py_to_constraint(child)?)
        .map_err(to_py_err)
}

/// Convert a Python constraint object to a Rust Constraint.
///
/// Uses `downcast` + `borrow()` rather than `extract()` so constraint instances
/// retrieved from dicts (e.g. approval gate `{"exempt": OneOf([...])}`) convert
/// reliably under PyO3 0.24 with the abi3 extension module.
fn py_to_constraint(obj: &Bound<'_, PyAny>) -> PyResult<Constraint> {
    if let Ok(b) = obj.cast::<PyPattern>() {
        return Ok(Constraint::Pattern(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyExact>() {
        return Ok(Constraint::Exact(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyOneOf>() {
        return Ok(Constraint::OneOf(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyNotOneOf>() {
        return Ok(Constraint::NotOneOf(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyRange>() {
        return Ok(Constraint::Range(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyCidr>() {
        return Ok(Constraint::Cidr(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyUrlPattern>() {
        return Ok(Constraint::UrlPattern(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyContains>() {
        return Ok(Constraint::Contains(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PySubset>() {
        return Ok(Constraint::Subset(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyAll>() {
        return Ok(Constraint::All(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyAnyOf>() {
        return Ok(Constraint::Any(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyNot>() {
        return Ok(Constraint::Not(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyCel>() {
        return Ok(Constraint::Cel(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyRegex>() {
        return Ok(Constraint::Regex(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyWildcard>() {
        return Ok(Constraint::Wildcard(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PySubpath>() {
        return Ok(Constraint::Subpath(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyUrlSafe>() {
        return Ok(Constraint::UrlSafe(b.borrow().inner.clone()));
    }
    if let Ok(b) = obj.cast::<PyShlex>() {
        return Ok(Constraint::Shlex(b.borrow().inner.clone()));
    }
    Err(py_validation_err(
        "constraint must be Pattern, Exact, OneOf, NotOneOf, Range, Cidr, UrlPattern, Contains, Subset, All, AnyOf, Not, CEL, Regex, Wildcard, Subpath, UrlSafe, or Shlex",
    ))
}

/// Reserved key for allow_unknown in constraint dicts.
const ALLOW_UNKNOWN_KEY: &str = "_allow_unknown";

/// Reserved key naming the arguments a call may leave out.
const OPTIONAL_KEY: &str = "_optional";

/// Build a ConstraintSet from a Python dict.
///
/// Handles the special `_allow_unknown` key to set zero-trust mode, and the
/// special `_optional` key, a list of argument names that a call may omit.
/// Each named argument must have a constraint in the same dict, which still
/// applies whenever the argument is supplied.
fn py_dict_to_constraint_set(
    constraints: &Bound<'_, PyDict>,
) -> PyResult<crate::constraints::ConstraintSet> {
    let mut constraint_set = crate::constraints::ConstraintSet::new();
    let mut optional: Vec<String> = Vec::new();

    for (field_key, constraint_val) in constraints.iter() {
        let field: String = field_key.extract()?;

        // Handle special _allow_unknown key
        if field == ALLOW_UNKNOWN_KEY {
            let allow: bool = constraint_val
                .extract()
                .map_err(|_| py_validation_err("_allow_unknown must be a boolean"))?;
            constraint_set.set_allow_unknown(allow);
            continue;
        }

        // Handle special _optional key
        if field == OPTIONAL_KEY {
            let message = "_optional must be a list of argument names";
            if constraint_val.is_instance_of::<PyString>() {
                return Err(py_validation_err(message));
            }
            optional = constraint_val
                .extract()
                .map_err(|_| py_validation_err(message))?;
            continue;
        }

        let constraint = py_to_constraint(&constraint_val)?;
        constraint_set.insert(field, constraint);
    }

    for field in optional {
        match constraint_set.get(&field).cloned() {
            Some(constraint) => constraint_set.insert_optional(field, constraint),
            None => {
                return Err(py_validation_err(format!(
                    "_optional names '{field}', which has no constraint; give it one, such as Wildcard()"
                )))
            }
        }
    }

    Ok(constraint_set)
}

/// Convert a Python value to a ConstraintValue.
/// Convert a policy literal for `Exact`, `OneOf`, or `NotOneOf`.
///
/// Binary values have no literal form. Without this check a `bytes` object
/// would be read as a sequence and stored as a list of integers.
fn py_to_literal_value(obj: &Bound<'_, PyAny>) -> PyResult<ConstraintValue> {
    reject_binary_literal(obj)?;
    py_to_constraint_value(obj)
}

fn reject_binary_literal(obj: &Bound<'_, PyAny>) -> PyResult<()> {
    if obj.is_instance_of::<PyBytes>() || obj.is_instance_of::<PyByteArray>() {
        return Err(py_validation_err(
            "value must be str, int, float, bool, list, dict, or None",
        ));
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        for (_, value) in dict.iter() {
            reject_binary_literal(&value)?;
        }
    } else if let Ok(list) = obj.cast::<PyList>() {
        for item in list.iter() {
            reject_binary_literal(&item)?;
        }
    } else if let Ok(tuple) = obj.cast::<PyTuple>() {
        for item in tuple.iter() {
            reject_binary_literal(&item)?;
        }
    }
    Ok(())
}

pub(crate) fn py_to_constraint_value(obj: &Bound<'_, PyAny>) -> PyResult<ConstraintValue> {
    // Extraction order matters for canonicalization parity with the Rust
    // core: Python ``bool`` inherits from ``int`` (``True == 1``), so
    // ``extract::<i64>()`` succeeds for ``True``/``False`` and would
    // silently map them to ``ConstraintValue::Integer(1)`` /
    // ``Integer(0)``. CBOR encodes booleans and integers with different
    // major types, so that coercion produces different PoP signed bytes
    // than the Rust core does for the same logical value — a silent
    // cross-language drift caught by the PoP fixture regression test
    // (see ``tenuo-core/tests/pop_canonical_fixture.rs``). Keep ``bool``
    // ahead of ``i64`` so actual booleans stay booleans.
    // ``None`` is JSON null. A dict is a nested object. Both are part of
    // the argument map ``sign_meta`` signs.
    if obj.is_none() {
        return Ok(ConstraintValue::Null);
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = BTreeMap::new();
        for (key, value) in dict.iter() {
            let k: String = key
                .extract()
                .map_err(|_| py_validation_err("argument keys must be strings"))?;
            map.insert(k, py_to_constraint_value(&value)?);
        }
        return Ok(ConstraintValue::Object(map));
    }
    if let Ok(s) = obj.extract::<String>() {
        Ok(ConstraintValue::String(s))
    } else if let Ok(b) = obj.extract::<bool>() {
        Ok(ConstraintValue::Boolean(b))
    } else if obj.cast::<PyInt>().is_ok() {
        let i = obj.extract::<i64>().map_err(|_| {
            py_validation_err("integer argument is outside the signed 64-bit range")
        })?;
        Ok(ConstraintValue::Integer(i))
    } else if obj.cast::<PyFloat>().is_ok() {
        Ok(ConstraintValue::Float(obj.extract::<f64>()?))
    } else if let Ok(l) = obj.extract::<Vec<Py<PyAny>>>() {
        // Recursively convert list items
        let py = obj.py();
        let mut values = Vec::new();
        for item in l {
            values.push(py_to_constraint_value(&item.into_bound(py))?);
        }
        Ok(ConstraintValue::List(values))
    } else {
        Err(py_validation_err(
            "value must be str, int, float, bool, list, dict, or None",
        ))
    }
}

/// Convert a ConstraintValue back to a Python object.
fn constraint_value_to_py(py: Python<'_>, value: &ConstraintValue) -> PyResult<Py<PyAny>> {
    match value {
        ConstraintValue::String(s) => Ok(s
            .into_py_any(py)
            .map_err(|e| py_validation_err(e.to_string()))?),
        ConstraintValue::Integer(i) => Ok(i
            .into_py_any(py)
            .map_err(|e| py_validation_err(e.to_string()))?),
        ConstraintValue::Float(f) => Ok(f
            .into_py_any(py)
            .map_err(|e| py_validation_err(e.to_string()))?),
        ConstraintValue::Boolean(b) => Ok(b
            .into_py_any(py)
            .map_err(|e| py_validation_err(e.to_string()))?),
        ConstraintValue::List(l) => {
            let py_list: Vec<Py<PyAny>> = l
                .iter()
                .map(|v| constraint_value_to_py(py, v))
                .collect::<PyResult<Vec<_>>>()?;
            Ok(py_list
                .into_py_any(py)
                .map_err(|e| py_validation_err(e.to_string()))?)
        }
        ConstraintValue::Object(o) => {
            let dict = pyo3::types::PyDict::new(py);
            for (k, v) in o {
                dict.set_item(k, constraint_value_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
        ConstraintValue::Null => Ok(py.None()),
    }
}

/// Convert a Python dict to a ApprovalGateMap.
///
/// Accepts `{"tool_name": None}` for whole-tool approval gates, or
/// `{"tool_name": {"arg_name": constraint}}` for per-argument approval gates.
/// Convert a per-argument approval gate value from Python.
///
/// Accepted forms:
/// - `None`                          → `ArgApprovalGate::All`
/// - any constraint object           → `ArgApprovalGate::Constraint(c)`
/// - `{"exempt": <constraint>}`      → `ArgApprovalGate::Exempt(c)`
fn py_to_arg_approval_gate(
    arg_name: &str,
    av: &Bound<'_, PyAny>,
) -> PyResult<crate::approval_gate::ArgApprovalGate> {
    use crate::approval_gate::ArgApprovalGate;

    if av.is_none() {
        return Ok(ArgApprovalGate::All);
    }

    // {"exempt": <constraint>} form — plain Python dict with a single "exempt" key.
    if let Ok(d) = av.cast::<PyDict>() {
        if d.len() != 1 {
            return Err(py_validation_err(format!(
                "arg gate '{}': approval gate dict must have exactly one key ('exempt')",
                arg_name
            )));
        }
        let inner = d.get_item("exempt")?.ok_or_else(|| {
            py_validation_err(format!(
                "arg gate '{}': approval gate dict must have key 'exempt'",
                arg_name
            ))
        })?;
        let constraint = py_to_constraint(&inner)?;
        return ArgApprovalGate::exempt(constraint).map_err(|e| {
            py_validation_err(format!(
                "arg gate '{}': invalid Exempt inner constraint — {}",
                arg_name, e
            ))
        });
    }

    // Any typed constraint object → Constraint gate.
    let constraint = py_to_constraint(av)?;
    Ok(ArgApprovalGate::Constraint(constraint))
}

fn validate_application_extension_key(key: &str) -> PyResult<()> {
    if key.starts_with("tenuo.") {
        return Err(py_validation_err(
            "tenuo.* extensions are reserved; use approval_gates() for approval gates",
        ));
    }
    Ok(())
}

/// Build an approval gate map from a nested Python dict.
///
/// ```python
/// # Whole-tool gate
/// approval_gates={"exec": None}
///
/// # Per-arg gates
/// approval_gates={
///     "browse": {
///         "url": Pattern("*.safe.com"),          # fire when pattern matches
///         "timeout": None,                        # fire for every value (All)
///     },
///     "file.write": {
///         "path": {"exempt": OneOf(["/tmp"])},   # fire when path NOT in exempt set
///     },
/// }
/// ```
fn py_dict_to_arg_approval_gates(
    args_dict: &Bound<'_, PyDict>,
) -> PyResult<std::collections::BTreeMap<String, crate::approval_gate::ArgApprovalGate>> {
    let mut args = std::collections::BTreeMap::new();
    for (ak, av) in args_dict.iter() {
        let arg_name: String = ak.extract()?;
        let gate = py_to_arg_approval_gate(&arg_name, &av)?;
        args.insert(arg_name, gate);
    }
    Ok(args)
}

fn py_dict_to_approval_gate_map(
    dict: &Bound<'_, PyDict>,
) -> PyResult<crate::approval_gate::ApprovalGateMap> {
    use crate::approval_gate::{
        normalize_approval_gate_message, ApprovalGateMap, ToolApprovalGate,
    };

    let mut gm = ApprovalGateMap::new();
    for (key, value) in dict.iter() {
        let tool: String = key.extract()?;
        if value.is_none() {
            gm.insert(tool, ToolApprovalGate::whole_tool());
        } else if let Ok(args_dict) = value.cast::<PyDict>() {
            // Structured form: `{"args": None|dict, "message": str}`.
            // Detected only when `message` is a Python str so an argument
            // named "message" (constraint / None / exempt dict) stays per-arg.
            if let Ok(Some(msg_obj)) = args_dict.get_item("message") {
                if let Ok(msg) = msg_obj.extract::<String>() {
                    for (k, _) in args_dict.iter() {
                        let ks: String = k.extract()?;
                        if ks != "args" && ks != "message" {
                            return Err(py_validation_err(format!(
                                "approval gate for '{}' with a string 'message' may only include 'args' and 'message'",
                                tool
                            )));
                        }
                    }
                    let mut gate = if let Ok(Some(args_val)) = args_dict.get_item("args") {
                        if args_val.is_none() {
                            ToolApprovalGate::whole_tool()
                        } else if let Ok(inner) = args_val.cast::<PyDict>() {
                            ToolApprovalGate::with_args(py_dict_to_arg_approval_gates(inner)?)
                        } else {
                            return Err(py_validation_err(format!(
                                "approval gate for '{}': 'args' must be None or a dict of arg gates",
                                tool
                            )));
                        }
                    } else {
                        ToolApprovalGate::whole_tool()
                    };
                    gate.message = normalize_approval_gate_message(Some(&msg));
                    gm.insert(tool, gate);
                    continue;
                }
            }
            let args = py_dict_to_arg_approval_gates(args_dict)?;
            gm.insert(tool, ToolApprovalGate::with_args(args));
        } else {
            return Err(py_validation_err(format!(
                "approval gate for '{}' must be None (whole-tool) or a dict of arg approval gates",
                tool
            )));
        }
    }
    Ok(gm)
}

/// Python enum for WarrantType.
#[pyclass(name = "WarrantType")]
#[derive(Clone, Copy)]
pub struct PyWarrantType {
    inner: WarrantType,
}

#[pymethods]
impl PyWarrantType {
    #[new]
    fn new(warrant_type: &str) -> PyResult<Self> {
        let inner = match warrant_type.to_lowercase().as_str() {
            "execution" => WarrantType::Execution,
            "issuer" => WarrantType::Issuer,
            _ => {
                return Err(py_validation_err(
                    "WarrantType must be 'execution' or 'issuer'",
                ))
            }
        };
        Ok(Self { inner })
    }

    fn __repr__(&self) -> String {
        format!("WarrantType.{:?}", self.inner)
    }

    fn __richcmp__(&self, other: &Self, op: pyo3::basic::CompareOp) -> PyResult<bool> {
        match op {
            pyo3::basic::CompareOp::Eq => Ok(self.inner == other.inner),
            pyo3::basic::CompareOp::Ne => Ok(self.inner != other.inner),
            _ => Err(py_validation_err("Comparison not supported")),
        }
    }

    #[classattr]
    #[allow(non_snake_case)]
    fn Execution() -> Self {
        Self {
            inner: WarrantType::Execution,
        }
    }

    #[classattr]
    #[allow(non_snake_case)]
    fn Issuer() -> Self {
        Self {
            inner: WarrantType::Issuer,
        }
    }
}

/// Python class for Clearance.
#[pyclass(name = "Clearance")]
#[derive(Clone, Copy)]
pub struct PyClearance {
    inner: Clearance,
}

#[pymethods]
#[allow(non_snake_case)]
impl PyClearance {
    #[new]
    fn new(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(s) = value.extract::<String>() {
            let inner = s.parse().map_err(py_validation_err)?;
            Ok(Self { inner })
        } else if let Ok(n) = value.extract::<u8>() {
            Ok(Self {
                inner: Clearance(n),
            })
        } else {
            Err(py_validation_err(
                "Clearance must be initialized with a string name or integer (0-255)",
            ))
        }
    }

    #[classattr]
    fn UNTRUSTED() -> Self {
        Self {
            inner: Clearance::UNTRUSTED,
        }
    }

    #[classattr]
    fn EXTERNAL() -> Self {
        Self {
            inner: Clearance::EXTERNAL,
        }
    }

    #[classattr]
    fn PARTNER() -> Self {
        Self {
            inner: Clearance::PARTNER,
        }
    }

    #[classattr]
    fn INTERNAL() -> Self {
        Self {
            inner: Clearance::INTERNAL,
        }
    }

    #[classattr]
    fn PRIVILEGED() -> Self {
        Self {
            inner: Clearance::PRIVILEGED,
        }
    }

    #[classattr]
    fn SYSTEM() -> Self {
        Self {
            inner: Clearance::SYSTEM,
        }
    }

    /// Get the numeric value of the clearance.
    fn value(&self) -> u8 {
        self.inner.level()
    }

    /// Get the numeric value of the clearance (alias for value()).
    #[getter]
    fn level(&self) -> u8 {
        self.inner.level()
    }

    /// Check if this clearance meets or exceeds the requirement.
    ///
    /// More readable than `>=` for checking clearance requirements.
    ///
    /// Example:
    ///     if warrant.clearance.meets(Clearance.INTERNAL):
    ///         # clearance is INTERNAL or higher
    fn meets(&self, required: &Self) -> bool {
        self.inner.meets(required.inner)
    }

    /// Create a custom clearance level.
    ///
    /// Values 0-50 overlap with standard tiers; 51-255 are fully custom.
    ///
    /// Example:
    ///     CONTRACTOR = Clearance.custom(15)  # Between External (10) and Partner (20)
    #[staticmethod]
    fn custom(level: u8) -> Self {
        Self {
            inner: Clearance::custom(level),
        }
    }

    /// Compare clearance levels numerically.
    fn __ge__(&self, other: &Self) -> bool {
        self.inner >= other.inner
    }

    fn __le__(&self, other: &Self) -> bool {
        self.inner <= other.inner
    }

    fn __gt__(&self, other: &Self) -> bool {
        self.inner > other.inner
    }

    fn __lt__(&self, other: &Self) -> bool {
        self.inner < other.inner
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!("{}", self.inner)
    }
}

/// Python wrapper for ChangeType enum.
#[pyclass(name = "ChangeType")]
#[derive(Clone)]
pub struct PyChangeType {
    inner: RustChangeType,
}

#[pymethods]
#[allow(non_snake_case)]
impl PyChangeType {
    /// Unchanged variant.
    #[classattr]
    fn UNCHANGED() -> Self {
        Self {
            inner: RustChangeType::Unchanged,
        }
    }

    /// Added variant.
    #[classattr]
    fn ADDED() -> Self {
        Self {
            inner: RustChangeType::Added,
        }
    }

    /// Removed variant.
    #[classattr]
    fn REMOVED() -> Self {
        Self {
            inner: RustChangeType::Removed,
        }
    }

    /// Narrowed variant.
    #[classattr]
    fn NARROWED() -> Self {
        Self {
            inner: RustChangeType::Narrowed,
        }
    }

    /// Reduced variant.
    #[classattr]
    fn REDUCED() -> Self {
        Self {
            inner: RustChangeType::Reduced,
        }
    }

    /// Increased variant.
    #[classattr]
    fn INCREASED() -> Self {
        Self {
            inner: RustChangeType::Increased,
        }
    }

    /// Demoted variant.
    #[classattr]
    fn DEMOTED() -> Self {
        Self {
            inner: RustChangeType::Demoted,
        }
    }

    /// Promoted variant.
    #[classattr]
    fn PROMOTED() -> Self {
        Self {
            inner: RustChangeType::Promoted,
        }
    }

    /// Dropped variant.
    #[classattr]
    fn DROPPED() -> Self {
        Self {
            inner: RustChangeType::Dropped,
        }
    }

    /// Get the string value.
    #[getter]
    fn value(&self) -> &'static str {
        self.inner.as_str()
    }

    fn __repr__(&self) -> String {
        format!("ChangeType.{}", self.inner.as_str().to_uppercase())
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __hash__(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.inner.as_str().hash(&mut hasher);
        hasher.finish()
    }
}

/// Python wrapper for ToolsDiff.
#[pyclass(name = "ToolsDiff")]
#[derive(Clone)]
pub struct PyToolsDiff {
    inner: RustToolsDiff,
}

#[pymethods]
impl PyToolsDiff {
    #[getter]
    fn parent_tools(&self) -> Vec<String> {
        self.inner.parent_tools.clone()
    }

    #[getter]
    fn child_tools(&self) -> Vec<String> {
        self.inner.child_tools.clone()
    }

    #[getter]
    fn kept(&self) -> Vec<String> {
        self.inner.kept.clone()
    }

    #[getter]
    fn dropped(&self) -> Vec<String> {
        self.inner.dropped.clone()
    }

    fn __repr__(&self) -> String {
        format!(
            "ToolsDiff(kept={:?}, dropped={:?})",
            self.inner.kept, self.inner.dropped
        )
    }
}

/// Python wrapper for ConstraintDiff.
#[pyclass(name = "ConstraintDiff")]
#[derive(Clone)]
pub struct PyConstraintDiff {
    inner: RustConstraintDiff,
}

#[pymethods]
impl PyConstraintDiff {
    #[getter]
    fn field(&self) -> &str {
        &self.inner.field
    }

    #[getter]
    fn parent_constraint(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        match &self.inner.parent_constraint {
            Some(c) => Ok(Some(constraint_to_py(py, c)?)),
            None => Ok(None),
        }
    }

    #[getter]
    fn child_constraint(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        match &self.inner.child_constraint {
            Some(c) => Ok(Some(constraint_to_py(py, c)?)),
            None => Ok(None),
        }
    }

    #[getter]
    fn change(&self) -> PyChangeType {
        PyChangeType {
            inner: self.inner.change,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "ConstraintDiff(field='{}', change={})",
            self.inner.field,
            self.inner.change.as_str()
        )
    }
}

/// Python wrapper for TtlDiff.
#[pyclass(name = "TtlDiff")]
#[derive(Clone)]
pub struct PyTtlDiff {
    inner: RustTtlDiff,
}

#[pymethods]
impl PyTtlDiff {
    #[getter]
    fn parent_ttl_seconds(&self) -> Option<i64> {
        self.inner.parent_ttl_seconds
    }

    #[getter]
    fn child_ttl_seconds(&self) -> Option<i64> {
        self.inner.child_ttl_seconds
    }

    #[getter]
    fn change(&self) -> PyChangeType {
        PyChangeType {
            inner: self.inner.change,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "TtlDiff(parent={:?}, child={:?}, change={})",
            self.inner.parent_ttl_seconds,
            self.inner.child_ttl_seconds,
            self.inner.change.as_str()
        )
    }
}

/// Python wrapper for ClearanceDiff.
#[pyclass(name = "ClearanceDiff")]
#[derive(Clone)]
pub struct PyClearanceDiff {
    inner: RustClearanceDiff,
}

#[pymethods]
impl PyClearanceDiff {
    #[getter]
    fn parent_clearance(&self) -> Option<PyClearance> {
        self.inner
            .parent_clearance
            .map(|c| PyClearance { inner: c })
    }

    #[getter]
    fn child_clearance(&self) -> Option<PyClearance> {
        self.inner.child_clearance.map(|c| PyClearance { inner: c })
    }

    #[getter]
    fn change(&self) -> PyChangeType {
        PyChangeType {
            inner: self.inner.change,
        }
    }

    fn __repr__(&self) -> String {
        format!("ClearanceDiff(change={})", self.inner.change.as_str())
    }
}

/// Python wrapper for DepthDiff.
#[pyclass(name = "DepthDiff")]
#[derive(Clone)]
pub struct PyDepthDiff {
    inner: RustDepthDiff,
}

#[pymethods]
impl PyDepthDiff {
    #[getter]
    fn parent_depth(&self) -> u32 {
        self.inner.parent_depth
    }

    #[getter]
    fn child_depth(&self) -> u32 {
        self.inner.child_depth
    }

    #[getter]
    fn is_terminal(&self) -> bool {
        self.inner.is_terminal
    }

    fn __repr__(&self) -> String {
        format!(
            "DepthDiff(parent={}, child={}, terminal={})",
            self.inner.parent_depth, self.inner.child_depth, self.inner.is_terminal
        )
    }
}

/// Python wrapper for DelegationDiff.
#[pyclass(name = "DelegationDiff")]
#[derive(Clone)]
pub struct PyDelegationDiff {
    inner: RustDelegationDiff,
}

#[pymethods]
impl PyDelegationDiff {
    #[getter]
    fn parent_warrant_id(&self) -> &str {
        &self.inner.parent_warrant_id
    }

    #[getter]
    fn child_warrant_id(&self) -> Option<&str> {
        self.inner.child_warrant_id.as_deref()
    }

    #[getter]
    fn timestamp(&self) -> String {
        self.inner.timestamp.to_rfc3339()
    }

    #[getter]
    fn tools(&self) -> PyToolsDiff {
        PyToolsDiff {
            inner: self.inner.tools.clone(),
        }
    }

    #[getter]
    fn capabilities<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (tool, tool_diffs) in &self.inner.capabilities {
            let tool_dict = PyDict::new(py);
            for (field, diff) in tool_diffs {
                let py_diff = PyConstraintDiff {
                    inner: diff.clone(),
                };
                tool_dict.set_item(field, py_diff.into_pyobject(py)?)?;
            }
            dict.set_item(tool, tool_dict)?;
        }
        Ok(dict)
    }

    #[getter]
    fn ttl(&self) -> PyTtlDiff {
        PyTtlDiff {
            inner: self.inner.ttl.clone(),
        }
    }

    #[getter]
    fn clearance(&self) -> PyClearanceDiff {
        PyClearanceDiff {
            inner: self.inner.clearance.clone(),
        }
    }

    #[getter]
    fn depth(&self) -> PyDepthDiff {
        PyDepthDiff {
            inner: self.inner.depth.clone(),
        }
    }

    #[getter]
    fn intent(&self) -> Option<&str> {
        self.inner.intent.as_deref()
    }

    /// Convert to JSON string.
    fn to_json(&self) -> PyResult<String> {
        self.inner
            .to_json()
            .map_err(|e| py_validation_err(e.to_string()))
    }

    /// Get human-readable diff output.
    fn to_human(&self) -> String {
        self.inner.to_human()
    }

    /// Get SIEM-compatible JSON output.
    fn to_siem_json(&self) -> PyResult<String> {
        self.inner
            .to_siem_json()
            .map_err(|e| py_validation_err(e.to_string()))
    }

    fn __repr__(&self) -> String {
        format!(
            "DelegationDiff(parent='{}', child={:?})",
            self.inner.parent_warrant_id, self.inner.child_warrant_id
        )
    }
}

/// Python wrapper for DelegationReceipt.
#[pyclass(name = "DelegationReceipt")]
#[derive(Clone)]
pub struct PyDelegationReceipt {
    inner: RustDelegationReceipt,
}

#[pymethods]
impl PyDelegationReceipt {
    /// Create a receipt from a diff.
    #[staticmethod]
    fn from_diff(
        diff: &PyDelegationDiff,
        child_warrant_id: &str,
        delegator_fingerprint: &str,
        delegatee_fingerprint: &str,
    ) -> Self {
        Self {
            inner: RustDelegationReceipt::from_diff(
                diff.inner.clone(),
                child_warrant_id.to_string(),
                delegator_fingerprint.to_string(),
                delegatee_fingerprint.to_string(),
            ),
        }
    }

    #[getter]
    fn parent_warrant_id(&self) -> &str {
        &self.inner.parent_warrant_id
    }

    #[getter]
    fn child_warrant_id(&self) -> &str {
        &self.inner.child_warrant_id
    }

    #[getter]
    fn timestamp(&self) -> String {
        self.inner.timestamp.to_rfc3339()
    }

    #[getter]
    fn tools(&self) -> PyToolsDiff {
        PyToolsDiff {
            inner: self.inner.tools.clone(),
        }
    }

    #[getter]
    fn capabilities<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (tool, tool_diffs) in &self.inner.capabilities {
            let tool_dict = PyDict::new(py);
            for (field, diff) in tool_diffs {
                let py_diff = PyConstraintDiff {
                    inner: diff.clone(),
                };
                tool_dict.set_item(field, py_diff.into_pyobject(py)?)?;
            }
            dict.set_item(tool, tool_dict)?;
        }
        Ok(dict)
    }

    #[getter]
    fn ttl(&self) -> PyTtlDiff {
        PyTtlDiff {
            inner: self.inner.ttl.clone(),
        }
    }

    #[getter]
    fn clearance(&self) -> PyClearanceDiff {
        PyClearanceDiff {
            inner: self.inner.clearance.clone(),
        }
    }

    #[getter]
    fn depth(&self) -> PyDepthDiff {
        PyDepthDiff {
            inner: self.inner.depth.clone(),
        }
    }

    #[getter]
    fn delegator_fingerprint(&self) -> &str {
        &self.inner.delegator_fingerprint
    }

    #[getter]
    fn delegatee_fingerprint(&self) -> &str {
        &self.inner.delegatee_fingerprint
    }

    #[getter]
    fn intent(&self) -> Option<&str> {
        self.inner.intent.as_deref()
    }

    #[getter]
    fn used_pass_through(&self) -> bool {
        self.inner.used_pass_through
    }

    #[getter]
    fn pass_through_reason(&self) -> Option<&str> {
        self.inner.pass_through_reason.as_deref()
    }

    /// Convert to JSON string.
    fn to_json(&self) -> PyResult<String> {
        self.inner
            .to_json()
            .map_err(|e| py_validation_err(e.to_string()))
    }

    /// Get SIEM-compatible JSON output.
    fn to_siem_json(&self) -> PyResult<String> {
        self.inner
            .to_siem_json()
            .map_err(|e| py_validation_err(e.to_string()))
    }

    fn __repr__(&self) -> String {
        format!(
            "DelegationReceipt(parent='{}', child='{}')",
            self.inner.parent_warrant_id, self.inner.child_warrant_id
        )
    }
}

/// Python wrapper for AttenuationBuilder (owned, no lifetime issues).
///
/// Provides a fluent API for configuring attenuated warrants with
/// diff preview capabilities.
#[pyclass(name = "AttenuationBuilder")]
pub struct PyAttenuationBuilder {
    inner: OwnedAttenuationBuilder,
}

#[pymethods]
impl PyAttenuationBuilder {
    /// Add a capability (tool + constraints) to the warrant.
    ///
    /// **POLA**: You must explicitly add each capability you want. Only tools
    /// specified via this method will be in the child warrant.
    ///
    /// **Zero-Trust Mode**: If any constraint is defined, unknown fields are
    /// rejected by default. Use `_allow_unknown=True` to opt out:
    ///
    /// ```text
    /// builder.with_capability("fetch", {
    ///     "url": Pattern("https://*"),
    ///     "_allow_unknown": True,  # Allow other fields
    /// })
    /// ```
    fn with_capability(&mut self, tool: &str, constraints: &Bound<'_, PyDict>) -> PyResult<()> {
        let constraint_set = py_dict_to_constraint_set(constraints)?;
        self.inner.set_capability(tool, constraint_set);
        Ok(())
    }

    /// Inherit all capabilities from the parent warrant.
    ///
    /// This is an **explicit opt-in** to full inheritance. Use this when you
    /// want to start with all parent capabilities and then narrow specific ones.
    ///
    /// Without this, the builder follows POLA (Principle of Least Authority)
    /// and starts with NO capabilities.
    fn inherit_all(&mut self) {
        self.inner.inherit_all();
    }

    /// Set a shorter TTL in seconds.
    fn with_ttl(&mut self, seconds: u64) {
        self.inner.set_ttl(Duration::from_secs(seconds));
    }

    /// Set a TTL, atomically capped at the parent's expiry.
    ///
    /// High-level scoping helpers use this to avoid a wall-clock race between
    /// inspecting the parent's remaining lifetime and building the child.
    fn with_ttl_capped_to_parent(&mut self, seconds: u64) {
        self.inner
            .set_ttl_capped_to_parent(Duration::from_secs(seconds));
    }

    /// Set the authorized holder for the child warrant.
    fn with_holder(&mut self, holder: &PyPublicKey) {
        self.inner.set_holder(holder.inner.clone());
    }

    /// Set the trust level for the child warrant.
    fn with_clearance(&mut self, level: &PyClearance) {
        self.inner.set_clearance(level.inner);
    }

    /// Set the intent/purpose for this delegation (for audit trails).
    fn with_intent(&mut self, intent: &str) {
        self.inner.set_intent(intent);
    }

    /// Add approvers without removing any inherited approvers.
    fn add_approvers(&mut self, approvers: Vec<PyPublicKey>) {
        self.inner = self
            .inner
            .clone()
            .add_approvers(approvers.into_iter().map(|key| key.inner).collect());
    }

    /// Raise the approval threshold without lowering the current value.
    fn raise_min_approvals(&mut self, min: u32) {
        self.inner = self.inner.clone().raise_min_approvals(min);
    }

    /// Set signed application metadata and return this builder.
    fn extension<'py>(
        mut slf: PyRefMut<'py, Self>,
        key: &str,
        value: &Bound<'_, PyBytes>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        slf.with_extension(key, value)?;
        Ok(slf)
    }

    /// Add signed application metadata. Protocol extensions use dedicated APIs.
    fn with_extension(&mut self, key: &str, value: &Bound<'_, PyBytes>) -> PyResult<()> {
        validate_application_extension_key(key)?;
        self.inner
            .add_extension(key.to_string(), value.as_bytes().to_vec());
        Ok(())
    }

    /// Add or merge approval gates into this attenuated warrant.
    ///
    /// Accepts `{"tool_name": None}` (whole-tool) or
    /// `{"tool_name": {"arg": constraint}}` (per-argument).
    /// Merges with any approval gates inherited from the parent warrant.
    fn with_approval_gates(&mut self, approval_gates: &Bound<'_, PyDict>) -> PyResult<()> {
        let approval_gate_map = py_dict_to_approval_gate_map(approval_gates)?;
        let bytes = crate::approval_gate::encode_approval_gate_map(&approval_gate_map)
            .map_err(to_py_err)?;
        self.inner
            .set_approval_gates_extension(bytes)
            .map_err(to_py_err)
    }

    /// Add one execution capability, inheriting its parent constraints.
    ///
    /// The tool must be in the parent warrant's tools. Existing selected
    /// capabilities are preserved.
    /// This is for EXECUTION warrants. For ISSUER warrants, use `with_issuable_tool()`.
    fn with_tool(&mut self, tool: &str) -> PyResult<()> {
        self.inner.inherit_capability(tool).map_err(to_py_err)
    }

    /// Add execution capabilities, inheriting their parent constraints.
    ///
    /// All tools must be in the parent warrant's tools. Existing selected
    /// capabilities are preserved.
    fn with_tools(&mut self, tools: Vec<String>) -> PyResult<()> {
        self.inner.inherit_capabilities(&tools).map_err(to_py_err)
    }

    /// Keep only one capability from the builder's current selection.
    fn retain_tool(&mut self, tool: &str) {
        self.inner.retain_capability(tool);
    }

    /// Keep only the named capabilities from the builder's current selection.
    fn retain_tools(&mut self, tools: Vec<String>) {
        self.inner.retain_capabilities(&tools);
    }

    /// Set a single tool for issuable_tools (for issuer warrants).
    ///
    /// This replaces the entire issuable_tools list with a single tool.
    /// For multiple tools, use `with_issuable_tools()` instead.
    fn with_issuable_tool(&mut self, tool: &str) {
        self.inner.set_issuable_tool(tool);
    }

    /// Set multiple tools for issuable_tools (for issuer warrants).
    ///
    /// This replaces the entire issuable_tools list.
    fn with_issuable_tools(&mut self, tools: Vec<String>) {
        self.inner.set_issuable_tools(tools);
    }

    /// Drop tools from issuable_tools (for issuer warrants).
    fn drop_tools(&mut self, tools: Vec<String>) {
        self.inner.drop_issuable_tools(tools);
    }

    /// Make this warrant terminal (cannot be delegated further).
    fn terminal(&mut self) {
        self.inner.set_terminal();
    }

    /// Get the parent warrant.
    #[getter]
    fn parent(&self) -> PyWarrant {
        PyWarrant {
            inner: self.inner.parent().clone(),
        }
    }

    /// Get the configured capabilities.
    #[getter]
    fn capabilities<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (tool, constraints) in self.inner.tools().iter() {
            let constraint_dict = PyDict::new(py);
            for (field, constraint) in constraints.iter() {
                let py_constraint = constraint_to_py(py, constraint)?;
                constraint_dict.set_item(field, py_constraint)?;
            }
            dict.set_item(tool, constraint_dict)?;
        }
        Ok(dict)
    }

    /// Get the configured TTL in seconds (if set).
    #[getter]
    fn ttl_seconds(&self) -> Option<u64> {
        self.inner.ttl_seconds()
    }

    /// Get the configured holder (if set).
    #[getter]
    fn holder(&self) -> Option<PyPublicKey> {
        self.inner
            .get_holder()
            .map(|pk| PyPublicKey { inner: pk.clone() })
    }

    /// Get the configured clearance.
    #[getter]
    fn clearance(&self) -> Option<PyClearance> {
        self.inner.clearance().map(|tl| PyClearance { inner: tl })
    }

    /// Get the configured intent.
    #[getter]
    fn intent(&self) -> Option<String> {
        self.inner.intent().map(|s| s.to_string())
    }

    /// Get human-readable diff preview.
    fn diff(&self) -> String {
        self.inner.diff().to_human()
    }

    /// Get structured diff for programmatic use.
    fn diff_structured(&self) -> PyDelegationDiff {
        PyDelegationDiff {
            inner: self.inner.diff(),
        }
    }

    /// Build and sign the attenuated warrant.
    ///
    /// The signing key must belong to the holder of the parent warrant (the delegator).
    /// This enforces the delegation authority rule: you can only delegate what you hold.
    ///
    /// # Arguments
    ///
    /// * `signing_key` - The keypair of the parent warrant's holder
    ///
    /// # Errors
    ///
    /// Returns `DelegationAuthorityError` if the signing key doesn't match
    /// the parent warrant's holder.
    #[pyo3(name = "delegate")]
    fn delegate(&self, signing_key: &PySigningKey) -> PyResult<PyWarrant> {
        let warrant = self
            .inner
            .clone()
            .build(&signing_key.inner)
            .map_err(to_py_err)?;
        Ok(PyWarrant { inner: warrant })
    }

    /// Build and return both warrant and receipt.
    ///
    /// This is a convenience method for workflows that need the receipt immediately.
    /// The signing key must belong to the holder of the parent warrant.
    #[pyo3(name = "delegate_with_receipt")]
    fn delegate_with_receipt(
        &self,
        signing_key: &PySigningKey,
    ) -> PyResult<(PyWarrant, PyDelegationReceipt)> {
        let (warrant, receipt) = self
            .inner
            .clone()
            .build_with_receipt(&signing_key.inner)
            .map_err(to_py_err)?;
        Ok((
            PyWarrant { inner: warrant },
            PyDelegationReceipt { inner: receipt },
        ))
    }

    fn __repr__(&self) -> String {
        format!(
            "AttenuationBuilder(parent={}, ttl={:?}, holder={:?})",
            self.inner.parent().id(),
            self.inner.ttl_seconds(),
            self.inner.get_holder().is_some()
        )
    }
}

/// Python wrapper for IssuanceBuilder (owned, no lifetime issues).
///
/// Provides a fluent API for issuing execution warrants from issuer warrants.
#[pyclass(name = "IssuanceBuilder")]
pub struct PyIssuanceBuilder {
    inner: OwnedIssuanceBuilder,
}

#[pymethods]
impl PyIssuanceBuilder {
    /// Add a capability (tool + constraints) to the execution warrant.
    ///
    /// **Zero-Trust Mode**: If any constraint is defined, unknown fields are
    /// rejected by default. Use `_allow_unknown=True` to opt out.
    fn with_capability(&mut self, tool: &str, constraints: &Bound<'_, PyDict>) -> PyResult<()> {
        let constraint_set = py_dict_to_constraint_set(constraints)?;
        self.inner.set_capability(tool, constraint_set);
        Ok(())
    }

    /// Set the clearance for the execution warrant.
    fn with_clearance(&mut self, level: &PyClearance) {
        self.inner.set_clearance(level.inner);
    }

    /// Set TTL in seconds.
    fn with_ttl(&mut self, seconds: u64) {
        self.inner.set_ttl(Duration::from_secs(seconds));
    }

    /// Set the maximum delegation depth.
    fn with_max_depth(&mut self, max_depth: u32) {
        self.inner.set_max_depth(max_depth);
    }

    /// Set the session ID.
    fn with_session_id(&mut self, session_id: &str) {
        self.inner.set_session_id(session_id);
    }

    /// Set the agent ID.
    fn with_agent_id(&mut self, agent_id: &str) {
        self.inner.set_agent_id(agent_id);
    }

    /// Set the authorized holder for the execution warrant.
    fn with_holder(&mut self, holder: &PyPublicKey) {
        self.inner.set_holder(holder.inner.clone());
    }

    /// Set required approvers.
    fn with_required_approvers(&mut self, approvers: &Bound<'_, PyAny>) -> PyResult<()> {
        let py_list = approvers.cast::<pyo3::types::PyList>()?;
        let mut rust_approvers = Vec::new();
        for item in py_list.iter() {
            let pk: PyPublicKey = item.extract()?;
            rust_approvers.push(pk.inner);
        }
        self.inner.set_required_approvers(rust_approvers);
        Ok(())
    }

    /// Set minimum approvals.
    fn with_min_approvals(&mut self, min: u32) {
        self.inner.set_min_approvals(min);
    }

    /// Embed or merge an approval gate map into the warrant as the `tenuo.approval_gates` extension.
    ///
    /// Accepts `{"tool_name": None}` for whole-tool approval gates, or
    /// `{"tool_name": {"arg": constraint}}` for per-argument approval gates.
    /// Merges with any approval gates inherited from the issuer warrant.
    fn with_approval_gates(&mut self, approval_gates: &Bound<'_, PyDict>) -> PyResult<()> {
        let approval_gate_map = py_dict_to_approval_gate_map(approval_gates)?;
        let bytes = crate::approval_gate::encode_approval_gate_map(&approval_gate_map)
            .map_err(to_py_err)?;
        self.inner
            .set_approval_gates_extension(bytes)
            .map_err(to_py_err)
    }

    /// Set the intent/purpose for this issuance.
    fn with_intent(&mut self, intent: &str) {
        self.inner.set_intent(intent);
    }

    /// Make this warrant terminal (cannot be delegated further).
    fn terminal(&mut self) {
        self.inner.set_terminal();
    }

    /// Add a tool (with empty constraints) or merge.
    fn with_tool(&mut self, tool: &str) {
        let empty = crate::constraints::ConstraintSet::new();
        self.inner.set_capability(tool, empty);
    }

    /// Get the issuer warrant.
    #[getter]
    fn issuer(&self) -> PyWarrant {
        PyWarrant {
            inner: self.inner.issuer().clone(),
        }
    }

    /// Get the configured tools (if set).
    #[getter]
    fn tools(&self) -> Option<Vec<String>> {
        let caps = self.inner.tools();
        if caps.is_empty() {
            None
        } else {
            let mut keys: Vec<String> = caps.keys().cloned().collect();
            keys.sort();
            Some(keys)
        }
    }

    /// Get the configured TTL in seconds (if set).
    #[getter]
    fn ttl_seconds(&self) -> Option<u64> {
        self.inner.ttl_seconds()
    }

    /// Get the configured holder (if set).
    #[getter]
    fn holder(&self) -> Option<PyPublicKey> {
        self.inner
            .holder()
            .map(|pk| PyPublicKey { inner: pk.clone() })
    }

    /// Get the configured clearance.
    #[getter]
    fn clearance(&self) -> Option<PyClearance> {
        self.inner.clearance().map(|tl| PyClearance { inner: tl })
    }

    /// Get the configured intent.
    #[getter]
    fn intent(&self) -> Option<String> {
        self.inner.intent().map(|s| s.to_string())
    }

    /// Build and sign the execution warrant.
    ///
    /// The signing key must belong to the holder of the issuer warrant.
    /// This enforces the delegation authority rule: you can only delegate what you hold.
    ///
    /// # Arguments
    ///
    /// * `signing_key` - The keypair of the issuer warrant's holder
    fn build(&self, signing_key: &PySigningKey) -> PyResult<PyWarrant> {
        let warrant = self
            .inner
            .clone()
            .build(&signing_key.inner)
            .map_err(to_py_err)?;
        Ok(PyWarrant { inner: warrant })
    }

    fn __repr__(&self) -> String {
        format!(
            "IssuanceBuilder(issuer={}, tools={:?}, holder={:?})",
            self.inner.issuer().id(),
            self.inner.tools().keys().collect::<Vec<_>>(),
            self.inner.get_holder().is_some()
        )
    }
}

/// Python wrapper for Warrant.
#[pyclass(name = "Warrant", subclass)]
pub struct PyWarrant {
    inner: RustWarrant,
}

#[cfg(feature = "python")]
impl PyWarrant {
    /// In-crate access to the wrapped warrant, for receipt construction.
    pub(crate) fn inner_warrant(&self) -> &RustWarrant {
        &self.inner
    }
}

#[pymethods]
impl PyWarrant {
    /// Create a Warrant from a base64 string.
    ///
    /// To issue a new warrant, use `Warrant.issue()`.
    #[new]
    fn new(token: String) -> PyResult<Self> {
        let inner = crate::wire::decode_base64(&token).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    fn __str__(&self) -> PyResult<String> {
        crate::wire::encode_base64(&self.inner).map_err(to_py_err)
    }

    /// Issue a new warrant.
    #[staticmethod]
    #[pyo3(signature = (keypair, capabilities=None, ttl_seconds=3600, holder=None, session_id=None, clearance=None, required_approvers=None, min_approvals=None, approval_gates=None, max_depth=None, extensions=None))]
    #[allow(clippy::too_many_arguments)]
    fn issue(
        keypair: &PySigningKey,
        capabilities: Option<&Bound<'_, PyDict>>,
        ttl_seconds: u64,
        holder: Option<&PyPublicKey>,
        session_id: Option<&str>,
        clearance: Option<&PyClearance>,
        required_approvers: Option<Vec<PyPublicKey>>,
        min_approvals: Option<u32>,
        approval_gates: Option<&Bound<'_, PyDict>>,
        max_depth: Option<u32>,
        extensions: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let mut builder = RustWarrant::builder().ttl(Duration::from_secs(ttl_seconds));

        if let Some(depth) = max_depth {
            builder = builder.max_depth(depth);
        }

        // Capabilities: dict[tool_name, dict[field, constraint]]
        // Supports _allow_unknown key for zero-trust mode opt-out
        if let Some(caps_dict) = capabilities {
            for (tool_key, constraints_val) in caps_dict.iter() {
                let tool_name: String = tool_key.extract()?;

                let constraints_dict: &Bound<'_, PyDict> = constraints_val
                    .cast()
                    .map_err(|_| py_validation_err("capabilities values must be dicts"))?;

                let constraint_set = py_dict_to_constraint_set(constraints_dict)?;
                builder = builder.capability(tool_name, constraint_set);
            }
        }

        // Set clearance if provided
        if let Some(tl) = clearance {
            builder = builder.clearance(tl.inner);
        }

        // If holder is provided, use it. Otherwise, default to the issuer (self-signed).
        if let Some(h) = holder {
            builder = builder.holder(h.inner.clone());
        } else {
            builder = builder.holder(keypair.inner.public_key());
        }

        if let Some(sid) = session_id {
            builder = builder.session_id(sid);
        }

        // Multi-sig: set required approvers if provided
        if let Some(approvers) = required_approvers {
            let rust_approvers: Vec<crate::crypto::PublicKey> =
                approvers.into_iter().map(|pk| pk.inner).collect();
            builder = builder.required_approvers(rust_approvers);
        }

        // Multi-sig: set minimum approvals if provided
        if let Some(min) = min_approvals {
            builder = builder.min_approvals(min);
        }

        // Approval gates: encode approval gate map into the tenuo.approval_gates extension
        if let Some(approval_gates_dict) = approval_gates {
            let approval_gate_map = py_dict_to_approval_gate_map(approval_gates_dict)?;
            let bytes = crate::approval_gate::encode_approval_gate_map(&approval_gate_map)
                .map_err(to_py_err)?;
            builder = builder.extension(
                crate::approval_gate::APPROVAL_GATE_EXTENSION_KEY.to_string(),
                bytes,
            );
        }

        if let Some(extensions) = extensions {
            for (key, value) in extensions.iter() {
                let key: String = key.extract()?;
                validate_application_extension_key(&key)?;
                let value = value.cast::<PyBytes>()?;
                builder = builder.extension(key, value.as_bytes().to_vec());
            }
        }

        let warrant = builder.build(&keypair.inner).map_err(to_py_err)?;
        Ok(Self { inner: warrant })
    }

    /// Issue a new issuer warrant.
    ///
    /// Issuer warrants can issue execution warrants but cannot execute tools themselves.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (issuable_tools, keypair, constraint_bounds=None, max_issue_depth=None, ttl_seconds=3600, holder=None, session_id=None, clearance=None, required_approvers=None, min_approvals=None, approval_gates=None, max_depth=None, extensions=None))]
    fn issue_issuer(
        issuable_tools: Vec<String>,
        keypair: &PySigningKey,
        constraint_bounds: Option<&Bound<'_, PyDict>>,
        max_issue_depth: Option<u32>,
        ttl_seconds: u64,
        holder: Option<&PyPublicKey>,
        session_id: Option<&str>,
        clearance: Option<&PyClearance>,
        required_approvers: Option<Vec<PyPublicKey>>,
        min_approvals: Option<u32>,
        approval_gates: Option<&Bound<'_, PyDict>>,
        max_depth: Option<u32>,
        extensions: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let mut builder = RustWarrant::builder()
            .r#type(WarrantType::Issuer)
            .issuable_tools(issuable_tools)
            .ttl(Duration::from_secs(ttl_seconds));

        if let Some(depth) = max_depth {
            builder = builder.max_depth(depth);
        }

        if let Some(depth) = max_issue_depth {
            builder = builder.max_issue_depth(depth);
        }

        // Set clearance if provided
        if let Some(tl) = clearance {
            builder = builder.clearance(tl.inner);
        }

        // If holder is provided, use it. Otherwise, default to the issuer (self-signed).
        if let Some(h) = holder {
            builder = builder.holder(h.inner.clone());
        } else {
            builder = builder.holder(keypair.inner.public_key());
        }

        if let Some(sid) = session_id {
            builder = builder.session_id(sid);
        }

        if let Some(bounds_dict) = constraint_bounds {
            for (key, value) in bounds_dict.iter() {
                let field: String = key.extract()?;
                let constraint = py_to_constraint(&value)?;
                builder = builder.constraint_bound(field, constraint);
            }
        }

        // Approval template: issued execution warrants inherit these
        if let Some(approvers) = required_approvers {
            let rust_approvers: Vec<crate::crypto::PublicKey> =
                approvers.into_iter().map(|pk| pk.inner).collect();
            builder = builder.required_approvers(rust_approvers);
        }

        if let Some(min) = min_approvals {
            builder = builder.min_approvals(min);
        }

        if let Some(approval_gates_dict) = approval_gates {
            let approval_gate_map = py_dict_to_approval_gate_map(approval_gates_dict)?;
            let bytes = crate::approval_gate::encode_approval_gate_map(&approval_gate_map)
                .map_err(to_py_err)?;
            builder = builder.extension(
                crate::approval_gate::APPROVAL_GATE_EXTENSION_KEY.to_string(),
                bytes,
            );
        }

        if let Some(extensions) = extensions {
            for (key, value) in extensions.iter() {
                let key: String = key.extract()?;
                validate_application_extension_key(&key)?;
                let value = value.cast::<PyBytes>()?;
                builder = builder.extension(key, value.as_bytes().to_vec());
            }
        }

        let warrant = builder.build(&keypair.inner).map_err(to_py_err)?;
        Ok(Self { inner: warrant })
    }

    /// Create an IssuanceBuilder for issuing execution warrants from this issuer warrant.
    ///
    /// This method can only be called on issuer warrants. It returns a builder that
    /// validates the issued execution warrant complies with the issuer's constraints.
    ///
    /// Returns:
    ///     IssuanceBuilder for fluent API
    ///
    /// Raises:
    ///     ValidationError: If this is not an issuer warrant
    fn issue_execution(&self) -> PyResult<PyIssuanceBuilder> {
        // Validate this is an issuer warrant
        if self.inner.r#type() != WarrantType::Issuer {
            return Err(py_validation_err(
                "can only issue execution warrants from issuer warrants",
            ));
        }

        Ok(PyIssuanceBuilder {
            inner: OwnedIssuanceBuilder::new(self.inner.clone()),
        })
    }

    /// Get the warrant type.
    #[getter]
    fn warrant_type(&self) -> PyWarrantType {
        let wt = self.inner.r#type();
        PyWarrantType { inner: wt }
    }

    /// Get the warrant ID.
    #[getter]
    fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Get the tool names.
    #[getter]
    fn tools(&self) -> Option<Vec<String>> {
        self.inner.capabilities().map(|caps| {
            let mut keys: Vec<String> = caps.keys().cloned().collect();
            keys.sort();
            keys
        })
    }

    /// Get issuable tools (Issuer warrants only).
    #[getter]
    fn issuable_tools(&self) -> Option<Vec<String>> {
        self.inner.issuable_tools().map(|t| t.to_vec())
    }

    /// Get max issue depth (Issuer warrants only).
    #[getter]
    fn max_issue_depth(&self) -> Option<u32> {
        self.inner.max_issue_depth()
    }

    /// Get the delegation depth.
    #[getter]
    fn depth(&self) -> u32 {
        self.inner.depth()
    }

    /// Get the maximum delegation depth for this warrant chain.
    #[getter]
    fn max_depth(&self) -> Option<u32> {
        self.inner.max_depth()
    }

    /// Get remaining TTL in seconds.
    ///
    /// Returns the number of seconds until expiration, or 0 if already expired.
    fn ttl_seconds(&self) -> u64 {
        let now = chrono::Utc::now().timestamp() as u64;
        let expires = self.inner.expires_at().timestamp() as u64;
        expires.saturating_sub(now)
    }

    /// Get the parent warrant hash.
    #[getter]
    fn parent_hash(&self) -> Option<String> {
        self.inner.parent_hash().map(hex::encode)
    }

    /// Get the session ID.
    #[getter]
    fn session_id(&self) -> Option<&str> {
        self.inner.session_id()
    }

    /// Get the authorized holder's public key.
    #[getter]
    fn authorized_holder(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.authorized_holder().clone(),
        }
    }

    /// Alias for ``authorized_holder`` (same public key).
    #[getter]
    fn holder_key(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.authorized_holder().clone(),
        }
    }

    /// Get the raw payload bytes.
    #[getter]
    fn payload_bytes(&self) -> Vec<u8> {
        self.inner.payload_bytes().to_vec()
    }

    /// Get the issuer's public key (who signed this warrant).
    ///
    /// For root warrants, this is the control plane's key.
    /// For delegated warrants, this is the delegator's key.
    #[getter]
    fn issuer(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.issuer().clone(),
        }
    }

    /// Get the trust level (optional, for audit/classification).
    #[getter]
    fn clearance(&self) -> Option<PyClearance> {
        self.inner.clearance().map(|tl| PyClearance { inner: tl })
    }

    /// Check if the warrant has expired.
    fn is_expired(&self) -> bool {
        self.inner.is_expired()
    }

    /// Check if this warrant is terminal (cannot delegate further).
    ///
    /// A warrant is terminal when its depth equals or exceeds its max_depth.
    /// Terminal warrants can still execute tools but cannot attenuate/delegate.
    fn is_terminal(&self) -> bool {
        self.inner.is_terminal()
    }

    /// Get the expiration time (RFC3339 string).
    fn expires_at(&self) -> String {
        self.inner.expires_at().to_rfc3339()
    }

    /// Get capabilities as a Python dict (tool -> dict[field, constraint]).
    ///
    /// Returns None if this is an issuer warrant.
    #[getter]
    fn capabilities<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        if let Some(caps) = self.inner.capabilities() {
            let dict = PyDict::new(py);
            for (tool, constraints) in caps.iter() {
                let constraint_dict = PyDict::new(py);
                for (field, constraint) in constraints.iter() {
                    let py_constraint = constraint_to_py(py, constraint)?;
                    constraint_dict.set_item(field, py_constraint)?;
                }
                dict.set_item(tool, constraint_dict)?;
            }
            Ok(Some(dict))
        } else {
            Ok(None)
        }
    }

    /// Whether the execution policy allows undeclared arguments for this tool.
    /// Exact entries take precedence over wildcard fallback. Returns None if
    /// there is no execution policy for the tool; this is not authorization.
    fn allows_unknown_arguments(&self, tool: &str) -> Option<bool> {
        self.inner
            .capabilities()
            .and_then(|caps| caps.get(tool).or_else(|| caps.get("*")))
            .map(|constraints| constraints.is_empty() || constraints.allow_unknown())
    }

    /// Optional fields in the signed execution policy or issuable tool's bounds.
    /// Exact execution entries take precedence over the wildcard entry.
    fn optional_fields(&self, tool: &str) -> Vec<String> {
        self.inner
            .optional_fields(tool)
            .map(str::to_owned)
            .collect()
    }

    /// Get constraint bounds as a Python dict (Issuer warrants only).
    fn constraint_bounds_dict<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        if let Some(bounds) = self.inner.constraint_bounds() {
            let dict = PyDict::new(py);
            for (field, constraint) in bounds.iter() {
                let py_constraint = constraint_to_py(py, constraint)?;
                dict.set_item(field, py_constraint)?;
            }
            Ok(Some(dict))
        } else {
            Ok(None)
        }
    }

    /// Create an attenuation builder for this warrant.
    ///
    /// Returns an `AttenuationBuilder` that can be configured with constraints,
    /// TTL, holder, etc. before calling `delegate()` to create the child warrant.
    ///
    /// # Example
    ///
    /// ```text
    /// builder = parent.grant_builder()
    /// builder.with_constraint("path", Exact("/data/q3.pdf"))
    /// builder.with_ttl(60)
    /// builder.with_holder(worker_key)
    /// child = builder.delegate(parent_keypair)  # Parent signs
    /// ```
    fn attenuate_builder(&self) -> PyAttenuationBuilder {
        PyAttenuationBuilder {
            inner: OwnedAttenuationBuilder::new(self.inner.clone()),
        }
    }

    /// Attenuate the warrant (create a child with narrower scope).
    ///
    /// The signing_key must be the holder of THIS warrant. The new warrant's
    /// holder defaults to the same key, but can be set with holder=.
    #[pyo3(signature = (capabilities, signing_key, ttl_seconds=None, holder=None, clearance=None))]
    fn attenuate(
        &self,
        capabilities: &Bound<'_, PyDict>,
        signing_key: &PySigningKey,
        ttl_seconds: Option<u64>,
        holder: Option<&PyPublicKey>,
        clearance: Option<&PyClearance>,
    ) -> PyResult<PyWarrant> {
        let mut builder = self.inner.attenuate();

        if let Some(ttl) = ttl_seconds {
            builder = builder.ttl(Duration::from_secs(ttl));
        }

        if let Some(h) = holder {
            builder = builder.holder(h.inner.clone());
        }

        // Capabilities: dict[tool_name, dict[field, constraint]]
        // Supports _allow_unknown key for zero-trust mode opt-out
        for (tool_key, constraints_val) in capabilities.iter() {
            let tool_name: String = tool_key.extract()?;

            let constraints_dict: &Bound<'_, PyDict> = constraints_val
                .cast()
                .map_err(|_| py_validation_err("capabilities values must be dicts"))?;

            let constraint_set = py_dict_to_constraint_set(constraints_dict)?;
            builder = builder.capability(tool_name, constraint_set);
        }

        // Note: Clearance on AttenuationBuilder requires mutable access
        if let Some(c) = clearance {
            builder = builder.clearance(c.inner);
        }

        let warrant = builder.build(&signing_key.inner).map_err(to_py_err)?;
        Ok(PyWarrant { inner: warrant })
    }

    // ========================================================================
    // AUTHORIZATION METHODS
    // Use these for actual authorization decisions in production code.
    // ========================================================================

    // ========================================================================
    // DIAGNOSTIC METHODS
    // Use these for debugging, logging, and understanding authorization failures.
    // DO NOT use these for authorization decisions - they skip security checks.
    // ========================================================================

    /// Check if constraints are satisfied (DIAGNOSTIC USE ONLY).
    ///
    /// This method checks ONLY constraint satisfaction, skipping:
    /// - PoP signature verification
    /// - Expiration checks
    ///
    /// Use this to understand WHY a request would be denied due to constraints.
    /// DO NOT use this for actual authorization - use `authorize()` instead.
    ///
    /// Args:
    ///     tool: Tool name to check
    ///     args: Dictionary of argument name -> value
    ///
    /// Returns:
    ///     None if constraints are satisfied, or a string describing the failure
    ///
    /// Example:
    ///     ```text
    ///     result = warrant.check_constraints("read_file", {"path": "/etc/passwd"})
    ///     if result:
    ///         print(f"Would be denied: {result}")
    ///     ```
    fn check_constraints(&self, tool: &str, args: &Bound<'_, PyDict>) -> PyResult<Option<String>> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        match self.inner.check_constraints(tool, &rust_args) {
            Ok(()) => Ok(None),
            Err(crate::error::Error::ToolNotAuthorized { tool }) => Ok(Some(format!(
                "Constraint 'tool' not satisfied: warrant does not authorize tool '{}'",
                tool
            ))),
            Err(crate::error::Error::ConstraintNotSatisfied { field, reason }) => Ok(Some(
                format!("Constraint '{}' not satisfied: {}", field, reason),
            )),
            Err(e) => Ok(Some(format!("{}", e))),
        }
    }

    /// Check constraints with structured result (DIAGNOSTIC USE ONLY).
    ///
    /// Like check_constraints, but returns structured data instead of a string.
    ///
    /// Returns:
    ///     None if constraints are satisfied, or a tuple (field, reason) on failure
    fn check_constraints_detailed(
        &self,
        tool: &str,
        args: &Bound<'_, PyDict>,
    ) -> PyResult<Option<(String, String)>> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        match self.inner.check_constraints(tool, &rust_args) {
            Ok(()) => Ok(None),
            Err(crate::error::Error::ToolNotAuthorized { tool }) => Ok(Some((
                "tool".to_string(),
                format!("warrant does not authorize tool '{}'", tool),
            ))),
            Err(crate::error::Error::ConstraintNotSatisfied { field, reason }) => {
                Ok(Some((field, reason)))
            }
            Err(e) => Ok(Some(("_error".to_string(), format!("{}", e)))),
        }
    }

    /// Diagnose all constraint failures (DIAGNOSTIC USE ONLY).
    ///
    /// Returns a dictionary containing ``closed_world`` and a deterministic
    /// ``violations`` list. Each violation has stable ``kind`` and ``field``
    /// values plus a human-readable ``reason``. Argument values are never
    /// included. This does not perform authorization or any cryptographic,
    /// temporal, revocation, approval, or PoP check.
    fn diagnose_constraints<'py>(
        &self,
        py: Python<'py>,
        tool: &str,
        args: &Bound<'_, PyDict>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        let diagnostics = self
            .inner
            .diagnose_constraints(tool, &rust_args)
            .map_err(to_py_err)?;
        let result = PyDict::new(py);
        result.set_item("closed_world", diagnostics.closed_world)?;

        let violations = PyList::empty(py);
        for violation in diagnostics.violations {
            let item = PyDict::new(py);
            item.set_item("field", violation.field)?;
            item.set_item("kind", violation.kind.as_str())?;
            item.set_item("reason", violation.reason)?;
            violations.append(item)?;
        }
        result.set_item("violations", violations)?;
        Ok(result)
    }

    // ========================================================================
    // INTROSPECTION METHODS
    // Use these to inspect warrant metadata. Safe for any use.
    // ========================================================================

    /// Inspect how this warrant gates ``tool``, without evaluating arguments.
    ///
    /// Returns :class:`ApprovalGateInspection` with ``kind`` of ``none``,
    /// ``whole_tool``, or ``conditional``. Raises on malformed gate encodings.
    fn inspect_approval_gate(&self, tool: &str) -> PyResult<PyApprovalGateInspection> {
        let insp = self.inner.inspect_approval_gate(tool).map_err(to_py_err)?;
        Ok(inspection_to_py(tool, insp))
    }

    /// Evaluate whether a concrete tool call requires approval.
    ///
    /// Returns :class:`ApprovalRequirement` (``not_gated``, ``exempt``,
    /// ``required``, or ``denied``). Capability constraints are checked first
    /// so adapters do not collect approval for a call the authorizer will
    /// refuse. PoP and collected approvals remain authorizer-only. Raises on
    /// malformed or unknown gate encodings (fail-closed).
    fn approval_requirement(
        &self,
        tool: &str,
        args: &Bound<'_, PyDict>,
    ) -> PyResult<PyApprovalRequirement> {
        let rust_args = py_tool_args(args)?;
        let req = self
            .inner
            .approval_requirement(tool, &rust_args)
            .map_err(to_py_err)?;
        Ok(requirement_to_py(tool, req))
    }

    /// Get the agent ID if set on this warrant.
    fn agent_id(&self) -> Option<String> {
        self.inner.agent_id().map(|s| s.to_string())
    }

    /// Check if this warrant requires multi-signature approval.
    fn requires_multisig(&self) -> bool {
        self.inner.requires_multisig()
    }

    /// Get the required approvers for multi-signature (if any).
    fn required_approvers(&self) -> Option<Vec<PyPublicKey>> {
        self.inner.required_approvers().map(|approvers| {
            approvers
                .iter()
                .map(|pk| PyPublicKey { inner: pk.clone() })
                .collect()
        })
    }

    /// Get the minimum number of approvals required (if multisig).
    fn min_approvals(&self) -> Option<u32> {
        self.inner.min_approvals()
    }

    /// Get the effective approval threshold.
    ///
    /// Returns min_approvals if set, otherwise the number of required_approvers.
    fn approval_threshold(&self) -> u32 {
        self.inner.approval_threshold()
    }

    /// Return the stored display message for `tool`'s approval gate, if any.
    fn approval_gate_message(&self, tool: &str) -> Option<String> {
        let map = crate::approval_gate::parse_approval_gate_map(
            self.inner
                .extension(crate::approval_gate::APPROVAL_GATE_EXTENSION_KEY),
        )
        .ok()
        .flatten()?;
        map.get(tool).and_then(|g| g.message.clone())
    }

    /// Get all custom extensions as a dict of name -> bytes.
    fn extensions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        for (key, value) in self.inner.extensions().iter() {
            dict.set_item(key, value.as_slice())?;
        }
        Ok(dict)
    }

    /// Get a specific extension by name.
    fn extension(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.extension(key).cloned()
    }

    /// Validate the warrant structure and constraints (DIAGNOSTIC USE).
    ///
    /// Checks structural validity of the warrant (not authorization).
    /// Use this to detect malformed or potentially malicious warrants.
    ///
    /// Returns:
    ///     Empty list if valid, or list of validation error messages.
    fn validate_warrant(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if let Err(e) = self.inner.validate() {
            errors.push(format!("{}", e));
        }
        if let Err(e) = self.inner.validate_constraint_depth() {
            errors.push(format!("{}", e));
        }
        errors
    }

    // ========================================================================
    // CRYPTOGRAPHIC METHODS
    // Use these for signature verification and PoP signing.
    // ========================================================================

    /// Verify the warrant's issuer signature.
    ///
    /// Checks that the warrant was signed by the expected issuer.
    /// This is part of chain-of-trust verification.
    fn verify(&self, public_key_bytes: &[u8]) -> PyResult<bool> {
        let arr: [u8; 32] = public_key_bytes
            .try_into()
            .map_err(|_| py_validation_err("public key must be exactly 32 bytes"))?;
        let pk = crate::crypto::PublicKey::from_bytes(&arr).map_err(to_py_err)?;

        match self.inner.verify(&pk) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Create a Proof-of-Possession signature.
    ///
    /// Use this when making a request with a warrant that requires PoP.
    /// The keypair should match the authorized_holder on the warrant.
    ///
    /// Args:
    ///     keypair: The PySigningKey to sign with
    ///     tool: Tool name being called
    ///     args: Dictionary of argument name -> value
    ///     timestamp: Unix timestamp (use int(time.time()) or workflow.now().timestamp())
    ///
    /// Returns:
    ///     64-byte signature as bytes
    ///
    /// IMPORTANT - Temporal Workflows:
    ///     DO NOT call sign() directly inside Temporal workflows!
    ///     Always use workflow.execute_activity() - the TenuoInterceptor
    ///     will compute PoP transparently with deterministic timestamps.
    ///
    /// For non-Temporal use cases (MCP, FastAPI, testing):
    ///
    /// ```python
    /// import time
    /// pop = warrant.sign(key, tool, args, timestamp=int(time.time()))
    /// ```
    fn sign(
        &self,
        keypair: &PySigningKey,
        tool: &str,
        args: &Bound<'_, PyDict>,
        timestamp: i64,
    ) -> PyResult<Vec<u8>> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        let sig = self
            .inner
            .sign_with_timestamp(&keypair.inner, tool, &rust_args, Some(timestamp))
            .map_err(to_py_err)?;
        Ok(sig.to_bytes().to_vec())
    }

    /// Generate a deduplication key for replay protection.
    ///
    /// Use this as a cache key to prevent replay attacks. Store with TTL
    /// of `dedup_ttl_secs()` (120 seconds by default).
    ///
    /// Args:
    ///     tool: Tool name being called
    ///     args: Dictionary of argument name -> value
    ///
    /// Returns:
    ///     Hex string suitable for use as cache key
    fn dedup_key(&self, tool: &str, args: &Bound<'_, PyDict>) -> PyResult<String> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        Ok(self.inner.dedup_key(tool, &rust_args))
    }

    /// Get the recommended TTL for deduplication cache entries.
    ///
    /// Returns 120 seconds by default (matches PoP validity window).
    #[staticmethod]
    fn dedup_ttl_secs() -> i64 {
        crate::warrant::Warrant::dedup_ttl_secs()
    }

    /// Encode the warrant to base64 (for HTTP headers).
    fn to_base64(&self) -> PyResult<String> {
        wire::encode_base64(&self.inner).map_err(to_py_err)
    }

    /// Serialize the warrant to raw CBOR bytes.
    fn to_bytes(&self) -> PyResult<Vec<u8>> {
        wire::encode(&self.inner).map_err(to_py_err)
    }

    /// Encode the warrant to PEM format (for config files).
    fn to_pem(&self) -> PyResult<String> {
        wire::encode_pem(&self.inner).map_err(to_py_err)
    }

    /// Decode a warrant from base64.
    #[staticmethod]
    fn from_base64(s: &str) -> PyResult<Self> {
        let inner = wire::decode_base64(s).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Deserialize a warrant from raw CBOR bytes.
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        let inner = wire::decode(data).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    fn __repr__(&self) -> String {
        format!(
            "Warrant(id='{}', type={:?}, tool={}, depth={})",
            self.inner.id(),
            self.inner.r#type(),
            if self.inner.payload.tools.is_empty() {
                "None".to_string()
            } else {
                format!("{:?}", self.inner.payload.tools.keys())
            },
            self.inner.depth()
        )
    }
}

/// Python wrapper for McpConfig.
#[pyclass(name = "McpConfig")]
pub struct PyMcpConfig {
    inner: McpConfig,
}

#[pymethods]
impl PyMcpConfig {
    #[staticmethod]
    fn from_file(path: &str) -> PyResult<Self> {
        let config = McpConfig::from_file(path).map_err(config_err_to_py)?;
        Ok(Self { inner: config })
    }
}

/// Python wrapper for CompiledMcpConfig.
#[pyclass(name = "CompiledMcpConfig")]
pub struct PyCompiledMcpConfig {
    inner: Arc<CompiledMcpConfig>,
}

#[pymethods]
impl PyCompiledMcpConfig {
    #[staticmethod]
    fn compile(config: &PyMcpConfig) -> PyResult<Self> {
        let compiled = CompiledMcpConfig::compile(config.inner.clone()).map_err(to_py_err)?;
        Ok(Self {
            inner: Arc::new(compiled),
        })
    }

    /// Validate the configuration.
    fn validate(&self) -> Vec<String> {
        self.inner.validate()
    }

    /// Extraction rules for a tool, or ``None`` if the tool is not configured.
    ///
    /// Each rule is a dict with ``field`` (constraint name), ``source``
    /// (``"body"``, ``"literal"``, ...), ``path`` (dot notation) and
    /// ``default`` (``None`` when the rule has none). ``MCPVerifier`` uses it
    /// to check that every argument is read by some rule.
    fn tool_rules(&self, py: Python<'_>, tool_name: &str) -> PyResult<Option<Py<PyAny>>> {
        let Some(tool) = self.inner.tools.get(tool_name) else {
            return Ok(None);
        };
        let json_loads = py.import("json")?.getattr("loads")?;
        let mut fields: Vec<&String> = tool.extraction_rules.rules.keys().collect();
        fields.sort();
        let list = pyo3::types::PyList::empty(py);
        for field in fields {
            let rule = &tool.extraction_rules.rules[field].rule;
            let entry = PyDict::new(py);
            entry.set_item("field", field)?;
            let source = serde_json::to_value(&rule.from)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            entry.set_item("source", source)?;
            entry.set_item("path", &rule.path)?;
            match &rule.default {
                Some(value) => {
                    let text = serde_json::to_string(value)
                        .map_err(|e| py_validation_err(format!("Invalid default: {}", e)))?;
                    entry.set_item("default", json_loads.call1((text,))?)?;
                }
                None => entry.set_item("default", py.None())?,
            }
            list.append(entry)?;
        }
        Ok(Some(list.into_any().unbind()))
    }

    /// Extract constraints from an MCP tool call.
    ///
    /// Args:
    ///     tool_name: The name of the tool being called
    ///     arguments: The arguments dictionary from the MCP request
    ///
    /// Returns:
    ///     ExtractionResult object with .constraints and .tool attributes
    fn extract_constraints(
        &self,
        tool_name: &str,
        arguments: &Bound<'_, PyDict>,
    ) -> PyResult<PyExtractionResult> {
        // Convert Python dict to serde_json::Value
        let py = arguments.py();
        let json_str = {
            let json_mod = py.import("json")?;
            let dumps = json_mod.getattr("dumps")?;
            dumps.call1((arguments,))?.extract::<String>()?
        };

        let args_value: serde_json::Value = serde_json::from_str(&json_str)
            .map_err(|e| py_validation_err(format!("Invalid JSON arguments: {}", e)))?;

        // Extract
        let result = self
            .inner
            .extract_constraints(tool_name, &args_value)
            .map_err(|e| py_validation_err(e.to_string()))?;

        // Preserve which values came from defaults.  The Python MCP adapter
        // needs this to pass exactly the values that were authorized to the
        // tool; path presence alone is insufficient for wildcard/index paths.
        let mut defaulted_fields: Vec<String> = result
            .traces
            .iter()
            .filter(|trace| {
                trace.result.is_none()
                    && self
                        .inner
                        .tools
                        .get(tool_name)
                        .and_then(|tool| tool.extraction_rules.rules.get(&trace.field))
                        .is_some_and(|rule| rule.rule.default.is_some())
            })
            .map(|trace| trace.field.clone())
            .collect();
        defaulted_fields.sort();

        // Convert extracted constraints to Python dict
        let dict = PyDict::new(py);
        for (key, value) in result.constraints {
            let py_val = constraint_value_to_py(py, &value)?;
            dict.set_item(key, py_val)?;
        }

        Ok(PyExtractionResult {
            constraints: dict.into(),
            tool: result.tool,
            warrant_base64: result.warrant_base64,
            signature_base64: result.signature_base64,
            approvals_base64: result.approvals_base64,
            defaulted_fields,
        })
    }
}

/// Python wrapper for ExtractionResult.
#[pyclass(name = "ExtractionResult")]
pub struct PyExtractionResult {
    #[pyo3(get)]
    constraints: Py<PyAny>,
    #[pyo3(get)]
    tool: String,
    #[pyo3(get)]
    warrant_base64: Option<String>,
    #[pyo3(get)]
    signature_base64: Option<String>,
    #[pyo3(get)]
    approvals_base64: Vec<String>,
    /// Constraint fields whose configured default supplied the extracted value.
    #[pyo3(get)]
    defaulted_fields: Vec<String>,
}

#[pymethods]
impl PyExtractionResult {
    fn __repr__(&self) -> String {
        let auth_info = if self.warrant_base64.is_some() {
            " +auth"
        } else {
            " "
        };
        format!(
            "ExtractionResult(tool='{}', constraints={{...}}{})",
            self.tool, auth_info
        )
    }
}

/// Python wrapper for PublicKey.
#[pyclass(name = "PublicKey")]
#[derive(Clone)]
pub struct PyPublicKey {
    inner: RustPublicKey,
}

#[pymethods]
impl PyPublicKey {
    #[staticmethod]
    fn from_bytes(bytes: &[u8]) -> PyResult<Self> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| py_validation_err("public key must be exactly 32 bytes"))?;
        let inner = RustPublicKey::from_bytes(&arr).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    fn __richcmp__(&self, other: &Self, op: pyo3::basic::CompareOp) -> PyResult<bool> {
        match op {
            pyo3::basic::CompareOp::Eq => Ok(self.inner == other.inner),
            pyo3::basic::CompareOp::Ne => Ok(self.inner != other.inner),
            _ => Err(py_validation_err("Comparison not supported")),
        }
    }

    fn __repr__(&self) -> String {
        let bytes = self.inner.to_bytes();
        format!(
            "PublicKey({:02x}{:02x}{:02x}{:02x}...)",
            bytes[0], bytes[1], bytes[2], bytes[3]
        )
    }

    /// Create a PublicKey from a PEM string.
    #[staticmethod]
    fn from_pem(pem: &str) -> PyResult<Self> {
        let inner = RustPublicKey::from_pem(pem).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Convert the PublicKey to a PEM string.
    fn to_pem(&self) -> String {
        self.inner.to_pem()
    }
}

/// Python wrapper for Signature.
#[pyclass(name = "Signature")]
pub struct PySignature {
    inner: RustSignature,
}

#[pymethods]
impl PySignature {
    #[staticmethod]
    fn from_bytes(bytes: &[u8]) -> PyResult<Self> {
        let arr: [u8; 64] = bytes
            .try_into()
            .map_err(|_| py_validation_err("signature must be exactly 64 bytes"))?;
        let inner = RustSignature::from_bytes(&arr).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    fn __repr__(&self) -> String {
        let bytes = self.inner.to_bytes();
        format!("Signature({:02x}{:02x}...)", bytes[0], bytes[1])
    }
}

/// Python wrapper for ChainStep.
#[pyclass(name = "ChainStep")]
#[derive(Clone)]
pub struct PyChainStep {
    inner: RustChainStep,
}

#[pymethods]
impl PyChainStep {
    /// The warrant ID at this step.
    #[getter]
    fn warrant_id(&self) -> String {
        self.inner.warrant_id.clone()
    }

    /// Delegation depth at this step.
    #[getter]
    fn depth(&self) -> u32 {
        self.inner.depth
    }

    /// Public key of the issuer at this step (32 bytes).
    #[getter]
    fn issuer(&self) -> Vec<u8> {
        self.inner.issuer.to_vec()
    }

    fn __repr__(&self) -> String {
        format!(
            "ChainStep(warrant_id='{}', depth={}, issuer={:02x}...)",
            self.inner.warrant_id, self.inner.depth, self.inner.issuer[0]
        )
    }
}

/// Python wrapper for [`RustVerifiedApproval`].
#[pyclass(name = "VerifiedApproval")]
#[derive(Clone)]
pub struct PyVerifiedApproval {
    inner: RustVerifiedApproval,
}

#[pymethods]
impl PyVerifiedApproval {
    /// Approver Ed25519 public key (32 bytes).
    #[getter]
    fn approver_key(&self) -> [u8; 32] {
        self.inner.approver_key
    }

    /// External identity reference (e.g. IAM ARN).
    #[getter]
    fn external_id(&self) -> String {
        self.inner.external_id.clone()
    }

    /// When the approval was granted (Unix seconds).
    #[getter]
    fn approved_at(&self) -> u64 {
        self.inner.approved_at
    }

    /// When the approval expires (Unix seconds).
    #[getter]
    fn expires_at(&self) -> u64 {
        self.inner.expires_at
    }

    /// Request hash binding (32 bytes).
    #[getter]
    fn request_hash(&self) -> [u8; 32] {
        self.inner.request_hash
    }

    /// The approval's nonce (16 bytes); identifies this approval for at-most-once use.
    #[getter]
    fn nonce(&self) -> [u8; 16] {
        self.inner.nonce
    }

    /// Key a consumption store records this approval under (`approver_hex:nonce_hex`).
    #[getter]
    fn consumption_key(&self) -> String {
        self.inner.consumption_key()
    }

    /// Standard base64-encoded CBOR SignedApproval envelope for independent verification.
    #[getter]
    fn signed_approval_cbor_b64(&self) -> Option<String> {
        self.inner.signed_approval_cbor_b64.clone()
    }

    fn __repr__(&self) -> String {
        format!(
            "VerifiedApproval(external_id={:?}, signed_envelope={})",
            self.inner.external_id,
            if self.inner.signed_approval_cbor_b64.is_some() {
                "present"
            } else {
                "absent"
            }
        )
    }
}

/// Python wrapper for ChainVerificationResult.
#[pyclass(name = "ChainVerificationResult")]
#[derive(Clone)]
pub struct PyChainVerificationResult {
    pub(crate) inner: RustChainVerificationResult,
    // Immutable decision-time evidence, never read from a rebound issuer.
    pub(crate) host_policy_hash: Option<[u8; 32]>,
    pub(crate) host_policy_denied: bool,
}

#[pymethods]
impl PyChainVerificationResult {
    /// Public key of the root issuer (trusted authority), or None.
    #[getter]
    fn root_issuer(&self) -> Option<Vec<u8>> {
        self.inner.root_issuer.map(|arr| arr.to_vec())
    }

    /// Total length of the verified chain.
    #[getter]
    fn chain_length(&self) -> usize {
        self.inner.chain_length
    }

    /// Depth of the leaf warrant.
    #[getter]
    fn leaf_depth(&self) -> u32 {
        self.inner.leaf_depth
    }

    /// Details of each verified step.
    #[getter]
    fn verified_steps(&self) -> Vec<PyChainStep> {
        self.inner
            .verified_steps
            .iter()
            .map(|step| PyChainStep {
                inner: step.clone(),
            })
            .collect()
    }

    /// Base64-encoded CBOR WarrantStack for audit event transmission.
    #[getter]
    fn warrant_stack_b64(&self) -> Option<String> {
        self.inner.warrant_stack_b64.clone()
    }

    /// Approvals that passed verification and counted toward the threshold (may be empty).
    #[getter]
    fn verified_approvals(&self) -> Vec<PyVerifiedApproval> {
        self.inner
            .verified_approvals
            .iter()
            .cloned()
            .map(|inner| PyVerifiedApproval { inner })
            .collect()
    }

    /// Commitment to the authorized invocation (32 bytes), the same value a
    /// receipt carries as its request hash. None when no invocation was checked.
    #[getter]
    fn request_hash(&self) -> Option<[u8; 32]> {
        self.inner.request_hash
    }

    /// Stable key for this authorization (32 bytes), for downstream
    /// deduplication. None unless approvals were verified.
    #[getter]
    fn idempotency_key(&self) -> Option<[u8; 32]> {
        self.inner.idempotency_key()
    }

    fn __repr__(&self) -> String {
        format!(
            "ChainVerificationResult(chain_length={}, leaf_depth={}, steps={}, verified_approvals={})",
            self.inner.chain_length,
            self.inner.leaf_depth,
            self.inner.verified_steps.len(),
            self.inner.verified_approvals.len()
        )
    }
}

// ============================================================================
// Approval (Multi-Sig Support)
// ============================================================================

/// Inner payload of an approval (what gets signed).
///
/// Contains the request binding, nonce, and metadata.
#[pyclass(name = "ApprovalPayload", module = "tenuo")]
#[derive(Clone)]
pub struct PyApprovalPayload {
    inner: RustApprovalPayload,
}

#[pymethods]
impl PyApprovalPayload {
    /// Create a new approval payload.
    ///
    /// Args:
    ///     request_hash: Hash of what was approved (32 bytes)
    ///     nonce: Random nonce for replay protection (16 bytes)
    ///     external_id: External identity reference (e.g., "admin@company.com")
    ///     approved_at: When approved (Unix seconds)
    ///     expires_at: When expires (Unix seconds)
    ///     extensions: Optional extensions dictionary
    #[new]
    #[pyo3(signature = (request_hash, nonce, external_id, approved_at, expires_at, extensions=None))]
    fn new(
        request_hash: [u8; 32],
        nonce: [u8; 16],
        external_id: String,
        approved_at: u64,
        expires_at: u64,
        extensions: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let mut ext_map = None;
        if let Some(dict) = extensions {
            let mut map = HashMap::new();
            for (key, value) in dict.iter() {
                let k: String = key.extract()?;
                let v: Vec<u8> = value.extract()?;
                map.insert(k, v);
            }
            ext_map = Some(map);
        }

        Ok(Self {
            inner: RustApprovalPayload {
                version: 1,
                request_hash,
                nonce,
                external_id,
                approved_at,
                expires_at,
                extensions: ext_map,
            },
        })
    }

    #[getter]
    fn version(&self) -> u8 {
        self.inner.version
    }

    #[getter]
    fn request_hash(&self) -> [u8; 32] {
        self.inner.request_hash
    }

    #[getter]
    fn nonce(&self) -> [u8; 16] {
        self.inner.nonce
    }

    #[getter]
    fn external_id(&self) -> &str {
        &self.inner.external_id
    }

    #[getter]
    fn approved_at(&self) -> u64 {
        self.inner.approved_at
    }

    #[getter]
    fn expires_at(&self) -> u64 {
        self.inner.expires_at
    }

    fn __repr__(&self) -> String {
        format!(
            "ApprovalPayload(external_id='{}', approved_at={}, expires_at={})",
            self.inner.external_id, self.inner.approved_at, self.inner.expires_at
        )
    }
}

/// A cryptographically signed approval envelope.
///
/// Contains the payload, version, and signature.
#[pyclass(name = "SignedApproval", module = "tenuo")]
#[derive(Clone)]
pub struct PySignedApproval {
    inner: RustSignedApproval,
}

#[pymethods]
impl PySignedApproval {
    #[new]
    fn new(
        approval_version: u8,
        payload: &[u8],
        approver_key: &PyPublicKey,
        signature: &[u8],
    ) -> PyResult<Self> {
        if signature.len() != 64 {
            return Err(py_validation_err(format!(
                "Invalid signature length: expected 64 bytes, got {}",
                signature.len()
            )));
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(signature);

        let sig = crate::crypto::Signature::from_bytes(&sig_bytes)
            .map_err(|e| py_validation_err(format!("Invalid signature bytes: {}", e)))?;

        Ok(Self {
            inner: RustSignedApproval {
                approval_version,
                payload: payload.to_vec(),
                approver_key: approver_key.inner.clone(),
                signature: sig,
            },
        })
    }
    /// Create (sign) a new approval.
    #[staticmethod]
    fn create(payload: &PyApprovalPayload, keypair: &PySigningKey) -> Self {
        Self {
            inner: RustSignedApproval::create(payload.inner.clone(), &keypair.inner),
        }
    }

    /// Verify the signature and return the payload.
    ///
    /// Returns:
    ///     ApprovalPayload on success
    ///
    /// Raises:
    ///     ValidationError: If signature is invalid or version unsupported
    fn verify(&self) -> PyResult<PyApprovalPayload> {
        let payload = self.inner.verify().map_err(to_py_err)?;
        Ok(PyApprovalPayload { inner: payload })
    }

    /// Serialize to CBOR bytes.
    fn to_bytes(&self) -> PyResult<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(&self.inner, &mut buf)
            .map_err(|e| py_validation_err(format!("Serialization failed: {}", e)))?;
        Ok(buf)
    }

    /// Deserialize from CBOR bytes.
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        let inner: RustSignedApproval = ciborium::from_reader(data)
            .map_err(|e| py_validation_err(format!("Deserialization failed: {}", e)))?;
        Ok(Self { inner })
    }

    #[getter]
    fn approval_version(&self) -> u8 {
        self.inner.approval_version
    }

    #[getter]
    fn approver_key(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.approver_key.clone(),
        }
    }

    #[getter]
    fn payload(&self) -> &[u8] {
        &self.inner.payload
    }

    #[getter]
    fn signature(&self) -> PyResult<Vec<u8>> {
        Ok(self.inner.signature.to_bytes().to_vec())
    }

    fn __repr__(&self) -> String {
        format!(
            "SignedApproval(version={}, approver={})",
            self.inner.approval_version,
            hex::encode(&self.inner.approver_key.to_bytes()[..8])
        )
    }
}

/// Build a signed approval-context attestation for a tool call.
///
/// Returns ``(args_canonical_cbor_b64, metadata_dict)`` where ``metadata_dict`` includes
/// ``request_hash``, ``signature`` (standard base64), and hex-encoded keys.
/// The signature is Ed25519 over a domain-separated preimage (see Rust
/// ``build_approval_context_preimage``).
#[pyfunction]
#[pyo3(signature = (signing_key, warrant_id, tool, args, holder))]
fn py_build_approval_context_attestation(
    py: Python<'_>,
    signing_key: &PySigningKey,
    warrant_id: &str,
    tool: &str,
    args: &Bound<'_, PyDict>,
    holder: &PyPublicKey,
) -> PyResult<(String, Py<PyDict>)> {
    let mut rust_args = std::collections::HashMap::new();
    for (key, value) in args.iter() {
        let k: String = key.extract()?;
        let v = py_to_constraint_value(&value)?;
        rust_args.insert(k, v);
    }
    let (args_b64, meta) = crate::approval::build_approval_context_attestation(
        &signing_key.inner,
        warrant_id,
        tool,
        &rust_args,
        &holder.inner,
    )
    .map_err(to_py_err)?;
    let d = PyDict::new(py);
    d.set_item("version", meta.version)?;
    d.set_item("canonicalization", meta.canonicalization.as_str())?;
    d.set_item("warrant_id", meta.warrant_id.as_str())?;
    d.set_item("tool", meta.tool.as_str())?;
    d.set_item("request_hash", meta.request_hash.as_str())?;
    d.set_item("holder_key", meta.holder_key_hex.as_str())?;
    d.set_item(
        "args_canonical_cbor_b64",
        meta.args_canonical_cbor_b64.as_str(),
    )?;
    d.set_item("signer_key", meta.signer_key_hex.as_str())?;
    d.set_item("signature", meta.signature_b64.as_str())?;
    Ok((args_b64, d.unbind()))
}

/// Verify an approval-context attestation (control plane / server side).
///
/// Uses the same preimage and hash rules as :func:`build_approval_context_attestation`.
/// Pass the approver's :class:`PublicKey`, the tool ``args`` dict (same types as for
/// signing), the warrant holder key, and the raw 64-byte :class:`Signature`.
#[pyfunction]
#[pyo3(signature = (approver, warrant_id, tool, args, holder, signature))]
fn py_verify_approval_context_attestation(
    approver: &PyPublicKey,
    warrant_id: &str,
    tool: &str,
    args: &Bound<'_, PyDict>,
    holder: &PyPublicKey,
    signature: &PySignature,
) -> PyResult<()> {
    let mut rust_args = std::collections::HashMap::new();
    for (key, value) in args.iter() {
        let k: String = key.extract()?;
        let v = py_to_constraint_value(&value)?;
        rust_args.insert(k, v);
    }
    crate::approval::verify_approval_context_attestation(
        &approver.inner,
        warrant_id,
        tool,
        &rust_args,
        &holder.inner,
        &signature.inner,
    )
    .map_err(to_py_err)
}

/// Reject a repeated key, then parse the original text with Python's ``json.loads``.
///
/// A dict a host has already parsed cannot be checked: the duplicate is gone.
/// Call this while the text is still available. Nested objects are checked too.
/// The returned value is Python's reading of ``text``. A Rust JSON round trip
/// would change some numbers, so the tool and the check would see different values.
///
/// Args:
///     text: JSON text, such as a tool-argument string.
///
/// Returns:
///     The parsed value. Raises ``ValueError`` on malformed JSON or a repeated key.
#[pyfunction]
#[pyo3(name = "parse_strict_json")]
fn py_parse_strict_json(py: Python<'_>, text: &str) -> PyResult<Py<PyAny>> {
    crate::parse_json_strict(text).map_err(|err| PyValueError::new_err(err.to_string()))?;
    let json = py.import("json")?;
    Ok(json.call_method1("loads", (text,))?.unbind())
}

/// Sign `_meta.tenuo` from argument JSON text.
///
/// The proof covers this core's parse of `args_json`, including JSON null.
/// `warrant` and `signature` are the canonical envelope strings.
#[pyfunction(name = "sign_meta")]
#[pyo3(signature = (warrants, signing_key, tool, args_json, timestamp, approvals=None))]
fn py_sign_meta(
    py: Python<'_>,
    warrants: Vec<PyRef<'_, PyWarrant>>,
    signing_key: &PySigningKey,
    tool: &str,
    args_json: &str,
    timestamp: i64,
    approvals: Option<Vec<PyRef<'_, PySignedApproval>>>,
) -> PyResult<Py<PyAny>> {
    let chain: Vec<crate::warrant::Warrant> = warrants.iter().map(|w| w.inner.clone()).collect();
    let approval_list: Vec<RustSignedApproval> = approvals
        .unwrap_or_default()
        .iter()
        .map(|approval| approval.inner.clone())
        .collect();
    let meta = crate::meta_envelope::sign_meta(
        &chain,
        &signing_key.inner,
        tool,
        args_json,
        timestamp,
        &approval_list,
    )
    .map_err(|err| to_py_err(err.into()))?;
    let dict = PyDict::new(py);
    dict.set_item("warrant", &meta.warrant)?;
    dict.set_item("signature", &meta.signature)?;
    if !meta.approvals.is_empty() {
        dict.set_item("approvals", &meta.approvals)?;
    }
    Ok(dict.into_any().unbind())
}

/// Read a canonical or previously issued `_meta.tenuo` envelope.
#[pyfunction(name = "decode_meta")]
#[pyo3(signature = (warrant, signature, approvals=None))]
fn py_decode_meta(
    py: Python<'_>,
    warrant: &str,
    signature: &str,
    approvals: Option<Vec<String>>,
) -> PyResult<Py<PyAny>> {
    let approval_tokens = approvals.unwrap_or_default();
    let decoded = crate::meta_envelope::decode_meta_parts(warrant, signature, &approval_tokens)
        .map_err(|err| to_py_err(err.into()))?;
    let warrants: Vec<PyWarrant> = decoded
        .warrants
        .into_iter()
        .map(|warrant| PyWarrant { inner: warrant })
        .collect();
    let approvals: Vec<PySignedApproval> = decoded
        .approvals
        .into_iter()
        .map(|approval| PySignedApproval { inner: approval })
        .collect();
    let dict = PyDict::new(py);
    dict.set_item("warrants", warrants)?;
    dict.set_item("signature", decoded.signature.to_bytes().to_vec())?;
    dict.set_item("approvals", approvals)?;
    Ok(dict.into_any().unbind())
}

/// Check a `_meta.tenuo` proof against argument JSON text at `timestamp`.
///
/// Returns false when the proof does not match. A malformed envelope raises.
/// This is NOT authorization: it does not check trust, expiry or constraints.
#[pyfunction(name = "verify_meta_pop")]
fn py_verify_meta_pop(
    warrant: &str,
    signature: &str,
    tool: &str,
    args_json: &str,
    timestamp: i64,
) -> PyResult<bool> {
    crate::meta_envelope::verify_meta_pop(warrant, signature, tool, args_json, timestamp)
        .map_err(|err| to_py_err(err.into()))
}

/// Decode the warrant field of `_meta.tenuo` into a chain, root first.
#[pyfunction(name = "decode_meta_chain")]
fn py_decode_meta_chain(warrant: &str) -> PyResult<Vec<PyWarrant>> {
    let chain =
        crate::meta_envelope::decode_warrant_chain(warrant).map_err(|err| to_py_err(err.into()))?;
    Ok(chain
        .into_iter()
        .map(|warrant| PyWarrant { inner: warrant })
        .collect())
}

/// Decode the signature field of `_meta.tenuo` into 64 bytes.
#[pyfunction(name = "decode_meta_signature")]
fn py_decode_meta_signature(signature: &str) -> PyResult<Vec<u8>> {
    let decoded =
        crate::meta_envelope::decode_signature(signature).map_err(|err| to_py_err(err.into()))?;
    Ok(decoded.to_bytes().to_vec())
}

/// Decode one approval field of `_meta.tenuo`.
#[pyfunction(name = "decode_meta_approval")]
fn py_decode_meta_approval(token: &str) -> PyResult<PySignedApproval> {
    let approval =
        crate::meta_envelope::decode_approval(token).map_err(|err| to_py_err(err.into()))?;
    Ok(PySignedApproval { inner: approval })
}

/// The authority an MCP task was created under (SEP-2663).
///
/// Build one with `TaskBinding.for_created_task(task_id, leaf_warrant)` when
/// a `tools/call` returns a task handle. Store it by task id and pass it to
/// `verify_task_request` for later `tasks/*` requests.
#[pyclass(name = "TaskBinding", frozen)]
#[derive(Clone)]
pub struct PyTaskBinding {
    inner: crate::task_binding::TaskBinding,
}

#[pymethods]
impl PyTaskBinding {
    #[new]
    fn new(task_id: String, warrant_id: String, holder: &PyPublicKey, expires_at: i64) -> Self {
        Self {
            inner: crate::task_binding::TaskBinding {
                task_id,
                warrant_id,
                holder: holder.inner.clone(),
                expires_at,
            },
        }
    }

    /// Binding for a task created under `warrant`, the leaf of the chain
    /// that authorized the creating `tools/call`.
    #[staticmethod]
    fn for_created_task(task_id: String, warrant: &PyWarrant) -> Self {
        Self {
            inner: crate::task_binding::TaskBinding::for_created_task(task_id, &warrant.inner),
        }
    }

    #[getter]
    fn task_id(&self) -> &str {
        &self.inner.task_id
    }

    #[getter]
    fn warrant_id(&self) -> &str {
        &self.inner.warrant_id
    }

    #[getter]
    fn holder(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.holder.clone(),
        }
    }

    /// Unix seconds when the creating warrant expires.
    #[getter]
    fn expires_at(&self) -> i64 {
        self.inner.expires_at
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "TaskBinding(task_id={:?}, warrant_id={:?}, expires_at={})",
            self.inner.task_id, self.inner.warrant_id, self.inner.expires_at
        )
    }
}

/// Admit or deny an MCP `tasks/get`, `tasks/update` or `tasks/cancel` request.
///
/// `params_json` is the request params without `_meta`. `warrant` and
/// `signature` are the `_meta.tenuo` fields. `binding` is what the server
/// stored for the request's `taskId`, or None. Never raises on a denial:
/// returns a dict with `allowed`, and either `task_id`, `warrant_id` and
/// `signature` (bytes, the nonce to record against replay) or `code`,
/// `jsonrpc_code` and `reason`.
#[pyfunction(name = "verify_task_request")]
#[pyo3(signature = (authorizer, method, params_json, warrant, signature, binding=None, now=None))]
#[allow(clippy::too_many_arguments)]
fn py_verify_task_request(
    py: Python<'_>,
    authorizer: &PyAuthorizer,
    method: &str,
    params_json: &str,
    warrant: &str,
    signature: &str,
    binding: Option<&PyTaskBinding>,
    now: Option<i64>,
) -> PyResult<Py<PyDict>> {
    let now = now.unwrap_or_else(|| chrono::Utc::now().timestamp());
    let outcome = crate::task_binding::verify_task_request(
        &authorizer.inner,
        method,
        params_json,
        warrant,
        signature,
        binding.map(|b| &b.inner),
        now,
    );
    let dict = PyDict::new(py);
    match outcome {
        Ok(access) => {
            dict.set_item("allowed", true)?;
            dict.set_item("task_id", access.task_id)?;
            dict.set_item("warrant_id", access.warrant_id)?;
            dict.set_item(
                "signature",
                pyo3::types::PyBytes::new(py, &access.signature.to_bytes()),
            )?;
        }
        Err(err) => {
            dict.set_item("allowed", false)?;
            dict.set_item("code", err.code())?;
            dict.set_item("jsonrpc_code", err.jsonrpc_code())?;
            dict.set_item("reason", err.to_string())?;
        }
    }
    Ok(dict.unbind())
}

/// Core's argument map for `args_json`, returned as a dict.
///
/// JSON null becomes ``None``. This is the map ``sign_meta`` signs.
#[pyfunction(name = "args_from_json")]
fn py_args_from_json(py: Python<'_>, args_json: &str) -> PyResult<Py<PyAny>> {
    let args = crate::meta_envelope::args_from_json(args_json).map_err(|err| {
        let error = PyValueError::new_err(err.code());
        let _ = error.value(py).setattr("code", err.code());
        error
    })?;
    let dict = PyDict::new(py);
    for (key, value) in args {
        dict.set_item(key, constraint_value_to_py(py, &value)?)?;
    }
    Ok(dict.into_any().unbind())
}

/// Compute the request hash that binds an approval to a specific tool call.
///
/// The hash covers (warrant_id, tool, sorted args, holder), ensuring an approval
/// cannot be reused across different calls, warrants, or agents.
///
/// Args:
///     warrant_id: The warrant ID (e.g., "tnu_wrt_...")
///     tool: The tool name being approved
///     args: Dictionary of tool arguments (values must be str, int, float, bool, or list)
///     holder: Optional PublicKey of the warrant holder (binds approval to agent)
///
/// Returns:
///     32-byte hash as bytes
#[pyfunction]
#[pyo3(signature = (warrant_id, tool, args, holder=None))]
fn py_compute_request_hash(
    warrant_id: &str,
    tool: &str,
    args: &Bound<'_, PyDict>,
    holder: Option<&PyPublicKey>,
) -> PyResult<[u8; 32]> {
    let mut rust_args = std::collections::HashMap::new();
    for (key, value) in args.iter() {
        let k: String = key.extract()?;
        let v = py_to_constraint_value(&value)?;
        rust_args.insert(k, v);
    }
    let holder_ref = holder.map(|h| &h.inner);
    Ok(crate::approval::compute_request_hash(
        warrant_id, tool, &rust_args, holder_ref,
    ))
}

/// Verified content of an authorization receipt.
///
/// Only constructible by verifying a signature, so holding one of these means
/// the signature checked out. Whether `signer_key` legitimately speaks for an
/// enforcement point is a separate question this type does not answer — that
/// resolution is out of band.
#[pyclass(name = "ReceiptPayload")]
#[derive(Clone)]
pub struct PyReceiptPayload {
    inner: crate::receipt::ReceiptPayload,
    signer_key: [u8; 32],
}

#[pymethods]
impl PyReceiptPayload {
    #[getter]
    fn version(&self) -> u8 {
        self.inner.version
    }

    /// Descriptive operator label, never a trust key. See `signer_key`.
    #[getter]
    fn authorizer_id(&self) -> Option<String> {
        self.inner.authorizer_id.clone()
    }

    /// Hex public key the receipt was signed under. The only field trust may
    /// be keyed on.
    #[getter]
    fn signer_key(&self) -> String {
        hex::encode(self.signer_key)
    }

    #[getter]
    fn action(&self) -> String {
        self.inner.action.clone()
    }

    #[getter]
    fn outcome(&self) -> String {
        self.inner.outcome.as_str().to_string()
    }

    #[getter]
    fn timestamp(&self) -> i64 {
        self.inner.timestamp
    }

    #[getter]
    fn request_id(&self) -> String {
        self.inner.request_id.clone()
    }

    #[getter]
    fn decision_code(&self) -> Option<String> {
        self.inner.decision_code.clone()
    }

    /// Base64 CBOR warrant stack the decision was made over.
    #[getter]
    fn warrant_chain(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&self.inner.warrant_chain)
    }

    #[getter]
    fn request_hash(&self) -> Option<String> {
        self.inner.request_hash.map(hex::encode)
    }

    /// The holder's proof-of-possession. Absent means possession was never
    /// established, so the receipt attests only that some party was refused.
    #[getter]
    fn pop_signature(&self) -> Option<String> {
        self.inner.pop_signature.map(hex::encode)
    }

    /// Version of the revocation list in force, when it carried one.
    #[getter]
    fn srl_version(&self) -> Option<u64> {
        self.inner.srl_version
    }

    /// SHA-256 of the revocation list in force. `None` means no revocation data
    /// was loaded — a different claim from a list that revoked nothing.
    #[getter]
    fn srl_hash(&self) -> Option<String> {
        self.inner.srl_hash.map(hex::encode)
    }

    /// Commitment to the host ceiling applied to this decision.
    #[getter]
    fn policy_definition_hash(&self) -> Option<String> {
        self.inner.policy_definition_hash.map(hex::encode)
    }

    /// Link to the previous receipt from this signer. A link that resolves to
    /// nothing means a receipt was removed from the stream.
    #[getter]
    fn prev_receipt_hash(&self) -> Option<String> {
        self.inner.prev_receipt_hash.map(hex::encode)
    }

    /// Commitment to the trusted root set in force at decision time.
    #[getter]
    fn trusted_roots_hash(&self) -> Option<String> {
        self.inner.trusted_roots_hash.map(hex::encode)
    }

    /// Raise if a conditionally-required field is missing: `decision_code` on a
    /// denial, `pop_signature` on an allow.
    fn check_conditional_requirements(&self) -> PyResult<()> {
        self.inner
            .check_conditional_requirements()
            .map_err(to_py_err)
    }

    fn __repr__(&self) -> String {
        format!(
            "ReceiptPayload(action='{}', outcome='{}', request_id='{}')",
            self.inner.action,
            self.inner.outcome.as_str(),
            self.inner.request_id
        )
    }
}

/// Verify a receipt's signature and return its content.
///
/// Accepts CBOR bytes, hex, or standard base64. Raises `InvalidReceipt` when
/// the signature does not check out — the payload is never parsed into a
/// decision from an unauthenticated source.
///
/// This establishes only that the holder of `signer_key` made this statement.
/// Resolving that key to a legitimate enforcement point is out of band.
#[pyfunction]
#[pyo3(name = "verify_receipt")]
fn py_verify_receipt(wire: &Bound<'_, PyAny>) -> PyResult<PyReceiptPayload> {
    let bytes: Vec<u8> = if let Ok(b) = wire.extract::<Vec<u8>>() {
        b
    } else {
        let text: String = wire.extract()?;
        let trimmed = text.trim();
        match hex::decode(trimmed) {
            Ok(b) => b,
            Err(_) => {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(trimmed)
                    .map_err(|e| {
                        to_py_err(crate::error::Error::InvalidReceipt(format!(
                            "receipt is not CBOR bytes, hex, or base64: {e}"
                        )))
                    })?
            }
        }
    };

    let receipt: crate::receipt::Receipt =
        ciborium::from_reader(bytes.as_slice()).map_err(|e| {
            to_py_err(crate::error::Error::InvalidReceipt(format!(
                "invalid receipt: {e}"
            )))
        })?;
    let signer_key = receipt.signer_key.to_bytes();
    let inner = receipt.verify_signature().map_err(to_py_err)?;
    Ok(PyReceiptPayload { inner, signer_key })
}

/// SHA-256 over revocation list bytes as loaded, for receipt payload key 13.
///
/// Exposed so a verifier can recompute the commitment from a published list
/// and compare it against what a receipt claims.
/// SHA-256 over the host policy ceiling, for receipt payload key 11.
#[pyfunction]
#[pyo3(name = "policy_commitment_digest")]
fn py_policy_commitment_digest(policy_bytes: &[u8]) -> [u8; 32] {
    crate::policy_commitment_digest(policy_bytes)
}

/// SHA-256 over the trusted root set, for receipt payload key 15.
///
/// Sorts and deduplicates, so the commitment describes the set rather than the
/// order it was loaded in.
#[pyfunction]
#[pyo3(name = "trusted_roots_digest")]
fn py_trusted_roots_digest(roots: Vec<[u8; 32]>) -> [u8; 32] {
    crate::trusted_roots_digest(&roots)
}

#[pyfunction]
#[pyo3(name = "srl_commitment_digest")]
fn py_srl_commitment_digest(srl_bytes: &[u8]) -> [u8; 32] {
    crate::srl_commitment_digest(srl_bytes)
}

/// Verify a set of signed approvals against a request hash (m-of-n multi-sig).
///
/// ALL approval verification must go through this function — it is the single
/// cryptographic enforcement point for approvals, matching the Rust core's
/// `verify_approvals_with_tolerance()`.
///
/// Checks performed (in Rust, not Python):
///   - Signature validity (verify-before-deserialize pattern)
///   - Approver is in the required set
///   - Request hash matches the expected value
///   - Strict expiration and configurable tolerance for future-approved timestamps
///   - Duplicate detection (one approval per approver key)
///   - DoS protection (max 2× approver count)
///   - Threshold satisfaction (m-of-n)
///
/// Args:
///     request_hash: 32-byte SHA-256 hash binding approval to a specific call
///     approvals: List of SignedApproval objects to verify
///     trusted_approvers: Public keys of accepted approvers
///     threshold: Minimum number of valid approvals required (default 1)
///     clock_tolerance_secs: Tolerance for an approver whose clock runs ahead, applied to
///         approved_at (default 30). Expiry itself is strict.
///
/// Returns:
///     List of verified ApprovalPayload objects (one per valid approval)
///
/// Raises:
///     ValueError: If request_hash is not 32 bytes, threshold is 0, or too many approvals
///     ValidationError: If insufficient valid approvals meet the threshold
#[pyfunction(name = "verify_approvals")]
#[pyo3(signature = (request_hash, approvals, trusted_approvers, threshold=1, clock_tolerance_secs=30))]
fn py_verify_approvals(
    request_hash: &[u8],
    approvals: Vec<PySignedApproval>,
    trusted_approvers: Vec<PyPublicKey>,
    threshold: u32,
    clock_tolerance_secs: u64,
) -> PyResult<Vec<PyApprovalPayload>> {
    if request_hash.len() != 32 {
        return Err(py_validation_err(format!(
            "request_hash must be 32 bytes, got {}",
            request_hash.len()
        )));
    }
    let mut hash_arr = [0u8; 32];
    hash_arr.copy_from_slice(request_hash);

    if threshold == 0 {
        return Err(py_validation_err("threshold must be >= 1"));
    }

    // DoS protection: limit approval count to 2× approver set
    let max_approvals = trusted_approvers.len().saturating_mul(2);
    if approvals.len() > max_approvals {
        return Err(py_validation_err(format!(
            "too many approvals: {} provided, max {} (2× trusted_approvers)",
            approvals.len(),
            max_approvals
        )));
    }

    #[derive(Debug)]
    enum Rejection {
        InvalidSignature,
        NotTrusted,
        Duplicate,
        Expired,
        NotYetValid,
        HashMismatch,
    }

    let now = chrono::Utc::now().timestamp() as u64;
    let mut valid_payloads = Vec::new();
    let mut seen_approvers = std::collections::HashSet::new();
    let mut rejections: Vec<Rejection> = Vec::new();

    for approval in &approvals {
        // Signature and structure here; the time checks below give precise reasons.
        let payload = match approval.inner.verify_with_skew(u64::MAX) {
            Ok(p) => p,
            Err(_) => {
                rejections.push(Rejection::InvalidSignature);
                continue;
            }
        };

        if !trusted_approvers
            .iter()
            .any(|k| k.inner == approval.inner.approver_key)
        {
            rejections.push(Rejection::NotTrusted);
            continue;
        }

        let key_bytes = approval.inner.approver_key.to_bytes();
        if seen_approvers.contains(&key_bytes) {
            rejections.push(Rejection::Duplicate);
            continue;
        }

        // Expiry is strict, as for warrants at authorization. The tolerance
        // only covers an approver whose clock runs ahead.
        if now >= payload.expires_at {
            rejections.push(Rejection::Expired);
            continue;
        }
        if payload.approved_at > now.saturating_add(clock_tolerance_secs) {
            rejections.push(Rejection::NotYetValid);
            continue;
        }

        if payload.request_hash != hash_arr {
            rejections.push(Rejection::HashMismatch);
            continue;
        }

        seen_approvers.insert(key_bytes);
        valid_payloads.push(PyApprovalPayload { inner: payload });

        if valid_payloads.len() as u32 >= threshold {
            return Ok(valid_payloads);
        }
    }

    // 1-of-1 diagnostic: surface the exact rejection reason
    if threshold == 1 && approvals.len() == 1 && rejections.len() == 1 {
        let reason = match &rejections[0] {
            Rejection::InvalidSignature => "invalid signature on approval",
            Rejection::NotTrusted => "approver not in trusted set",
            Rejection::Duplicate => "duplicate approval from same approver",
            Rejection::Expired => "approval expired",
            Rejection::NotYetValid => "approval dated in the future beyond clock tolerance",
            Rejection::HashMismatch => {
                "request hash mismatch (approval was signed for a different request)"
            }
        };
        return Err(to_py_err(crate::error::Error::InvalidApproval(
            reason.to_string(),
        )));
    }

    // m-of-n: include rejection summary for diagnostics
    let mut parts = Vec::new();
    let counts: [(usize, &str); 6] = [
        (
            rejections
                .iter()
                .filter(|r| matches!(r, Rejection::InvalidSignature))
                .count(),
            "invalid signature",
        ),
        (
            rejections
                .iter()
                .filter(|r| matches!(r, Rejection::NotTrusted))
                .count(),
            "untrusted",
        ),
        (
            rejections
                .iter()
                .filter(|r| matches!(r, Rejection::Duplicate))
                .count(),
            "duplicate",
        ),
        (
            rejections
                .iter()
                .filter(|r| matches!(r, Rejection::Expired))
                .count(),
            "expired",
        ),
        (
            rejections
                .iter()
                .filter(|r| matches!(r, Rejection::NotYetValid))
                .count(),
            "dated in the future",
        ),
        (
            rejections
                .iter()
                .filter(|r| matches!(r, Rejection::HashMismatch))
                .count(),
            "hash mismatch",
        ),
    ];
    for (count, label) in &counts {
        if *count > 0 {
            parts.push(format!("{count} {label}"));
        }
    }
    let detail = if parts.is_empty() {
        String::new()
    } else {
        format!(" [rejected: {}]", parts.join(", "))
    };

    Err(to_py_err(crate::error::Error::InsufficientApprovals {
        required: threshold,
        received: valid_payloads.len() as u32,
        detail: if detail.is_empty() {
            None
        } else {
            Some(detail)
        },
    }))
}

/// Typed preflight of a warrant's approval gates for a concrete tool call.
///
/// Status is one of ``not_gated``, ``exempt``, ``required``, or ``denied``.
/// ``denied`` means the warrant's own constraints refuse the call — do not
/// collect approval. PoP and collected approvals remain authorizer-only.
#[pyclass(name = "ApprovalRequirement")]
#[derive(Clone, PartialEq, Eq)]
pub struct PyApprovalRequirement {
    status: String,
    tool: String,
    kind: Option<String>,
    argument: Option<String>,
    arguments: Vec<String>,
    message: Option<String>,
    code: Option<String>,
    reason: Option<String>,
}

#[pymethods]
impl PyApprovalRequirement {
    /// ``not_gated``, ``exempt``, ``required``, or ``denied``.
    #[getter]
    fn status(&self) -> &str {
        &self.status
    }

    #[getter]
    fn tool(&self) -> &str {
        &self.tool
    }

    /// ``whole_tool`` or ``argument`` when ``status == "required"``.
    #[getter]
    fn kind(&self) -> Option<&str> {
        self.kind.as_deref()
    }

    /// Gated or exempted argument name, when the result is argument-scoped.
    #[getter]
    fn argument(&self) -> Option<&str> {
        self.argument.as_deref()
    }

    /// All exempted (or gated) argument names for this result.
    #[getter]
    fn arguments(&self) -> Vec<String> {
        self.arguments.clone()
    }

    /// Resolved display message when approval is required.
    #[getter]
    fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Stable denial code when ``status == "denied"``.
    #[getter]
    fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// Human-readable denial reason when ``status == "denied"``.
    #[getter]
    fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    fn requires_approval(&self) -> bool {
        self.status == "required"
    }

    fn is_exempt(&self) -> bool {
        self.status == "exempt"
    }

    fn is_not_gated(&self) -> bool {
        self.status == "not_gated"
    }

    fn is_denied(&self) -> bool {
        self.status == "denied"
    }

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!(
            "ApprovalRequirement(status={:?}, tool={:?}, kind={}, argument={})",
            self.status,
            self.tool,
            opt_debug(&self.kind),
            opt_debug(&self.argument)
        )
    }
}

fn opt_debug(value: &Option<String>) -> String {
    match value {
        Some(inner) => format!("{inner:?}"),
        None => "None".to_string(),
    }
}

/// How a warrant gates a tool, independent of concrete arguments.
#[pyclass(name = "ApprovalGateInspection")]
#[derive(Clone)]
pub struct PyApprovalGateInspection {
    kind: String,
    tool: String,
    arguments: Vec<String>,
    message: Option<String>,
}

#[pymethods]
impl PyApprovalGateInspection {
    /// ``none``, ``whole_tool``, or ``conditional``.
    #[getter]
    fn kind(&self) -> &str {
        &self.kind
    }

    #[getter]
    fn tool(&self) -> &str {
        &self.tool
    }

    #[getter]
    fn arguments(&self) -> Vec<String> {
        self.arguments.clone()
    }

    #[getter]
    fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    fn is_gated(&self) -> bool {
        self.kind != "none"
    }

    fn __repr__(&self) -> String {
        format!(
            "ApprovalGateInspection(kind={:?}, tool={:?}, arguments={:?})",
            self.kind, self.tool, self.arguments
        )
    }
}

fn requirement_to_py(
    tool: &str,
    req: crate::approval_gate::ApprovalRequirement,
) -> PyApprovalRequirement {
    use crate::approval_gate::{ApprovalGateKind, ApprovalRequirement};
    match req {
        ApprovalRequirement::NotGated => PyApprovalRequirement {
            status: "not_gated".into(),
            tool: tool.into(),
            kind: None,
            argument: None,
            arguments: Vec::new(),
            message: None,
            code: None,
            reason: None,
        },
        ApprovalRequirement::Exempt { arguments } => PyApprovalRequirement {
            status: "exempt".into(),
            tool: tool.into(),
            kind: None,
            argument: arguments.first().cloned(),
            arguments,
            message: None,
            code: None,
            reason: None,
        },
        ApprovalRequirement::Required { kind, message } => {
            let (kind_s, argument) = match kind {
                ApprovalGateKind::WholeTool => (Some("whole_tool".into()), None),
                ApprovalGateKind::Argument { name } => (Some("argument".into()), Some(name)),
            };
            PyApprovalRequirement {
                status: "required".into(),
                tool: tool.into(),
                kind: kind_s,
                arguments: argument.iter().cloned().collect(),
                argument,
                message: Some(message),
                code: None,
                reason: None,
            }
        }
        ApprovalRequirement::Denied { code, reason } => PyApprovalRequirement {
            status: "denied".into(),
            tool: tool.into(),
            kind: None,
            argument: None,
            arguments: Vec::new(),
            message: None,
            code: Some(code),
            reason: Some(reason),
        },
    }
}

fn inspection_to_py(
    tool: &str,
    insp: crate::approval_gate::ApprovalGateInspection,
) -> PyApprovalGateInspection {
    use crate::approval_gate::ApprovalGateInspection;
    match insp {
        ApprovalGateInspection::None => PyApprovalGateInspection {
            kind: "none".into(),
            tool: tool.into(),
            arguments: Vec::new(),
            message: None,
        },
        ApprovalGateInspection::WholeTool { message } => PyApprovalGateInspection {
            kind: "whole_tool".into(),
            tool: tool.into(),
            arguments: Vec::new(),
            message,
        },
        ApprovalGateInspection::Conditional { arguments, message } => PyApprovalGateInspection {
            kind: "conditional".into(),
            tool: tool.into(),
            arguments,
            message,
        },
    }
}

fn py_tool_args(args: &Bound<'_, PyDict>) -> PyResult<HashMap<String, ConstraintValue>> {
    let mut rust_args = HashMap::new();
    for (key, value) in args.iter() {
        let field: String = key.extract()?;
        rust_args.insert(field, py_to_constraint_value(&value)?);
    }
    Ok(rust_args)
}

/// Evaluate whether a tool invocation requires approval based on the warrant's approval gates.
///
/// Returns True if the approval gate fires (approval needed), False otherwise.
/// Returns False when the warrant has no approval gate map.
///
/// Prefer :meth:`Warrant.approval_requirement` when the caller needs to
/// distinguish an exemption from an ungated tool.
#[pyfunction(name = "evaluate_approval_gates")]
fn py_evaluate_approval_gates(
    warrant: &PyWarrant,
    tool: &str,
    args: &Bound<'_, PyDict>,
) -> PyResult<bool> {
    let rust_args = py_tool_args(args)?;
    let map = warrant.inner.approval_gate_map().map_err(to_py_err)?;
    crate::approval_gate::evaluate_approval_gates(map.as_ref(), tool, &rust_args).map_err(to_py_err)
}

/// Typed preflight of a warrant's approval gates for ``(tool, args)``.
///
/// Raises on malformed or unknown gate encodings (fail-closed). Capability
/// constraints are checked first; a denied call is not treated as gated.
#[pyfunction(name = "approval_requirement")]
fn py_approval_requirement(
    warrant: &PyWarrant,
    tool: &str,
    args: &Bound<'_, PyDict>,
) -> PyResult<PyApprovalRequirement> {
    let rust_args = py_tool_args(args)?;
    let req = warrant
        .inner
        .approval_requirement(tool, &rust_args)
        .map_err(to_py_err)?;
    Ok(requirement_to_py(tool, req))
}

/// Inspect how a warrant gates ``tool``, without evaluating arguments.
#[pyfunction(name = "inspect_approval_gate")]
fn py_inspect_approval_gate(warrant: &PyWarrant, tool: &str) -> PyResult<PyApprovalGateInspection> {
    let insp = warrant
        .inner
        .inspect_approval_gate(tool)
        .map_err(to_py_err)?;
    Ok(inspection_to_py(tool, insp))
}

/// Resolve the display string adapters copy when an approval gate fires.
#[pyfunction(name = "resolve_approval_required_message")]
fn py_resolve_approval_required_message(tool: &str, gate_message: Option<&str>) -> String {
    crate::approval_gate::resolve_approval_required_message(tool, gate_message)
}

/// Unsigned metadata for an approval (NOT part of the signed payload).
///
/// Provider and reason are metadata, not part of the approval semantics.
/// They can be added, changed, or removed without affecting the signature.
///
/// Example:
/// ```text
///     metadata = ApprovalMetadata(
///         provider="okta",
///         reason="Emergency database access"
///     )
/// ```
#[pyclass(name = "ApprovalMetadata")]
#[derive(Clone)]
pub struct PyApprovalMetadata {
    inner: RustApprovalMetadata,
}

#[pymethods]
impl PyApprovalMetadata {
    #[new]
    #[pyo3(signature = (provider, reason=None))]
    fn new(provider: String, reason: Option<String>) -> Self {
        Self {
            inner: RustApprovalMetadata { provider, reason },
        }
    }

    #[getter]
    fn provider(&self) -> &str {
        &self.inner.provider
    }

    #[getter]
    fn reason(&self) -> Option<&str> {
        self.inner.reason.as_deref()
    }

    fn __repr__(&self) -> String {
        if let Some(ref reason) = self.inner.reason {
            format!(
                "ApprovalMetadata(provider='{}', reason='{}')",
                self.inner.provider, reason
            )
        } else {
            format!("ApprovalMetadata(provider='{}')", self.inner.provider)
        }
    }
}

// ============================================================================
// Authorizer
// ============================================================================

// ============================================================================
// Authorizer
// ============================================================================

/// Python wrapper for Authorizer.
///
/// Example:
/// ```text
///     # Create with explicit trusted roots
///     authorizer = Authorizer(trusted_roots=[key1, key2])
///     
///     # Create with all options
///     authorizer = Authorizer(
///         trusted_roots=[control_plane_key],
///         clock_tolerance_secs=60,
///         pop_window_secs=15,
///         pop_max_windows=4,
///     )
/// ```
#[pyclass(name = "Authorizer")]
pub struct PyAuthorizer {
    inner: RustAuthorizer,
    /// Receipt key 15. Tracked here as the authorizer is built rather than read
    /// back off `Authorizer`, so the commitment can only describe roots this
    /// object actually installed.
    trusted_roots: Vec<[u8; 32]>,
    /// Receipt keys 12 and 13. `None` until a list is installed, which is the
    /// honest claim that revocation was never consulted.
    srl_commitment: Option<(Option<u64>, [u8; 32])>,
    /// Per-tool host ceilings, set once per tool. Receipt key 11.
    host_policies: BTreeMap<String, crate::host_policy::HostPolicy>,
}

impl PyAuthorizer {
    /// Receipt key 15, for callers inside the crate.
    pub(crate) fn trusted_roots_hash_bytes(&self) -> [u8; 32] {
        crate::trusted_roots_digest(&self.trusted_roots)
    }

    /// Receipt keys 12 and 13, for callers inside the crate.
    pub(crate) fn srl_commitment_value(&self) -> Option<(Option<u64>, [u8; 32])> {
        self.srl_commitment
    }

    /// Preserve the evaluated ceiling on both successful and denied decisions.
    fn finish_authorization(
        &self,
        py: Python<'_>,
        inner: RustChainVerificationResult,
        tool: &str,
        args: &HashMap<String, ConstraintValue>,
    ) -> PyResult<PyChainVerificationResult> {
        let policy = self.host_policies.get(tool);
        let mut result = PyChainVerificationResult {
            inner,
            host_policy_hash: policy.map(|p| p.digest()),
            host_policy_denied: false,
        };
        if let Some(policy) = policy {
            if let Err(error) = policy.check(args) {
                result.host_policy_denied = true;
                let error = to_py_err(error);
                error
                    .value(py)
                    .setattr("_chain_result", Py::new(py, result)?)?;
                return Err(error);
            }
        }
        Ok(result)
    }
}

#[pymethods]
impl PyAuthorizer {
    /// Create a new authorizer.
    ///
    /// Args:
    ///     trusted_roots: List of trusted root public keys. At least one required.
    ///     clock_tolerance_secs: Tolerance for future-issued timestamps in seconds (default: 30)
    ///     pop_window_secs: PoP window size in seconds (default: 30)
    ///     pop_max_windows: Number of PoP windows to accept (default: 4)
    ///
    /// Example:
    /// ```text
    ///     authorizer = Authorizer(trusted_roots=[control_plane_key])
    ///     
    ///     # With custom settings
    ///     authorizer = Authorizer(
    ///         trusted_roots=[key1, key2],
    ///         clock_tolerance_secs=60,
    ///         pop_window_secs=15,
    ///         pop_max_windows=4,
    ///     )
    /// ```
    #[new]
    #[pyo3(signature = (trusted_roots=None, clock_tolerance_secs=30, pop_window_secs=30, pop_max_windows=5))]
    fn new(
        trusted_roots: Option<Vec<PyRef<PyPublicKey>>>,
        clock_tolerance_secs: i64,
        pop_window_secs: i64,
        pop_max_windows: u32,
    ) -> PyResult<Self> {
        if clock_tolerance_secs < 0 {
            return Err(py_validation_err("clock_tolerance_secs must be >= 0"));
        }
        if pop_window_secs <= 0 {
            return Err(py_validation_err("pop_window_secs must be > 0"));
        }
        if pop_max_windows == 0 {
            return Err(py_validation_err("pop_max_windows must be >= 1"));
        }

        let mut authorizer = RustAuthorizer::new()
            .with_clock_tolerance(clock_tolerance_from_secs(clock_tolerance_secs))
            .with_pop_window(pop_window_secs, pop_max_windows);

        let mut root_bytes = Vec::new();
        if let Some(roots) = trusted_roots {
            for key in roots {
                root_bytes.push(key.inner.to_bytes());
                authorizer = authorizer.with_trusted_root(key.inner.clone());
            }
        }

        Ok(Self {
            inner: authorizer,
            trusted_roots: root_bytes,
            srl_commitment: None,
            host_policies: BTreeMap::new(),
        })
    }

    // =========================================================================
    // Mutable setters (for adding after construction)
    // =========================================================================

    /// Add a trusted root public key.
    ///
    /// Args:
    ///     key: The public key to trust
    fn add_trusted_root(&mut self, key: &PyPublicKey) {
        self.trusted_roots.push(key.inner.to_bytes());
        self.inner.add_trusted_root(key.inner.clone());
    }

    /// Commitment to the trusted root set, for receipt payload key 15.
    #[getter]
    fn trusted_roots_hash(&self) -> [u8; 32] {
        crate::trusted_roots_digest(&self.trusted_roots)
    }

    /// `(version, digest)` of the installed revocation list, for receipt
    /// payload keys 12 and 13. `None` when no list was installed.
    #[getter]
    fn srl_commitment(&self) -> Option<(Option<u64>, [u8; 32])> {
        self.srl_commitment
    }

    /// Currently installed signed revocation list, if any.
    fn installed_revocation_list(&self) -> Option<PySignedRevocationList> {
        self.inner
            .installed_revocation_list()
            .cloned()
            .map(|inner| PySignedRevocationList { inner })
    }

    /// Install a signed revocation list from an already-trusted root.
    ///
    /// The Rust authorizer verifies both that the SRL issuer is in its trust
    /// roots and that the SRL signature is valid before accepting it.
    fn set_revocation_list(&mut self, srl: &PySignedRevocationList) -> PyResult<()> {
        self.inner
            .set_revocation_list_from_trusted_issuer(srl.inner.clone())
            .map_err(to_py_err)?;
        // Recorded only after the authorizer accepted it, so a receipt never
        // commits to a list this enforcement point rejected.
        let bytes = srl.inner.to_bytes().map_err(to_py_err)?;
        self.srl_commitment = Some((None, crate::srl_commitment_digest(&bytes)));
        Ok(())
    }

    /// Set the clock tolerance for future-issued timestamps. Expiry remains strict.
    ///
    /// Args:
    ///     seconds: Clock tolerance in seconds
    fn set_clock_tolerance(&mut self, seconds: i64) {
        self.inner
            .set_clock_tolerance(clock_tolerance_from_secs(seconds));
    }

    /// Set the PoP window configuration.
    ///
    /// Args:
    ///     window_secs: Size of each time window
    ///     max_windows: Number of windows to accept
    fn set_pop_window(&mut self, window_secs: i64, max_windows: u32) {
        self.inner.set_pop_window(window_secs, max_windows);
    }

    /// Set minimum clearance required for a tool.
    ///
    /// This is **gateway-level policy** for defense in depth. Even if a warrant
    /// has the tool in its capabilities, authorization will fail if the warrant's
    /// clearance is below the requirement.
    ///
    /// Args:
    ///     tool_pattern: Tool name or pattern. Supports:
    ///         - Exact match: "delete_database"
    ///         - Prefix pattern: "admin_*" (matches admin_users, admin_config)
    ///         - Default: "*" (applies to all tools without specific rules)
    ///     level: Minimum Clearance required
    ///
    /// Raises:
    ///     ValueError: If the pattern is invalid (e.g., "**", "*admin*")
    ///
    /// Example:
    ///     ```text
    ///     authorizer = Authorizer(trusted_roots=[root_key])
    ///     authorizer.require_clearance("*", Clearance.EXTERNAL)  # Default baseline
    ///     authorizer.require_clearance("delete_*", Clearance.PRIVILEGED)
    ///     authorizer.require_clearance("admin_reset", Clearance.SYSTEM)
    ///     ```
    fn require_clearance(&mut self, tool: String, level: &PyClearance) -> PyResult<()> {
        self.inner
            .require_clearance(&tool, level.inner)
            .map_err(to_py_err)
    }

    /// Set this enforcement point's own ceiling for a tool.
    ///
    /// A call to ``tool`` must satisfy both the presented warrant chain and
    /// this policy. The policy is checked after the chain authorizes the call,
    /// by every authorization method on this object. Like a warrant's
    /// constraints it is closed-world: name every argument the tool accepts.
    /// An empty dict is an open ceiling that receipts still commit to.
    ///
    /// A ceiling cannot be replaced once set, so a receipt's
    /// ``policy_definition_hash`` always names the ceiling the decision was
    /// made under. Build a new Authorizer to change it.
    ///
    /// Args:
    ///     tool: Tool name (exact match)
    ///     allow: Dict of argument name -> constraint (Exact, OneOf, Range, ...)
    ///
    /// Raises:
    ///     ValidationError: If a ceiling is already set for ``tool``, a value is
    ///         not a constraint, or a constraint's configuration cannot be
    ///         expressed in the policy commitment.
    ///
    /// Example:
    ///     ```text
    ///     authorizer.set_host_policy("route_ticket", {
    ///         "ticket_id": Wildcard(),
    ///         "queue": OneOf(["general", "billing"]),
    ///     })
    ///     ```
    fn set_host_policy(&mut self, tool: String, allow: &Bound<'_, PyDict>) -> PyResult<()> {
        if tool.is_empty() {
            return Err(py_validation_err("host policy tool name must not be empty"));
        }
        if self.host_policies.contains_key(&tool) {
            return Err(py_validation_err(format!(
                "host policy for '{tool}' is already set and cannot be replaced"
            )));
        }
        let mut fields = BTreeMap::new();
        for (key, value) in allow.iter() {
            let field: String = key
                .extract()
                .map_err(|_| py_validation_err("host policy argument names must be strings"))?;
            let constraint = py_to_constraint(&value)
                .map_err(|e| py_validation_err(format!("host policy field '{field}': {e}")))?;
            fields.insert(field, constraint);
        }
        let policy =
            crate::host_policy::HostPolicy::new(fields).map_err(|e| py_validation_err(&e))?;
        self.host_policies.insert(tool, policy);
        Ok(())
    }

    /// Receipt ``policy_definition_hash`` for a tool's host ceiling, or None
    /// when no ceiling is set for it.
    fn host_policy_hash<'py>(&self, py: Python<'py>, tool: &str) -> Option<Bound<'py, PyBytes>> {
        self.host_policies
            .get(tool)
            .map(|policy| PyBytes::new(py, &policy.digest()))
    }

    /// Tools that have a host ceiling, sorted.
    fn host_policy_tools(&self) -> Vec<String> {
        self.host_policies.keys().cloned().collect()
    }

    /// Get the required clearance for a tool.
    ///
    /// Args:
    ///     tool: Tool name to check
    ///
    /// Returns:
    ///     Clearance if a requirement is configured, None otherwise
    ///
    /// Lookup precedence: Exact match → Glob pattern → Default "*" → None
    fn get_required_clearance(&self, tool: String) -> Option<PyClearance> {
        self.inner
            .get_required_clearance(&tool)
            .map(|tl| PyClearance { inner: tl })
    }

    // =========================================================================
    // Getters
    // =========================================================================

    /// Get the current PoP window configuration.
    ///
    /// Returns:
    ///     Tuple of (window_secs, max_windows)
    fn pop_window_config(&self) -> (i64, u32) {
        self.inner.pop_window_config()
    }

    /// Get the total PoP validity duration in seconds.
    fn pop_validity_secs(&self) -> i64 {
        self.inner.pop_validity_secs()
    }

    /// Get the number of trusted roots.
    fn trusted_root_count(&self) -> usize {
        self.inner.trusted_root_count()
    }

    /// Authorize an action against a warrant.
    ///
    /// Full security boundary: signature verification, issuer trust,
    /// revocation, clearance, capabilities, constraints, PoP, and multi-sig.
    ///
    /// Args:
    ///     warrant: The warrant to check
    ///     tool: Tool name being invoked
    ///     args: Dictionary of argument name -> value
    ///     signature: Optional PoP signature bytes (64 bytes)
    ///     approvals: Optional list of SignedApproval objects (for multi-sig warrants)
    ///
    /// Returns:
    ///     None on success, raises exception on failure
    ///
    /// Example (Python):
    /// - Simple: `authorizer.authorize(warrant, "search", {"query": "test"}, signature)`
    /// - With multi-sig: `authorizer.authorize(warrant, tool, args, signature, [approval1, approval2])`
    ///
    /// **Chain verification:** Unlike `Warrant.authorize()` (single-warrant, no issuer trust),
    /// this method calls `authorize_one()` which wraps `check_chain()`. It verifies issuer
    /// trust, chain linkage, revocation status, clearance, capabilities, constraints,
    /// PoP signature, and multi-sig approvals in one call. Prefer this over `Warrant.authorize()`
    /// for delegated warrants.
    #[pyo3(signature = (warrant, tool, args, signature=None, approvals=None))]
    fn authorize(
        &self,
        warrant: &PyWarrant,
        tool: &str,
        args: &Bound<'_, PyDict>,
        signature: Option<&[u8]>,
        approvals: Option<Vec<PyRef<PySignedApproval>>>,
    ) -> PyResult<()> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        let sig = match signature {
            Some(bytes) => {
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| py_validation_err("signature must be exactly 64 bytes"))?;
                Some(RustSignature::from_bytes(&arr).map_err(to_py_err)?)
            }
            None => None,
        };

        let rust_approvals: Vec<RustSignedApproval> = approvals
            .unwrap_or_default()
            .iter()
            .map(|a| a.inner.clone())
            .collect();

        let result = self
            .inner
            .authorize_one(
                &warrant.inner,
                tool,
                &rust_args,
                sig.as_ref(),
                &rust_approvals,
            )
            .map_err(to_py_err)?;
        self.finish_authorization(args.py(), result, tool, &rust_args)
            .map(|_| ())
    }

    /// Alias for `authorize()`. Verifies and authorizes in one call.
    #[pyo3(signature = (warrant, tool, args, signature=None, approvals=None))]
    fn check(
        &self,
        warrant: &PyWarrant,
        tool: &str,
        args: &Bound<'_, PyDict>,
        signature: Option<&[u8]>,
        approvals: Option<Vec<PyRef<PySignedApproval>>>,
    ) -> PyResult<()> {
        self.authorize(warrant, tool, args, signature, approvals)
    }

    /// Verify a warrant's signature, issuer trust, expiration, and revocation.
    ///
    /// Does NOT authorize a tool call — use `authorize()` for that.
    fn verify(&self, warrant: &PyWarrant) -> PyResult<()> {
        self.inner
            .verify_chain(std::slice::from_ref(&warrant.inner))
            .map(|_| ())
            .map_err(to_py_err)
    }

    /// Authorize a single warrant with full verification.
    ///
    /// Wraps the warrant as a single-element chain and calls check_chain().
    /// This is the recommended entry point for standalone warrants — it
    /// provides signature verification, issuer trust, revocation, clearance,
    /// capabilities, constraints, PoP, and multi-sig in one call.
    ///
    /// Args:
    ///     warrant: The warrant to authorize
    ///     tool: Tool name being invoked
    ///     args: Dictionary of argument name -> value
    ///     signature: Optional PoP signature bytes (64 bytes)
    ///     approvals: Optional list of SignedApproval objects for multi-sig warrants
    ///
    /// Returns:
    ///     ChainVerificationResult on success, raises exception on failure
    #[pyo3(signature = (warrant, tool, args, signature=None, approvals=None))]
    fn authorize_one(
        &self,
        warrant: &PyWarrant,
        tool: &str,
        args: &Bound<'_, PyDict>,
        signature: Option<&[u8]>,
        approvals: Option<Vec<PyRef<PySignedApproval>>>,
    ) -> PyResult<PyChainVerificationResult> {
        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        let sig = match signature {
            Some(bytes) => {
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| py_validation_err("signature must be exactly 64 bytes"))?;
                Some(RustSignature::from_bytes(&arr).map_err(to_py_err)?)
            }
            None => None,
        };

        let rust_approvals: Vec<RustSignedApproval> = approvals
            .unwrap_or_default()
            .iter()
            .map(|a| a.inner.clone())
            .collect();

        let result = self
            .inner
            .authorize_one(
                &warrant.inner,
                tool,
                &rust_args,
                sig.as_ref(),
                &rust_approvals,
            )
            .map_err(to_py_err)?;
        self.finish_authorization(args.py(), result, tool, &rust_args)
    }

    /// Verify a complete delegation chain.
    ///
    /// This is the most thorough verification method, validating the entire
    /// path from a trusted root to the leaf warrant.
    ///
    /// Args:
    ///     chain: Ordered list of warrants from root (index 0) to leaf (last)
    ///
    /// Returns:
    ///     ChainVerificationResult on success, raises exception on failure
    ///
    /// Chain Invariants Verified:
    ///     1. Root Trust: chain[0] must be signed by a trusted issuer
    ///     2. Linkage: chain[i+1].parent_id == chain[i].id
    ///     3. Depth: chain[i+1].depth == chain[i].depth + 1
    ///     4. Expiration: chain[i+1].expires_at <= chain[i].expires_at
    ///     5. Monotonicity: chain[i+1].constraints ⊆ chain[i].constraints
    ///     6. Signatures: Each warrant has a valid signature
    ///     7. No Cycles: Each warrant ID appears exactly once
    #[pyo3(signature = (chain, as_of=None))]
    fn verify_chain(
        &self,
        chain: &Bound<'_, PySequence>,
        as_of: Option<i64>,
    ) -> PyResult<PyChainVerificationResult> {
        let len = chain.len()?;
        if len == 0 {
            return Err(py_validation_err("chain cannot be empty"));
        }

        let mut warrants = Vec::with_capacity(len);
        for i in 0..len {
            let item = chain.get_item(i)?;
            let warrant_bound = item.cast::<PyWarrant>()?;
            let warrant = warrant_bound.borrow();
            warrants.push(warrant.inner.clone());
        }

        // as_of lets a verifier evaluate the chain at the instant a decision
        // was made — a receipt's warrants may be long expired by the time
        // anyone audits them, and "was it valid then" is the question.
        let result = match as_of {
            Some(t) => self.inner.verify_chain_as_of(&warrants, t),
            None => self.inner.verify_chain(&warrants),
        }
        .map_err(to_py_err)?;
        Ok(PyChainVerificationResult {
            inner: result,
            host_policy_hash: None,
            host_policy_denied: false,
        })
    }

    /// Verify chain and authorize an action.
    ///
    /// Convenience method combining chain verification and authorization
    /// against the leaf warrant.
    ///
    /// Args:
    ///     chain: Ordered list of warrants from root to leaf
    ///     tool: Tool name being invoked
    ///     args: Dictionary of argument name -> value
    ///     signature: Optional PoP signature bytes (64 bytes)
    ///     approvals: Optional list of SignedApproval objects for approval-gate-protected warrants
    ///
    /// Returns:
    ///     ChainVerificationResult on success, raises exception on failure
    #[pyo3(signature = (chain, tool, args, signature=None, approvals=None, as_of=None))]
    #[allow(clippy::too_many_arguments)]
    fn check_chain(
        &self,
        chain: &Bound<'_, PySequence>,
        tool: &str,
        args: &Bound<'_, PyDict>,
        signature: Option<&[u8]>,
        approvals: Option<Vec<PyRef<PySignedApproval>>>,
        as_of: Option<i64>,
    ) -> PyResult<PyChainVerificationResult> {
        let len = chain.len()?;
        if len == 0 {
            return Err(py_validation_err("chain cannot be empty"));
        }

        let mut warrants = Vec::with_capacity(len);
        for i in 0..len {
            let item = chain.get_item(i)?;
            let warrant_bound = item.cast::<PyWarrant>()?;
            let warrant = warrant_bound.borrow();
            warrants.push(warrant.inner.clone());
        }

        let mut rust_args = HashMap::new();
        for (key, value) in args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_args.insert(field, cv);
        }

        let sig = match signature {
            Some(bytes) => {
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| py_validation_err("signature must be exactly 64 bytes"))?;
                Some(RustSignature::from_bytes(&arr).map_err(to_py_err)?)
            }
            None => None,
        };

        let rust_approvals: Vec<crate::approval::SignedApproval> = approvals
            .unwrap_or_default()
            .iter()
            .map(|a| a.inner.clone())
            .collect();

        let result = match as_of {
            Some(t) => self.inner.check_chain_with_pop_args_as_of(
                &warrants,
                tool,
                &rust_args,
                &rust_args,
                sig.as_ref(),
                &rust_approvals,
                t,
            ),
            None => {
                self.inner
                    .check_chain(&warrants, tool, &rust_args, sig.as_ref(), &rust_approvals)
            }
        }
        .map_err(to_py_err)?;
        self.finish_authorization(args.py(), result, tool, &rust_args)
    }

    /// Split-view single-warrant authorization.
    ///
    /// For MCP-style transports where the PoP signature is computed over the
    /// raw wire args, but the warrant's per-tool constraints need to match
    /// an extracted/renamed view of those args (e.g. ``maxSize`` → ``max_size``).
    ///
    /// Args:
    ///     warrant: The warrant to authorize against
    ///     tool: Tool name being invoked
    ///     pop_args: Dict used for PoP verification, approval-gate matching,
    ///         request-hash computation, and approval verification. Must
    ///         exactly equal (modulo field order) the dict the client signed.
    ///     constraint_args: Dict matched against the warrant's per-tool
    ///         constraints. For MCP this is typically the output of
    ///         ``CompiledMcpConfig.extract_constraints``.
    ///     signature: Optional PoP signature bytes (64 bytes)
    ///     approvals: Optional list of SignedApproval objects
    ///     host_policy_args: Unstripped extracted arguments for the host ceiling.
    ///         Defaults to constraint_args. Supply this separately when warrant
    ///         matching uses legacy null normalization.
    ///
    /// Returns:
    ///     ChainVerificationResult on success, raises exception on failure
    #[pyo3(signature = (warrant, tool, pop_args, constraint_args, signature=None, approvals=None, *, host_policy_args=None))]
    #[allow(clippy::too_many_arguments)]
    fn authorize_one_with_pop_args(
        &self,
        warrant: &PyWarrant,
        tool: &str,
        pop_args: &Bound<'_, PyDict>,
        constraint_args: &Bound<'_, PyDict>,
        signature: Option<&[u8]>,
        approvals: Option<Vec<PyRef<PySignedApproval>>>,
        host_policy_args: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyChainVerificationResult> {
        let mut rust_pop_args = HashMap::new();
        for (key, value) in pop_args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_pop_args.insert(field, cv);
        }

        let mut rust_constraint_args = HashMap::new();
        for (key, value) in constraint_args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_constraint_args.insert(field, cv);
        }

        let sig = match signature {
            Some(bytes) => {
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| py_validation_err("signature must be exactly 64 bytes"))?;
                Some(RustSignature::from_bytes(&arr).map_err(to_py_err)?)
            }
            None => None,
        };

        let rust_approvals: Vec<crate::approval::SignedApproval> = approvals
            .unwrap_or_default()
            .iter()
            .map(|a| a.inner.clone())
            .collect();

        let result = self
            .inner
            .authorize_one_with_pop_args(
                &warrant.inner,
                tool,
                &rust_pop_args,
                &rust_constraint_args,
                sig.as_ref(),
                &rust_approvals,
            )
            .map_err(to_py_err)?;
        // Warrant compatibility normalization must never erase values from
        // the host ceiling's extracted/renamed argument view.
        let rust_host_args = match host_policy_args {
            Some(args) if self.host_policies.contains_key(tool) => args
                .iter()
                .map(|(key, value)| Ok((key.extract::<String>()?, py_to_constraint_value(&value)?)))
                .collect::<PyResult<HashMap<_, _>>>()?,
            _ => rust_constraint_args,
        };
        self.finish_authorization(constraint_args.py(), result, tool, &rust_host_args)
    }

    /// Split-view delegation-chain authorization.
    ///
    /// See :meth:`authorize_one_with_pop_args` for semantics — this is the
    /// multi-warrant form for delegation chains.
    #[pyo3(signature = (chain, tool, pop_args, constraint_args, signature=None, approvals=None, *, host_policy_args=None))]
    #[allow(clippy::too_many_arguments)]
    fn check_chain_with_pop_args(
        &self,
        chain: &Bound<'_, PySequence>,
        tool: &str,
        pop_args: &Bound<'_, PyDict>,
        constraint_args: &Bound<'_, PyDict>,
        signature: Option<&[u8]>,
        approvals: Option<Vec<PyRef<PySignedApproval>>>,
        host_policy_args: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyChainVerificationResult> {
        let len = chain.len()?;
        if len == 0 {
            return Err(py_validation_err("chain cannot be empty"));
        }

        let mut warrants = Vec::with_capacity(len);
        for i in 0..len {
            let item = chain.get_item(i)?;
            let warrant_bound = item.cast::<PyWarrant>()?;
            let warrant = warrant_bound.borrow();
            warrants.push(warrant.inner.clone());
        }

        let mut rust_pop_args = HashMap::new();
        for (key, value) in pop_args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_pop_args.insert(field, cv);
        }

        let mut rust_constraint_args = HashMap::new();
        for (key, value) in constraint_args.iter() {
            let field: String = key.extract()?;
            let cv = py_to_constraint_value(&value)?;
            rust_constraint_args.insert(field, cv);
        }

        let sig = match signature {
            Some(bytes) => {
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| py_validation_err("signature must be exactly 64 bytes"))?;
                Some(RustSignature::from_bytes(&arr).map_err(to_py_err)?)
            }
            None => None,
        };

        let rust_approvals: Vec<crate::approval::SignedApproval> = approvals
            .unwrap_or_default()
            .iter()
            .map(|a| a.inner.clone())
            .collect();

        let result = self
            .inner
            .check_chain_with_pop_args(
                &warrants,
                tool,
                &rust_pop_args,
                &rust_constraint_args,
                sig.as_ref(),
                &rust_approvals,
            )
            .map_err(to_py_err)?;
        // Warrant compatibility normalization must never erase values from
        // the host ceiling's extracted/renamed argument view.
        let rust_host_args = match host_policy_args {
            Some(args) if self.host_policies.contains_key(tool) => args
                .iter()
                .map(|(key, value)| Ok((key.extract::<String>()?, py_to_constraint_value(&value)?)))
                .collect::<PyResult<HashMap<_, _>>>()?,
            _ => rust_constraint_args,
        };
        self.finish_authorization(constraint_args.py(), result, tool, &rust_host_args)
    }
}

// ============================================================================
// Revocation System Python Bindings
// ============================================================================

/// Python wrapper for RevocationRequest.
///
/// A signed request to revoke a warrant. Can be submitted to Control Plane.
///
/// Example:
///     request = RevocationRequest.new(
///         warrant_id="tnu_wrt_...",
///         reason="Key compromise detected",
///         requestor_keypair=keypair,
///     )
///     # Submit to Control Plane
///     bytes = request.to_bytes()
#[pyclass(name = "RevocationRequest")]
#[derive(Clone)]
pub struct PyRevocationRequest {
    inner: crate::revocation::RevocationRequest,
}

#[pymethods]
impl PyRevocationRequest {
    /// Create a new revocation request.
    ///
    /// Args:
    ///     warrant_id: The ID of the warrant to revoke
    ///     reason: Human-readable reason for revocation
    ///     requestor_keypair: Keypair to sign the request
    ///
    /// Returns:
    ///     A signed RevocationRequest
    #[staticmethod]
    fn new(warrant_id: &str, reason: &str, requestor_keypair: &PySigningKey) -> PyResult<Self> {
        let inner =
            crate::revocation::RevocationRequest::new(warrant_id, reason, &requestor_keypair.inner)
                .map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Verify the request signature.
    fn verify_signature(&self) -> PyResult<()> {
        self.inner.verify_signature().map_err(to_py_err)
    }

    /// The warrant ID being revoked.
    #[getter]
    fn warrant_id(&self) -> &str {
        &self.inner.warrant_id
    }

    /// The reason for revocation.
    #[getter]
    fn reason(&self) -> &str {
        &self.inner.reason
    }

    /// The public key of the requestor.
    #[getter]
    fn requestor(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.requestor.clone(),
        }
    }

    /// When the request was created (ISO 8601).
    #[getter]
    fn requested_at(&self) -> String {
        self.inner.requested_at.to_rfc3339()
    }

    /// Serialize to bytes (CBOR).
    fn to_bytes(&self) -> PyResult<Vec<u8>> {
        self.inner.to_bytes().map_err(to_py_err)
    }

    /// Deserialize from bytes.
    #[staticmethod]
    fn from_bytes(bytes: &[u8]) -> PyResult<Self> {
        let inner = crate::revocation::RevocationRequest::from_bytes(bytes).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    fn __repr__(&self) -> String {
        format!(
            "RevocationRequest(warrant_id='{}', reason='{}', requestor={})",
            self.inner.warrant_id,
            self.inner.reason,
            hex::encode(self.inner.requestor.to_bytes())
        )
    }
}

/// Python wrapper for SignedRevocationList (SRL).
///
/// A cryptographically signed list of revoked warrant IDs.
///
/// Example (Python):
/// ```text
///     # Build a new SRL
///     srl = SignedRevocationList.builder() \
///         .revoke("tnu_wrt_compromised_123") \
///         .revoke("tnu_wrt_expired_456") \
///         .version(42) \
///         .build(control_plane_keypair)
///
///     # Verify before use
///     srl.verify(control_plane_pubkey)
///
///     # Check if a warrant is revoked
///     if srl.is_revoked(warrant.id):
///         raise WarrantRevokedError()
/// ```
#[pyclass(name = "SignedRevocationList")]
#[derive(Clone)]
pub struct PySignedRevocationList {
    inner: crate::revocation::SignedRevocationList,
}

#[pymethods]
impl PySignedRevocationList {
    /// Create a builder for constructing an SRL.
    #[staticmethod]
    fn builder() -> PySrlBuilder {
        PySrlBuilder {
            inner: crate::revocation::SignedRevocationList::builder(),
        }
    }

    /// Create an empty SRL (for initialization).
    #[staticmethod]
    fn empty(keypair: &PySigningKey) -> PyResult<Self> {
        let inner =
            crate::revocation::SignedRevocationList::empty(&keypair.inner).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// Verify this SRL was signed by the expected issuer.
    fn verify(&self, expected_issuer: &PyPublicKey) -> PyResult<()> {
        self.inner.verify(&expected_issuer.inner).map_err(to_py_err)
    }

    /// Check if a warrant ID is in this revocation list.
    fn is_revoked(&self, warrant_id: &str) -> bool {
        self.inner.is_revoked(warrant_id)
    }

    /// Get the version number.
    #[getter]
    fn version(&self) -> u64 {
        self.inner.version()
    }

    /// When this list was issued (ISO 8601).
    #[getter]
    fn issued_at(&self) -> String {
        self.inner.issued_at().to_rfc3339()
    }

    /// The issuer's public key.
    #[getter]
    fn issuer(&self) -> PyPublicKey {
        PyPublicKey {
            inner: self.inner.issuer().clone(),
        }
    }

    /// List of revoked warrant IDs.
    #[getter]
    fn revoked_ids(&self) -> Vec<String> {
        self.inner.revoked_ids().to_vec()
    }

    /// Number of revoked warrants.
    fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// Serialize to bytes (CBOR).
    fn to_bytes(&self) -> PyResult<Vec<u8>> {
        self.inner.to_bytes().map_err(to_py_err)
    }

    /// Deserialize from bytes.
    #[staticmethod]
    fn from_bytes(bytes: &[u8]) -> PyResult<Self> {
        let inner =
            crate::revocation::SignedRevocationList::from_bytes(bytes).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    fn __repr__(&self) -> String {
        format!(
            "SignedRevocationList(version={}, count={}, issuer={})",
            self.inner.version(),
            self.inner.len(),
            hex::encode(self.inner.issuer().to_bytes())
        )
    }
}

/// Builder for creating SignedRevocationLists.
#[pyclass(name = "SrlBuilder")]
pub struct PySrlBuilder {
    inner: crate::revocation::SrlBuilder,
}

#[pymethods]
impl PySrlBuilder {
    /// Create an empty SRL builder.
    #[new]
    fn new() -> Self {
        Self {
            inner: crate::revocation::SrlBuilder::new(),
        }
    }

    /// Add a warrant ID to revoke.
    ///
    /// Returns self for chaining.
    fn revoke<'py>(mut slf: PyRefMut<'py, Self>, warrant_id: &str) -> PyRefMut<'py, Self> {
        slf.inner = std::mem::take(&mut slf.inner).revoke(warrant_id);
        slf
    }

    /// Add multiple warrant IDs to revoke.
    ///
    /// Returns self for chaining.
    fn revoke_all<'py>(mut slf: PyRefMut<'py, Self>, ids: Vec<String>) -> PyRefMut<'py, Self> {
        slf.inner = std::mem::take(&mut slf.inner).revoke_all(ids);
        slf
    }

    /// Set the version number (must be monotonically increasing).
    ///
    /// Returns self for chaining.
    fn version<'py>(mut slf: PyRefMut<'py, Self>, version: u64) -> PyRefMut<'py, Self> {
        slf.inner = std::mem::take(&mut slf.inner).version(version);
        slf
    }

    /// Import entries from an existing SRL.
    ///
    /// Returns self for chaining.
    #[allow(clippy::wrong_self_convention)]
    fn from_existing<'py>(
        mut slf: PyRefMut<'py, Self>,
        existing: &PySignedRevocationList,
    ) -> PyRefMut<'py, Self> {
        slf.inner = std::mem::take(&mut slf.inner).from_existing(&existing.inner);
        slf
    }

    /// Build and sign the revocation list.
    fn build(&mut self, keypair: &PySigningKey) -> PyResult<PySignedRevocationList> {
        let builder = std::mem::take(&mut self.inner);
        let inner = builder.build(&keypair.inner).map_err(to_py_err)?;
        Ok(PySignedRevocationList { inner })
    }
}

/// Tenuo Python module.
///
/// This function is public so it can be called from tenuo-python package.
pub fn tenuo_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyWarrantType>()?;
    m.add_class::<PyClearance>()?;
    m.add_class::<PyPattern>()?;
    m.add_class::<PyExact>()?;
    m.add_class::<PyOneOf>()?;
    m.add_class::<PyRange>()?;
    m.add_class::<PyCidr>()?;
    m.add_class::<PyUrlPattern>()?;
    m.add_class::<PyRegex>()?;
    m.add_class::<PyWildcard>()?;
    m.add_class::<PySubpath>()?;
    m.add_class::<PyUrlSafe>()?;
    m.add_class::<PyShlex>()?;
    m.add_class::<PyCel>()?;
    m.add_class::<PyNotOneOf>()?;
    m.add_class::<PyContains>()?;
    m.add_class::<PySubset>()?;
    m.add_class::<PyAll>()?;
    m.add_class::<PyAnyOf>()?;
    m.add_class::<PyNot>()?;
    // Core types
    m.add_class::<PySigningKey>()?;
    m.add_class::<PyPublicKey>()?;
    m.add_class::<PySignature>()?;
    m.add_class::<PyWarrant>()?;
    m.add_class::<PyAttenuationBuilder>()?;
    m.add_class::<PyIssuanceBuilder>()?;
    // Diff types
    m.add_class::<PyChangeType>()?;
    m.add_class::<PyToolsDiff>()?;
    m.add_class::<PyConstraintDiff>()?;
    m.add_class::<PyTtlDiff>()?;
    m.add_class::<PyClearanceDiff>()?;
    m.add_class::<PyDepthDiff>()?;
    m.add_class::<PyDelegationDiff>()?;
    m.add_class::<PyDelegationReceipt>()?;
    m.add_class::<PyWarrantType>()?;
    m.add_class::<PyMcpConfig>()?;
    m.add_class::<PyCompiledMcpConfig>()?;
    m.add_class::<PyAuthorizer>()?;
    m.add_class::<PyChainStep>()?;
    m.add_class::<PyVerifiedApproval>()?;
    m.add_class::<PyChainVerificationResult>()?;
    m.add_class::<PyExtractionResult>()?;
    // Multi-sig
    // Approval (envelope pattern)
    m.add_class::<PyApprovalPayload>()?;
    m.add_class::<PySignedApproval>()?;
    m.add_class::<PyApprovalMetadata>()?;
    m.add_class::<PyApprovalRequirement>()?;
    m.add_class::<PyApprovalGateInspection>()?;
    // Revocation
    m.add_class::<PyRevocationRequest>()?;
    m.add_class::<PySignedRevocationList>()?;
    m.add_class::<PySrlBuilder>()?;
    m.add_class::<PyReceiptPayload>()?;

    #[cfg(feature = "python-server")]
    m.add_class::<crate::python_control_plane::PyControlPlaneClient>()?;
    #[cfg(feature = "python-server")]
    m.add_class::<crate::python_control_plane::PyConnectToken>()?;
    #[cfg(feature = "python-server")]
    m.add_class::<crate::python_control_plane::PyReceiptIssuer>()?;

    // Constants
    m.add("MAX_DELEGATION_DEPTH", crate::MAX_DELEGATION_DEPTH)?;
    m.add("MAX_WARRANT_SIZE", crate::MAX_WARRANT_SIZE)?;
    m.add("MAX_WARRANT_TTL_SECS", crate::MAX_WARRANT_TTL_SECS)?;
    m.add("DEFAULT_WARRANT_TTL_SECS", crate::DEFAULT_WARRANT_TTL_SECS)?;
    m.add("WIRE_VERSION", crate::WIRE_VERSION)?;
    m.add("WARRANT_HEADER", wire::WARRANT_HEADER)?;

    // Functions
    m.add_function(wrap_pyfunction!(py_validate_attenuation, m)?)?;
    m.add_function(wrap_pyfunction!(py_compute_diff, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_warrant_stack_base64, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_warrant_stack, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_approval_context_attestation, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_approval_context_attestation, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_strict_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_meta, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_meta, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_meta_pop, m)?)?;
    // Backward-compatible proof-only alias; never an authorization verdict.
    m.add("verify_meta", m.getattr("verify_meta_pop")?)?;
    m.add_function(wrap_pyfunction!(py_args_from_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_meta_chain, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_meta_signature, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_task_request, m)?)?;
    m.add_class::<PyTaskBinding>()?;
    m.add_function(wrap_pyfunction!(py_decode_meta_approval, m)?)?;
    m.add_function(wrap_pyfunction!(py_compute_request_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_receipt, m)?)?;
    m.add_function(wrap_pyfunction!(py_srl_commitment_digest, m)?)?;
    m.add_function(wrap_pyfunction!(py_policy_commitment_digest, m)?)?;
    m.add_function(wrap_pyfunction!(py_trusted_roots_digest, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_approvals, m)?)?;
    m.add_function(wrap_pyfunction!(py_evaluate_approval_gates, m)?)?;
    m.add_function(wrap_pyfunction!(py_approval_requirement, m)?)?;
    m.add_function(wrap_pyfunction!(py_inspect_approval_gate, m)?)?;
    m.add_function(wrap_pyfunction!(py_resolve_approval_required_message, m)?)?;

    Ok(())
}

/// Decode a warrant stack from base64 or PEM format.
///
/// Returns a list of warrants in the stack (from root to leaf).
#[pyfunction(name = "decode_warrant_stack_base64")]
fn py_decode_warrant_stack_base64(s: &str) -> PyResult<Vec<PyWarrant>> {
    use crate::wire;
    use base64::Engine;

    // Try PEM/URL-safe first, fallback to bare STANDARD base64
    let stack = wire::decode_pem_chain(s)
        .or_else(|err| {
            match base64::engine::general_purpose::STANDARD.decode(s.trim()) {
                Ok(bytes) => wire::decode_stack(&bytes),
                Err(_) => Err(err), // Return original error if standard base64 decoding also fails
            }
        })
        .map_err(to_py_err)?;

    Ok(stack
        .0
        .into_iter()
        .map(|w| PyWarrant { inner: w })
        .collect())
}

/// Encode a list of warrants as a base64 CBOR WarrantStack.
///
/// Returns the base64-encoded CBOR representation suitable for the
/// ``warrant_stack`` field of a control plane ``AuthorizationEvent``.
/// Pass a single-element list when only the leaf warrant is available.
///
/// Returns ``None`` if the list is empty or encoding fails.
#[pyfunction(name = "encode_warrant_stack")]
fn py_encode_warrant_stack(warrants: Vec<PyRef<PyWarrant>>) -> Option<String> {
    if warrants.is_empty() {
        return None;
    }
    use base64::Engine;
    let rust_warrants: Vec<crate::warrant::Warrant> =
        warrants.iter().map(|w| w.inner.clone()).collect();
    let stack = wire::WarrantStack(rust_warrants);
    wire::encode_stack(&stack)
        .ok()
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
}

/// Compute diff between two warrants.
#[pyfunction(name = "compute_diff")]
fn py_compute_diff(parent: &PyWarrant, child: &PyWarrant) -> PyDelegationDiff {
    PyDelegationDiff {
        inner: crate::diff::compute_diff(&parent.inner, &child.inner),
    }
}
