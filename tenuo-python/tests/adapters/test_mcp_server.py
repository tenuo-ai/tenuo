"""
Tests for tenuo.mcp.server — server-side MCP warrant verification.

All tests use real warrants / authorizers so we exercise the full
cryptographic stack, not mocks.
"""

from __future__ import annotations

import base64
import os
import time
from typing import Any, Dict

import pytest
from tenuo_core import Authorizer, SignedApproval, SigningKey, Warrant
from tenuo_core import py_compute_request_hash as compute_request_hash

from tenuo.mcp.server import (
    MCPAuthorizationError,
    MCPVerificationResult,
    MCPVerifier,
    verify_mcp_call,
    _mcp_result_from_enforcement,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def issuer_key() -> SigningKey:
    return SigningKey.generate()


@pytest.fixture
def agent_key() -> SigningKey:
    return SigningKey.generate()


@pytest.fixture
def authorizer(issuer_key: SigningKey) -> Authorizer:
    return Authorizer(trusted_roots=[issuer_key.public_key])


@pytest.fixture
def simple_warrant(issuer_key: SigningKey, agent_key: SigningKey) -> Warrant:
    """Root warrant: allows read_file on /data/*."""
    from tenuo import Pattern

    return Warrant.issue(
        issuer_key,
        capabilities={"read_file": {"path": Pattern("/data/*")}},
        holder=agent_key.public_key,
    )


@pytest.fixture
def multi_tool_warrant(issuer_key: SigningKey, agent_key: SigningKey) -> Warrant:
    """Warrant covering two tools."""
    return Warrant.issue(
        issuer_key,
        capabilities={"read_file": {}, "list_dir": {}},
        holder=agent_key.public_key,
    )


def _encode_warrant(warrant: Warrant) -> str:
    return warrant.to_base64()


def _encode_pop(warrant: Warrant, key: SigningKey, tool: str, args: dict) -> str:
    import time

    sig = warrant.sign(key, tool, args, int(time.time()))
    return base64.b64encode(bytes(sig)).decode()


def _make_arguments(
    warrant: Warrant,
    key: SigningKey,
    tool: str,
    tool_args: Dict[str, Any],
    approvals: list | None = None,
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Return (tool_args, meta) where meta = {"tenuo": {...}} for params._meta."""
    tenuo: Dict[str, Any] = {
        "warrant": _encode_warrant(warrant),
        "signature": _encode_pop(warrant, key, tool, tool_args),
    }
    if approvals:
        tenuo["approvals"] = [
            base64.b64encode(a.to_bytes()).decode() for a in approvals
        ]
    return dict(tool_args), {"tenuo": tenuo}


def _make_argument_carrier(
    warrant: Warrant,
    key: SigningKey,
    tool: str,
    tool_args: Dict[str, Any],
    approvals: list | None = None,
) -> Dict[str, Any]:
    """Return tool arguments with the Tenuo envelope in reserved ``_tenuo``."""
    arguments, meta = _make_arguments(warrant, key, tool, tool_args, approvals)
    arguments["_tenuo"] = meta["tenuo"]
    return arguments


def test_access_denial_reason_signature_invalid_mentions_raw_args():
    from tenuo.exceptions import SignatureInvalid
    from tenuo.mcp.server import _access_denial_reason

    msg = _access_denial_reason(
        SignatureInvalid("Proof-of-Possession verification failed")
    )
    assert "argument JSON" in msg
    assert "same extracted constraint dict" not in msg


def test_access_denial_reason_signature_mismatch_mentions_argument_json():
    from tenuo.exceptions import SignatureMismatch
    from tenuo.mcp.server import _access_denial_reason

    msg = _access_denial_reason(SignatureMismatch())
    assert "argument JSON" in msg


# ---------------------------------------------------------------------------
# MCPVerificationResult unit tests
# ---------------------------------------------------------------------------


class TestMCPVerificationResult:
    def test_raise_if_denied_raises_on_denial(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
            denial_reason="Access denied",
            jsonrpc_error_code=-32001,
        )
        with pytest.raises(MCPAuthorizationError) as exc_info:
            result.raise_if_denied()
        assert exc_info.value.result is result

    def test_raise_if_denied_returns_self_on_success(self):
        result = MCPVerificationResult(
            allowed=True,
            tool="read_file",
            clean_arguments={"path": "/data/f.txt"},
            constraints={"path": "/data/f.txt"},
        )
        assert result.raise_if_denied() is result

    def test_to_jsonrpc_error_format(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
            denial_reason="Expired",
            jsonrpc_error_code=-32001,
        )
        err = result.to_jsonrpc_error()
        assert err == {"code": -32001, "message": "Expired"}

    def test_to_jsonrpc_error_defaults_to_minus_32001(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
        )
        assert result.to_jsonrpc_error()["code"] == -32001

    def test_is_approval_required_true(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="transfer",
            clean_arguments={},
            constraints={},
            jsonrpc_error_code=-32002,
        )
        assert result.is_approval_required is True

    def test_is_approval_required_false(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
            jsonrpc_error_code=-32001,
        )
        assert result.is_approval_required is False

    def test_request_hash_field_defaults_to_none(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
        )
        assert result.request_hash is None

    def test_request_hash_in_to_jsonrpc_error(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="transfer",
            clean_arguments={},
            constraints={},
            jsonrpc_error_code=-32002,
            request_hash="abcd1234",
        )
        err = result.to_jsonrpc_error()
        assert err["code"] == -32002
        assert err["data"]["request_hash"] == "abcd1234"

    def test_to_jsonrpc_error_no_data_when_no_hash(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
            jsonrpc_error_code=-32001,
        )
        err = result.to_jsonrpc_error()
        assert "data" not in err


class TestMCPAuthorizationError:
    def test_carries_result(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
            denial_reason="Denied",
            jsonrpc_error_code=-32001,
        )
        exc = MCPAuthorizationError(result)
        assert exc.result is result
        assert exc.jsonrpc_error_code == -32001
        assert exc.to_jsonrpc_error()["code"] == -32001

    def test_message_from_denial_reason(self):
        result = MCPVerificationResult(
            allowed=False,
            tool="read_file",
            clean_arguments={},
            constraints={},
            denial_reason="Warrant expired",
        )
        exc = MCPAuthorizationError(result)
        assert "Warrant expired" in str(exc)


# ---------------------------------------------------------------------------
# MCPVerifier — require_warrant semantics
# ---------------------------------------------------------------------------


class TestRequireWarrant:
    def test_no_tenuo_denied_by_default(self, authorizer: Authorizer):
        verifier = MCPVerifier(authorizer=authorizer)
        result = verifier.verify("read_file", {"path": "/data/f.txt"})
        assert not result.allowed
        assert result.jsonrpc_error_code == -32001
        dr = result.denial_reason or ""
        assert "No warrant" in dr
        assert "TenuoMiddleware" in dr
        assert "SecureMCPClient" in dr and "inject_warrant" in dr

    def test_missing_signature_includes_signature_hint(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
    ):
        meta = {"tenuo": {"warrant": simple_warrant.to_base64()}}
        result = MCPVerifier(authorizer=authorizer).verify(
            "read_file", {"path": "/data/f.txt"}, meta=meta
        )
        assert not result.allowed
        assert "_meta.tenuo.signature" in (result.denial_reason or "")

    def test_no_tenuo_allowed_when_require_warrant_false(self, authorizer: Authorizer):
        verifier = MCPVerifier(authorizer=authorizer, require_warrant=False)
        result = verifier.verify("read_file", {"path": "/data/f.txt"})
        assert result.allowed
        assert result.clean_arguments == {"path": "/data/f.txt"}

    def test_require_warrant_false_emits_to_control_plane(self, authorizer: Authorizer):
        """Unauthenticated calls with require_warrant=False must still emit
        to the control plane for audit."""

        class _Recorder:
            def __init__(self):
                self.calls: list = []

            def emit_for_enforcement(self, result, chain_result=None, latency_us=0, **kw):
                self.calls.append(
                    {"result": result, "chain_result": chain_result, "latency_us": latency_us}
                )

        cp = _Recorder()
        verifier = MCPVerifier(
            authorizer=authorizer, require_warrant=False, control_plane=cp
        )
        result = verifier.verify("read_file", {"path": "/data/f.txt"})
        assert result.allowed
        assert len(cp.calls) == 1
        assert cp.calls[0]["result"].allowed is True
        assert cp.calls[0]["chain_result"] is None

    def test_none_arguments_treated_as_empty(self, authorizer: Authorizer):
        verifier = MCPVerifier(authorizer=authorizer)
        result = verifier.verify("read_file", None)
        assert not result.allowed
        assert result.jsonrpc_error_code == -32001

    def test_tenuo_not_dict_in_meta_treated_as_missing(self, authorizer: Authorizer):
        verifier = MCPVerifier(authorizer=authorizer)
        result = verifier.verify("read_file", {"path": "/x"}, meta={"tenuo": "not-a-dict"})
        assert not result.allowed
        assert "No warrant" in (result.denial_reason or "")


# ---------------------------------------------------------------------------
# MCPVerifier — successful authorization
# ---------------------------------------------------------------------------


class TestSuccessfulVerification:
    def test_valid_argument_carrier_and_pop(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/log.txt"}
        arguments = _make_argument_carrier(
            simple_warrant, agent_key, "read_file", tool_args
        )
        original = dict(arguments)

        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments)

        assert result.allowed, result.denial_reason
        assert result.clean_arguments == tool_args
        assert "_tenuo" not in result.constraints
        assert arguments == original

    def test_matching_meta_and_argument_carriers_are_accepted(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/log.txt"}
        arguments, meta = _make_arguments(
            simple_warrant, agent_key, "read_file", tool_args
        )
        arguments["_tenuo"] = dict(meta["tenuo"])

        result = MCPVerifier(authorizer=authorizer).verify(
            "read_file", arguments, meta=meta
        )

        assert result.allowed, result.denial_reason
        assert result.clean_arguments == tool_args

    def test_none_argument_carrier_default_is_treated_as_absent(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/log.txt"}
        arguments, meta = _make_arguments(
            simple_warrant, agent_key, "read_file", tool_args
        )
        arguments["_tenuo"] = None

        result = MCPVerifier(authorizer=authorizer).verify(
            "read_file", arguments, meta=meta
        )

        assert result.allowed, result.denial_reason
        assert result.clean_arguments == tool_args

    def test_conflicting_meta_and_argument_carriers_are_denied(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/log.txt"}
        arguments, meta = _make_arguments(
            simple_warrant, agent_key, "read_file", tool_args
        )
        arguments["_tenuo"] = {**meta["tenuo"], "signature": "different"}

        result = MCPVerifier(authorizer=authorizer).verify(
            "read_file", arguments, meta=meta
        )

        assert not result.allowed
        assert result.jsonrpc_error_code == -32602
        assert "Conflicting Tenuo envelopes" in (result.denial_reason or "")
        assert result.clean_arguments == tool_args

    def test_malformed_argument_carrier_is_denied_even_when_optional(
        self,
        authorizer: Authorizer,
    ):
        result = MCPVerifier(
            authorizer=authorizer, require_warrant=False
        ).verify("read_file", {"path": "/data/log.txt", "_tenuo": "invalid"})

        assert not result.allowed
        assert result.jsonrpc_error_code == -32602
        assert result.clean_arguments == {"path": "/data/log.txt"}

    def test_valid_warrant_and_pop(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/log.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        verifier = MCPVerifier(authorizer=authorizer)
        result = verifier.verify("read_file", arguments, meta=meta)

        assert result.allowed
        assert result.tool == "read_file"
        assert "_tenuo" not in result.clean_arguments
        assert result.clean_arguments == tool_args

    def test_clean_arguments_never_contains_tenuo(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        arguments, meta = _make_arguments(
            simple_warrant, agent_key, "read_file", {"path": "/data/f.txt"}
        )
        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments, meta=meta)
        assert "_tenuo" not in result.clean_arguments
        assert "_tenuo" not in result.constraints

    def test_warrant_id_extracted(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        arguments, meta = _make_arguments(
            simple_warrant, agent_key, "read_file", {"path": "/data/f.txt"}
        )
        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments, meta=meta)
        assert result.warrant_id is not None

    def test_verify_or_raise_returns_clean_arguments(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/file.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)
        clean = MCPVerifier(authorizer=authorizer).verify_or_raise("read_file", arguments, meta=meta)
        assert clean == tool_args

    def test_warrant_with_pop_passes(
        self,
        issuer_key: SigningKey,
    ):
        """Warrants with a PoP signature pass verification."""
        agent_key = SigningKey.generate()
        authorizer = Authorizer(trusted_roots=[issuer_key.public_key])
        warrant = Warrant.issue(
            issuer_key,
            capabilities={"read_file": {}},
            holder=agent_key.public_key,
        )
        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(warrant, agent_key, "read_file", tool_args)
        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments, meta=meta)
        assert result.allowed


# ---------------------------------------------------------------------------
# MCPVerifier — denial scenarios
# ---------------------------------------------------------------------------


class TestDenialScenarios:
    def test_constraint_violation(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        # Warrant allows /data/*, but call uses /etc/passwd
        tool_args = {"path": "/etc/passwd"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments, meta=meta)

        assert not result.allowed
        assert result.jsonrpc_error_code == -32001

    def test_wrong_tool(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        # Warrant covers read_file, but caller claims list_dir
        tool_args = {"path": "/data/"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "list_dir", tool_args)

        result = MCPVerifier(authorizer=authorizer).verify("list_dir", arguments, meta=meta)

        assert not result.allowed
        assert result.jsonrpc_error_code == -32001

    def test_malformed_warrant_base64(self, authorizer: Authorizer):
        meta = {"tenuo": {"warrant": "not-valid-base64!!!"}}
        result = MCPVerifier(authorizer=authorizer).verify("read_file", {"path": "/x"}, meta=meta)
        assert not result.allowed
        assert result.jsonrpc_error_code == -32001
        assert "Malformed warrant" in (result.denial_reason or "")

    def test_malformed_signature_base64(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
    ):
        meta = {
            "tenuo": {
                "warrant": simple_warrant.to_base64(),
                "signature": "!!!not-base64!!!",
            }
        }
        result = MCPVerifier(authorizer=authorizer).verify("read_file", {"path": "/data/f.txt"}, meta=meta)
        assert not result.allowed
        assert result.jsonrpc_error_code == -32001
        assert "Malformed signature" in (result.denial_reason or "")

    def test_malformed_approval_base64(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)
        meta["tenuo"]["approvals"] = ["!!!bad!!!"]

        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments, meta=meta)
        assert not result.allowed
        assert "Malformed approval" in (result.denial_reason or "")

    def test_untrusted_issuer(self, agent_key: SigningKey):
        # Authorizer trusts key_A, but warrant is signed by key_B
        trusted_key = SigningKey.generate()
        untrusted_issuer = SigningKey.generate()
        authorizer = Authorizer(trusted_roots=[trusted_key.public_key])

        warrant = Warrant.issue(
            untrusted_issuer,
            capabilities={"read_file": {}},
            holder=agent_key.public_key,
        )
        arguments, meta = _make_arguments(warrant, agent_key, "read_file", {"path": "/x"})
        result = MCPVerifier(authorizer=authorizer).verify("read_file", arguments, meta=meta)
        assert not result.allowed
        assert result.jsonrpc_error_code == -32001

    def test_verify_or_raise_raises_on_denial(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/etc/shadow"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)
        with pytest.raises(MCPAuthorizationError) as exc_info:
            MCPVerifier(authorizer=authorizer).verify_or_raise("read_file", arguments, meta=meta)
        assert exc_info.value.jsonrpc_error_code == -32001


# ---------------------------------------------------------------------------
# MCPVerifier — approval gate triggered
# ---------------------------------------------------------------------------


class TestApprovalGateTriggered:
    def test_observed_approval_is_not_an_actionable_jsonrpc_error(self):
        from types import SimpleNamespace

        result = _mcp_result_from_enforcement(
            SimpleNamespace(
                allowed=True,
                observed=True,
                error_type="approval_required",
                denial_reason="approval required",
                approval_metadata={},
            ),
            tool_name="transfer",
            clean_arguments={"amount": 100},
            constraints={},
            warrant_id="w-1",
        )

        assert result.allowed and result.observed
        assert result.jsonrpc_error_code is None
        assert not result.is_approval_required

    def test_gate_fires_returns_minus_32002(
        self,
        issuer_key: SigningKey,
        agent_key: SigningKey,
    ):
        approver_key = SigningKey.generate()
        authorizer = Authorizer(trusted_roots=[issuer_key.public_key])

        warrant = Warrant.issue(
            issuer_key,
            capabilities={"transfer": {}},
            holder=agent_key.public_key,
            approval_gates={"transfer": None},  # whole-tool gate
            required_approvers=[approver_key.public_key],
            min_approvals=1,
        )
        arguments, meta = _make_arguments(warrant, agent_key, "transfer", {"amount": 100})

        result = MCPVerifier(authorizer=authorizer).verify("transfer", arguments, meta=meta)

        assert not result.allowed
        assert result.is_approval_required
        assert result.jsonrpc_error_code == -32002
        assert result.denial_reason == "Approval required for tool 'transfer'"
        assert result.request_hash is not None, "request_hash must be populated from Rust"
        assert len(result.request_hash) > 0

    def test_gate_request_hash_in_jsonrpc_error(
        self,
        issuer_key: SigningKey,
        agent_key: SigningKey,
    ):
        approver_key = SigningKey.generate()
        authorizer = Authorizer(trusted_roots=[issuer_key.public_key])

        warrant = Warrant.issue(
            issuer_key,
            capabilities={"transfer": {}},
            holder=agent_key.public_key,
            approval_gates={"transfer": None},
            required_approvers=[approver_key.public_key],
            min_approvals=1,
        )
        arguments, meta = _make_arguments(warrant, agent_key, "transfer", {"amount": 100})

        result = MCPVerifier(authorizer=authorizer).verify("transfer", arguments, meta=meta)
        err = result.to_jsonrpc_error()
        assert err["code"] == -32002
        assert "data" in err
        assert err["data"]["request_hash"] == result.request_hash

    def test_gate_satisfied_with_valid_approval(
        self,
        issuer_key: SigningKey,
        agent_key: SigningKey,
    ):
        approver_key = SigningKey.generate()
        authorizer = Authorizer(trusted_roots=[issuer_key.public_key])

        warrant = Warrant.issue(
            issuer_key,
            capabilities={"transfer": {}},
            holder=agent_key.public_key,
            approval_gates={"transfer": None},
            required_approvers=[approver_key.public_key],
            min_approvals=1,
        )

        tool_args: Dict[str, Any] = {"amount": 100}

        # Build a real SignedApproval for this call using py_compute_request_hash
        from tenuo_core import ApprovalPayload

        request_hash = compute_request_hash(
            warrant.id, "transfer", tool_args, agent_key.public_key
        )
        now = int(time.time())
        payload = ApprovalPayload(
            request_hash=request_hash,
            nonce=os.urandom(16),
            external_id="test-approver",
            approved_at=now,
            expires_at=now + 300,
        )
        approval = SignedApproval.create(payload, approver_key)

        arguments, meta = _make_arguments(
            warrant, agent_key, "transfer", tool_args, approvals=[approval]
        )

        result = MCPVerifier(authorizer=authorizer).verify("transfer", arguments, meta=meta)

        assert result.allowed
        assert not result.is_approval_required


# ---------------------------------------------------------------------------
# MCPVerifier — with CompiledMcpConfig
# ---------------------------------------------------------------------------


class TestWithExtractionConfig:
    @pytest.fixture
    def mcp_config(self, tmp_path):
        """Write a minimal mcp-config.yaml and compile it."""
        from tenuo_core import CompiledMcpConfig, McpConfig

        yaml = tmp_path / "mcp.yaml"
        yaml.write_text(
            """
version: "1"
tools:
  read_file:
    description: "Read a file"
    constraints:
      path:
        from: body
        path: "path"
        required: true
      max_size:
        from: body
        path: "maxSize"
        type: integer
        default: 1048576
"""
        )
        return CompiledMcpConfig.compile(McpConfig.from_file(str(yaml)))

    def test_extraction_maps_field_names(
        self,
        authorizer: Authorizer,
        issuer_key: SigningKey,
        agent_key: SigningKey,
        mcp_config,
    ):
        from tenuo import Pattern, Range

        warrant = Warrant.issue(
            issuer_key,
            capabilities={"read_file": {"path": Pattern("/data/*"), "max_size": Range(max=10 * 1024 * 1024)}},
            holder=agent_key.public_key,
        )
        # Split-view: PoP covers raw wire args (camelCase); constraint
        # extraction runs server-side and renames maxSize → max_size.
        raw_body = {"path": "/data/log.txt", "maxSize": 2048}
        pop_sig = _encode_pop(warrant, agent_key, "read_file", raw_body)
        meta = {"tenuo": {"warrant": warrant.to_base64(), "signature": pop_sig}}

        result = MCPVerifier(authorizer=authorizer, config=mcp_config).verify(
            "read_file", raw_body, meta=meta
        )

        assert result.allowed, result.denial_reason
        # constraints should use the mapped name ("max_size" not "maxSize")
        assert "max_size" in result.constraints
        assert "path" in result.constraints

    def test_argument_carrier_is_removed_before_extraction(
        self,
        authorizer: Authorizer,
        issuer_key: SigningKey,
        agent_key: SigningKey,
        mcp_config,
    ):
        from tenuo import Pattern, Range

        warrant = Warrant.issue(
            issuer_key,
            capabilities={
                "read_file": {
                    "path": Pattern("/data/*"),
                    "max_size": Range(max=10 * 1024 * 1024),
                }
            },
            holder=agent_key.public_key,
        )
        tool_args = {"path": "/data/log.txt", "maxSize": 2048}
        arguments = _make_argument_carrier(
            warrant, agent_key, "read_file", tool_args
        )

        result = MCPVerifier(authorizer=authorizer, config=mcp_config).verify(
            "read_file", arguments
        )

        assert result.allowed, result.denial_reason
        assert result.clean_arguments == tool_args
        assert "_tenuo" not in result.constraints

    def test_extraction_error_returns_minus_32602(
        self,
        authorizer: Authorizer,
        issuer_key: SigningKey,
        agent_key: SigningKey,
        mcp_config,
    ):
        warrant = Warrant.issue(
            issuer_key,
            capabilities={"read_file": {}},
            holder=agent_key.public_key,
        )
        # Missing required 'path' field
        arguments, meta = _make_arguments(warrant, agent_key, "read_file", {"maxSize": 1024})

        result = MCPVerifier(authorizer=authorizer, config=mcp_config).verify(
            "read_file", arguments, meta=meta
        )

        assert not result.allowed
        assert result.jsonrpc_error_code == -32602

    def test_unknown_tool_in_config_returns_minus_32602(
        self,
        authorizer: Authorizer,
        issuer_key: SigningKey,
        agent_key: SigningKey,
        mcp_config,
    ):
        warrant = Warrant.issue(
            issuer_key,
            capabilities={"unknown_tool": {}},
            holder=agent_key.public_key,
        )
        arguments, meta = _make_arguments(
            warrant, agent_key, "unknown_tool", {"path": "/x"}
        )

        result = MCPVerifier(authorizer=authorizer, config=mcp_config).verify(
            "unknown_tool", arguments, meta=meta
        )

        assert not result.allowed
        assert result.jsonrpc_error_code == -32602

    def test_pop_parity_independent_of_config_on_client(
        self,
        authorizer: Authorizer,
        issuer_key: SigningKey,
        agent_key: SigningKey,
        mcp_config,
    ):
        """PoP byte parity holds when the client signs raw wire args even if
        the client has no CompiledMcpConfig loaded — the server extracts
        separately. This is the central invariant behind the split-view
        authorize path.
        """
        from tenuo import Pattern, Range

        warrant = Warrant.issue(
            issuer_key,
            capabilities={
                "read_file": {
                    "path": Pattern("/data/*"),
                    "max_size": Range(max=5000),
                }
            },
            holder=agent_key.public_key,
        )
        raw_body = {"path": "/data/log.txt", "maxSize": 2048}
        # Client has *no* config loaded; it just signs the raw wire args.
        pop_sig = _encode_pop(warrant, agent_key, "read_file", raw_body)
        meta = {"tenuo": {"warrant": warrant.to_base64(), "signature": pop_sig}}

        # Server has the config and performs extraction — PoP still verifies.
        result = MCPVerifier(authorizer=authorizer, config=mcp_config).verify(
            "read_file", raw_body, meta=meta
        )

        assert result.allowed, result.denial_reason


# ---------------------------------------------------------------------------
# verify_mcp_call standalone function
# ---------------------------------------------------------------------------


class TestVerifyMcpCall:
    def test_standalone_authorized(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)
        result = verify_mcp_call("read_file", arguments, authorizer=authorizer, meta=meta)
        assert result.allowed

    def test_standalone_denied(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        tool_args = {"path": "/etc/shadow"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)
        result = verify_mcp_call("read_file", arguments, authorizer=authorizer, meta=meta)
        assert not result.allowed

    def test_standalone_no_warrant(self, authorizer: Authorizer):
        result = verify_mcp_call("read_file", {"path": "/x"}, authorizer=authorizer)
        assert not result.allowed
        assert result.jsonrpc_error_code == -32001


# ---------------------------------------------------------------------------
# Unmapped-argument warning tests
# ---------------------------------------------------------------------------


class TestAllWireArgsArePopCovered:
    """Regression: every raw wire arg is covered by the PoP signature, regardless
    of whether an extraction mapping exists for it.

    Previously the server emitted an "unauthenticated arguments" warning for
    wire args not present in ``extraction.constraints`` because PoP used to
    cover only the extracted view. Under the split-view authorize path PoP
    covers the raw wire args directly, so this warning would always be
    incorrect — no warning should fire even when extras are present.
    """

    def test_no_unauthenticated_warning_when_extras_present(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
        caplog: pytest.LogCaptureFixture,
    ):
        from unittest.mock import MagicMock

        mock_config = MagicMock()
        mock_extraction = MagicMock()
        mock_extraction.constraints = {"path": "/data/f.txt"}
        mock_config.extract_constraints.return_value = mock_extraction

        verifier = MCPVerifier(authorizer=authorizer, config=mock_config)

        tool_args = {"path": "/data/f.txt", "dry_run": True, "format": "json"}
        _, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        import logging
        with caplog.at_level(logging.WARNING, logger="tenuo.mcp.server"):
            verifier.verify("read_file", tool_args, meta=meta)

        assert not any("unauthenticated" in r.message.lower() for r in caplog.records)

    def test_no_warning_when_all_args_mapped(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
        caplog: pytest.LogCaptureFixture,
    ):
        from unittest.mock import MagicMock

        mock_config = MagicMock()
        mock_extraction = MagicMock()
        mock_extraction.constraints = {"path": "/data/f.txt"}
        mock_config.extract_constraints.return_value = mock_extraction

        verifier = MCPVerifier(authorizer=authorizer, config=mock_config)

        tool_args = {"path": "/data/f.txt"}
        _, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        import logging
        with caplog.at_level(logging.WARNING, logger="tenuo.mcp.server"):
            verifier.verify("read_file", tool_args, meta=meta)

        assert not any("unauthenticated" in r.message.lower() for r in caplog.records)


# ---------------------------------------------------------------------------
# Nonce / replay-prevention tests
# ---------------------------------------------------------------------------


class TestNonceReplayPrevention:
    """Verify that MCPVerifier rejects replayed PoP signatures."""

    def test_replay_rejected_with_explicit_nonce_store(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        """Second call with the exact same PoP bytes is rejected."""
        from tenuo.nonce import NonceStore

        ns = NonceStore()
        verifier = MCPVerifier(authorizer=authorizer, nonce_store=ns)

        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        result1 = verifier.verify("read_file", arguments, meta=meta)
        assert result1.allowed

        result2 = verifier.verify("read_file", arguments, meta=meta)
        assert not result2.allowed
        assert "replay" in (result2.denial_reason or "").lower()
        assert result2.jsonrpc_error_code == -32001

    def test_no_replay_check_without_nonce_store(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
        monkeypatch: pytest.MonkeyPatch,
    ):
        """Without a nonce store, duplicate PoPs are accepted (stateless mode)."""
        from tenuo import nonce as nonce_mod
        monkeypatch.setattr(nonce_mod, "_default_store", None)

        verifier = MCPVerifier(authorizer=authorizer)

        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        result1 = verifier.verify("read_file", arguments, meta=meta)
        assert result1.allowed

        result2 = verifier.verify("read_file", arguments, meta=meta)
        assert result2.allowed

    def test_distinct_pops_both_admitted(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        """Two calls with different args produce distinct PoPs — both pass."""
        from tenuo.nonce import NonceStore

        ns = NonceStore()
        verifier = MCPVerifier(authorizer=authorizer, nonce_store=ns)

        args1 = {"path": "/data/a.txt"}
        arguments1, meta1 = _make_arguments(simple_warrant, agent_key, "read_file", args1)

        args2 = {"path": "/data/b.txt"}
        arguments2, meta2 = _make_arguments(simple_warrant, agent_key, "read_file", args2)

        result1 = verifier.verify("read_file", arguments1, meta=meta1)
        assert result1.allowed

        result2 = verifier.verify("read_file", arguments2, meta=meta2)
        assert result2.allowed

    def test_default_nonce_store_used_when_enabled(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
        monkeypatch: pytest.MonkeyPatch,
    ):
        """When enable_default_nonce_store() was called, MCPVerifier picks it up."""
        from tenuo.nonce import NonceStore
        from tenuo import nonce as nonce_mod

        default_ns = NonceStore()
        monkeypatch.setattr(nonce_mod, "_default_store", default_ns)

        verifier = MCPVerifier(authorizer=authorizer)

        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)

        result1 = verifier.verify("read_file", arguments, meta=meta)
        assert result1.allowed

        result2 = verifier.verify("read_file", arguments, meta=meta)
        assert not result2.allowed
        assert "replay" in (result2.denial_reason or "").lower()


# ---------------------------------------------------------------------------
# Control plane emission coverage tests
# ---------------------------------------------------------------------------


class TestControlPlaneEmissions:
    """Verify that MCPVerifier emits to the control plane on all paths."""

    def test_extraction_error_emits(self, authorizer: Authorizer):
        """Extraction failure (step 1) emits a deny event."""
        from unittest.mock import MagicMock

        mock_config = MagicMock()
        mock_config.extract_constraints.side_effect = ValueError("missing field 'path'")
        mock_cp = MagicMock()

        verifier = MCPVerifier(authorizer=authorizer, config=mock_config, control_plane=mock_cp)
        result = verifier.verify("read_file", {"path": "/x"}, meta={"tenuo": {}})

        assert not result.allowed
        mock_cp.emit_for_enforcement.assert_called_once()
        emitted = mock_cp.emit_for_enforcement.call_args
        assert emitted[0][0].allowed is False

    def test_missing_warrant_strict_emits(self, authorizer: Authorizer):
        """Missing warrant with require_warrant=True emits a deny event."""
        from unittest.mock import MagicMock

        mock_cp = MagicMock()
        verifier = MCPVerifier(authorizer=authorizer, control_plane=mock_cp)
        result = verifier.verify("read_file", {"path": "/x"})

        assert not result.allowed
        mock_cp.emit_for_enforcement.assert_called_once()

    def test_malformed_warrant_emits(self, authorizer: Authorizer):
        """Malformed warrant base64 emits a deny event."""
        from unittest.mock import MagicMock

        mock_cp = MagicMock()
        verifier = MCPVerifier(authorizer=authorizer, control_plane=mock_cp)
        result = verifier.verify(
            "read_file", {"path": "/x"},
            meta={"tenuo": {"warrant": "not-valid-base64!!!", "signature": "abc"}},
        )

        assert not result.allowed
        mock_cp.emit_for_enforcement.assert_called_once()

    def test_authorized_call_emits_allow(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ):
        """Successful authorization emits an allow event with chain_result."""
        from unittest.mock import MagicMock

        mock_cp = MagicMock()
        verifier = MCPVerifier(authorizer=authorizer, control_plane=mock_cp)

        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(simple_warrant, agent_key, "read_file", tool_args)
        result = verifier.verify("read_file", arguments, meta=meta)

        assert result.allowed
        mock_cp.emit_for_enforcement.assert_called_once()
        emitted = mock_cp.emit_for_enforcement.call_args
        assert emitted[0][0].allowed is True
        assert emitted[1].get("chain_result") is not None

    def test_mcp_result_clean_arguments_in_emission(
        self,
        authorizer: Authorizer,
    ):
        """emit_for_enforcement resolves clean_arguments for MCPVerificationResult."""
        from unittest.mock import MagicMock

        from tenuo.control_plane import ControlPlaneClient

        mcp_result = MCPVerificationResult(
            allowed=True,
            tool="read_file",
            clean_arguments={"path": "/data/f.txt"},
            constraints={"path": "/data/f.txt"},
        )

        mock_inner = MagicMock()
        client = ControlPlaneClient.__new__(ControlPlaneClient)
        client._inner = mock_inner

        client.emit_for_enforcement(mcp_result)

        mock_inner.emit_allow.assert_called_once()
        call_args = mock_inner.emit_allow.call_args
        arguments_json = call_args[0][7]
        assert arguments_json is not None
        assert "/data/f.txt" in arguments_json


class TestLatencyObserver:
    def test_early_denial_observes_end_to_end_latency(
        self, authorizer: Authorizer
    ) -> None:
        from unittest.mock import MagicMock, patch

        observed: list[tuple[MCPVerificationResult, int]] = []
        mock_cp = MagicMock()
        verifier = MCPVerifier(
            authorizer=authorizer,
            control_plane=mock_cp,
            latency_observer=lambda result, latency_us: observed.append(
                (result, latency_us)
            ),
        )

        with patch(
            "tenuo.mcp.server.time.perf_counter_ns",
            side_effect=[1_000_000, 6_000_000],
        ):
            result = verifier.verify("read_file", {"path": "/x"})

        assert not result.allowed
        assert observed == [(result, 5_000)]
        assert mock_cp.emit_for_enforcement.call_args.kwargs["latency_us"] == 5_000

    def test_authorized_call_observes_latency(
        self,
        authorizer: Authorizer,
        simple_warrant: Warrant,
        agent_key: SigningKey,
    ) -> None:
        from unittest.mock import MagicMock

        observer = MagicMock()
        verifier = MCPVerifier(
            authorizer=authorizer,
            control_plane=None,
            latency_observer=observer,
        )
        tool_args = {"path": "/data/f.txt"}
        arguments, meta = _make_arguments(
            simple_warrant, agent_key, "read_file", tool_args
        )

        result = verifier.verify("read_file", arguments, meta=meta)

        assert result.allowed
        observer.assert_called_once()
        observed_result, latency_us = observer.call_args.args
        assert observed_result == result
        assert observed_result is not result
        assert not hasattr(observed_result, "authorizer")
        assert not hasattr(observed_result, "presented_chain")
        assert latency_us >= 0

    def test_observer_failure_does_not_change_result_or_audit(
        self,
        authorizer: Authorizer,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        from unittest.mock import MagicMock

        def mutate_and_raise(result: MCPVerificationResult, latency_us: int) -> None:
            result.allowed = True
            result.clean_arguments["path"] = "/mutated"
            raise RuntimeError("metrics unavailable")

        observer = MagicMock(side_effect=mutate_and_raise)
        mock_cp = MagicMock()
        verifier = MCPVerifier(
            authorizer=authorizer,
            control_plane=mock_cp,
            latency_observer=observer,
        )

        result = verifier.verify("read_file", {"path": "/x"})

        assert not result.allowed
        assert result.clean_arguments == {"path": "/x"}
        observer.assert_called_once()
        mock_cp.emit_for_enforcement.assert_called_once()
        assert "Latency observer failed for 'read_file'" in caplog.text

    def test_falsey_callable_observer_is_invoked(
        self, authorizer: Authorizer
    ) -> None:
        class FalseyObserver:
            def __init__(self) -> None:
                self.calls = 0

            def __bool__(self) -> bool:
                return False

            def __call__(
                self, result: MCPVerificationResult, latency_us: int
            ) -> None:
                self.calls += 1

        observer = FalseyObserver()
        verifier = MCPVerifier(authorizer=authorizer, latency_observer=observer)

        verifier.verify("read_file", {"path": "/x"})

        assert observer.calls == 1



    @pytest.mark.parametrize("arguments,meta", [
        ([], None),
        ({"path": "/x"}, {"tenuo": []}),
        ({"path": "/x"}, {"tenuo": {"warrant": 42}}),
        ({"path": "/x"}, {"tenuo": {"approvals": "bad"}}),
        ({"path": "/x"}, {"tenuo": {"warrant": "bad-base64", "signature": "abc"}}),
    ])
    def test_malformed_inputs_are_observed_once(self, authorizer, arguments, meta):
        from unittest.mock import Mock

        observer = Mock()
        result = MCPVerifier(authorizer=authorizer, latency_observer=observer).verify(
            "read_file", arguments, meta=meta
        )
        assert not result.allowed
        observer.assert_called_once()
        assert observer.call_args.args[0] == result
        assert observer.call_args.args[1] >= 0

    def test_preprocessing_is_timed_but_telemetry_is_not(self, authorizer, monkeypatch):
        from unittest.mock import Mock
        import tenuo.mcp.server as server

        now = [1_000_000]
        monkeypatch.setattr(server.time, "perf_counter_ns", lambda: now[0])
        def extract(*args):
            now[0] += 7_000_000
            raise ValueError("missing path")
        def emit(*args, **kwargs):
            now[0] += 100_000_000
            raise RuntimeError("control plane unavailable")
        config = Mock()
        config.extract_constraints.side_effect = extract
        cp = Mock()
        cp.emit_for_enforcement.side_effect = emit
        observer = Mock()
        result = MCPVerifier(authorizer=authorizer, config=config, control_plane=cp,
                             latency_observer=observer).verify("read_file", {})
        assert not result.allowed
        observer.assert_called_once()
        assert observer.call_args.args[1] == 7_000
        assert cp.emit_for_enforcement.call_args.kwargs["latency_us"] == 7_000

    @pytest.mark.parametrize("require_warrant", [True, False])
    def test_nested_snapshot_mutation_is_isolated(self, authorizer, require_warrant):
        from unittest.mock import Mock

        cp = Mock()
        observations = []
        def observe(snapshot, latency_us):
            observations.append((cp.emit_for_enforcement.call_count, snapshot))
            snapshot.allowed = not snapshot.allowed
            snapshot.clean_arguments["nested"]["items"].append("changed")
            snapshot.constraints.clear()
            snapshot.denial_reason = "changed"
            raise RuntimeError("observer failed after mutation")
        args = {"nested": {"items": ["original"]}}
        observer = Mock(side_effect=observe)
        result = MCPVerifier(authorizer=authorizer, require_warrant=require_warrant,
                             control_plane=cp, latency_observer=observer).verify("read_file", args)
        observer.assert_called_once()
        assert len(observations) == 1
        emission_count, snapshot = observations[0]
        assert emission_count == 1
        assert not hasattr(snapshot, "authorizer")
        assert not hasattr(snapshot, "presented_chain")
        assert snapshot.allowed is require_warrant
        assert snapshot.clean_arguments["nested"]["items"] == ["original", "changed"]
        assert snapshot.denial_reason == "changed"
        assert result.allowed is (not require_warrant)
        assert result.clean_arguments == args == {"nested": {"items": ["original"]}}
        assert result.denial_reason != "changed"
        assert cp.emit_for_enforcement.call_args.args[0] is result

    def test_replay_and_verify_or_raise_observe_once(self, authorizer, simple_warrant, agent_key):
        from unittest.mock import Mock
        from tenuo.nonce import NonceStore

        observer = Mock()
        verifier = MCPVerifier(authorizer=authorizer, nonce_store=NonceStore(),
                               latency_observer=observer)
        args, meta = _make_arguments(simple_warrant, agent_key, "read_file", {"path": "/data/f"})
        assert verifier.verify_or_raise("read_file", args, meta=meta) == args
        with pytest.raises(MCPAuthorizationError):
            verifier.verify_or_raise("read_file", args, meta=meta)
        assert observer.call_count == 2
        assert [call.args[0].allowed for call in observer.call_args_list] == [True, False]

    def test_snapshot_failure_preserves_result_and_control_plane(self, authorizer, monkeypatch):
        from unittest.mock import Mock
        import tenuo.mcp.server as server

        original_copy = server.copy.deepcopy
        def copy_result(value, *args, **kwargs):
            if isinstance(value, dict) and "allowed" in value and "clean_arguments" in value:
                raise ValueError("cannot copy result")
            return original_copy(value, *args, **kwargs)
        monkeypatch.setattr(server.copy, "deepcopy", copy_result)
        cp, observer = Mock(), Mock()
        result = MCPVerifier(authorizer=authorizer, control_plane=cp,
                             latency_observer=observer).verify("read_file", {"path": "/x"})
        assert not result.allowed
        cp.emit_for_enforcement.assert_called_once()
        observer.assert_not_called()

    @pytest.mark.parametrize("approval_gate", [False, True])
    def test_enforcement_denials_keep_structured_details(self, issuer_key, agent_key, approval_gate):
        from unittest.mock import Mock
        from tenuo import Range

        kwargs = {}
        if approval_gate:
            kwargs = {"approval_gates": {"transfer": None},
                      "required_approvers": [SigningKey.generate().public_key], "min_approvals": 1}
        warrant = Warrant.issue(issuer_key, capabilities={"transfer": {"amount": Range(max=50)}},
                                holder=agent_key.public_key, **kwargs)
        args, meta = _make_arguments(warrant, agent_key, "transfer", {"amount": 25 if approval_gate else 100})
        observer = Mock()
        result = MCPVerifier(authorizer=Authorizer(trusted_roots=[issuer_key.public_key]),
                             latency_observer=observer).verify("transfer", args, meta=meta)
        assert not result.allowed
        assert result.jsonrpc_error_code == (-32002 if approval_gate else -32001)
        observer.assert_called_once()
        assert observer.call_args.args[0] == result
        assert observer.call_args.args[0] is not result
        assert not hasattr(observer.call_args.args[0], "presented_chain")
        if approval_gate:
            assert result.request_hash

    def test_control_plane_uses_full_duration_without_observer(self, authorizer, monkeypatch):
        from unittest.mock import Mock
        import tenuo.mcp.server as server

        ticks = iter([1_000_000, 4_000_000])
        monkeypatch.setattr(server.time, "perf_counter_ns", lambda: next(ticks))
        cp = Mock()
        result = MCPVerifier(authorizer=authorizer, control_plane=cp).verify("read_file", {})
        assert not result.allowed
        cp.emit_for_enforcement.assert_called_once()
        assert cp.emit_for_enforcement.call_args.kwargs["latency_us"] == 3_000

    def test_local_wrapper_forwards_observer_after_workspace_reload(self, authorizer, monkeypatch):
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import Mock
        from tenuo.local_cli.files import DocumentError

        # Test forwarding and the reload boundary on every platform without
        # relying on workspace writes, which only support macOS/Linux.
        authority = Mock()
        authority.snapshot.return_value = SimpleNamespace(authorizer=authorizer)
        authority.scope.return_value = nullcontext(authority.snapshot.return_value)
        monkeypatch.setattr("tenuo.local_cli.runtime.LocalAuthority", Mock(return_value=authority))
        observer = Mock()
        verifier = MCPVerifier.local(latency_observer=observer)
        result = verifier.verify("read_file", {})
        assert not result.allowed
        observer.assert_called_once()
        assert observer.call_args.args[0] == result
        observer.reset_mock()
        authority.scope.side_effect = DocumentError("trust unavailable")
        result = verifier.verify("read_file", {})
        assert not result.allowed and result.error_type == "configuration_error"
        observer.assert_not_called()
