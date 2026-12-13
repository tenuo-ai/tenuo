"""
Trust Cliff Tests - Closed-World Constraint Semantics

Tests the "Trust Cliff" behavior:
1. No constraints → OPEN (any arguments allowed)
2. ≥1 constraint → CLOSED (unknown arguments rejected)
3. _allow_unknown: True → Explicit opt-out
4. Wildcard() → Allow any value for specific field
5. Non-inheritance during attenuation
"""

import pytest

from tenuo import (
    Cidr,
    Exact,
    Pattern,
    Range,
    SigningKey,
    UrlPattern,
    Warrant,
    Wildcard,
)


@pytest.fixture
def keypair():
    """Generate a fresh keypair for each test."""
    return SigningKey.generate()


class TestTrustCliffBasics:
    """Tests for basic trust cliff behavior."""

    def test_no_constraints_allows_any_arguments(self, keypair):
        """Rule 1: Empty constraint set allows any arguments."""
        warrant = (
            Warrant.mint_builder()
            .tool("api_call")  # No constraints
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Any arguments should pass
        args = {"url": "https://any.com", "timeout": 999, "random_field": "anything"}
        assert warrant.check_constraints("api_call", args) is None

    def test_one_constraint_blocks_unknown_fields(self, keypair):
        """Rule 2: Once any constraint is defined, unknown fields are rejected."""
        warrant = (
            Warrant.mint_builder()
            .capability("api_call", url=Pattern("https://api.example.com/*"))
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Unknown field 'timeout' should be blocked
        args = {"url": "https://api.example.com/v1", "timeout": 30}
        assert warrant.check_constraints("api_call", args) is not None

        # Detailed error check
        reason = warrant.check_constraints("api_call", args)
        assert "unknown field not allowed" in reason
        assert "zero-trust" in reason

    def test_known_fields_still_pass(self, keypair):
        """Verify constrained fields still work when satisfied."""
        warrant = (
            Warrant.mint_builder()
            .capability("api_call", url=Pattern("https://api.example.com/*"))
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Only the constrained field - should pass
        args = {"url": "https://api.example.com/v1"}
        assert warrant.check_constraints("api_call", args) is None


class TestAllowUnknownOptOut:
    """Tests for _allow_unknown: True opt-out."""

    def test_allow_unknown_permits_unconstrained_fields(self, keypair):
        """Rule 3: _allow_unknown: True explicitly opts out of closed-world."""
        warrant = (
            Warrant.mint_builder()
            .capability(
                "api_call",
                {
                    "url": Pattern("https://api.example.com/*"),
                    "_allow_unknown": True,
                },
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Unknown fields should now pass
        args = {"url": "https://api.example.com/v1", "timeout": 30, "retries": 5}
        assert warrant.check_constraints("api_call", args) is None

    def test_allow_unknown_still_enforces_defined_constraints(self, keypair):
        """_allow_unknown doesn't skip validation of defined constraints."""
        warrant = (
            Warrant.mint_builder()
            .capability(
                "api_call",
                {
                    "url": Pattern("https://api.example.com/*"),
                    "_allow_unknown": True,
                },
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Unknown field OK, but defined constraint must still be satisfied
        args = {"url": "https://evil.com/attack", "timeout": 30}
        assert warrant.check_constraints("api_call", args) is not None


class TestConstraintDiagnostics:
    """Core-owned structured diagnostics exposed through Python."""

    def test_reports_all_field_failures_without_values(self, keypair):
        warrant = (
            Warrant.mint_builder()
            .capability(
                "transfer",
                amount=Range(0, 200),
                currency=Exact("USD"),
                memo=Wildcard(),
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        diagnostics = warrant.diagnose_constraints(
            "transfer",
            {"amount": 300, "z_extra": "secret-z", "a_extra": "secret-a"},
        )

        assert diagnostics == {
            "closed_world": True,
            "violations": [
                {
                    "field": "a_extra",
                    "kind": "unknown_field",
                    "reason": "unknown field not allowed (zero-trust mode)",
                },
                {
                    "field": "z_extra",
                    "kind": "unknown_field",
                    "reason": "unknown field not allowed (zero-trust mode)",
                },
                {
                    "field": "amount",
                    "kind": "constraint_mismatch",
                    "reason": "value is above the allowed maximum",
                },
                {
                    "field": "currency",
                    "kind": "missing_required",
                    "reason": "missing required argument",
                },
                {
                    "field": "memo",
                    "kind": "missing_required",
                    "reason": "missing required argument",
                },
            ],
        }
        assert "secret-a" not in repr(diagnostics)
        assert "secret-z" not in repr(diagnostics)

    def test_allow_unknown_is_reported_as_open(self, keypair):
        warrant = (
            Warrant.mint_builder()
            .capability(
                "api_call",
                {"url": Pattern("https://api.example.com/*"), "_allow_unknown": True},
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        diagnostics = warrant.diagnose_constraints(
            "api_call", {"url": "https://api.example.com/v1", "extra": 1}
        )
        assert diagnostics == {"closed_world": False, "violations": []}

    def test_tool_denial_is_structured(self, keypair):
        warrant = Warrant.mint_builder().tool("read").mint(keypair)

        diagnostics = warrant.diagnose_constraints("write", {})
        assert diagnostics["closed_world"] is False
        assert diagnostics["violations"][0]["kind"] == "tool_not_authorized"
        assert diagnostics["violations"][0]["field"] == "tool"

    def test_invalid_network_values_are_redacted_and_aggregated(self, keypair):
        warrant = (
            Warrant.mint_builder()
            .capability(
                "connect",
                ip=Cidr("10.0.0.0/8"),
                url=UrlPattern("https://*.example.com/*"),
                required=Exact("present"),
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )
        invalid_ip = "secret-invalid-ip"
        invalid_url = "secret invalid url"

        diagnostics = warrant.diagnose_constraints(
            "connect",
            {"ip": invalid_ip, "url": invalid_url},
        )

        assert [item["kind"] for item in diagnostics["violations"]] == [
            "constraint_mismatch",
            "missing_required",
            "constraint_mismatch",
        ]
        assert invalid_ip not in repr(diagnostics)
        assert invalid_url not in repr(diagnostics)

class TestWildcardVsAllowUnknown:
    """Tests for Wildcard() vs _allow_unknown difference."""

    def test_wildcard_allows_any_value_for_specific_field(self, keypair):
        """Rule 4: Wildcard() allows any value for a specific field."""
        warrant = (
            Warrant.mint_builder()
            .capability("api_call", url=Pattern("https://api.example.com/*"), timeout=Wildcard())
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # timeout can be any value
        args = {"url": "https://api.example.com/v1", "timeout": 999999}
        assert warrant.check_constraints("api_call", args) is None

    def test_wildcard_does_not_allow_other_unknown_fields(self, keypair):
        """Wildcard() for one field doesn't open others."""
        warrant = (
            Warrant.mint_builder()
            .capability("api_call", url=Pattern("https://api.example.com/*"), timeout=Wildcard())
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # 'retries' is still unknown and should be blocked
        args = {"url": "https://api.example.com/v1", "timeout": 30, "retries": 5}
        assert warrant.check_constraints("api_call", args) is not None

    def test_wildcard_with_other_constraints(self, keypair):
        """Wildcard() works alongside other constraint types."""
        warrant = (
            Warrant.mint_builder()
            .capability(
                "api_call", url=Pattern("https://api.example.com/*"), timeout=Wildcard(), retries=Range.max_value(3)
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # All fields constrained - should pass
        args = {"url": "https://api.example.com/v1", "timeout": 9999, "retries": 2}
        assert warrant.check_constraints("api_call", args) is None

        # retries exceeds range - should fail
        args_bad = {"url": "https://api.example.com/v1", "timeout": 30, "retries": 10}
        assert warrant.check_constraints("api_call", args_bad) is not None


class TestAllowUnknownInheritance:
    """Tests for _allow_unknown non-inheritance during attenuation."""

    def test_allow_unknown_not_inherited(self, keypair):
        """Rule 5: _allow_unknown is NOT inherited during attenuation."""
        parent = (
            Warrant.mint_builder()
            .capability(
                "api_call",
                {
                    "url": Pattern("https://*"),
                    "_allow_unknown": True,
                },
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Child doesn't set _allow_unknown → defaults to closed
        child = (
            parent.grant_builder()
            .capability("api_call", url=Pattern("https://api.example.com/*"))
            .holder(keypair.public_key)
            .ttl(300)
            .grant(keypair)
        )

        # Parent allows unknown fields
        parent_args = {"url": "https://any.com/path", "unknown_field": True}
        assert parent.check_constraints("api_call", parent_args) is None

        # Child blocks unknown fields
        child_args = {"url": "https://api.example.com/v1", "unknown_field": True}
        assert child.check_constraints("api_call", child_args) is not None

    def test_child_can_explicitly_set_allow_unknown(self, keypair):
        """Child can explicitly set _allow_unknown: True if parent also has it."""
        parent = (
            Warrant.mint_builder()
            .capability(
                "api_call",
                {
                    "url": Pattern("https://*"),
                    "_allow_unknown": True,
                },
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Child explicitly sets _allow_unknown
        child = (
            parent.grant_builder()
            .capability(
                "api_call",
                {
                    "url": Pattern("https://api.example.com/*"),
                    "_allow_unknown": True,
                },
            )
            .holder(keypair.public_key)
            .ttl(300)
            .grant(keypair)
        )

        # Child should allow unknown fields
        args = {"url": "https://api.example.com/v1", "unknown_field": True}
        assert child.check_constraints("api_call", args) is None


class TestEdgeCases:
    """Edge cases and corner scenarios."""

    def test_multiple_tools_independent_constraints(self, keypair):
        """Each tool has its own constraint set."""
        warrant = (
            Warrant.mint_builder()
            .capability("read_file", path=Pattern("/data/*"))
            .capability(
                "write_file",
                {
                    "path": Pattern("/output/*"),
                    "_allow_unknown": True,
                },
            )
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # read_file is closed (no _allow_unknown)
        read_args = {"path": "/data/file.txt", "encoding": "utf-8"}
        assert warrant.check_constraints("read_file", read_args) is not None

        # write_file is open (_allow_unknown: True)
        write_args = {"path": "/output/file.txt", "encoding": "utf-8"}
        assert warrant.check_constraints("write_file", write_args) is None

    def test_empty_args_with_constraints(self, keypair):
        """Empty args should fail if constraints require fields."""
        warrant = (
            Warrant.mint_builder()
            .capability("api_call", url=Pattern("https://api.example.com/*"))
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # Empty args - missing required 'url'
        args = {}
        assert warrant.check_constraints("api_call", args) is not None

        reason = warrant.check_constraints("api_call", args)
        assert "missing required argument" in reason

    def test_constraint_value_type_mismatch(self, keypair):
        """Test handling of type mismatch (string pattern vs number)."""
        warrant = (
            Warrant.mint_builder()
            .capability("api_call", count=Range.max_value(10))
            .holder(keypair.public_key)
            .ttl(3600)
            .mint(keypair)
        )

        # String value for Range constraint - should fail
        args = {"count": "five"}
        assert warrant.check_constraints("api_call", args) is not None
