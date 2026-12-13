"""Application extensions are signed metadata, not capabilities or approval policy."""

import pytest

from tenuo import SigningKey, Warrant
from tenuo._enforcement import enforce_tool_call
from tenuo.approval import ApprovalRequired
from tenuo.exceptions import DeserializationError, PayloadTooLarge, ValidationError


def root(key):
    return Warrant.mint_builder().capability("read", {}).holder(key.public_key)


@pytest.mark.parametrize("issuer", [False, True])
def test_mint_extensions_round_trip_and_signature(issuer):
    key = SigningKey.generate()
    builder = root(key)
    if issuer:
        builder = Warrant.mint_builder().issuer().issuable_tools(["read"]).holder(key.public_key)
    warrant = builder.extension("example.subject", b"old").extension("example.subject", b"guest-1\x00\xff").mint(key)
    decoded = Warrant.from_bytes(warrant.to_bytes())
    assert decoded.extensions()["example.subject"] == b"guest-1\x00\xff"
    assert decoded.verify(key.public_key.to_bytes())
    original = bytes(warrant.to_bytes())
    altered = original.replace(b"example.subject", b"example.changed")
    assert altered != original
    with pytest.raises(DeserializationError, match="invalid warrant signature"):
        Warrant.from_bytes(altered)


@pytest.mark.parametrize("method", ["grant_builder", "attenuate_builder"])
def test_child_metadata_is_signed_by_child_issuer_and_not_inherited(method):
    issuer, holder, child_holder = [SigningKey.generate() for _ in range(3)]
    parent = root(holder).extension("example.parent", b"root fact").mint(issuer)
    builder = getattr(parent, method)()
    if method == "grant_builder":
        child = (
            builder.capability("read", {})
            .holder(child_holder.public_key)
            .extension("example.subject", b"guest")
            .ttl(60)
            .grant(holder)
        )
    else:
        builder.with_capability("read", {})
        builder.with_holder(child_holder.public_key)
        builder.with_ttl(60)
        assert builder.extension("example.subject", b"guest") is builder
        child = builder.delegate(holder)
    assert child.extensions() == {"example.subject": b"guest"}
    assert child.verify(holder.public_key.to_bytes())
    assert not child.verify(issuer.public_key.to_bytes())
    result = enforce_tool_call(
        "write",
        {},
        child.bind(child_holder),
        trusted_roots=[issuer.public_key],
        warrant_chain=[parent],
    )
    assert not result.allowed
    assert result.error_type == "tool_not_allowed"


@pytest.mark.parametrize("name", ["tenuo.approval_gates", "tenuo.future"])
def test_reserved_keys_rejected_at_both_python_and_native_boundaries(name):
    key = SigningKey.generate()
    parent = root(key).mint(key)
    with pytest.raises(ValidationError, match="reserved"):
        root(key).extension(name, b"bad")
    with pytest.raises(ValidationError, match="reserved"):
        parent.grant_builder().extension(name, b"bad")
    with pytest.raises(ValidationError, match="reserved"):
        Warrant.issue(key, capabilities={"read": {}}, extensions={name: b"bad"})
    with pytest.raises(ValidationError, match="reserved"):
        parent.grant_builder()._rust_builder.with_extension(name, b"bad")


@pytest.mark.parametrize("key,value", [(1, b"x"), ("example.x", "text"), ("example.x", [1, 2])])
def test_metadata_requires_string_keys_and_bytes(key, value):
    signer = SigningKey.generate()
    with pytest.raises(TypeError):
        root(signer).extension(key, value)
    with pytest.raises(TypeError):
        root(signer).mint(signer).grant_builder().extension(key, value)


@pytest.mark.parametrize("key,value", [("k" * 256, b"x"), ("example.large", b"x" * 8193)], ids=["key", "value"])
def test_core_extension_size_limits_remain_enforced(key, value):
    signer = SigningKey.generate()
    with pytest.raises(ValidationError):
        root(signer).extension(key, value).mint(signer)
    parent = root(signer).mint(signer)
    with pytest.raises(ValidationError):
        parent.grant_builder().capability("read", {}).extension(key, value).ttl(60).grant(signer)


def test_custom_metadata_cannot_add_tools_or_remove_inherited_approval_gates():
    key, approver = SigningKey.generate(), SigningKey.generate()
    parent = (
        root(key)
        .required_approvers([approver.public_key])
        .approval_gates({"read": None})
        .extension("example.root", b"fact")
        .mint(key)
    )
    child = parent.grant_builder().capability("read", {}).ttl(60).extension("write", b"allowed").grant(key)
    assert "tenuo.approval_gates" in parent.extensions()
    assert "tenuo.approval_gates" in child.extensions()
    with pytest.raises(ApprovalRequired):
        enforce_tool_call("read", {}, child.bind(key), trusted_roots=[key.public_key], warrant_chain=[parent])
    result = enforce_tool_call("write", {}, child.bind(key), trusted_roots=[key.public_key], warrant_chain=[parent])
    assert not result.allowed
    assert result.error_type == "tool_not_allowed"


def test_native_issuer_rejects_reserved_extensions():
    key = SigningKey.generate()
    with pytest.raises(ValidationError, match="reserved"):
        Warrant.issue_issuer(["read"], key, extensions={"tenuo.approval_gates": b"bad"})


def test_mint_preview_shows_metadata_without_exposing_mutable_builder_state():
    key = SigningKey.generate()
    builder = root(key).extension("example.subject", b"guest")
    preview = builder.preview()
    assert preview["extensions"] == {"example.subject": b"guest"}
    preview["extensions"].clear()
    assert builder.mint(key).extensions()["example.subject"] == b"guest"


def test_extension_count_includes_inherited_approval_gate():
    key, approver = SigningKey.generate(), SigningKey.generate()
    parent = root(key).required_approvers([approver.public_key]).approval_gates({"read": None}).mint(key)
    builder = parent.grant_builder().capability("read", {}).ttl(60)
    for index in range(63):
        builder.extension(f"example.{index}", b"")
    assert len(builder.grant(key).extensions()) == 64
    builder.extension("example.extra", b"")
    with pytest.raises(ValidationError, match="extensions count"):
        builder.grant(key)


@pytest.mark.parametrize("method", ["mint", "grant", "delegate"])
@pytest.mark.parametrize("count,value", [(8, b"\x00"), (9, b"x")])
def test_total_encoded_size_is_checked_before_returning_warrant(method, count, value):
    key = SigningKey.generate()
    if method == "mint":
        builder = root(key)
    else:
        parent = root(key).mint(key)
        if method == "grant":
            builder = parent.grant_builder().capability("read", {}).ttl(60)
        else:
            builder = parent.attenuate_builder()
            builder.with_capability("read", {})
            builder.with_ttl(60)
    for index in range(count):
        builder.extension(f"example.{index}", value * 8192)
    with pytest.raises(PayloadTooLarge):
        getattr(builder, method)(key)
