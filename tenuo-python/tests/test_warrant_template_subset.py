"""Template subsets use the native list constraint, including delegation."""

import pytest

from tenuo import SigningKey, Subset, Warrant, WarrantTemplate
from tenuo.exceptions import MonotonicityError
from tenuo.local_cli.files import DocumentError
from tenuo.warrant_template import compile_constraint, constraint_document


def template(values):
    return WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {"edit": {"fixes": {"subset": values}}}})


@pytest.mark.parametrize("values", [["schema", "site"], [True, 2, "x"], []])
def test_subset_roundtrip(values):
    native = Subset(values)
    document = constraint_document(native)
    assert document == {"subset": values}
    assert repr(compile_constraint(document)) == repr(native)
    issuer, holder = SigningKey.generate(), SigningKey.generate()
    warrant = template(values).mint(issuer, holder.public_key)
    assert Warrant.from_bytes(warrant.to_bytes()).verify(bytes(issuer.public_key.to_bytes()))
    assert warrant.check_constraints("edit", {"fixes": values}) is None
    assert warrant.check_constraints("edit", {"fixes": []}) is None
    assert warrant.check_constraints("edit", {"fixes": ["outside"]}) is not None
    assert warrant.check_constraints("edit", {"fixes": "schema"}) is not None
    assert warrant.check_constraints("edit", {}) is not None


@pytest.mark.parametrize("value", [None, "schema", {"schema": True}, [None], [float("inf")], [2**54]])
def test_invalid_subset_reports_argument(value):
    with pytest.raises(DocumentError, match="capabilities.edit.fixes: subset needs"):
        template(value)


def test_subset_delegation_uses_native_narrowing():
    issuer, holder, child_holder = [SigningKey.generate() for _ in range(3)]
    parent = template(["schema", "site"]).mint(issuer, holder.public_key)
    child = (parent.grant_builder().holder(child_holder.public_key).ttl(60)
             .capability("edit", fixes=compile_constraint({"subset": ["schema"]})).grant(holder))
    assert child.check_constraints("edit", {"fixes": ["schema"]}) is None
    assert child.check_constraints("edit", {"fixes": ["site"]}) is not None
    with pytest.raises(MonotonicityError):
        (parent.grant_builder().holder(child_holder.public_key).ttl(60)
         .capability("edit", fixes=compile_constraint({"subset": ["outside"]})).grant(holder))


def test_optional_subset_stays_optional():
    key = SigningKey.generate()
    warrant = WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {
        "edit": {"fixes": {"optional": {"subset": ["schema"]}}}}}).mint(key, key.public_key)
    assert warrant.check_constraints("edit", {}) is None
    assert warrant.check_constraints("edit", {"fixes": ["outside"]}) is not None
