"""Composite template syntax preserves native matching and attenuation."""

import pytest

from tenuo import All, Not, OneOf, SigningKey, WarrantTemplate
from tenuo.exceptions import MonotonicityError
from tenuo.local_cli.files import DocumentError
from tenuo.warrant_template import compile_constraint, constraint_document


def template(value):
    return WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {"read": {"path": value}}})


def test_path_bound_and_exclusion_use_native_matching():
    key = SigningKey.generate()
    value = {"all": [{"subpath": "/workspace/public"}, {"not": {"regex": r"(^|/)\.env($|/)"}}]}
    warrant = template(value).mint(key, key.public_key)
    assert warrant.check_constraints("read", {"path": "/workspace/public/report"}) is None
    for path in ("/workspace/public/.env", "/workspace/public/../../etc/passwd", "/etc/passwd"):
        assert warrant.check_constraints("read", {"path": path}) is not None
    assert template(value).expanded()["capabilities"]["read"]["path"] == value


@pytest.mark.parametrize("value", [
    {"all": []}, {"all": "text"}, {"not": "x"}, {"all": [{"not": "x"}]},
    {"all": ["any", {"not": "x"}]}, {"all": ["bound", {"not": {"not": "x"}}]},
])
def test_invalid_or_unbounded_composites_refused(value):
    with pytest.raises(DocumentError, match="capabilities.read.path"):
        template(value)


def test_depth_limit_and_python_cycle_fail_before_native_recursion():
    value = "bound"
    for _ in range(32):
        value = {"all": [value]}
    assert compile_constraint(value).satisfies("bound")
    with pytest.raises(DocumentError, match="nesting exceeds 32"):
        template({"all": [value]})
    cycle = {"all": []}
    cycle["all"].append(cycle)
    with pytest.raises(DocumentError, match="nesting exceeds 32"):
        template(cycle)


def test_nested_shorthand_expands_and_optional_presence_is_preserved():
    value = {"optional": {"all": [["a", "b"], {"not": "b"}]}}
    compiled = template(value)
    assert compiled.expanded()["capabilities"]["read"]["path"] == {
        "optional": {"all": [{"one_of": ["a", "b"]}, {"not": {"exact": "b"}}]}}
    key = SigningKey.generate()
    warrant = compiled.mint(key, key.public_key)
    assert warrant.check_constraints("read", {}) is None
    assert warrant.check_constraints("read", {"path": "a"}) is None
    assert warrant.check_constraints("read", {"path": "b"}) is not None


def test_not_attenuation_remains_inverted():
    # Excluding more narrows the parent; excluding less widens it.
    parent = compile_constraint({"all": [["a", "b", "c"], {"not": ["c"]}]})
    narrower = compile_constraint({"all": [["a", "b", "c"], {"not": ["b", "c"]}]})
    parent.validate_attenuation(narrower)
    with pytest.raises(MonotonicityError):
        narrower.validate_attenuation(parent)
    assert narrower.satisfies("a") and not narrower.satisfies("b")


def test_composite_display_keeps_safe_native_fallback():
    native = All([OneOf(["a", "b"]), Not(OneOf(["b"]))])
    assert constraint_document(native) == repr(native)
