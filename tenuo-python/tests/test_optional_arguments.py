"""Arguments a call may leave out: warrant builders, delegation and YAML templates."""

import pytest

from tenuo import Range, SigningKey, Subpath, Warrant, WarrantTemplate, Wildcard
from tenuo.local_cli.files import DocumentError


def _warrant(key, **constraints):
    return Warrant.mint_builder().holder(key.public_key).ttl(600).capability("read", **constraints).mint(key)


def test_an_optional_argument_may_be_omitted_but_is_checked_when_supplied():
    key = SigningKey.generate()
    warrant = _warrant(key, path=Subpath("/data"), head=Range(None, 200), _optional=["head"])
    assert warrant.optional_fields("read") == ["head"]
    assert sorted(warrant.capabilities["read"]) == ["head", "path"], "the reserved key is not an argument"
    assert warrant.check_constraints("read", {"path": "/data/a"}) is None
    assert warrant.check_constraints("read", {"path": "/data/a", "head": 200}) is None
    assert warrant.check_constraints("read", {"path": "/data/a", "head": 201}) is not None
    assert warrant.check_constraints("read", {"path": "/data/a", "head": None}) is not None, "null is a value, not an omission"
    assert warrant.check_constraints("read", {"head": 1}) is not None, "path is still required"
    assert warrant.check_constraints("read", {"path": "/data/a", "other": 1}) is not None, "unlisted arguments stay refused"


@pytest.mark.parametrize("value", ["head", ["missing"], [1], 5, {"head": True}])
def test_a_malformed_optional_list_is_refused(value):
    key = SigningKey.generate()
    with pytest.raises(Exception, match="_optional"):
        _warrant(key, path=Subpath("/data"), head=Wildcard(), _optional=value)


def test_delegation_can_make_an_optional_argument_required_but_not_the_reverse():
    root, agent, worker = SigningKey.generate(), SigningKey.generate(), SigningKey.generate()
    parent = (
        Warrant.mint_builder().holder(agent.public_key).ttl(600)
        .capability("read", path=Subpath("/data"), head=Range(None, 200), _optional=["head"])
        .mint(root)
    )
    stricter = (
        parent.grant_builder().holder(worker.public_key).ttl(60)
        .capability("read", path=Subpath("/data"), head=Range(None, 100))
        .grant(agent)
    )
    assert stricter.optional_fields("read") == []
    assert stricter.check_constraints("read", {"path": "/data/a"}) is not None, "head is now required"
    kept = (
        parent.grant_builder().holder(worker.public_key).ttl(60)
        .capability("read", path=Subpath("/data"), head=Range(None, 100), _optional=["head"])
        .grant(agent)
    )
    assert kept.check_constraints("read", {"path": "/data/a"}) is None

    required = (
        Warrant.mint_builder().holder(agent.public_key).ttl(600)
        .capability("read", path=Subpath("/data"), head=Range(None, 200))
        .mint(root)
    )
    with pytest.raises(Exception):
        (
            required.grant_builder().holder(worker.public_key).ttl(60)
            .capability("read", path=Subpath("/data"), head=Range(None, 200), _optional=["head"])
            .grant(agent)
        )


def _template(capabilities):
    return WarrantTemplate({"version": 2, "ttl": "30m", "capabilities": capabilities})


def test_a_template_marks_an_argument_optional():
    template = _template({"read": {"path": {"subpath": "/data"}, "head": {"optional": "..200"}, "mode": {"optional": ["r", "rb"]}}})
    warrant = template.mint(SigningKey.generate(), SigningKey.generate().public_key)
    assert warrant.optional_fields("read") == ["head", "mode"]
    assert warrant.check_constraints("read", {"path": "/data/a"}) is None
    assert warrant.check_constraints("read", {"path": "/data/a", "head": 5, "mode": "r"}) is None
    assert warrant.check_constraints("read", {"path": "/data/a", "mode": "w"}) is not None
    assert template.expanded()["capabilities"]["read"]["head"] == {"optional": {"range": {"max": 200}}}
    assert template.capability_arguments("read")["_optional"] == ["head", "mode"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"head": {"optional": {"optional": "..200"}}},
        {"head": {"optional": None}},
        {"_optional": "any"},
        {"_allow_unknown": "any"},
    ],
)
def test_a_template_refuses_nested_optional_and_reserved_names(arguments):
    with pytest.raises(DocumentError):
        _template({"read": {"path": {"subpath": "/data"}, **arguments}})


def test_review_marks_optional_arguments_in_a_template_and_an_issued_warrant():
    from tenuo.local_cli.review import review_chain, review_template

    template = _template({"read": {"path": {"subpath": "/data"}, "head": {"optional": "..200"}}})
    assert review_template(template)["allows"]["read"]["head"].startswith("optional: ")
    warrant = template.mint(SigningKey.generate(), SigningKey.generate().public_key)
    assert review_chain([warrant])["allows"]["read"]["head"].startswith("optional: ")
