"""Per-run assignments only narrow existing template ceilings."""

import json
import os

import pytest
import yaml

from tenuo import SigningKey, WarrantTemplate
from tenuo.local_cli import main
from tenuo.local_cli.files import DocumentError, keygen
from tenuo.local_cli.warrants import load_chain
from tenuo.local_cli.workspace import Workspace


def template(value):
    return WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {"read": {"path": value}}})


@pytest.mark.parametrize("bound,value", [
    (["a", "b"], "a"), ({"subpath": "/workspace"}, "/workspace/report"),
    ({"pattern": "report-*"}, "report-1"), ({"regex": "^report-[0-9]+$"}, "report-2"),
    ({"all": [["a", "b"], {"not": "b"}]}, "a"),
    ({"exact": "a=b"}, "a=b"), (["any", "a,b", "true", "5"], "any"),
    (["any", "a,b", "true", "5"], "a,b"),
])
def test_narrowing_uses_core_and_keeps_original(bound, value):
    original = template(bound)
    before = original.document
    narrowed = original.narrow([f"read.path={value}"])
    key = SigningKey.generate()
    warrant = narrowed.mint(key, key.public_key)
    assert warrant.check_constraints("read", {"path": value}) is None
    assert warrant.check_constraints("read", {"path": value + "outside"}) is not None
    assert original.document == before
    assert narrowed.document["capabilities"]["read"]["path"] == {"exact": value}
    narrowed.document["capabilities"].clear()
    assert narrowed.document["capabilities"]


@pytest.mark.parametrize("optional", [False, True])
def test_narrowing_shared_argument_maps_keeps_display_and_authority_consistent(tmp_path, optional):
    rule = {"optional": ["a", "b"]} if optional else ["a", "b"]
    arguments = {"path": rule}
    source = {"version": 2, "ttl": "5m", "capabilities": {"read": arguments, "write": arguments}}
    original = WarrantTemplate(source)
    before = original.document
    narrowed = original.narrow(["read.path=a"])
    exact = {"optional": {"exact": "a"}} if optional else {"exact": "a"}
    assert narrowed.document["capabilities"] == {
        "read": {"path": exact}, "write": {"path": rule}}
    expanded_rule = {"optional": {"one_of": ["a", "b"]}} if optional else {"one_of": ["a", "b"]}
    assert narrowed.expanded()["capabilities"] == {
        "read": {"path": exact}, "write": {"path": expanded_rule}}
    assert original.document == before == source

    # The displayed document must mint the same authority as the in-memory
    # snapshot, including after YAML serialization and strict loading.
    path = tmp_path / "narrowed.yaml"
    path.write_text(yaml.safe_dump(narrowed.document))
    snapshots = [narrowed, WarrantTemplate(narrowed.document),
                 WarrantTemplate(narrowed.expanded()), WarrantTemplate.load(path)]
    key = SigningKey.generate()
    for snapshot in snapshots:
        warrant = snapshot.mint(key, key.public_key)
        assert warrant.check_constraints("read", {"path": "a"}) is None
        assert warrant.check_constraints("read", {"path": "b"}) is not None
        for value in ("a", "b"):
            assert warrant.check_constraints("write", {"path": value}) is None
        assert warrant.check_constraints("write", {"path": "outside"}) is not None
        assert (warrant.check_constraints("read", {}) is None) is optional
        assert (warrant.check_constraints("write", {}) is None) is optional
    original_warrant = original.mint(key, key.public_key)
    assert original_warrant.check_constraints("read", {"path": "b"}) is None
    assert original_warrant.check_constraints("write", {"path": "b"}) is None


@pytest.mark.parametrize("bound,value", [
    (["a", "b"], "c"), ({"subpath": "/workspace"}, "/workspace/../secret"),
    ({"all": [["a", "b"], {"not": "b"}]}, "b"),
    ("1..10", "5"), ({"subset": ["a", "b"]}, "a,b"),
])
def test_outside_or_wrong_typed_values_fail_closed(bound, value):
    original = template(bound)
    with pytest.raises(DocumentError, match="not a provable narrowing"):
        original.narrow([f"read.path={value}"])
    assert original.document["capabilities"]["read"]["path"] == bound


@pytest.mark.parametrize("assignments,message", [
    (["missing.path=a"], "not declared"), (["read.other=a"], "not declared"),
    (["read.path=a", "read.path=b"], "repeats"), (["read.path"], "tool.argument=value"),
    ([1], "tool.argument=value"), ("read.path=a", "list"),
])
def test_invalid_assignments_are_refused(assignments, message):
    with pytest.raises(DocumentError, match=message):
        template(["a", "b"]).narrow(assignments)


def test_wildcard_and_ambiguous_dotted_names_are_refused():
    with pytest.raises(DocumentError, match="bounded"):
        template("any").narrow(["read.path=a"])
    ambiguous = WarrantTemplate({"version": 2, "ttl": "5m", "capabilities": {
        "read.file": {"path": ["a"]}, "read": {"file.path": ["a"]}}})
    with pytest.raises(DocumentError, match="ambiguous"):
        ambiguous.narrow(["read.file.path=a"])


def test_optional_narrowing_does_not_require_presence():
    key = SigningKey.generate()
    narrowed = template({"optional": ["a", "b"]}).narrow(["read.path=a"])
    warrant = narrowed.mint(key, key.public_key)
    assert warrant.check_constraints("read", {}) is None
    assert warrant.check_constraints("read", {"path": "a"}) is None
    assert warrant.check_constraints("read", {"path": "b"}) is not None
    assert narrowed.document["capabilities"]["read"]["path"] == {"optional": {"exact": "a"}}


def test_narrowing_preserves_loaded_approver_snapshot(tmp_path, monkeypatch):
    _, public, _ = keygen(tmp_path / "approver")
    document = {"version": 2, "ttl": "5m", "capabilities": {"read": {"path": ["a", "b"]}},
                "approvals": {"keys": [public.name], "required": {"read": "always"}}}
    path = tmp_path / "template.yaml"
    path.write_text(yaml.safe_dump(document))
    original = WarrantTemplate.load(path)
    expected = original._approvers[0].to_bytes()
    public.unlink()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    narrowed = original.narrow(["read.path=a"])
    key = SigningKey.generate()
    warrant = narrowed.mint(key, key.public_key)
    assert warrant.required_approvers()[0].to_bytes() == expected
    assert warrant.approval_requirement("read", {"path": "a"}).requires_approval()


@pytest.mark.skipif(os.name != "posix", reason="local workspace updates require macOS or Linux")
@pytest.mark.parametrize("is_request", [False, True])
def test_cli_issues_narrowed_values_and_failed_overrides_write_nothing(tmp_path, capsys, is_request):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    document = {"version": 2, "ttl": "5m", "capabilities": {"read": {
        "path": {"subpath": "/workspace"}, "format": ["json", "text"]}}}
    if is_request:
        document.update(kind="warrant-request", holder="agent")
    path = tmp_path / "request.yaml"
    path.write_text(yaml.safe_dump(document))
    original_bytes = path.read_bytes()
    prefix = ["--home", str(workspace.path), "--json", "warrant", "issue"]
    source = ["--request", str(path)] if is_request else ["--template", str(path), "--holder", "agent"]
    out = tmp_path / "issued.warrant"
    assert main([*prefix, *source, "--set", "read.path=/workspace/report", "--set", "read.format=json", "--out", str(out)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["warrant"]["verified"] is True
    warrant = load_chain(out)[-1]
    assert warrant.check_constraints("read", {"path": "/workspace/report", "format": "json"}) is None
    assert warrant.check_constraints("read", {"path": "/workspace/other", "format": "json"}) is not None
    before = set((workspace.path / "warrants").iterdir())
    refused = tmp_path / "refused.warrant"
    assert main([*prefix, *source, "--set", "read.path=/secret", "--out", str(refused)]) == 1
    assert not refused.exists() and set((workspace.path / "warrants").iterdir()) == before
    assert path.read_bytes() == original_bytes


@pytest.mark.skipif(os.name != "posix", reason="local workspace updates require macOS or Linux")
def test_cli_delegation_checks_template_and_parent_ceilings(tmp_path, capsys):
    from tenuo.local_cli.warrants import encode_chain, issue

    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    parent = issue(workspace, template(["a", "b"]), workspace.public_key("agent"))
    parent_file = tmp_path / "parent.warrant"
    parent_file.write_text(encode_chain(parent))
    data = {"version": 2, "ttl": "1m", "capabilities": {"read": {"path": ["a", "b", "c"]}}}
    path = tmp_path / "child.yaml"
    path.write_text(yaml.safe_dump(data))
    args = ["--home", str(workspace.path), "--json", "warrant", "issue", "--template", str(path),
            "--holder", "agent", "--from", str(parent_file)]
    out = tmp_path / "child.warrant"
    assert main([*args, "--set", "read.path=a", "--out", str(out)]) == 0
    capsys.readouterr()
    chain = load_chain(out)
    workspace.authorizer().verify_chain(chain)
    assert len(chain) == 2 and chain[-1].check_constraints("read", {"path": "a"}) is None
    before = set((workspace.path / "warrants").iterdir())
    for value in ("c", "d"):
        refused = tmp_path / f"refused-{value}.warrant"
        assert main([*args, "--set", f"read.path={value}", "--out", str(refused)]) == 1
        assert not refused.exists()
    assert set((workspace.path / "warrants").iterdir()) == before
