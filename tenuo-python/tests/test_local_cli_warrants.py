"""CLI issuance, inspection, full-chain transport and native revocation."""

import base64
import json
import time

import pytest
import yaml

from tenuo import Authorizer, SigningKey, WarrantTemplate
from tenuo.local_cli import main
from tenuo.local_cli.files import DocumentError, fingerprint, keygen, update_revocations
from tenuo.local_cli.warrants import describe, encode_chain, issue, load_chain, reissue
from tenuo.local_cli.workspace import Workspace


@pytest.fixture
def setup(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    document = {"version": 2, "ttl": "30m", "capabilities": {"get_order": {"order_id": "any"}}}
    path = tmp_path / "orders.yaml"
    path.write_text(yaml.safe_dump(document))
    return workspace, path


def test_a06_cli_issue_show_list_verify_revoke(setup, capsys):
    workspace, path = setup
    prefix = ["--home", str(workspace.path), "--json"]
    assert main([*prefix, "warrant", "issue", "--template", str(path), "--holder", "agent"]) == 0
    result = json.loads(capsys.readouterr().out)
    wid = result["warrant"]["id"]
    assert result["warrant"]["verified"] is True
    assert load_chain(result["files"][0])[-1].id == wid
    assert main([*prefix, "warrant", "show", "--id", wid]) == 0
    # show decodes without checking trust, so it makes no claim either way.
    assert "verified" not in json.loads(capsys.readouterr().out)["warrant"]
    assert main([*prefix, "warrant", "verify", "--id", wid]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert main([*prefix, "revocations", "add", "--id", wid]) == 0
    capsys.readouterr()
    assert main([*prefix, "warrant", "verify", "--id", wid]) == 3
    assert json.loads(capsys.readouterr().out)["valid"] is False
    assert main([*prefix, "warrant", "list"]) == 0
    listed = json.loads(capsys.readouterr().out)["warrants"][0]
    assert (listed["verified"], listed["verification_error"]) == (False, "revoked")


def test_a07_delegation_transports_full_chain_and_never_widens(setup):
    workspace, path = setup
    root = issue(workspace, WarrantTemplate.load(path), workspace.public_key("agent"))
    child_holder = SigningKey.generate()
    document = {"version": 2, "ttl": "10m", "capabilities": {"get_order": {"order_id": "A-1001"}}}
    child = issue(workspace, WarrantTemplate(document), child_holder.public_key, parent=root)
    encoded = encode_chain(child)
    from tenuo.local_cli.warrants import decode_chain

    assert [w.id for w in decode_chain(encoded)] == [w.id for w in child]
    workspace.authorizer().verify_chain(child)
    document["capabilities"]["delete_order"] = {"order_id": "any"}
    with pytest.raises(Exception):
        issue(workspace, WarrantTemplate(document), child_holder.public_key, parent=root)
    with pytest.raises(Exception):
        workspace.authorizer().verify_chain([child[-1]])
    update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [root[-1].id])
    with pytest.raises(Exception):
        workspace.authorizer().verify_chain(child)


def test_a03_request_mints_using_only_recipient_public_key(setup, capsys):
    workspace, path = setup
    data = yaml.safe_load(path.read_text())
    data.update(kind="warrant-request", holder="agent", reason="Check an order")
    path.write_text(yaml.safe_dump(data))
    (workspace.path / "keys/agent.key").unlink()
    assert main(["--home", str(workspace.path), "--json", "warrant", "issue", "--request", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["warrant"]["holder"]


def test_a08_show_decodes_without_trust_and_verify_fails_without_it(setup, capsys):
    workspace, path = setup
    chain = issue(workspace, WarrantTemplate.load(path), workspace.public_key("agent"))
    warrant_path = path.with_suffix(".warrant")
    warrant_path.write_text(encode_chain(chain))
    (workspace.path / "trust/issuer.pub").unlink()
    assert main(["--json", "warrant", "show", "--file", str(warrant_path)]) == 0
    assert json.loads(capsys.readouterr().out)["warrant"]["capabilities"]
    assert main(["--home", str(workspace.path), "warrant", "verify", "--file", str(warrant_path)]) == 3


def test_reissue_changes_id_preserves_scope_and_keeps_old_warrant_valid(setup):
    workspace, path = setup
    original = issue(workspace, WarrantTemplate.load(path), workspace.public_key("agent"))
    replacement = reissue(workspace, original, 600)
    assert original[-1].id != replacement[-1].id
    assert describe(original)["capabilities"] == describe(replacement)["capabilities"]
    workspace.authorizer().verify_chain(original)
    workspace.authorizer().verify_chain(replacement)


def test_reissue_refuses_a_revoked_warrant_but_renews_an_expired_one(setup, capsys):
    workspace, path = setup
    prefix = ["--home", str(workspace.path), "--json"]
    assert main([*prefix, "warrant", "issue", "--template", str(path), "--holder", "agent"]) == 0
    revoked = json.loads(capsys.readouterr().out)["warrant"]["id"]
    assert main([*prefix, "revocations", "add", "--id", revoked]) == 0
    capsys.readouterr()
    assert main([*prefix, "warrant", "reissue", "--id", revoked, "--ttl", "1h"]) != 0
    assert "revoked" in capsys.readouterr().out
    assert len(list((workspace.path / "warrants").glob("*.warrant"))) == 1

    short = path.with_name("short.yaml")
    short.write_text(path.read_text().replace("ttl: 30m", "ttl: 1s"))
    assert main([*prefix, "warrant", "issue", "--template", str(short), "--holder", "agent"]) == 0
    expired = json.loads(capsys.readouterr().out)["warrant"]["id"]
    time.sleep(2.1)
    assert main([*prefix, "warrant", "verify", "--id", expired]) == 3
    capsys.readouterr()
    assert main([*prefix, "warrant", "reissue", "--id", expired, "--ttl", "1h"]) == 0
    renewed = json.loads(capsys.readouterr().out)["warrant"]["id"]
    assert main([*prefix, "warrant", "verify", "--id", renewed]) == 0


def test_holder_flag_is_relative_to_cwd_and_request_holder_to_the_request(setup, tmp_path, monkeypatch, capsys):
    workspace, path = setup
    here, there = SigningKey.generate().public_key, SigningKey.generate().public_key
    folder = tmp_path / "shared"
    folder.mkdir()
    (folder / "orders.yaml").write_text(path.read_text())
    (folder / "agent.pub").write_bytes(base64.b64encode(bytes(there.to_bytes())) + b"\n")
    (tmp_path / "agent.pub").write_bytes(base64.b64encode(bytes(here.to_bytes())) + b"\n")
    monkeypatch.chdir(tmp_path)
    prefix = ["--home", str(workspace.path), "--json"]

    assert main([*prefix, "warrant", "issue", "--template", str(folder / "orders.yaml"), "--holder", "agent.pub"]) == 0
    assert json.loads(capsys.readouterr().out)["warrant"]["holder"] == fingerprint(here)

    request = yaml.safe_load(path.read_text()) | {"kind": "warrant-request", "holder": "agent.pub"}
    (folder / "request.yaml").write_text(yaml.safe_dump(request))
    assert main([*prefix, "warrant", "issue", "--request", str(folder / "request.yaml")]) == 0
    assert json.loads(capsys.readouterr().out)["warrant"]["holder"] == fingerprint(there)


def test_reissue_refuses_unsupported_claims_instead_of_losing_them(setup):
    workspace, path = setup
    data = yaml.safe_load(path.read_text())
    data["approvals"] = {"keys": [str(workspace.path / "keys/approver.pub")], "required": {"get_order": "always"}}
    original = issue(workspace, WarrantTemplate(data), workspace.public_key("agent"))
    with pytest.raises(DocumentError, match="cannot copy exactly"):
        reissue(workspace, original, 600)


def test_a09_expired_warrant_denies_same_operation():
    issuer, holder = SigningKey.generate(), SigningKey.generate()
    template = WarrantTemplate({"version": 2, "ttl": "1s", "capabilities": {"get_order": {"order_id": "A-1001"}}})
    warrant = template.mint(issuer, holder.public_key)
    authorizer = Authorizer(trusted_roots=[issuer.public_key])
    authorizer.set_clock_tolerance(0)
    args = {"order_id": "A-1001"}
    authorizer.check_chain(
        [warrant], "get_order", args, bytes(warrant.sign(holder, "get_order", args, int(time.time())))
    )
    time.sleep(2.1)
    with pytest.raises(Exception, match="[Ee]xpir"):
        authorizer.verify_chain([warrant])


def test_issue_replace_swaps_an_existing_out_file(setup, capsys):
    from tenuo.local_cli.commands import main as cli
    from tenuo.local_cli.warrants import load_chain

    workspace, template = setup
    home, out = workspace.path, workspace.path.parent / "agent.warrant"
    assert cli(["--home", str(home), "--json", "warrant", "issue", "--template", str(template),
                "--holder", "agent", "--out", str(out)]) == 0
    first = load_chain(out)[-1].id
    capsys.readouterr()
    assert cli(["--home", str(home), "--json", "warrant", "issue", "--template", str(template),
                "--holder", "agent", "--out", str(out)]) == 1
    assert "--replace" in capsys.readouterr().out
    assert cli(["--home", str(home), "--json", "warrant", "issue", "--template", str(template),
                "--holder", "agent", "--out", str(out), "--replace"]) == 0
    assert load_chain(out)[-1].id != first


def _seed_that_parses_as_a_public_key(workspace):
    """A workspace private key whose seed bytes also parse as a public key."""
    import base64

    from tenuo import PublicKey

    for attempt in range(200):
        private, _, _ = keygen(workspace.path / "keys" / f"extra{attempt}")
        seed = base64.b64decode(private.read_text().strip())
        try:
            PublicKey.from_bytes(seed)
        except Exception:
            continue
        return private, seed
    raise AssertionError("no seed parsed as a public key")


def test_a_workspace_private_key_is_refused_as_holder_under_a_public_name(setup, capsys):
    import base64
    import os

    from tenuo.local_cli.commands import main as cli

    workspace, template = setup
    private, seed = _seed_that_parses_as_a_public_key(workspace)
    copied = workspace.path.parent / "copied.pub"
    copied.write_text(base64.b64encode(seed).decode() + "\n")
    linked = workspace.path.parent / "linked.pub"
    os.link(private, linked)
    home = str(workspace.path)
    for holder in (copied, linked):
        assert cli(["--home", home, "--json", "warrant", "issue", "--template", str(template), "--holder", str(holder)]) == 1
        assert "private signing material" in capsys.readouterr().out
    assert cli(["--home", home, "--json", "warrant", "issue", "--template", str(template), "--holder", "agent"]) == 0
    issued = json.loads(capsys.readouterr().out)["warrant"]["id"]
    assert cli(["--home", home, "--json", "warrant", "reissue", "--id", issued, "--ttl", "5m", "--holder", str(copied)]) == 1
    assert "private signing material" in capsys.readouterr().out
    assert sorted(p.name for p in (workspace.path / "warrants").glob("*.warrant")) == [issued + ".warrant"]


def test_replace_cannot_overwrite_a_stored_warrant(setup, capsys):
    from tenuo.local_cli.commands import main as cli
    from tenuo.local_cli.warrants import load_chain

    workspace, template = setup
    home = str(workspace.path)
    assert cli(["--home", home, "--json", "warrant", "issue", "--template", str(template), "--holder", "agent"]) == 0
    first = json.loads(capsys.readouterr().out)["warrant"]["id"]
    stored = workspace.path / "warrants" / f"{first}.warrant"
    assert cli(["--home", home, "--json", "warrant", "issue", "--template", str(template), "--holder", "agent",
                "--out", str(stored), "--replace"]) == 1
    assert "warrant store" in capsys.readouterr().out
    assert str(load_chain(stored)[-1].id) == first


def test_reissue_holds_the_lock_that_revocation_takes(setup, capsys, monkeypatch):
    from contextlib import contextmanager

    from tenuo.local_cli import files
    from tenuo.local_cli.commands import main as cli

    workspace, template = setup
    home = str(workspace.path)
    assert cli(["--home", home, "--json", "warrant", "issue", "--template", str(template), "--holder", "agent"]) == 0
    issued = json.loads(capsys.readouterr().out)["warrant"]["id"]
    held, real = [], files.operator_lock

    @contextmanager
    def recording(directory):
        with real(directory):
            held.append(str(directory))
            yield
            held.append("released")

    monkeypatch.setattr(files, "operator_lock", recording)
    assert cli(["--home", home, "--json", "warrant", "reissue", "--id", issued, "--ttl", "5m"]) == 0
    assert held == [str(workspace.path), "released"]
    assert len(list((workspace.path / "warrants").glob("*.warrant"))) == 2


def test_show_prints_constraints_in_template_syntax(setup):
    workspace, _ = setup
    capabilities = {
        "refund": {"order_id": "A-1001", "amount_cents": "1..12000", "reason": "any"},
        "read_file": {"path": {"subpath": "/srv/app"}},
        "search": {"scope": ["docs", "code"], "glob": {"pattern": "*.md"}, "id": {"regex": "^d-[0-9]+$"}},
        "fetch": {"url": {"url_pattern": "https://api.example.com/*"}, "limit": "..50", "mode": {"exact": "any"}},
    }
    template = WarrantTemplate({"version": 2, "ttl": "10m", "capabilities": capabilities})
    shown = describe(issue(workspace, template, workspace.public_key("agent")))
    assert shown["capabilities"] == capabilities
    assert shown["warrant_type"] == "execution"


def test_issue_reports_failed_check_for_untrusted_issuer(setup, capsys, tmp_path):
    workspace, path = setup
    stranger = tmp_path / "stranger.key"
    stranger.write_bytes(SigningKey.generate().secret_key_bytes())
    stranger.chmod(0o600)
    prefix = ["--home", str(workspace.path), "--json"]
    assert main([*prefix, "warrant", "issue", "--template", str(path), "--holder", "agent", "--key", str(stranger)]) == 0
    warrant = json.loads(capsys.readouterr().out)["warrant"]
    assert warrant["verified"] is False
    assert warrant["verification_error"] == "issuer not in local trust"


def test_reissue_reports_its_check(setup, capsys):
    workspace, path = setup
    prefix = ["--home", str(workspace.path), "--json"]
    assert main([*prefix, "warrant", "issue", "--template", str(path), "--holder", "agent"]) == 0
    wid = json.loads(capsys.readouterr().out)["warrant"]["id"]
    assert main([*prefix, "warrant", "reissue", "--id", wid, "--ttl", "5m"]) == 0
    reissued = json.loads(capsys.readouterr().out)["warrant"]
    assert reissued["id"] != wid
    assert reissued["verified"] is True


def test_show_keeps_the_sdk_text_for_what_a_template_cannot_express():
    from tenuo import Exact, OneOf, Range, Subpath
    from tenuo.warrant_template import compile_constraint, constraint_document

    for constraint in (
        Exact(2**60),
        Range(),
        Subpath("/data", allow_equal=False),
        Subpath("/data", case_sensitive=False),
    ):
        assert constraint_document(constraint) == repr(constraint)
    # What it does print as template syntax compiles back to the same constraint.
    for constraint in (
        Exact("any"),
        Exact("1..5"),
        Exact("180"),
        Exact(180),
        Exact(1.5),
        Exact(True),
        OneOf(["a", "b"]),
        OneOf([1, 2]),
        OneOf([True, "a", 3]),
        Range(1, 5),
        Range(None, 50),
        Range(0.5, 2),
        Subpath("/data"),
    ):
        assert repr(compile_constraint(constraint_document(constraint))) == repr(constraint)
    # A number and the string that looks like it stay apart.
    assert constraint_document(Exact(180)) == 180 and constraint_document(Exact("180")) == "180"
    assert constraint_document(Exact(True)) is True and constraint_document(Exact("true")) == "true"


def test_show_does_not_fail_on_a_value_the_template_reader_cannot_parse():
    from tenuo import Exact
    from tenuo.warrant_template import constraint_document

    huge = Exact("9" * 5000 + "..5")  # looks like a range whose bound is too long to convert
    assert constraint_document(huge) == repr(huge)


def test_show_and_reissue_keep_optional_arguments_and_unlisted_argument_policy(setup, capsys):
    from tenuo import Exact, Range, Warrant

    workspace, _ = setup
    capabilities = {"read": {"path": {"subpath": "/srv/app"}, "head": {"optional": "..200"}}}
    template = WarrantTemplate({"version": 2, "ttl": "10m", "capabilities": capabilities})
    chain = issue(workspace, template, workspace.public_key("agent"))
    assert describe(chain)["capabilities"] == capabilities, "show prints what the template said"

    renewed = reissue(workspace, chain, 600)[0]
    assert renewed.optional_fields("read") == ["head"]
    assert renewed.check_constraints("read", {"path": "/srv/app/a"}) is None

    issuer = workspace.signing_key("issuer")
    loose = (
        Warrant.mint_builder().holder(workspace.public_key("agent")).ttl(600)
        .capability("run", cwd=Exact("/srv/app"), retries=Range(0, 3), _optional=["retries"], _allow_unknown=True)
        .mint(issuer)
    )
    copied = reissue(workspace, [loose], 600)[0]
    assert copied.optional_fields("run") == ["retries"] and copied.allows_unknown_arguments("run") is True
    assert copied.check_constraints("run", {"cwd": "/srv/app", "anything": 1}) is None
