"""Exercise local artifacts with real SDK verification and temporary keys."""

import base64
import json
import stat

import pytest

from tenuo import SigningKey
from tenuo.local_cli import main
from tenuo.local_cli.files import (
    DocumentError,
    keygen,
    load_public_key,
    load_signing_key,
    load_yaml,
    read_revocation_list,
    update_revocations,
    write_yaml,
)
from tenuo.local_cli.workspace import Workspace


def test_a01_dev_setup_has_separate_identities_and_no_env_secrets(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    assert workspace.config["mode"] == "enforce"
    assert len({bytes(workspace.public_key(n).to_bytes()) for n in ("issuer", "agent", "approver")}) == 3
    assert not (tmp_path / ".env").exists()
    for path in (workspace.path / "keys").glob("*.key"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    workspace.authorizer()
    before = (workspace.path / "keys/issuer.key").read_bytes()
    with pytest.raises(FileExistsError):
        workspace.initialize(dev=True)
    assert (workspace.path / "keys/issuer.key").read_bytes() == before


def test_empty_workspace_is_not_enforcement_ready(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize()
    with pytest.raises(DocumentError, match="no trusted issuers"):
        workspace.authorizer()


@pytest.mark.parametrize("encoding", ["base64", "hex", "pem"])
def test_key_formats(tmp_path, encoding):
    private, public, expected = keygen(tmp_path / "agent")
    key = load_signing_key(private)
    if encoding == "hex":
        private.write_text(bytes(key.secret_key_bytes()).hex())
        public.write_text(bytes(expected.to_bytes()).hex())
    elif encoding == "pem":
        private.write_text(key.to_pem())
        public.write_text(expected.to_pem())
    assert bytes(load_signing_key(private).public_key.to_bytes()) == bytes(expected.to_bytes())
    assert bytes(load_public_key(public).to_bytes()) == bytes(expected.to_bytes())
    with pytest.raises(FileExistsError):
        keygen(tmp_path / "agent")


def test_a17_revocation_reads_legacy_and_writes_native_cbor(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    path = workspace.path / "revocations.srl"
    initial = read_revocation_list(path)
    path.write_bytes(base64.b64encode(bytes(initial.to_bytes())))
    changed = update_revocations(path, workspace.signing_key("issuer"), ["tnu_wrt_test"])
    assert changed.version == 2 and changed.is_revoked("tnu_wrt_test")
    assert path.read_bytes() == bytes(changed.to_bytes())
    before = path.read_bytes()
    with pytest.raises(Exception):
        update_revocations(path, SigningKey.generate(), ["tnu_wrt_other"])
    assert path.read_bytes() == before
    path.unlink()
    with pytest.raises(FileNotFoundError):
        workspace.authorizer()


@pytest.mark.parametrize("text", ["a: 1\na: 2", "a: &a 1\nb: *a", "{1: x}"])
def test_strict_yaml(tmp_path, text):
    path = tmp_path / "bad.yaml"
    path.write_text(text)
    with pytest.raises(DocumentError):
        load_yaml(path)


def test_cli_json_contains_no_private_material(tmp_path, capsys):
    home = tmp_path / ".tenuo"
    assert main(["--home", str(home), "--json", "init", "--dev"]) == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["development"] is True and output.err == ""
    for key in home.glob("keys/*.key"):
        assert key.read_text().strip() not in output.out
    assert main(["--home", str(home), "--json", "doctor"]) == 0
    assert any(c["status"] == "warning" for c in json.loads(capsys.readouterr().out)["checks"])
    assert main(["--home", str(home), "--json", "init", "--dev"]) == 1


def test_config_unknown_fields_rejected(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    with (workspace.path / "config.yaml").open("a") as stream:
        stream.write("allow_everything: true\n")
    with pytest.raises(DocumentError, match="unknown fields"):
        workspace.authorizer()


def test_root_rotation_advances_srl_without_restoring_retired_trust(tmp_path, capsys):
    from tenuo import WarrantTemplate
    from tenuo.local_cli.files import publish
    from tenuo.local_cli.runtime import LocalAuthority

    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    template = WarrantTemplate({"version": 2, "ttl": "30m", "capabilities": {"get_order": {"order_id": "A-1001"}}})
    old_grant = template.mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    authority = LocalAuthority(path=workspace.path)
    _, public, _ = keygen(workspace.path / "keys/next-issuer")
    publish(workspace.path / "trust/next-issuer.pub", public.read_bytes())
    assert main(["--home", str(workspace.path), "--json", "revocations", "add", "--key", "next-issuer",
                 "--id", "tnu_wrt_previous"]) == 0
    capsys.readouterr()
    (workspace.path / "trust/issuer.pub").unlink()
    new_grant = template.mint(workspace.signing_key("next-issuer"), workspace.public_key("agent"))
    current = authority.snapshot()
    current.authorizer.verify_chain([new_grant])
    assert len(current.roots) == 1
    with pytest.raises(Exception):
        current.authorizer.verify_chain([old_grant])
    assert current.srl.version == 2 and current.srl.is_revoked("tnu_wrt_previous")


def test_default_workspace_is_outside_the_project(tmp_path, monkeypatch):
    """Keys default to ~/.tenuo, so tools scoped to the project cannot reach them."""
    monkeypatch.delenv("TENUO_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    assert Workspace().path == tmp_path / "home" / ".tenuo"
    monkeypatch.setenv("TENUO_HOME", str(tmp_path / "custom"))
    assert Workspace().path == tmp_path / "custom"


def test_trust_add_refuses_a_workspace_private_key_under_any_name(tmp_path, capsys):
    import base64
    import os

    from tenuo.local_cli.commands import main

    home = tmp_path / ".tenuo"
    Workspace(home).initialize(dev=True)
    issuer_key = home / "keys/issuer.key"
    seed = base64.b64decode(issuer_key.read_text().strip())
    disguised = tmp_path / "issuer.pub"
    disguised.write_text(base64.b64encode(seed).decode() + "\n")
    hardlink = tmp_path / "linked.pub"
    os.link(issuer_key, hardlink)
    for path in (issuer_key, disguised, hardlink):
        assert main(["--home", str(home), "--json", "trust", "add", "--file", str(path)]) != 0
    assert sorted(p.name for p in (home / "trust").glob("*.pub")) == ["issuer.pub"]


def test_an_oversized_revocation_update_leaves_the_list_unchanged(tmp_path, monkeypatch):
    from tenuo.local_cli import files

    home = tmp_path / ".tenuo"
    workspace = Workspace(home)
    workspace.initialize(dev=True)
    before = (home / "revocations.srl").read_bytes()
    monkeypatch.setattr(files, "MAX_BYTES", len(before) + 8)
    with pytest.raises(files.DocumentError, match="would exceed"):
        files.update_revocations(home / "revocations.srl", workspace.signing_key("issuer"),
                                 [f"tnu_wrt_{i:032x}" for i in range(20)])
    assert (home / "revocations.srl").read_bytes() == before


def test_cli_prints_results_to_stdout_and_errors_to_stderr(tmp_path, capsys):
    home = str(tmp_path / ".tenuo")
    assert main(["--home", home, "init", "--dev"]) == 0
    output = capsys.readouterr()
    assert "development: true" in output.out and output.err == ""
    assert main(["--home", home, "init", "--dev"]) != 0
    output = capsys.readouterr()
    assert output.out == "" and "error:" in output.err


def test_workspace_has_no_unused_settings_or_directories(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    assert set(workspace.config) == {"version", "mode", "issuer", "dev_roots", "audit"}
    assert {p.name for p in workspace.path.iterdir() if p.is_dir()} == {"keys", "trust", "warrants"}
    data = load_yaml(workspace.path / "config.yaml")
    data["mode"] = "observe"
    write_yaml(workspace.path / "config.yaml", data, replace=True)
    with pytest.raises(DocumentError):
        workspace.config


def test_tenuo_command_runs_workspace_commands_and_doctor(tmp_path, capsys):
    from tenuo.cli import main as tenuo

    home = str(tmp_path / ".tenuo")
    template = tmp_path / "orders.yaml"

    def run(*argv):
        with pytest.raises(SystemExit) as done:
            tenuo(list(argv))
        return done.value.code, capsys.readouterr()

    assert run("init", "--dev", "--home", home)[0] == 0
    code, output = run("key", "list", "--home", home, "--json")
    assert code == 0 and {key["name"] for key in json.loads(output.out)["keys"]} == {"agent", "approver", "issuer"}
    assert run("template", "new", "--out", str(template))[0] == 0
    code, output = run("warrant", "issue", "--template", str(template), "--holder", "agent", "--home", home, "--json")
    issued = json.loads(output.out)["warrant"]["id"]
    assert code == 0
    code, output = run("warrant", "verify", "--id", issued, "--home", home, "--json")
    assert code == 0 and json.loads(output.out)["valid"] is True
    assert run("revocations", "add", "--id", issued, "--home", home)[0] == 0
    assert run("warrant", "verify", "--id", issued, "--home", home)[0] == 3

    tenuo(["doctor", "--home", home])
    assert "Trust and signed revocation list verified" in capsys.readouterr().out
    (tmp_path / ".tenuo" / "revocations.srl").write_bytes(b"not a list")
    assert run("doctor", "--home", home)[0] == 1
    assert run("doctor", "--home", str(tmp_path / "missing"))[0] == 1


def test_trust_add_accepts_a_home_relative_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    home = tmp_path / ".tenuo"
    assert main(["--home", str(home), "init", "--dev"]) == 0
    _, public, _ = keygen(tmp_path / "next-issuer")
    assert main(["--home", str(home), "--json", "trust", "add", "--file", "~/next-issuer.pub", "--name", "next"]) == 0
    assert (home / "trust" / "next.pub").exists()
