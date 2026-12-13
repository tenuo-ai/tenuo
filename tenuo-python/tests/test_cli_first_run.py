"""The `tenuo` command on a first run: what it says when something is missing,
and that each command reads what another one wrote."""

import os
import shlex
import sys

import pytest
import yaml

from tenuo.cli import main

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the local workspace needs POSIX file locking")


@pytest.fixture
def tenuo(capsys):
    """Run `tenuo ...` and return (exit status, stdout, stderr)."""

    def run(*argv):
        capsys.readouterr()
        try:
            main([str(a) for a in argv])
            status = 0
        except SystemExit as done:
            status = done.code or 0
        captured = capsys.readouterr()
        return status, captured.out, captured.err

    return run


@pytest.fixture
def template(tmp_path):
    path = tmp_path / "orders.yaml"
    path.write_text(yaml.safe_dump({"version": 2, "ttl": "30m", "capabilities": {"get_order": {"order_id": "A-1001"}}}))
    return path


@pytest.fixture
def issued(tmp_path, tenuo, template):
    """A development workspace with one warrant written to a file."""
    home, warrant = tmp_path / "home", tmp_path / "agent.warrant"
    assert tenuo("init", "--dev", "--home", home)[0] == 0
    assert tenuo("warrant", "issue", "--template", template, "--holder", "agent", "--out", warrant, "--home", home)[0] == 0
    return home, warrant


def test_commands_before_init_say_how_to_create_the_workspace(tmp_path, tenuo):
    home = tmp_path / "home"
    for command in (["key", "list"], ["warrant", "list"], ["trust", "list"], ["revocations", "show"]):
        status, out, err = tenuo(*command, "--home", home)
        assert status == 1 and out == ""
        assert err == f"error: no workspace at {home}; run tenuo init --dev --home {home}\n"


def test_an_existing_directory_without_configuration_is_not_told_to_init(tmp_path, tenuo):
    home = tmp_path / "home"
    home.mkdir()
    status, _, err = tenuo("key", "list", "--home", home)
    assert status == 1 and "has no config.yaml" in err and "tenuo init" not in err
    status, out, _ = tenuo("doctor", "--home", home)
    assert status == 1 and "has no config.yaml" in out and "tenuo init" not in out


def test_half_a_key_pair_is_restored_not_recreated(tmp_path, tenuo, template):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    (home / "keys" / "agent.pub").unlink()
    status, _, err = tenuo("warrant", "issue", "--template", template, "--holder", "agent", "--home", home)
    assert status == 1 and "agent.pub is missing" in err and "agent.key is there" in err
    assert "key new" not in err

    # A link whose target is gone still blocks key new, on either side of the pair.
    issue = ("warrant", "issue", "--template", template, "--holder", "agent", "--home", home)
    (home / "keys" / "agent.key").unlink()
    (home / "keys" / "agent.key").symlink_to(tmp_path / "gone.key")
    status, _, err = tenuo(*issue)
    assert status == 1 and "agent.pub is missing" in err and "key new" not in err
    (home / "keys" / "agent.key").unlink()
    (home / "keys" / "agent.pub").symlink_to(tmp_path / "gone.pub")
    status, _, err = tenuo(*issue)
    assert status == 1 and "is a link to a file that is not there" in err and "key new" not in err
    (home / "keys" / "agent.pub").unlink()
    status, _, err = tenuo(*issue)
    assert status == 1 and "tenuo key new agent" in err


def test_home_and_json_are_accepted_before_or_after_the_command(issued, tenuo, tmp_path):
    import json

    home, warrant = issued
    before = tenuo("--home", home, "--json", "key", "list")
    after = tenuo("key", "list", "--home", home, "--json")
    assert before[0] == 0 and before == after and len(json.loads(before[1])["keys"]) == 3
    assert tenuo("--json", "--home", home, "warrant", "show", warrant)[1].startswith("{")
    assert tenuo("--home", home, "doctor")[0] == 0
    # The one given after the command wins.
    status, _, err = tenuo("--home", home, "key", "list", "--home", tmp_path / "elsewhere")
    assert status == 1 and "elsewhere" in err


def test_plain_init_lists_the_commands_that_make_the_workspace_usable(tmp_path, tenuo, template):
    home = tmp_path / "my home"  # the printed commands must survive a path with a space
    status, out, _ = tenuo("init", "--home", home)
    result = yaml.safe_load(out)
    assert status == 0 and result["development"] is False and "no keys" in result["message"]

    # Until then each failure names the one thing that is missing.
    issue = ("warrant", "issue", "--template", template, "--holder", "agent", "--home", home)
    status, _, err = tenuo(*issue)
    # The suggested command names this workspace, not the default one.
    assert status == 1 and "no key named agent" in err and f"tenuo key new agent --home '{home}'" in err
    status, out, _ = tenuo("doctor", "--home", home)
    assert status == 1 and f"tenuo trust add --file ISSUER.pub --home '{home}'" in out
    assert f"tenuo key new issuer --home '{home}'" in out

    for command in result["next"]:
        words = shlex.split(command)
        assert words[0] == "tenuo" and tenuo(*words[1:])[0] == 0, command
    assert tenuo(*issue)[0] == 0
    assert tenuo("doctor", "--home", home)[0] == 0


def test_a_missing_revocation_list_says_how_to_create_one(tmp_path, tenuo):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    (home / "revocations.srl").unlink()
    status, _, err = tenuo("revocations", "show", "--home", home)
    assert status == 1 and "no revocation list" in err and f"tenuo revocations create --home {home}" in err
    assert "Errno" not in err
    # A list kept elsewhere is created where the command was looking for it.
    elsewhere = tmp_path / "shared.srl"
    for action in (["show"], ["add", "--id", "tnu_wrt_x"]):
        status, _, err = tenuo("revocations", *action, "--file", elsewhere, "--home", home)
        assert status == 1 and f"tenuo revocations create --file {elsewhere} --home {home}" in err
    assert tenuo("revocations", "create", "--file", elsewhere, "--home", home)[0] == 0
    assert tenuo("revocations", "show", "--file", elsewhere, "--home", home)[0] == 0


def test_recovery_commands_leave_out_home_only_for_the_default_workspace(tmp_path, tenuo, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("TENUO_HOME", raising=False)
    status, _, err = tenuo("key", "list")
    assert status == 1 and err == f"error: no workspace at {tmp_path / '.tenuo'}; run tenuo init --dev\n"

    # The shell the command is pasted into may not have TENUO_HOME, so that workspace is named.
    chosen = tmp_path / "chosen"
    monkeypatch.setenv("TENUO_HOME", str(chosen))
    status, _, err = tenuo("key", "list")
    assert status == 1 and err == f"error: no workspace at {chosen}; run tenuo init --dev --home {chosen}\n"


def test_init_is_not_suggested_where_it_cannot_create_a_workspace(tmp_path, tenuo):
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "gone")
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o555)
    blocked = [link, link / "home"]
    if os.geteuid() != 0:  # root can write anywhere
        blocked.append(locked / "home")
    for home in blocked:
        status, _, err = tenuo("key", "list", "--home", home)
        assert status == 1 and "tenuo init" not in err, home
        status, out, _ = tenuo("doctor", "--home", home)
        assert status == 1 and "tenuo init" not in out, home
    locked.chmod(0o755)


def test_a_missing_revocation_list_keeps_the_issuer_key_that_was_named(tmp_path, tenuo):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    tenuo("key", "new", "second", "--home", home)
    (home / "revocations.srl").unlink()
    status, _, err = tenuo("revocations", "add", "--id", "tnu_wrt_x", "--key", "second", "--home", home)
    assert status == 1 and f"tenuo revocations create --key second --home {home}" in err


def test_issue_that_cannot_write_out_leaves_no_warrant_in_the_store(tmp_path, tenuo, template):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory")
    status, _, err = tenuo(
        "warrant", "issue", "--template", template, "--holder", "agent", "--out", blocker / "w.warrant", "--home", home
    )
    assert status == 1
    assert str(blocker) in err and "OSError" not in err and "NotADirectoryError" not in err
    assert list((home / "warrants").iterdir()) == []


def test_warrant_commands_take_a_file_or_its_contents(issued, tenuo):
    home, warrant = issued
    call = ("--tool", "get_order", "--args", '{"order_id": "A-1001"}', "--home", home)
    for source in ([warrant], [warrant.read_text()], ["--file", warrant]):
        status, out, _ = tenuo("warrant", "check", *source, *call)
        assert status == 0 and "allowed: true" in out and "trust" not in out
        status, _, err = tenuo("warrant", "check", *source, "--tool", "get_order", "--args", '{"order_id": "B-2"}', "--home", home)
        assert status == 3 and "allowed: false" in err and "order_id" in err
        assert tenuo("warrant", "show", *source, "--home", home)[0] == 0
        assert tenuo("warrant", "verify", *source, "--home", home)[0] == 0
        assert tenuo("warrant", "review", *source, "--home", home)[0] == 0


def test_check_reports_a_call_that_needs_approval(tmp_path, tenuo):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    template = tmp_path / "refunds.yaml"
    template.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "ttl": "30m",
                "capabilities": {"refund": {"amount_cents": "1..12000"}},
                "approvals": {
                    "keys": [str(home / "keys" / "approver.pub")],
                    "required": {"refund": {"unless": {"amount_cents": "1..5000"}}},
                },
            }
        )
    )
    warrant = tmp_path / "agent.warrant"
    assert tenuo("warrant", "issue", "--template", template, "--holder", "agent", "--out", warrant, "--home", home)[0] == 0
    status, out, _ = tenuo("warrant", "check", warrant, "--tool", "refund", "--args", '{"amount_cents": 500}', "--home", home)
    assert status == 0 and "approval" not in out
    status, out, _ = tenuo("warrant", "check", warrant, "--tool", "refund", "--args", '{"amount_cents": 9000}', "--home", home)
    assert status == 0 and "approval: required" in out
    status, _, err = tenuo("warrant", "check", warrant, "--tool", "refund", "--args", "[1]", "--home", home)
    assert status == 1 and "--args: expected a JSON object" in err


def test_revoke_by_file_or_id_and_what_check_and_verify_say_after(issued, tenuo):
    home, warrant = issued
    status, out, _ = tenuo("warrant", "revoke", warrant, "--home", home)
    revoked = yaml.safe_load(out)
    assert status == 0 and revoked["version"] == 2 and revoked["revoked"].startswith("tnu_wrt_")
    status, _, err = tenuo("warrant", "check", warrant, "--tool", "get_order", "--args", '{"order_id": "A-1001"}', "--home", home)
    assert status == 3 and "error: revoked" in err
    status, _, err = tenuo("warrant", "verify", warrant, "--home", home)
    assert status == 3 and "error: revoked" in err

    # An ID is enough: the warrant need not be in this workspace.
    status, out, _ = tenuo("warrant", "revoke", "--id", "tnu_wrt_from_elsewhere", "--home", home)
    assert status == 0 and yaml.safe_load(out) == {"revoked": "tnu_wrt_from_elsewhere", "version": 3}
    status, out, _ = tenuo("revocations", "show", "--home", home)
    assert set(yaml.safe_load(out)["revoked_ids"]) == {revoked["revoked"], "tnu_wrt_from_elsewhere"}

    status, _, err = tenuo("warrant", "show", "--id", "tnu_wrt_not_stored", "--home", home)
    assert status == 1 and "no warrant tnu_wrt_not_stored in" in err


def test_warrant_commands_read_a_wrapped_or_pem_warrant(issued, tenuo):
    from tenuo.local_cli.warrants import load_chain

    home, warrant = issued
    leaf = load_chain(warrant)[-1]
    single = leaf.to_base64()
    wrapped = "\n".join(single[i : i + 40] for i in range(0, len(single), 40))
    for source in (wrapped, leaf.to_pem()):
        status, out, _ = tenuo(
            "warrant", "check", source, "--tool", "get_order", "--args", '{"order_id": "A-1001"}', "--home", home
        )
        assert status == 0 and "allowed: true" in out
        assert tenuo("warrant", "show", source, "--home", home)[0] == 0


def test_a_warrant_or_receipt_file_that_cannot_be_read_is_not_called_missing(issued, tmp_path, tenuo):
    home, _ = issued
    binary = tmp_path / "binary.warrant"
    binary.write_bytes(b"\xff\xfe\x00\x80" * 64)
    status, _, err = tenuo("warrant", "check", binary, "--tool", "get_order", "--home", home)
    assert status == 1 and "not a text file" in err and "o such file" not in err
    status, _, err = tenuo("warrant", "verify", binary, "--home", home)
    assert status == 1 and "not a text file" in err
    status, out, _ = tenuo("receipt", "verify", binary)
    assert status == 1 and "not a text file" in out and "no such file" not in out


@pytest.mark.skipif(os.geteuid() == 0 if hasattr(os, "geteuid") else True, reason="root reads everything")
def test_a_path_this_user_may_not_look_at_is_reported_as_such(issued, tenuo, tmp_path):
    home, warrant = issued
    closed = tmp_path / "closed"
    closed.mkdir()
    (closed / "a.warrant").write_text(warrant.read_text())
    (closed / "k.pub").write_text((home / "keys" / "issuer.pub").read_text())
    closed.chmod(0)
    try:
        for command in (
            ["warrant", "check", closed / "a.warrant", "--tool", "get_order", "--home", home],
            ["warrant", "show", closed / "a.warrant", "--home", home],
            ["receipt", "verify", closed / "r.json"],
            ["receipt", "verify", "00" * 100, "--root", closed / "k.pub"],
            ["receipt", "chain", closed / "r.jsonl"],
            ["doctor", "--home", closed / "ws"],
        ):
            status, out, err = tenuo(*command)
            said = out + err
            assert status == 1 and "o such file" not in said and "not a hex or base64" not in said, command
            assert "tenuo init" not in said and "Traceback" not in said, command
    finally:
        closed.chmod(0o755)


@pytest.mark.skipif(os.geteuid() == 0 if hasattr(os, "geteuid") else True, reason="root reads everything")
def test_check_does_not_skip_trust_for_a_workspace_it_may_not_read(issued, tenuo):
    home, warrant = issued
    assert tenuo("warrant", "revoke", warrant, "--home", home)[0] == 0
    home.chmod(0)
    try:
        status, out, err = tenuo("warrant", "check", warrant, "--tool", "get_order", "--args", '{"order_id": "A-1001"}', "--home", home)
    finally:
        home.chmod(0o700)
    # Not "allowed, trust not checked": the workspace is there and would refuse this warrant.
    assert status == 1 and "allowed" not in out + err and "Permission denied" in err


def test_check_does_not_skip_trust_when_the_configuration_is_not_a_file(issued, tenuo):
    home, warrant = issued
    assert tenuo("warrant", "revoke", warrant, "--home", home)[0] == 0
    (home / "config.yaml").unlink()
    (home / "config.yaml").mkdir()
    status, out, err = tenuo("warrant", "check", warrant, "--tool", "get_order", "--args", '{"order_id": "A-1001"}', "--home", home)
    assert status == 1 and "allowed" not in out + err and "config.yaml: not a file" in err


def test_a_request_that_widens_its_parent_says_what_it_widened(issued, tenuo, tmp_path):
    home, parent = issued  # allows get_order for order A-1001 only
    tenuo("key", "new", "helper", "--home", home)
    request = tmp_path / "wider.yaml"
    for capabilities, said in (
        ({"get_order": {"order_id": "any"}}, "Wildcard"),
        ({"get_order": {"order_id": "B-2"}}, "A-1001"),
        ({"get_order": {"order_id": "A-1001"}, "delete_all": {}}, "delete_all"),
    ):
        request.write_text(
            yaml.safe_dump(
                {"version": 2, "ttl": "10m", "kind": "warrant-request", "holder": "helper", "capabilities": capabilities}
            )
        )
        status, _, err = tenuo("warrant", "issue", "--from", parent, "--key", "agent", "--request", request, "--home", home)
        assert status == 1 and err.startswith("error: the request asks for more than the parent warrant allows: ")
        assert said in err and "Monotonicity" not in err and err.count("\n") == 1


def test_verify_and_check_report_a_broken_workspace_as_an_error_not_a_refusal(issued, tenuo):
    home, warrant = issued
    (home / "revocations.srl").unlink()
    for command in (
        ["verify", warrant],
        ["check", warrant, "--tool", "get_order", "--args", '{"order_id": "A-1001"}'],
        # A call the warrant would refuse anyway reports the workspace too.
        ["check", warrant, "--tool", "get_order", "--args", '{"order_id": "B-2"}'],
        ["check", warrant, "--tool", "delete_all"],
    ):
        status, out, err = tenuo("warrant", *command, "--home", home)
        assert status == 1 and "no revocation list" in err and "tenuo revocations create" in err
        assert "valid" not in out + err and "allowed" not in out + err
    # list still works, and says the warrant could not be verified here.
    status, out, _ = tenuo("warrant", "list", "--home", home)
    assert status == 0 and "verified: false" in out


def test_a_dangling_revocation_link_is_not_told_to_create(tmp_path, tenuo):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    (home / "revocations.srl").unlink()
    (home / "revocations.srl").symlink_to(tmp_path / "gone.srl")
    status, _, err = tenuo("revocations", "show", "--home", home)
    assert status == 1 and "is a link to a file that is not there" in err and "revocations create" not in err


def test_a_path_under_an_unknown_users_home_is_an_error_not_a_traceback(issued, tenuo):
    home, _ = issued
    nowhere = "~no-such-user-zz/file"
    for command in (
        ["warrant", "check", nowhere, "--tool", "get_order", "--home", home],
        ["warrant", "show", nowhere, "--home", home],
        ["receipt", "verify", nowhere],
        ["receipt", "verify", "00" * 100, "--root", nowhere],
        ["receipt", "chain", nowhere],
        ["key", "list", "--home", nowhere],
        ["doctor", "--home", nowhere],
    ):
        status, out, err = tenuo(*command)
        assert status == 1 and "RuntimeError" not in out + err, command


def test_warrant_commands_fail_on_a_file_that_is_not_there(tmp_path, tenuo):
    missing = tmp_path / "nope.warrant"
    for command in (["check", missing, "--tool", "get_order"], ["show", missing], ["revoke", missing]):
        status, _, err = tenuo("warrant", *command, "--home", tmp_path / "home")
        assert status == 1 and ("No such file" in err or "no workspace" in err), command
    status, _, err = tenuo("warrant", "show", "", "--home", tmp_path / "home")
    assert status == 1 and "expected a warrant" in err


def test_doctor_agrees_with_a_development_workspace(issued, tenuo, monkeypatch):
    home, _ = issued
    monkeypatch.delenv("TENUO_SIGNING_KEY", raising=False)
    monkeypatch.delenv("TENUO_ROOT_KEY", raising=False)
    status, out, _ = tenuo("doctor", "--home", home)
    assert status == 0
    assert "No signing key" not in out and "tenuo init --dev" not in out
    assert "Signing keys: agent, approver, issuer" in out
    assert "tenuo warrant check WARRANT_FILE" in out and "vunknown" not in out


def test_doctor_does_not_print_a_signing_key_from_the_environment(tmp_path, tenuo, monkeypatch):
    monkeypatch.setenv("TENUO_SIGNING_KEY", "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA==")
    _, out, _ = tenuo("doctor", "--home", tmp_path / "home")
    assert "set in TENUO_SIGNING_KEY" in out and "c2VjcmV0" not in out


def test_discover_reports_a_bad_input_or_output_without_a_traceback(tmp_path, tenuo):
    log = tmp_path / "audit.log"
    log.write_text('{"event_type": "authorization_success", "tool": "ping", "constraints": {}}\n')
    binary = tmp_path / "binary.log"
    binary.write_bytes(bytes(range(256)))
    blocker = tmp_path / "a-file"
    blocker.write_text("x")
    for argv, named in (
        (["-i", tmp_path / "missing.log"], "missing.log"),
        (["-i", tmp_path], "Is a directory"),
        (["-i", binary], "not a text file"),
        (["-i", log, "-o", tmp_path], "Is a directory"),
        (["-i", log, "-o", blocker / "out.yaml"], "out.yaml"),
    ):
        status, out, err = tenuo("discover", *argv)
        assert status == 1 and named in err and "Traceback" not in out + err and "Errno" not in err, argv
    assert tenuo("discover", "-i", log, "-o", tmp_path / "out.yaml")[0] == 0


def test_an_existing_target_is_named_not_a_temporary_file(tmp_path, tenuo):
    home = tmp_path / "home"
    tenuo("init", "--dev", "--home", home)
    target = tmp_path / "orders.yaml"
    assert tenuo("template", "new", "--out", target, "--home", home)[0] == 0
    status, _, err = tenuo("template", "new", "--out", target, "--home", home)
    assert status == 1 and err == f"error: {target}: already exists; it was not overwritten\n"

    add = ("trust", "add", "--name", "peer", "--home", home)
    assert tenuo(*add, "--file", home / "keys" / "agent.pub")[0] == 0
    status, _, err = tenuo(*add, "--file", home / "keys" / "approver.pub")
    assert status == 1 and err == f"error: {home / 'trust' / 'peer.pub'}: already exists; it was not overwritten\n"


def test_empty_and_unusable_paths_get_a_message_not_an_exception_name(issued, tenuo, tmp_path):
    import re

    home, warrant = issued
    binary = tmp_path / "binary.pub"
    binary.write_bytes(bytes(range(256)))
    nowhere = "~no-such-user-zz/file"
    for command, said in (
        (["warrant", "show", "--file", ""], "--file: expected a path"),
        (["warrant", "issue", "--template", "", "--holder", "agent"], "--template: expected a path"),
        (["template", "new", "--out", ""], "--out: expected a path"),
        (["template", "validate", "--file", nowhere], "no such home directory"),
        (["template", "show", "--file", nowhere], "no such home directory"),
        (["warrant", "issue", "--template", nowhere, "--holder", "agent"], "no such home directory"),
        (["warrant", "issue", "--template", tmp_path / "orders.yaml", "--holder", "agent", "--no-store", "--out", nowhere], "no such home directory"),
        (["trust", "add", "--file", nowhere], "no such home directory"),
        (["revocations", "show", "--file", nowhere], "no such home directory"),
        (["trust", "add", "--file", binary], "expected a public key"),
    ):
        status, _, err = tenuo(*command, "--home", home)
        assert status == 1 and said in err, (command, err)
        assert not re.search(r"^error: [A-Z][A-Za-z]+$", err, re.M), (command, err)
