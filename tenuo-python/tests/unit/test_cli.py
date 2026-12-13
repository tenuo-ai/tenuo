"""
Tests for Phase 2 DX Improvements.

Covers:
- tenuo.cli
- tenuo.fastapi
"""

import json
import sys
from unittest.mock import MagicMock

import pytest

import tenuo.testing  # noqa: F401 - Applies monkey-patch for Warrant.quick_mint
from tenuo import Warrant

try:
    from fastapi import HTTPException

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


def _tenuo(capsys, *argv):
    from tenuo.cli import main

    capsys.readouterr()
    try:
        main([str(a) for a in argv])
        status = 0
    except SystemExit as done:
        status = done.code or 0
    captured = capsys.readouterr()
    return status, captured.out, captured.err


class TestWarrantCommandsWithoutAWorkspace:
    """`warrant show` and `warrant check` read a warrant given as base64, with no workspace."""

    def test_check_allows_and_refuses(self, capsys, tmp_path):
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        home = tmp_path / "none"
        status, out, _ = _tenuo(capsys, "warrant", "check", warrant.to_base64(), "--tool", "search", "--home", home, "--json")
        result = json.loads(out)
        assert status == 0 and result["allowed"] is True and result["trust"] == "not checked: no workspace"

        status, _, err = _tenuo(capsys, "warrant", "check", warrant.to_base64(), "--tool", "delete", "--home", home)
        assert status == 3 and "allowed: false" in err and "does not authorize tool" in err

    def test_check_refuses_a_gated_call_no_one_can_approve(self, capsys, tmp_path):
        from tenuo import SigningKey

        key, approver = SigningKey.generate(), SigningKey.generate()
        gated = Warrant.mint_builder().capability("refund").approval_gates({"refund": None}).holder(key.public_key).ttl(300)
        home = tmp_path / "none"
        status, _, err = _tenuo(capsys, "warrant", "check", gated.mint(key).to_base64(), "--tool", "refund", "--home", home)
        assert status == 3 and "allowed: false" in err and "names no approvers" in err

        approvable = gated.required_approvers([approver.public_key]).min_approvals(1).mint(key)
        status, out, _ = _tenuo(capsys, "warrant", "check", approvable.to_base64(), "--tool", "refund", "--home", home)
        assert status == 0 and "allowed: true" in out and "approval: required" in out

    def test_show_prints_the_warrant(self, capsys, tmp_path):
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        status, out, _ = _tenuo(capsys, "warrant", "show", warrant.to_base64(), "--home", tmp_path / "none", "--json")
        assert status == 0 and json.loads(out)["warrant"]["id"] == str(warrant.id)

    def test_older_spellings_run_the_command_that_replaced_them(self, capsys, tmp_path):
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        home = tmp_path / "none"
        status, out, err = _tenuo(capsys, "validate", warrant.to_base64(), "--tool", "search", "--home", home)
        assert status == 0 and "allowed: true" in out and "tenuo warrant check" in err
        status, out, err = _tenuo(capsys, "decode", warrant.to_base64(), "--home", home)
        assert status == 0 and str(warrant.id) in out and "tenuo warrant show" in err

    def test_older_spellings_work_after_leading_options(self, capsys, tmp_path):
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        home = tmp_path / "none"
        status, out, err = _tenuo(capsys, "--home", home, "--json", "validate", warrant.to_base64(), "--tool", "search")
        assert status == 0 and json.loads(out)["allowed"] is True and "tenuo warrant check" in err
        status, out, _ = _tenuo(capsys, "--json", f"--home={home}", "decode", warrant.to_base64())
        assert status == 0 and json.loads(out)["warrant"]["id"] == str(warrant.id)
        status, _, err = _tenuo(capsys, "--json", "mint", "--tool", "x")
        assert status == 2 and "tenuo mint was removed" in err

    @pytest.mark.parametrize("command", ["mint", "constrain", "helper"])
    def test_removed_commands_name_what_to_use(self, capsys, command):
        status, out, err = _tenuo(capsys, command, "--tool", "x")
        assert status == 2 and out == "" and f"tenuo {command} was removed" in err and "tenuo " in err.split(":", 1)[1]


@pytest.mark.skipif(not FASTAPI_AVAILABLE, reason="FastAPI not installed")
class TestFastAPI:
    """Test FastAPI integration."""

    def test_get_warrant_header(self):
        from tenuo.fastapi import get_warrant_header

        # Build a minimal mock Request with a .state namespace
        mock_request = MagicMock()
        mock_request.state = MagicMock()

        # Valid header
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        b64 = warrant.to_base64()

        res = get_warrant_header(mock_request, b64)
        assert isinstance(res, Warrant)
        assert res.id == warrant.id

        # Invalid header
        with pytest.raises(HTTPException) as exc:
            get_warrant_header(mock_request, "invalid-base64")
        assert exc.value.status_code == 400

        # Missing header
        assert get_warrant_header(mock_request, None) is None


@pytest.mark.skipif(sys.platform == "win32", reason="the local workspace needs POSIX file locking")
def test_init_command(tmp_path, monkeypatch, capsys):
    """'tenuo init --dev' creates the workspace and writes nothing into the project."""
    from tenuo.cli import main

    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    home = tmp_path / "home"
    with pytest.raises(SystemExit) as done:
        main(["init", "--dev", "--home", str(home)])
    assert done.value.code == 0
    assert (home / "keys" / "issuer.key").exists() and (home / "trust" / "issuer.pub").exists()
    assert list(project.iterdir()) == []
    with pytest.raises(SystemExit) as done:
        main(["init", "--dev", "--home", str(home)])
    assert done.value.code == 1 and "already exists" in capsys.readouterr().err
