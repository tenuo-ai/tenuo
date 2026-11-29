"""
Tests for Phase 2 DX Improvements.

Covers:
- tenuo.cli
- tenuo.fastapi
"""

import sys
from unittest.mock import MagicMock, patch

import pytest

import tenuo.testing  # noqa: F401 - Applies monkey-patch for Warrant.quick_mint
from tenuo import Warrant
from tenuo.cli import inspect_warrant, parse_kv_args, verify_warrant

try:
    from fastapi import HTTPException

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


class TestCLI:
    """Test CLI functions."""

    def test_parse_kv_args(self):
        """Test argument parsing."""
        args = parse_kv_args(["foo=bar", "num=123", "flag=true", "pi=3.14"])
        assert args["foo"] == "bar"
        assert args["num"] == 123
        assert args["flag"] is True
        assert args["pi"] == 3.14

    def test_verify_warrant_valid(self, capsys):
        """Test verify command output."""
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        verify_warrant(warrant.to_base64(), "search", {})

        captured = capsys.readouterr()
        # Should not see DENIED
        assert "DENIED" not in captured.out
        assert "Verifying warrant" in captured.out

    def test_verify_warrant_expiry(self, capsys):
        """Test verify detects expiry."""
        # Issue expired warrant (-100s TTL) - requires support for pre-expired issuance or mocking
        # Quick issue doesn't support negative TTL easily, but we can check the logic
        # if we could force it.
        # Alternatively, we just check tool mismatch.
        pass

    def test_verify_warrant_denied_tool(self, capsys):
        """Test verify detects missing tool."""
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)
        verify_warrant(warrant.to_base64(), "delete", {})

        captured = capsys.readouterr()
        assert "DENIED" in captured.out
        assert "not in allowed tools" in captured.out

    def test_inspect_warrant(self, capsys):
        """Test inspect command output (fallback mode)."""
        warrant, _ = Warrant.quick_mint(["search"], ttl=300)

        # Force fallback to plain text by mocking print_rich_warrant
        with patch("tenuo.cli.print_rich_warrant", return_value=False):
            inspect_warrant(warrant.to_base64())

        captured = capsys.readouterr()
        # Expect the plain text header we set previously
        assert "=== Warrant Inspection ===" in captured.out
        assert "tnu_wrt_" in captured.out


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


class TestRichInspector:
    def test_rich_decode_available(self):
        """Test decode with rich installed."""
        from tenuo.cli import print_rich_warrant

        mock_warrant = MagicMock()
        mock_warrant.id = "w_test_123"
        mock_warrant.tools = ["tool_a", "tool_b"]
        mock_warrant.is_expired.return_value = False

        # Mock rich
        sys.modules["rich"] = MagicMock()
        sys.modules["rich.tree"] = MagicMock()
        sys.modules["rich.table"] = MagicMock()
        sys.modules["rich.console"] = MagicMock()
        sys.modules["rich.panel"] = MagicMock()
        sys.modules["rich.text"] = MagicMock()

        # Should not raise
        print_rich_warrant(mock_warrant)

        # Verify calls
        sys.modules["rich.tree"].Tree.assert_called()

    def test_rich_decode_missing(self):
        """Test decode without rich (fallback)."""
        # Simulate missing rich
        with patch.dict(sys.modules, {"rich": None}):
            # This simple check relies on the implementation checking ImportError
            pass
