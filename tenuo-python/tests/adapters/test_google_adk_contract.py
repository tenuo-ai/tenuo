"""Warrant-level (Tier 2) fail-closed contract for the Google ADK adapter.

ADK enforcement runs in the ``before_tool`` hook of ``TenuoGuard``: it returns
``None`` to allow the tool call and a denial object to block it (the ADK then
skips the tool). This contract drives that hook directly (as the existing ADK
suite does) and asserts the warrant-level invariants:
  1. valid warrant from the resolver, in-constraint args -> allowed (None)
  2. no warrant from the resolver -> denied (not None)
  3. args outside the warrant's constraint -> denied
  4. warrant from an untrusted issuer -> denied
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

pytest.importorskip("tenuo_core")

from tenuo import SigningKey, Subpath, Warrant  # noqa: E402
from tenuo.google_adk.guard import TenuoGuard  # noqa: E402


def _warrant(issuer, agent, root):
    return (
        Warrant.mint_builder()
        .capability("read_file", path=Subpath(root))
        .holder(agent.public_key)
        .ttl(300)
        .mint(issuer)
        .to_base64()
    )


def _ctx(user_id, warrant_b64=None):
    state = {"user_warrant": warrant_b64} if warrant_b64 is not None else {}
    return SimpleNamespace(user_id=user_id, state=state, agent_name="reader")


def _tool():
    t = MagicMock()
    t.name = "read_file"
    return t


@pytest.fixture
def actors():
    return SimpleNamespace(issuer=SigningKey.generate(), agent=SigningKey.generate())


def _guard(actors, resolver):
    return TenuoGuard(
        signing_key=actors.agent,
        trusted_roots=[actors.issuer.public_key],
        warrant_key="user_warrant",
        warrant_resolver=resolver,
    )


def test_valid_warrant_in_constraint_is_allowed(actors):
    w = _warrant(actors.issuer, actors.agent, "/data/alice")
    guard = _guard(actors, lambda ctx: w)
    assert guard.before_tool(_tool(), {"path": "/data/alice/notes"}, _ctx("alice")) is None


def test_no_warrant_is_denied(actors):
    guard = _guard(actors, lambda ctx: None)
    assert guard.before_tool(_tool(), {"path": "/data/alice/notes"}, _ctx("alice")) is not None


def test_out_of_constraint_path_is_denied(actors):
    w = _warrant(actors.issuer, actors.agent, "/data/alice")
    guard = _guard(actors, lambda ctx: w)
    # Path outside the warrant's Subpath("/data/alice").
    assert guard.before_tool(_tool(), {"path": "/data/bob/secret"}, _ctx("alice")) is not None


def test_untrusted_issuer_is_denied(actors):
    stranger = SigningKey.generate()
    w = _warrant(stranger, actors.agent, "/data/alice")  # minted by an untrusted key
    guard = _guard(actors, lambda ctx: w)  # guard trusts actors.issuer, not stranger
    assert guard.before_tool(_tool(), {"path": "/data/alice/notes"}, _ctx("alice")) is not None


def test_mismatched_holder_is_denied(actors):
    # Warrant from the TRUSTED issuer, but bound to a different holder than the
    # guard's signing key -> holder/PoP verification must deny even though the
    # issuer is trusted and the args are in-constraint.
    other = SigningKey.generate()
    w = _warrant(actors.issuer, other, "/data/alice")  # holder=other, guard signs as actors.agent
    guard = _guard(actors, lambda ctx: w)
    assert guard.before_tool(_tool(), {"path": "/data/alice/notes"}, _ctx("alice")) is not None
