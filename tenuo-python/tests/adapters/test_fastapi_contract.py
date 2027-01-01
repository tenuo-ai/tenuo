"""Warrant-level (Tier 2) fail-closed contract for the FastAPI adapter.

FastAPI enforcement is warrant-based: a route guarded by ``TenuoGuard(tool)``
requires a valid warrant from a trusted issuer plus a matching PoP. This
contract asserts the warrant-level invariants and, crucially, that the route
HANDLER BODY never runs on a denial (the guard is a dependency that runs first,
so a denied request must 4xx before the handler):
  1. valid warrant + matching PoP (trusted issuer) -> 200, handler ran
  2. missing warrant header -> 401, handler NOT run
  3. PoP signed for different args -> 403, handler NOT run
  4. warrant from an untrusted issuer -> denied (401/403), handler NOT run
"""

import base64
import time

import pytest

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tenuo import Pattern, SigningKey, Warrant  # noqa: E402
from tenuo.fastapi import (  # noqa: E402
    X_TENUO_POP,
    X_TENUO_WARRANT,
    SecurityContext,
    TenuoGuard,
    configure_tenuo,
)

EXECUTED: list = []


@pytest.fixture(autouse=True)
def _clear():
    EXECUTED.clear()
    yield
    EXECUTED.clear()


@pytest.fixture
def key():
    return SigningKey.generate()


@pytest.fixture
def client(key):
    app = FastAPI()
    configure_tenuo(app, trusted_issuers=[key.public_key])

    @app.get("/search")
    def search(ctx: SecurityContext = Depends(TenuoGuard("search"))):
        EXECUTED.append(("search", ctx.args.get("query")))
        return {"query": ctx.args.get("query")}

    return TestClient(app)


def _headers(warrant, signer, tool, args, ts=None):
    pop = warrant.sign(signer, tool, args, int(ts or time.time()))
    return {
        X_TENUO_WARRANT: warrant.to_base64(),
        X_TENUO_POP: base64.b64encode(pop).decode("ascii"),
    }


def test_valid_warrant_and_pop_allows_and_runs_handler(client, key):
    warrant = Warrant.mint_builder().tool("search").mint(key)
    headers = _headers(warrant, key, "search", {"query": "test"})
    resp = client.get("/search?query=test", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["query"] == "test"
    assert EXECUTED == [("search", "test")]


def test_missing_warrant_header_denies(client):
    resp = client.get("/search?query=test")
    assert resp.status_code == 401
    assert EXECUTED == [], "fail-open: handler ran without a warrant"


def test_pop_for_different_args_denies(client, key):
    warrant = Warrant.mint_builder().tool("search").mint(key)
    # PoP signed for different args than the request carries.
    headers = _headers(warrant, key, "search", {"query": "malicious"})
    resp = client.get("/search?query=test", headers=headers)
    assert resp.status_code == 403
    assert EXECUTED == [], "fail-open: handler ran on a mismatched PoP"


def test_constraint_violation_denies_before_handler(client, key):
    # Warrant constrains query to ok*; PoP is valid over the real request args
    # (query=nope), so verification passes and the CONSTRAINT is what denies.
    warrant = Warrant.mint_builder().capability("search", query=Pattern("ok*")).mint(key)
    headers = _headers(warrant, key, "search", {"query": "nope"})
    resp = client.get("/search?query=nope", headers=headers)
    assert resp.status_code == 403
    assert EXECUTED == [], "fail-open: handler ran on a constraint-violating arg"


def test_untrusted_issuer_denies(client):
    # Warrant minted (and PoP signed) by a key the verifier does not trust.
    attacker = SigningKey.generate()
    warrant = Warrant.mint_builder().tool("search").mint(attacker)
    headers = _headers(warrant, attacker, "search", {"query": "test"})
    resp = client.get("/search?query=test", headers=headers)
    assert resp.status_code in (401, 403)
    assert EXECUTED == [], "fail-open: handler ran for an untrusted issuer"
