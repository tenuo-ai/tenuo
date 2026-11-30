"""A child never matches more than its parent: URL paths, large integers in a
range, and the depth an issuer warrant allows. Checked through the bindings."""

import time

import pytest

from tenuo import Authorizer, Exact, Range, SigningKey, UrlPattern, Warrant
from tenuo.exceptions import TenuoError

TWO_53 = 2**53


@pytest.fixture
def keys():
    return [SigningKey.generate() for _ in range(5)]


def allowed(root, chain, key, tool, args):
    authorizer = Authorizer(trusted_roots=[root.public_key])
    try:
        authorizer.check_chain(chain, tool, args, signature=chain[-1].sign(key, tool, args, int(time.time())))
    except TenuoError:
        return False
    return True


def url(path):
    return UrlPattern(f"https://api.example.com{path}")


def test_an_exact_url_path_narrows_only_to_itself(keys):
    root, holder, helper, *_ = keys
    parent = Warrant.mint_builder().capability("fetch", url=url("/api")).holder(holder.public_key).ttl(600).mint(root)
    assert allowed(root, [parent], holder, "fetch", {"url": "https://api.example.com/api"})
    assert not allowed(root, [parent], holder, "fetch", {"url": "https://api.example.com/api/secrets"})

    for wider in ("/api/*", "/api/admin", "/*"):
        with pytest.raises(TenuoError):
            parent.grant_builder().capability("fetch", url=url(wider)).holder(helper.public_key).ttl(300).grant(holder)
    same = parent.grant_builder().capability("fetch", url=url("/api")).holder(helper.public_key).ttl(300).grant(holder)
    assert allowed(root, [parent, same], helper, "fetch", {"url": "https://api.example.com/api"})


def test_a_wildcard_url_path_still_narrows_to_what_it_matches(keys):
    root, holder, helper, *_ = keys
    parent = Warrant.mint_builder().capability("fetch", url=url("/api/*")).holder(holder.public_key).ttl(600).mint(root)
    for inside, target in (("/api/admin/*", "/api/admin/users"), ("/api/v1", "/api/v1")):
        child = parent.grant_builder().capability("fetch", url=url(inside)).holder(helper.public_key).ttl(300).grant(holder)
        assert allowed(root, [parent, child], helper, "fetch", {"url": f"https://api.example.com{target}"})
    with pytest.raises(TenuoError):
        parent.grant_builder().capability("fetch", url=url("/other/*")).holder(helper.public_key).ttl(300).grant(holder)


def test_a_range_compares_large_integers_exactly(keys):
    root, holder, helper, *_ = keys
    warrant = Warrant.mint_builder().capability("pay", amount=Range(0, TWO_53)).holder(holder.public_key).ttl(600).mint(root)
    assert allowed(root, [warrant], holder, "pay", {"amount": TWO_53})
    for above in (TWO_53 + 1, TWO_53 + 2, 2**63 - 1):
        assert not allowed(root, [warrant], holder, "pay", {"amount": above}), above
    with pytest.raises(TenuoError) as refused:
        warrant.grant_builder().capability("pay", amount=Exact(TWO_53 + 1)).holder(helper.public_key).ttl(300).grant(holder)
    # The refusal names the integer itself, not the float it would round to.
    assert str(TWO_53 + 1) in str(refused.value)
    exact = warrant.grant_builder().capability("pay", amount=Exact(TWO_53)).holder(helper.public_key).ttl(300).grant(holder)
    assert allowed(root, [warrant, exact], helper, "pay", {"amount": TWO_53})

    ordinary = Warrant.mint_builder().capability("pay", amount=Range(0.5, 1000)).holder(holder.public_key).ttl(600).mint(root)
    results = {v: allowed(root, [ordinary], holder, "pay", {"amount": v}) for v in (0, 1, 1000, 1001, 0.5, 1000.5)}
    assert results == {0: False, 1: True, 1000: True, 1001: False, 0.5: True, 1000.5: False}


def test_an_issued_warrant_stays_within_the_issue_depth(keys):
    root, planner, worker, helper, other = keys
    issuer = (
        Warrant.mint_builder()
        .issuable_tools(["read"])
        .max_depth(8)
        .max_issue_depth(1)
        .holder(planner.public_key)
        .ttl(600)
        .mint(root)
    )
    issued = issuer.issue_execution().tool("read").holder(worker.public_key).ttl(300).issue(planner)
    assert issued.max_depth == 1
    assert allowed(root, [issuer, issued], worker, "read", {})
    # At the limit already, so it cannot be delegated further.
    with pytest.raises(TenuoError):
        issued.grant_builder().capability("read").holder(helper.public_key).ttl(200).grant(worker)
    with pytest.raises(TenuoError):
        issuer.issue_execution().tool("read").holder(worker.public_key).ttl(300).max_depth(2).issue(planner)

    roomy = (
        Warrant.mint_builder()
        .issuable_tools(["read"])
        .max_depth(8)
        .max_issue_depth(3)
        .holder(planner.public_key)
        .ttl(600)
        .mint(root)
    )
    chain = [roomy, roomy.issue_execution().tool("read").holder(worker.public_key).ttl(300).issue(planner)]
    assert chain[-1].max_depth == 3
    holder = worker
    # Each lifetime is shorter than its parent's, so a clock tick between grants cannot make one outlive it.
    for next_holder, ttl in ((helper, 200), (other, 150)):
        chain.append(chain[-1].grant_builder().capability("read").holder(next_holder.public_key).ttl(ttl).grant(holder))
        holder = next_holder
        assert allowed(root, chain, holder, "read", {})
    assert chain[-1].depth == 3
    with pytest.raises(TenuoError):
        chain[-1].grant_builder().capability("read").holder(planner.public_key).ttl(100).grant(holder)
