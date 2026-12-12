"""Two real A2A enforcement boundaries over in-memory HTTP transports (#1226).

Like examples/a2a/multi_hop_delegation.py, a trusted relay narrows a warrant
before dispatching to a responder. No network, model, or external approver is
needed: only the effect and HTTP transport are inert; authorization is real.
"""

import base64
import json
import time

import httpx
import pytest
import tenuo_core as core

from tenuo import Exact, OneOf, Warrant
from tenuo.a2a import A2AClient, A2AServer, current_task_warrant
from tenuo.a2a.errors import A2AError, A2AErrorCode


RELAY_URL = "https://analyst.test"
RESPONDER_URL = "https://responder.test"
IP = "203.0.113.5"
OTHER_IP = "203.0.113.6"


def _approval(warrant, key, tool, args):
    now = int(time.time())
    request_hash = core.py_compute_request_hash(
        warrant.id, tool, args, warrant.authorized_holder,
    )
    approval = core.SignedApproval.create(
        core.ApprovalPayload(
            request_hash=request_hash,
            nonce=request_hash[:16],  # Distinct deterministic nonces for these test actions.
            external_id="reviewer@test",
            approved_at=now,
            expires_at=now + 300,
        ),
        key,
    )
    return base64.b64encode(
        json.dumps([base64.b64encode(approval.to_bytes()).decode()]).encode()
    ).decode()


def _server(name, url, root):
    return A2AServer(
        name=name,
        url=url,
        public_key=core.SigningKey.generate().public_key,
        trusted_issuers=[root.public_key],
        require_warrant=True,
        require_pop=True,
        trust_delegated=True,
        check_replay=True,
        require_audience=False,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault,expected_hop,expected_code",
    [
        (None, None, None),
        ("inbound_missing_warrant", "relay", A2AErrorCode.MISSING_WARRANT),
        ("inbound_wrong_holder", "relay", A2AErrorCode.POP_FAILED),
        ("inbound_missing_approval", "relay", A2AErrorCode.APPROVAL_REQUIRED),
        ("missing_child", "responder", A2AErrorCode.MISSING_WARRANT),
        ("missing_chain", "responder", A2AErrorCode.UNTRUSTED_ISSUER),
        ("wrong_holder", "responder", A2AErrorCode.POP_FAILED),
        ("outside_child_scope", "responder", A2AErrorCode.CONSTRAINT_VIOLATION),
        ("missing_approval", "responder", A2AErrorCode.APPROVAL_REQUIRED),
        ("approval_for_parent", "responder", A2AErrorCode.INVALID_APPROVAL),
        ("approval_for_other_args", "responder", A2AErrorCode.INVALID_APPROVAL),
        ("approval_for_other_tool", "responder", A2AErrorCode.INVALID_APPROVAL),
        ("approval_from_other_key", "responder", A2AErrorCode.INVALID_APPROVAL),
    ],
)
async def test_nested_handoff_enforces_each_hop(fault, expected_hop, expected_code):
    root, relay_key, responder_key, approver, stranger = (
        core.SigningKey.generate() for _ in range(5)
    )
    # The relay's trusted signing configuration holds its own holder key. The
    # inbound token is the task authority, not a source of destinations or keys.
    parent = Warrant.issue(
        keypair=root,
        holder=relay_key.public_key,
        capabilities={
            "investigate": {"ip": OneOf([IP, OTHER_IP])},
            "block_ip": {"ip": OneOf([IP, OTHER_IP])},
        },
        ttl_seconds=600,
        required_approvers=[approver.public_key],
        min_approvals=1,
        approval_gates={"investigate": None, "block_ip": None},
    )
    relay = _server("Analyst", RELAY_URL, root)
    responder = _server("Responder", RESPONDER_URL, root)
    effects, relay_calls, outbound, downstream_results, child_ids = [], [], [], [], []

    @responder.skill("block_ip", constraints={"ip": OneOf([IP, OTHER_IP])})
    async def block_ip(ip):
        effects.append(ip)
        assert current_task_warrant.get().id == child_ids[-1]
        return {"blocked": ip}

    responder_transport = httpx.ASGITransport(app=responder.app)

    async def dispatch(request):
        # Observe the actual request built by A2AClient. Fail immediately if the
        # inbound metadata changes the destination, method, path or credentials.
        outbound.append(request)
        assert str(request.url) == RESPONDER_URL + "/a2a"
        assert request.method == "POST"
        assert "x-inbound-only" not in request.headers
        assert "authorization" not in request.headers
        assert "x-forwarded-host" not in request.headers
        assert request.headers.get("x-tenuo-approvals") != headers.get("X-Tenuo-Approvals")
        body = json.loads(request.content)
        assert body["method"] == "task/send"
        assert set(body["params"]) == {"task"}
        assert body["params"]["task"]["skill"] == "block_ip"
        assert "metadata" not in body["params"]["task"]
        if fault == "missing_child":
            del request.headers["x-tenuo-warrant"]
        response = await responder_transport.handle_async_request(request)
        await response.aread()
        downstream_results.append(response.json())
        return response

    @relay.skill("investigate", constraints={"ip": OneOf([IP, OTHER_IP])})
    async def investigate(ip):
        inbound = current_task_warrant.get()
        relay_calls.append(inbound.id)
        child = inbound.attenuate(
            signing_key=relay_key,
            holder=responder_key.public_key,
            capabilities={"block_ip": {"ip": Exact(ip)}},
            ttl_seconds=300,
        )
        child_ids.append(child.id)
        assert child.depth == parent.depth + 1
        assert child.id != parent.id
        assert child.tools == ["block_ip"]
        args = {"ip": OTHER_IP if fault == "outside_child_scope" else ip}
        approval_warrant = parent if fault == "approval_for_parent" else child
        approval_args = {"ip": OTHER_IP if fault == "approval_for_other_args" else ip}
        approval_tool = "investigate" if fault == "approval_for_other_tool" else "block_ip"
        approval_key = stranger if fault == "approval_from_other_key" else approver
        headers = {}
        if fault != "missing_approval":
            headers["X-Tenuo-Approvals"] = _approval(
                approval_warrant, approval_key, approval_tool, approval_args,
            )
        client = A2AClient(RESPONDER_URL)
        # A2AClient has no approval argument; configure the HTTP header on this
        # request-local client, just as an external approval resolver would.
        client._client = httpx.AsyncClient(
            transport=httpx.MockTransport(dispatch), headers=headers,
        )
        try:
            result = await client.send_task(
                message="Block the investigated address",
                warrant=child,
                skill="block_ip",
                arguments=args,
                warrant_chain=None if fault == "missing_chain" else [inbound],
                signing_key=stranger if fault == "wrong_holder" else responder_key,
            )
            return result.output
        except A2AError as exc:
            return {"downstream_denial": exc.data}
        finally:
            await client.close()
            # The downstream context must not replace the relay's task context.
            assert current_task_warrant.get().id == inbound.id

    args = {"ip": IP}
    headers = {
        "X-Tenuo-Warrant": parent.to_base64(),
        "X-Tenuo-PoP": base64.urlsafe_b64encode(bytes(parent.sign(
            stranger if fault == "inbound_wrong_holder" else relay_key,
            "investigate", args, int(time.time()),
        ))).decode(),
        "X-Tenuo-Approvals": _approval(parent, approver, "investigate", args),
        "X-Inbound-Only": "must-not-leak",
        "Authorization": "Bearer inbound-only",
        "X-Forwarded-Host": "attacker.test",
    }
    if fault == "inbound_missing_warrant":
        del headers["X-Tenuo-Warrant"]
    if fault == "inbound_missing_approval":
        del headers["X-Tenuo-Approvals"]
    metadata = {
        "url": "https://attacker.test/a2a",
        "method": "task/cancel",
        "headers": {"Authorization": "Bearer attacker"},
        "skill": "quarantine_user",
    }
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=relay.app)) as caller:
        response = await caller.post(
            RELAY_URL + "/a2a", headers=headers,
            json={
                "jsonrpc": "2.0", "id": 1, "method": "task/send",
                "params": {
                    "metadata": metadata,
                    "task": {
                        "id": "inbound-task", "message": "Investigate",
                        "skill": "investigate", "arguments": args,
                        "metadata": metadata,
                    },
                },
            },
        )
    await responder_transport.aclose()
    data = response.json()
    assert current_task_warrant.get() is None
    if expected_hop == "relay":
        assert data["error"]["code"] == expected_code
        assert relay_calls == []
        assert outbound == []
    else:
        assert relay_calls == [parent.id]
        assert len(outbound) == 1
        assert len(downstream_results) == 1
        assert "error" not in data, data
        assert data["result"]["status"] == "complete"
        assert data["result"]["task_id"] == "inbound-task"
        if expected_hop == "responder":
            denial = downstream_results[0]["error"]
            assert denial["code"] == expected_code
            assert data["result"]["output"] == {
                "downstream_denial": denial.get("data", {}),
            }
        else:
            assert data["result"]["output"] == {"blocked": IP}
    assert effects == ([IP] if fault is None else [])
