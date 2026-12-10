"""Applications sharing a process or guard retain their own trust and receipt state."""
import base64
import time

import pytest

pytest.importorskip("fastapi")
from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tenuo import HolderIdentity, Runtime, SigningKey, Warrant  # noqa: E402
from tenuo.fastapi import TenuoGuard, configure_tenuo  # noqa: E402


def headers(key, tool="search"):
    warrant = Warrant.mint_builder().tool(tool).mint(key)
    return {
        "X-Tenuo-Warrant": warrant.to_base64(),
        "X-Tenuo-PoP": base64.b64encode(warrant.sign(key, "search", {}, int(time.time()))).decode(),
    }


@pytest.mark.parametrize("mounted", [False, True])
@pytest.mark.parametrize("async_extractor", [False, True])
def test_apps_keep_trust_roots_runtime_and_error_policy(mounted, async_extractor):
    async def extract(_request):
        return {}

    shared_guard = TenuoGuard("search", extract_args=extract if async_extractor else None)
    keys = [SigningKey.generate(), SigningKey.generate()]
    apps = [FastAPI(), FastAPI()]
    runtimes = [Runtime(identity=HolderIdentity.generate(), trusted_roots=[key.public_key], receipts="collect")
                for key in keys]
    for i, app in enumerate(apps):
        configure_tenuo(app, runtime=runtimes[i], expose_error_details=bool(i))

        @app.get("/search")
        def search(ctx=Depends(shared_guard)):
            return {"ok": True}

    assert apps[0].state.tenuo_config is not apps[1].state.tenuo_config
    if mounted:
        parent = FastAPI()
        configure_tenuo(parent, trusted_issuers=[SigningKey.generate().public_key])
        for i, app in enumerate(apps):
            parent.mount(f"/app{i}", app)
        clients = [TestClient(parent), TestClient(parent)]
        paths = ["/app0/search", "/app1/search"]
    else:
        clients = [TestClient(app) for app in apps]
        paths = ["/search", "/search"]

    for i in [0, 1, 0]:
        before = [len(runtime.peek_receipts()) for runtime in runtimes]
        assert clients[i].get(paths[i], headers=headers(keys[i])).status_code == 200
        assert len(runtimes[i].peek_receipts()) == before[i] + 1
        assert len(runtimes[1-i].peek_receipts()) == before[1-i]
        assert clients[i].get(paths[i], headers=headers(keys[1-i])).status_code == 403
        denied = clients[i].get(paths[i], headers=headers(keys[i], "other"))
        assert denied.status_code == 403
        assert (denied.json()["detail"]["message"] == "Authorization denied") is (i == 0)


def test_configuration_copies_issuer_list_and_preserves_legacy_fallback():
    key = SigningKey.generate()
    issuers = [key.public_key]
    configured, legacy = FastAPI(), FastAPI()
    configure_tenuo(configured, trusted_issuers=issuers)
    issuers.clear()
    assert configured.state.tenuo_config["trusted_issuers"] == [key.public_key]
    for app in (configured, legacy):
        @app.get("/search")
        def search(ctx=Depends(TenuoGuard("search"))):
            return {"ok": True}
        assert TestClient(app).get("/search", headers=headers(key)).status_code == 200
