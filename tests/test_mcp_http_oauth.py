"""Phase 10: Streamable HTTP with OAuth, progress, cancellation and elicitation.

The authorization server and the threat-intel MCP server run in this test
process on real local ports (uvicorn in background threads), so the tests go
through real HTTP, real token discovery and the real MCP protocol, and can
also look inside the server to prove that a cancelled call stopped.
"""

import asyncio
import base64
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from starlette.testclient import TestClient

from sentinelx.mcp_auth.authorization_server import AuthServerConfig, OAuthClient, create_app
from sentinelx.mcp_auth.resource_server import ResourceServerConfig
from sentinelx.mcp_auth.tokens import TokenError, issue_token, verify_token
from sentinelx.mcp_client import MCPConnectionManager
from sentinelx.mcp_client.registry import DEFAULT_SERVERS, ServerSpec, configured_servers
from sentinelx.servers import threat_intel_server as ti

KEY = "test-signing-key-that-is-at-least-32-bytes-long"
SECRET = "test-client-secret"
CLIENT_ID = "sentinelx-host"
INTEL_STDIO = next(s for s in DEFAULT_SERVERS if s.name == "sentinelx-threat-intel")
# 25 indicators: more than CONFIRM_ABOVE (20), so the server has to ask.
MANY = [f"198.51.100.{i}" for i in range(1, 26)]


# ----- helpers --------------------------------------------------------------


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class BackgroundServer:
    """Run an ASGI app with uvicorn in a daemon thread until stop()."""

    def __init__(self, app, port: int):
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> "BackgroundServer":
        self.thread.start()
        deadline = time.time() + 10
        while not self.server.started:
            if time.time() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.02)
        return self

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(5)


def auth_config(issuer: str, resource: str) -> AuthServerConfig:
    clients = {
        CLIENT_ID: OAuthClient(CLIENT_ID, SECRET, frozenset({"intel:read"})),
        "no-scope-client": OAuthClient("no-scope-client", "other-secret", frozenset({"other"})),
    }
    return AuthServerConfig(issuer, KEY, clients, frozenset({resource}))


@pytest.fixture(scope="module")
def lab():
    """An authorization server and the OAuth-protected threat-intel server."""
    as_port, mcp_port = free_port(), free_port()
    issuer = f"http://127.0.0.1:{as_port}"
    resource = f"http://127.0.0.1:{mcp_port}/mcp"
    config = ResourceServerConfig(issuer=issuer, resource_url=resource, signing_key=KEY)
    mcp_server = ti.create_server(config.auth_settings(), config.token_verifier())
    servers = [
        BackgroundServer(create_app(auth_config(issuer, resource)), as_port).start(),
        BackgroundServer(mcp_server.streamable_http_app(), mcp_port).start(),
    ]
    yield {"issuer": issuer, "resource": resource}
    for server in servers:
        server.stop()


@pytest.fixture
def credentials(monkeypatch):
    monkeypatch.setenv("SENTINELX_OAUTH_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("SENTINELX_OAUTH_CLIENT_SECRET", SECRET)


@pytest.fixture
def fast_steps(monkeypatch):
    monkeypatch.setattr(ti, "STEP_DELAY", 0.0)


def http_spec(lab) -> ServerSpec:
    return ServerSpec(
        "sentinelx-threat-intel",
        "threat intel over HTTP",
        transport="http",
        url=lab["resource"],
        oauth_issuer=lab["issuer"],
        oauth_scope="intel:read",
    )


def token_for(lab, **overrides) -> str:
    claims = {
        "key": KEY,
        "issuer": lab["issuer"],
        "audience": lab["resource"],
        "client_id": CLIENT_ID,
        "scopes": ["intel:read"],
        **overrides,
    }
    return issue_token(**claims)[0]


INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


# ----- tokens -----------------------------------------------------------------


class TestTokens:
    args = {"key": KEY, "issuer": "http://as", "audience": "http://rs/mcp"}

    def test_round_trip(self):
        token, expires = issue_token(**self.args, client_id="c", scopes=["intel:read"])
        claims = verify_token(token, **self.args)
        assert claims.client_id == "c"
        assert claims.scopes == ["intel:read"]
        assert claims.expires_at == expires

    @pytest.mark.parametrize(
        "change",
        [
            {"audience": "http://another-server/mcp"},  # replay against another server
            {"issuer": "http://evil-as"},  # minted by someone else
            {"key": "a-different-key-that-is-also-32-bytes-long!!"},  # forged signature
        ],
    )
    def test_rejects_tokens_meant_for_someone_else(self, change):
        token, _ = issue_token(**{**self.args, **change}, client_id="c", scopes=["intel:read"])
        with pytest.raises(TokenError):
            verify_token(token, **self.args)

    def test_rejects_expired_and_tampered_tokens(self):
        old, _ = issue_token(**self.args, client_id="c", scopes=[], now=time.time() - 3600)
        with pytest.raises(TokenError):
            verify_token(old, **self.args)
        token, _ = issue_token(**self.args, client_id="c", scopes=["intel:read"])
        header, payload, signature = token.split(".")
        forged = base64.urlsafe_b64encode(b'{"sub":"admin"}').rstrip(b"=").decode()
        with pytest.raises(TokenError):
            verify_token(f"{header}.{forged}.{signature}", **self.args)

    def test_rejects_unsigned_tokens(self):
        unsigned = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."  # {"alg":"none"}
        with pytest.raises(TokenError):
            verify_token(unsigned, **self.args)

    def test_refuses_short_keys(self):
        with pytest.raises(ValueError):
            issue_token(**{**self.args, "key": "short"}, client_id="c", scopes=[])


# ----- authorization server ------------------------------------------------------


class TestAuthorizationServer:
    issuer, resource = "http://as.test", "http://rs.test/mcp"

    @pytest.fixture
    def client(self):
        return TestClient(create_app(auth_config(self.issuer, self.resource)))

    def test_metadata_advertises_client_credentials(self, client):
        meta = client.get("/.well-known/oauth-authorization-server").json()
        assert meta["issuer"] == self.issuer
        assert meta["token_endpoint"] == f"{self.issuer}/token"
        assert meta["grant_types_supported"] == ["client_credentials"]

    def test_issues_an_audience_bound_token(self, client):
        response = client.post(
            "/token",
            data={"grant_type": "client_credentials", "resource": self.resource},
            auth=(CLIENT_ID, SECRET),
        )
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert body["token_type"] == "Bearer"
        claims = verify_token(
            body["access_token"], key=KEY, issuer=self.issuer, audience=self.resource
        )
        assert claims.scopes == ["intel:read"]

    def test_accepts_client_secret_post(self, client):
        data = {"grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": SECRET}
        assert client.post("/token", data=data).status_code == 200

    @pytest.mark.parametrize(
        ("data", "auth", "status", "error"),
        [
            ({"grant_type": "client_credentials"}, (CLIENT_ID, "wrong"), 401, "invalid_client"),
            ({"grant_type": "client_credentials"}, ("nobody", SECRET), 401, "invalid_client"),
            ({"grant_type": "client_credentials"}, None, 401, "invalid_client"),
            ({"grant_type": "password"}, (CLIENT_ID, SECRET), 400, "unsupported_grant_type"),
            (
                {"grant_type": "client_credentials", "scope": "admin"},
                (CLIENT_ID, SECRET),
                400,
                "invalid_scope",
            ),
            (
                {"grant_type": "client_credentials", "resource": "http://elsewhere/mcp"},
                (CLIENT_ID, SECRET),
                400,
                "invalid_target",
            ),
        ],
    )
    def test_refuses_bad_requests(self, client, data, auth, status, error):
        response = client.post("/token", data=data, auth=auth)
        assert response.status_code == status
        assert response.json()["error"] == error


# ----- the MCP server as an OAuth resource server ----------------------------------


class TestResourceServer:
    def test_no_token_gets_401_pointing_at_resource_metadata(self, lab):
        response = httpx.post(lab["resource"], json=INITIALIZE, headers=MCP_HEADERS)
        assert response.status_code == 401
        challenge = response.headers["www-authenticate"]
        assert challenge.startswith("Bearer")
        assert "resource_metadata=" in challenge

    def test_protected_resource_metadata_names_the_authorization_server(self, lab):
        base = lab["resource"].removesuffix("/mcp")
        meta = httpx.get(f"{base}/.well-known/oauth-protected-resource/mcp").json()
        assert meta["resource"] == lab["resource"]
        assert meta["authorization_servers"] == [lab["issuer"]]
        assert meta["scopes_supported"] == ["intel:read"]

    @pytest.mark.parametrize(
        ("overrides", "status"),
        [
            ({"audience": "http://127.0.0.1:1/mcp"}, 401),  # token for a different server
            ({"key": "x" * 40}, 401),  # forged
            ({"scopes": ["other"]}, 403),  # genuine but lacks intel:read
        ],
    )
    def test_bad_tokens_are_refused(self, lab, overrides, status):
        headers = {**MCP_HEADERS, "Authorization": f"Bearer {token_for(lab, **overrides)}"}
        response = httpx.post(lab["resource"], json=INITIALIZE, headers=headers)
        assert response.status_code == status

    def test_a_good_token_is_accepted(self, lab):
        headers = {**MCP_HEADERS, "Authorization": f"Bearer {token_for(lab)}"}
        response = httpx.post(lab["resource"], json=INITIALIZE, headers=headers)
        assert response.status_code == 200


# ----- the host over HTTP: discovery, progress, elicitation, cancellation ------------


def run(coro):
    return asyncio.run(coro)


def test_host_discovers_oauth_and_calls_tools_over_http(lab, credentials):
    async def scenario():
        async with MCPConnectionManager(servers=(http_spec(lab),)) as manager:
            [health] = manager.health()
            assert health["healthy"], health["error"]
            assert health["transport"] == "http"
            assert health["tools"] == 5
            result = await manager.call("lookup_ip_reputation", {"ip": "203.0.113.150"}, "agent")
            assert result.success, result.error
            assert result.result["label"] == "malicious"

    run(scenario())


def test_wrong_client_secret_leaves_the_server_unhealthy(lab, monkeypatch):
    monkeypatch.setenv("SENTINELX_OAUTH_CLIENT_SECRET", "not-the-secret")

    async def scenario():
        manager = MCPConnectionManager(servers=(http_spec(lab),), connect_timeout=5)
        async with manager:
            [health] = manager.health()
            assert not health["healthy"]

    run(scenario())


def test_progress_notifications_reach_the_caller(lab, credentials, fast_steps):
    updates = []

    async def on_progress(value, total, message):
        updates.append((value, total, message))

    async def scenario():
        async with MCPConnectionManager(servers=(http_spec(lab),)) as manager:
            indicators = ["203.0.113.150", "invoice-portal.example", "CVE-2021-44228"]
            result = await manager.call(
                "enrich_indicators", {"indicators": indicators}, "agent", on_progress=on_progress
            )
            assert result.success, result.error
            assert result.result["looked_up"] == 3
            assert result.result["flagged"] == 2
            assert result.progress_updates == 3

    run(scenario())
    assert [(v, t) for v, t, _ in updates] == [(1, 3), (2, 3), (3, 3)]
    assert updates[0][2] == "Looked up 203.0.113.150"


@pytest.mark.parametrize(
    ("answer", "looked_up", "confirmation"),
    [
        ({"include_all": True}, 25, "accepted"),
        ({"include_all": False}, 20, "accepted"),
        (None, 20, "decline"),
    ],
)
def test_elicitation_asks_before_a_large_batch(
    lab, credentials, fast_steps, answer, looked_up, confirmation
):
    asked = []

    async def handler(server, message, schema):
        asked.append((server, message, schema))
        return answer

    async def scenario():
        async with MCPConnectionManager(
            servers=(http_spec(lab),), elicitation_handler=handler
        ) as manager:
            return await manager.call("enrich_indicators", {"indicators": MANY}, "agent")

    result = run(scenario())
    assert result.success, result.error
    assert result.result["looked_up"] == looked_up
    assert result.result["confirmation"] == confirmation
    [(server, message, schema)] = asked
    assert server == "sentinelx-threat-intel"
    assert "25 indicators" in message
    assert schema["properties"]["include_all"]["type"] == "boolean"


def test_without_an_elicitation_handler_the_server_takes_the_safe_default(
    lab, credentials, fast_steps
):
    async def scenario():
        async with MCPConnectionManager(servers=(http_spec(lab),)) as manager:
            return await manager.call("enrich_indicators", {"indicators": MANY}, "agent")

    result = run(scenario())
    assert result.success, result.error
    assert result.result["confirmation"] == "not_supported"
    assert result.result["looked_up"] == 20
    assert result.result["skipped"] == 5


def test_cancelling_a_call_stops_the_work_on_the_server(lab, credentials, monkeypatch):
    monkeypatch.setattr(ti, "STEP_DELAY", 0.2)  # 20 lookups would take 4 seconds
    before = dict(ti.ENRICHMENT_STATS)

    async def scenario():
        started = asyncio.Event()

        async def on_progress(value, total, message):
            started.set()

        async with MCPConnectionManager(servers=(http_spec(lab),)) as manager:
            call = asyncio.create_task(
                manager.call(
                    "enrich_indicators",
                    {"indicators": MANY[:20]},
                    "agent",
                    on_progress=on_progress,
                )
            )
            await asyncio.wait_for(started.wait(), 5)
            call.cancel()
            with pytest.raises(asyncio.CancelledError):
                await call
            # The server notices the closed stream and stops at its next checkpoint.
            for _ in range(50):
                if ti.ENRICHMENT_STATS["cancelled"] > before["cancelled"]:
                    break
                await asyncio.sleep(0.1)
            # The connection is still usable after a cancelled call.
            after = await manager.call("lookup_ip_reputation", {"ip": "203.0.113.150"}, "agent")
            assert after.success, after.error
            assert manager.trace[0]["event"] == "tool_call_cancelled"

    run(scenario())
    assert ti.ENRICHMENT_STATS["cancelled"] == before["cancelled"] + 1
    assert ti.ENRICHMENT_STATS["completed"] == before["completed"]


# ----- stdio keeps working, with the same features -------------------------------------


def test_stdio_progress_elicitation_and_timeout(monkeypatch):
    monkeypatch.setenv("SENTINELX_INTEL_STEP_DELAY", "0.1")  # read by the child process
    spec = ServerSpec(
        INTEL_STDIO.name,
        INTEL_STDIO.description,
        module=INTEL_STDIO.module,
        env={"SENTINELX_INTEL_STEP_DELAY": "0.1"},
    )
    updates = []

    async def on_progress(value, total, message):
        updates.append(value)

    async def handler(server, message, schema):
        return {"include_all": True}

    async def scenario():
        async with MCPConnectionManager(
            servers=(spec,), elicitation_handler=handler, call_timeout=1.0
        ) as manager:
            [health] = manager.health()
            assert health["transport"] == "stdio"
            result = await manager.call(
                "enrich_indicators", {"indicators": MANY[:3]}, "agent", on_progress=on_progress
            )
            assert result.success, result.error
            assert updates == [1, 2, 3]
            # 25 lookups at 0.1s each cannot finish within the 1s timeout: the call
            # is abandoned, which sends notifications/cancelled to the server.
            slow = await manager.call("enrich_indicators", {"indicators": MANY}, "agent")
            assert not slow.success
            assert "Timed out" in slow.error
            quick = await manager.call("lookup_ip_reputation", {"ip": "203.0.113.150"}, "agent")
            assert quick.success, quick.error

    run(scenario())


def test_threat_intel_switches_to_http_only_when_configured(monkeypatch):
    monkeypatch.delenv("SENTINELX_THREAT_INTEL_URL", raising=False)
    assert configured_servers() == DEFAULT_SERVERS
    monkeypatch.setenv("SENTINELX_THREAT_INTEL_URL", "http://intel:8765/mcp")
    monkeypatch.setenv("SENTINELX_OAUTH_ISSUER", "http://auth:9000")
    servers = {s.name: s for s in configured_servers()}
    intel = servers["sentinelx-threat-intel"]
    assert (intel.transport, intel.url, intel.oauth_issuer) == (
        "http",
        "http://intel:8765/mcp",
        "http://auth:9000",
    )
    assert servers["sentinelx-siem"].transport == "stdio"


def test_enrichment_validates_input():
    with pytest.raises(ValueError):
        run(ti.enrich_indicators(["  "], ctx=None))
    with pytest.raises(ValueError):
        run(ti.enrich_indicators(["1.2.3.4"] * (ti.MAX_INDICATORS + 1), ctx=None))
    assert ti.classify_indicator("cve-2021-44228") == "cve"
    assert ti.classify_indicator("a" * 64) == "sha256"
    assert ti.classify_indicator("10.0.0.1") == "ip"
    assert ti.classify_indicator("example.com") == "domain"
