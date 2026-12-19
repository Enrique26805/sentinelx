"""The host's half of OAuth: getting a token and attaching it to every request.

The MCP SDK's ClientCredentialsOAuthProvider is an httpx2 "auth" hook. On the
first request (or any 401) it runs discovery and fetches a token:

  1. POST /mcp without a token        -> 401, WWW-Authenticate: resource_metadata=...
  2. GET  protected resource metadata -> which authorization server to use
  3. GET  authorization server metadata -> where its token endpoint is
  4. POST /token (client id + secret, resource=<MCP URL>, scope) -> access token
  5. retry the original request with Authorization: Bearer <token>

It keeps the token in a TokenStorage and reuses it until it expires.
"""

import httpx2
from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken


class MemoryTokenStorage:
    """Tokens live only in this process's memory: nothing secret is written to disk."""

    def __init__(self) -> None:
        self._tokens: OAuthToken | None = None
        self._client: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self._tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self._tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self._client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self._client = client_info


def oauth_http_client(
    server_url: str, *, issuer: str, client_id: str, client_secret: str, scope: str | None
) -> httpx2.AsyncClient:
    """An HTTP client that authenticates to `server_url` with client credentials."""
    auth = ClientCredentialsOAuthProvider(
        server_url=server_url,
        storage=MemoryTokenStorage(),
        client_id=client_id,
        client_secret=client_secret,
        scope=scope,
        # Only trust token endpoints of this issuer, even if a (compromised or
        # misconfigured) MCP server points discovery somewhere else.
        issuer=issuer.rstrip("/"),
    )
    # Long read timeout: a Streamable HTTP response may stay open as an event
    # stream while a slow tool sends progress notifications.
    return httpx2.AsyncClient(auth=auth, timeout=httpx2.Timeout(30.0, read=300.0))
