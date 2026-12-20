"""The MCP server's half of OAuth: checking tokens (the resource server role).

The MCP SDK does the HTTP plumbing once it is given two things:

  AuthSettings   where the authorization server is, this server's own URL,
                 and the scopes every request needs. From these the SDK
                 publishes Protected Resource Metadata (RFC 9728) at
                 /.well-known/oauth-protected-resource/mcp and answers
                 unauthenticated requests with 401 plus a WWW-Authenticate
                 header that points there, which is how a client discovers
                 where to get a token.
  TokenVerifier  a function from "Bearer <token>" to "who is this and what may
                 they do", or None to reject. SignedTokenVerifier below checks
                 the JWT locally: signature, issuer, audience and expiry.
"""

import os
from dataclasses import dataclass

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings

from sentinelx.mcp_auth.tokens import TokenError, verify_token


class SignedTokenVerifier:
    """Accept only tokens our authorization server signed for this exact server."""

    def __init__(self, *, key: str, issuer: str, audience: str):
        self.key, self.issuer, self.audience = key, issuer.rstrip("/"), audience.rstrip("/")

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = verify_token(token, key=self.key, issuer=self.issuer, audience=self.audience)
        except TokenError:
            return None  # the SDK turns this into 401 invalid_token
        return AccessToken(
            token=token,
            client_id=claims.client_id,
            scopes=claims.scopes,
            expires_at=claims.expires_at,
            resource=claims.audience,
            subject=claims.subject,
        )


@dataclass(frozen=True)
class ResourceServerConfig:
    issuer: str  # the authorization server
    resource_url: str  # this MCP server's public URL, e.g. http://127.0.0.1:8765/mcp
    signing_key: str
    required_scopes: tuple[str, ...] = ("intel:read",)

    @classmethod
    def from_env(cls, resource_url: str) -> "ResourceServerConfig":
        key = os.environ.get("SENTINELX_OAUTH_SIGNING_KEY", "")
        if not key:
            raise SystemExit("Set SENTINELX_OAUTH_SIGNING_KEY to serve over HTTP with OAuth.")
        issuer = os.environ.get("SENTINELX_OAUTH_ISSUER", "http://127.0.0.1:9000")
        return cls(issuer=issuer, resource_url=resource_url, signing_key=key)

    def auth_settings(self) -> AuthSettings:
        return AuthSettings(
            issuer_url=self.issuer,
            resource_server_url=self.resource_url,
            required_scopes=list(self.required_scopes),
            # The verifier already pins the audience, and the SDK double-checks
            # AccessToken.resource against resource_server_url.
            validate_token_resource=True,
        )

    def token_verifier(self) -> SignedTokenVerifier:
        return SignedTokenVerifier(
            key=self.signing_key, issuer=self.issuer, audience=self.resource_url
        )
