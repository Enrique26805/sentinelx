"""A minimal OAuth 2.1 authorization server for machine clients.

SentinelX's MCP host is a program, not a person in a browser, so it uses the
**client_credentials** grant (RFC 6749 section 4.4): the host proves who it is
with a client id and secret and receives a short-lived access token. There is
no login page and no refresh token; when a token expires the host simply asks
again.

Endpoints:
  GET  /.well-known/oauth-authorization-server   metadata (RFC 8414): where the
                                                  token endpoint is, which
                                                  grants and scopes exist
  POST /token                                     exchange credentials for a token
  GET  /authorize                                 present only because RFC 8414
                                                  metadata requires it; this
                                                  server has no browser flow

Run it:
  SENTINELX_OAUTH_SIGNING_KEY=... SENTINELX_OAUTH_CLIENT_SECRET=... \\
      python -m sentinelx.mcp_auth.authorization_server --port 9000
"""

import argparse
import base64
import hmac
import os
from dataclasses import dataclass, field
from urllib.parse import unquote

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from sentinelx.mcp_auth.tokens import DEFAULT_LIFETIME, issue_token

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}  # RFC 6749 5.1


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    secret: str
    scopes: frozenset[str]  # the most this client may ever ask for


@dataclass
class AuthServerConfig:
    issuer: str  # e.g. http://127.0.0.1:9000, no trailing slash
    signing_key: str
    clients: dict[str, OAuthClient]
    resources: frozenset[str]  # MCP server URLs this AS issues tokens for
    token_lifetime: int = DEFAULT_LIFETIME
    scopes: frozenset[str] = field(default_factory=lambda: frozenset({"intel:read"}))

    @classmethod
    def from_env(cls, issuer: str, resources: list[str]) -> "AuthServerConfig":
        """One client from the environment; secrets never live in the repository."""
        key = os.environ.get("SENTINELX_OAUTH_SIGNING_KEY", "")
        client_id = os.environ.get("SENTINELX_OAUTH_CLIENT_ID", "sentinelx-host")
        secret = os.environ.get("SENTINELX_OAUTH_CLIENT_SECRET", "")
        if not key or not secret:
            raise SystemExit(
                "Set SENTINELX_OAUTH_SIGNING_KEY and SENTINELX_OAUTH_CLIENT_SECRET first."
            )
        client = OAuthClient(client_id, secret, frozenset({"intel:read"}))
        return cls(issuer.rstrip("/"), key, {client_id: client}, frozenset(resources))


def _error(code: str, description: str, status: int = 400, **headers: str) -> JSONResponse:
    return JSONResponse(
        {"error": code, "error_description": description},
        status_code=status,
        headers={**NO_STORE, **headers},
    )


def _client_credentials(request: Request, form) -> tuple[str, str] | None:
    """Read client_secret_basic (Authorization header) or client_secret_post (form)."""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(header[6:], validate=True).decode()
        except ValueError:
            return None
        client_id, _, secret = decoded.partition(":")
        # RFC 6749 2.3.1: both parts are form-urlencoded before base64.
        return unquote(client_id), unquote(secret)
    if "client_id" in form and "client_secret" in form:
        return str(form["client_id"]), str(form["client_secret"])
    return None


def create_app(config: AuthServerConfig) -> Starlette:
    async def metadata(_: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": config.issuer,
                "authorization_endpoint": f"{config.issuer}/authorize",
                "token_endpoint": f"{config.issuer}/token",
                "grant_types_supported": ["client_credentials"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                ],
                "response_types_supported": [],
                "scopes_supported": sorted(config.scopes),
            }
        )

    async def authorize(_: Request) -> JSONResponse:
        return _error(
            "unsupported_response_type", "Only the client_credentials grant is supported."
        )

    async def token(request: Request) -> JSONResponse:
        form = await request.form()
        if form.get("grant_type") != "client_credentials":
            return _error("unsupported_grant_type", "Only client_credentials is supported.")

        credentials = _client_credentials(request, form)
        client = config.clients.get(credentials[0]) if credentials else None
        # compare_digest takes the same time whether the first or last byte differs,
        # so response timing can't be used to guess the secret byte by byte.
        if (
            credentials is None
            or client is None
            or not hmac.compare_digest(client.secret.encode(), credentials[1].encode())
        ):
            return _error(
                "invalid_client",
                "Unknown client or wrong secret.",
                401,
                **{"WWW-Authenticate": 'Basic realm="sentinelx"'},
            )

        requested = set(str(form.get("scope", "")).split()) or set(client.scopes)
        if not requested <= client.scopes:
            return _error("invalid_scope", f"Allowed scopes: {' '.join(sorted(client.scopes))}.")

        # RFC 8707: the client says which server the token is for, and the token's
        # audience is pinned to it. With a single known resource it may be omitted.
        resource = str(form.get("resource", "")).rstrip("/")
        if not resource and len(config.resources) == 1:
            resource = next(iter(config.resources))
        if resource not in config.resources:
            return _error("invalid_target", "Unknown or missing resource.")

        access_token, _ = issue_token(
            key=config.signing_key,
            issuer=config.issuer,
            audience=resource,
            client_id=client.client_id,
            scopes=sorted(requested),
            lifetime=config.token_lifetime,
        )
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": config.token_lifetime,
                "scope": " ".join(sorted(requested)),
            },
            headers=NO_STORE,
        )

    return Starlette(
        routes=[
            Route("/.well-known/oauth-authorization-server", metadata, methods=["GET"]),
            Route("/authorize", authorize, methods=["GET"]),
            Route("/token", token, methods=["POST"]),
        ]
    )


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument(
        "--resource",
        action="append",
        default=None,
        help="MCP server URL tokens may be issued for (repeatable).",
    )
    args = parser.parse_args()
    issuer = os.environ.get("SENTINELX_OAUTH_ISSUER", f"http://{args.host}:{args.port}")
    resources = args.resource or [
        os.environ.get("SENTINELX_THREAT_INTEL_URL", "http://127.0.0.1:8765/mcp")
    ]
    app = create_app(AuthServerConfig.from_env(issuer, resources))
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
