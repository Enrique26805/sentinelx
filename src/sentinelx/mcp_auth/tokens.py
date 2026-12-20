"""Signed access tokens: what the authorization server hands out.

An access token here is a JWT (RFC 7519) signed with HMAC-SHA256. The claims
answer the four questions a resource server must ask about every token:

  iss    who issued it?            must be our authorization server
  aud    who is it for?            must be *this* MCP server (RFC 8707/9068),
                                   so a token for one server can't be replayed
                                   against another
  exp    is it still valid?        tokens live minutes, not days
  scope  what may the holder do?   e.g. "intel:read"

HS256 uses one shared secret for signing and checking. That is fine for a lab
where the AS and the MCP server are deployed together; a production setup
would sign with a private key (RS256/ES256) and publish the public key as a
JWKS, so resource servers can verify but never mint tokens.
"""

import time
import uuid
from dataclasses import dataclass

import jwt

ALGORITHM = "HS256"
DEFAULT_LIFETIME = 600  # seconds
MIN_KEY_BYTES = 32  # RFC 7518 3.2: an HS256 key must be at least 256 bits


class TokenError(ValueError):
    """The token is missing, malformed, forged, expired or meant for someone else."""


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    client_id: str
    audience: str
    scopes: list[str]
    expires_at: int
    token_id: str


def _check_key(key: str) -> bytes:
    raw = key.encode()
    if len(raw) < MIN_KEY_BYTES:
        raise ValueError(f"The signing key must be at least {MIN_KEY_BYTES} bytes.")
    return raw


def issue_token(
    *,
    key: str,
    issuer: str,
    audience: str,
    client_id: str,
    scopes: list[str],
    lifetime: int = DEFAULT_LIFETIME,
    now: float | None = None,
) -> tuple[str, int]:
    """Sign a new access token. Returns the token and its expiry (Unix time)."""
    issued = int(now if now is not None else time.time())
    expires = issued + lifetime
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": client_id,  # client_credentials: the client acts as itself
        "client_id": client_id,
        "scope": " ".join(scopes),
        "iat": issued,
        "exp": expires,
        "jti": uuid.uuid4().hex,  # unique id, useful for audit and revocation lists
    }
    return jwt.encode(claims, _check_key(key), algorithm=ALGORITHM), expires


def verify_token(token: str, *, key: str, issuer: str, audience: str) -> TokenClaims:
    """Check the signature, issuer, audience and expiry; return the claims."""
    try:
        claims = jwt.decode(
            token,
            _check_key(key),
            algorithms=[ALGORITHM],  # never trust the token's own "alg" header
            issuer=issuer,
            audience=audience,
            options={"require": ["iss", "aud", "exp", "iat", "sub", "scope"]},
            leeway=5,  # tolerate small clock differences between machines
        )
    except jwt.PyJWTError as error:
        raise TokenError(str(error)) from error
    return TokenClaims(
        subject=claims["sub"],
        client_id=claims.get("client_id", claims["sub"]),
        audience=audience,
        scopes=[s for s in str(claims["scope"]).split() if s],
        expires_at=int(claims["exp"]),
        token_id=str(claims.get("jti", "")),
    )
