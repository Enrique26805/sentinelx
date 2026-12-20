"""OAuth 2.1 for MCP servers that run over Streamable HTTP.

Over stdio the host starts the server as its own child process, so there is
nobody else to keep out. Over HTTP the server is a network service and must
check every request. MCP's authorization spec splits that job in two:

  authorization server (AS) - issues access tokens to clients it knows
                              (authorization_server.py)
  resource server (RS)      - the MCP server; it only *checks* tokens
                              (resource_server.py)

Tokens are short-lived signed JWTs (tokens.py), so the MCP server can verify
one without calling the AS on every request.
"""

from sentinelx.mcp_auth.tokens import TokenError, issue_token, verify_token

__all__ = ["TokenError", "issue_token", "verify_token"]
