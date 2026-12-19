# Milestone: MCP over HTTP with OAuth, progress, cancellation and elicitation

Brief phase covered: the MCP side of **Phase 10** (advanced MCP features).

## What we built

Until now every MCP server ran over **stdio**: the host started it as a child
process and nobody else could talk to it. This milestone makes the threat-intel
server able to run as a **network service** and adds the protocol features you
need once tool calls get slow.

| Piece | File | Role |
| --- | --- | --- |
| Authorization server | `mcp_auth/authorization_server.py` | Issues short-lived access tokens (client_credentials grant) |
| Tokens | `mcp_auth/tokens.py` | Signs and checks JWTs: issuer, audience, expiry, scope |
| Resource server | `mcp_auth/resource_server.py` | The MCP server's token check, plugged into the SDK |
| OAuth client | `mcp_auth/client.py` | Lets the host discover the auth server and fetch tokens |
| Threat-intel server | `servers/threat_intel_server.py` | `--transport http`, and the new `enrich_indicators` tool |
| Connection manager | `mcp_client/manager.py` | Connects over HTTP, forwards progress, answers elicitations, audits cancellations |

Try it on your machine (two terminals plus a third for the host):

```bash
export SENTINELX_OAUTH_SIGNING_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(40))")
export SENTINELX_OAUTH_CLIENT_SECRET=demo-secret
export SENTINELX_THREAT_INTEL_URL=http://127.0.0.1:8765/mcp
uv run python -m sentinelx.mcp_auth.authorization_server --port 9000
uv run python -m sentinelx.servers.threat_intel_server --transport http --port 8765
# Any host process with the same variables now reaches threat intel over HTTP.
```

With Docker: put the three variables in `.env` (URL `http://threat-intel:8765/mcp`)
and run `docker compose --profile mcp-http up -d --build`.

## Concepts to understand

### stdio vs Streamable HTTP
Both carry the same JSON-RPC messages; only the pipe differs.

- **stdio**: one client, one server process, trust by construction. Simple,
  fast, no network. It can't be shared, and the server must be installed where
  the host runs.
- **Streamable HTTP**: the client POSTs each message to one endpoint (`/mcp`).
  The server answers with plain JSON, or keeps the response open as a stream
  of server-sent events when it has things to say before the result
  (progress, a question for the user). One server can serve many hosts, run
  on another machine, and scale on its own. But now **anyone who can reach the
  port can try to call tools**, so it needs authentication.

That's why stdio stays the default and HTTP is opt-in. `configured_servers()`
in `registry.py` switches only threat intel to HTTP, and only when
`SENTINELX_THREAT_INTEL_URL` is set.

### OAuth roles: who does what
MCP's authorization spec uses OAuth 2.1 and splits the job in two:

- The **authorization server (AS)** knows the clients and issues tokens.
- The **resource server (RS)** is the MCP server. It never sees passwords or
  client secrets. It only checks the token on each request.

Keeping them apart means the MCP server holds no credential database, and you
could later swap the lab AS for a real identity provider (Entra ID, Okta,
Keycloak) without touching any tool code.

### How the host finds out where to get a token (discovery)
Nothing about the AS is configured in the MCP server's tools. The host finds
it by following standard documents:

1. The host POSTs to `/mcp` with no token. The server answers **401** with
   `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/mcp"`.
2. That **Protected Resource Metadata** (RFC 9728) says which authorization
   servers this resource trusts and which scopes it uses (`intel:read`).
3. The AS's **metadata** (RFC 8414) at `/.well-known/oauth-authorization-server`
   gives the token endpoint and the supported grants.
4. The host POSTs to `/token` with its client id and secret,
   `resource=<the MCP URL>` and `scope=intel:read`.
5. It retries the original request with `Authorization: Bearer <token>`.

The SDK's `ClientCredentialsOAuthProvider` does steps 1 to 5 inside an HTTP
client "auth hook", so the manager just hands it the credentials. We pass
`issuer=` so the host only ever sends its secret to *our* AS, even if a
compromised MCP server pointed discovery somewhere else.

### Why client_credentials and not the browser login flow
The usual MCP flow (authorization code with PKCE) sends a person to a login
page. SentinelX's host is a backend service acting as itself, so the
**client_credentials** grant fits: the host proves its identity with a secret
and gets a token. There's no refresh token; the host simply asks again when
the token expires (after 10 minutes).

### What the token check actually checks
`tokens.verify_token` refuses a token unless all of these hold:

| Claim | Check | Attack it stops |
| --- | --- | --- |
| signature | HMAC-SHA256 with the shared key | Forged or edited tokens |
| `alg` | Only HS256 is accepted, whatever the header says | The `alg: none` trick |
| `iss` | Our AS | Tokens minted by someone else |
| `aud` | This exact MCP URL (RFC 8707 resource indicator) | Replaying a token meant for another server ("confused deputy") |
| `exp` | Not expired (5 s clock leeway) | Reusing stolen old tokens |
| `scope` | Contains `intel:read`, enforced by the SDK (403 if missing) | A valid client doing more than it was granted |

The AS also compares secrets with `hmac.compare_digest` (constant time, so
timing gives nothing away), sends `Cache-Control: no-store` on tokens, and
refuses keys shorter than 256 bits.

*Lab simplification:* HS256 uses one shared key for signing and checking, so
whoever can verify could also mint tokens. In production the AS signs with a
private key (RS256/ES256) and publishes the public key (JWKS), so resource
servers can only verify.

### Progress notifications
A long tool call with no feedback looks hung. When the client passes a
progress callback, the SDK adds a `progressToken` to the request. That token is
the server's permission to send `notifications/progress` messages
(`progress`, `total`, `message`) tied to that one request. In the tool it's one
line: `await ctx.report_progress(done, total, f"Looked up {value}")`. The
manager counts them and passes them to `call(..., on_progress=...)`, so the API
could show a live progress bar.

### Cancellation
If a call times out, or the caller cancels its asyncio task (a user stops an
investigation), the SDK tells the server to stop: over stdio it sends
`notifications/cancelled`, and over Streamable HTTP it closes that request's
stream. On the server, the tool's task gets a cancellation at its next
**checkpoint**, any `await` such as `anyio.sleep`. That's why the lookup loop
awaits between steps. A tool that never awaits can't be cancelled.

Two rules that matter:
- **Always re-raise the cancellation.** The tool catches it only to log and
  count, then `raise`s. Swallowing it would leave the server thinking the work
  should go on.
- **Audit it.** The manager writes a `tool_call_cancelled` record, so the
  audit log shows work that was started and stopped, not just finished calls.

The test `test_cancelling_a_call_stops_the_work_on_the_server` proves the work
really stopped: it reads the server's counters and sees one more `cancelled`
and no extra `completed`.

### Elicitation: the server asks the person a question
Sometimes a tool needs a decision only a person can make. With elicitation the
server sends an `elicitation/create` request **back to the client in the middle
of a tool call**, with a message and a small JSON schema. The client shows it
as a form and returns `accept` (with the answers), `decline` or `cancel`.

`enrich_indicators` uses it for quota: more than 20 indicators and it asks
"look up all of them?" (schema: one boolean, `include_all`). Design points:

- **Flat, primitive schemas only** (string, number, boolean, enum), so any
  client can draw the form.
- **Capabilities are negotiated.** A client only says "I can answer questions"
  at connect time if it really can. The manager advertises it only when it was
  given an `elicitation_handler`. The automated pipeline gives none, so it never
  appears to consent to anything.
- **Safe default.** If the client can't answer, or the person declines or
  closes the dialog, the server does the cautious thing (first 20 only) and
  says so in `confirmation`.
- **Never for secrets.** Form elicitation answers pass through the client and
  possibly an LLM's context. Passwords and API keys belong in URL-mode
  elicitation or a real OAuth flow, not in a form.

## How it's tested

`tests/test_mcp_http_oauth.py` runs the AS and the HTTP threat-intel server
with uvicorn on real local ports, inside the test process:

- **Tokens:** round trip; wrong audience, issuer or key, expired, tampered,
  `alg: none` and short keys are all refused.
- **AS:** metadata; basic and post client auth; wrong secret, unknown client,
  wrong grant, bad scope and unknown resource are refused with the right
  OAuth error codes.
- **RS:** no token gives 401 plus the resource-metadata pointer; the metadata
  names the AS; wrong-audience and forged tokens give 401, a missing scope
  gives 403.
- **Host over HTTP:** full discovery and a tool call; a wrong secret leaves the
  server unhealthy instead of crashing the host; progress arrives in order;
  elicitation accept, partial and decline; no handler means the safe default;
  cancellation stops the server's loop and the connection keeps working.
- **stdio still works** with progress, elicitation and a timeout that cancels.

## Knowledge check

1. Why does the stdio transport need no authentication, but HTTP does?
2. A token was issued for `http://intel:8765/mcp`. Why must another MCP server
   at `http://network:8766/mcp` reject it, and which claim makes that possible?
3. What happens on the wire, step by step, the first time the host calls the
   HTTP server?
4. Why does the tool `await anyio.sleep(...)` between lookups, and what would
   go wrong if it caught the cancellation and returned the partial results?
5. Why doesn't the investigation pipeline pass an `elicitation_handler`?
6. What would you change to use RS256 and a JWKS endpoint instead of a shared
   key?

## Definition of done

- [x] Threat intel runs over stdio (default) or Streamable HTTP with OAuth
- [x] Host connects over HTTP with client credentials and discovery
- [x] Progress, cancellation and elicitation work over both transports
- [x] Tests for every refusal path and for each feature; CI green
