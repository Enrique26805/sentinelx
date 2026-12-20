"""The MCP server registry: every server SentinelX can connect to.

Each entry says how to reach the server (its transport) and what it is for.

  stdio  the host starts the server as a child process and talks JSON-RPC over
         its standard input and output. Nobody else can reach it, so it needs
         no authentication.
  http   Streamable HTTP: the server already runs somewhere as a web service
         and the host connects to its URL. Anyone on the network could try, so
         the host must present an OAuth access token (see sentinelx.mcp_auth).

Every server runs over stdio by default. Setting SENTINELX_THREAT_INTEL_URL
switches the threat-intel server to HTTP (configured_servers below).
"""

import os
import sys
from dataclasses import dataclass, field, replace

from mcp.client.stdio import get_default_environment

from sentinelx.config import data_dir

# Non-secret settings a server may need: where Qdrant runs, which embeddings to use.
PASSED_THROUGH = ("SENTINELX_QDRANT_URL", "SENTINELX_EMBEDDINGS")
TELEMETRY_PREFIXES = ("SENTINELX_OTEL_", "OTEL_")


@dataclass(frozen=True)
class ServerSpec:
    name: str
    description: str
    transport: str = "stdio"
    module: str | None = None  # python module to run for stdio servers
    url: str | None = None  # endpoint for http servers
    required: bool = False  # if True, failing to connect aborts startup
    env: dict[str, str] = field(default_factory=dict)
    # http only: the OAuth authorization server to get tokens from, and the scope
    # to ask for. The client id and secret come from the environment at connect
    # time (oauth_credentials) so they never sit in a dataclass or a log line.
    oauth_issuer: str | None = None
    oauth_scope: str | None = None

    def oauth_credentials(self) -> tuple[str, str] | None:
        secret = os.environ.get("SENTINELX_OAUTH_CLIENT_SECRET")
        if not secret:
            return None
        return os.environ.get("SENTINELX_OAUTH_CLIENT_ID", "sentinelx-host"), secret

    def stdio_command(self) -> tuple[str, list[str]]:
        """The command that starts this server as a child process.

        The server runs with the same Python interpreter as the host, so it
        sees the same installed packages without needing uv on the PATH.
        """
        if self.transport != "stdio" or not self.module:
            raise ValueError(f"{self.name} is not a stdio server.")
        return sys.executable, ["-m", self.module]

    def child_env(self) -> dict[str, str]:
        """A minimal environment for the server process.

        Only non-secret SentinelX settings pass through. The database URL and
        any API keys the host holds stay out of the servers (least privilege).
        """
        env = get_default_environment()
        env["SENTINELX_DATA_DIR"] = str(data_dir())
        for name in PASSED_THROUGH:
            if os.environ.get(name):
                env[name] = os.environ[name]
        # Telemetry settings, so each server sends its spans to the same place
        # as the host. The service name is left out: each server names itself.
        for name, value in os.environ.items():
            if name.startswith(TELEMETRY_PREFIXES) and name != "OTEL_SERVICE_NAME":
                env[name] = value
        env.update(self.env)
        return env


DEFAULT_SERVERS: tuple[ServerSpec, ...] = (
    ServerSpec(
        "sentinelx-siem",
        "Login logs: search, correlation and detection alerts",
        module="sentinelx.servers.siem_server",
        required=True,
    ),
    ServerSpec(
        "sentinelx-threat-intel",
        "Mock reputation for IPs, domains, file hashes and CVEs",
        module="sentinelx.servers.threat_intel_server",
    ),
    ServerSpec(
        "sentinelx-network",
        "Network flows: connections, DNS, unusual ports, beaconing, scans",
        module="sentinelx.servers.network_server",
    ),
    ServerSpec(
        "sentinelx-endpoint",
        "Endpoint events: processes, files, accounts, EDR alerts",
        module="sentinelx.servers.endpoint_server",
    ),
    ServerSpec(
        "sentinelx-incident-response",
        "Incident cases, evidence, reports and approval requests",
        module="sentinelx.servers.incident_response_server",
    ),
    ServerSpec(
        "sentinelx-anomaly",
        "Isolation Forest anomaly scores for (IP, hour) windows, with reasons",
        module="sentinelx.servers.anomaly_server",
    ),
    ServerSpec(
        "sentinelx-knowledge",
        "Cited ATT&CK summaries, runbooks and past incidents (RAG retrieval)",
        module="sentinelx.servers.knowledge_server",
    ),
)


def configured_servers(servers: tuple[ServerSpec, ...] = DEFAULT_SERVERS) -> tuple[ServerSpec, ...]:
    """DEFAULT_SERVERS, with threat intel moved to HTTP when its URL is configured."""
    url = os.environ.get("SENTINELX_THREAT_INTEL_URL")
    if not url:
        return servers
    issuer = os.environ.get("SENTINELX_OAUTH_ISSUER", "http://127.0.0.1:9000")
    return tuple(
        replace(
            spec,
            transport="http",
            module=None,
            url=url,
            oauth_issuer=issuer,
            oauth_scope="intel:read",
        )
        if spec.name == "sentinelx-threat-intel"
        else spec
        for spec in servers
    )
