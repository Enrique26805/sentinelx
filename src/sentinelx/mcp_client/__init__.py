"""SentinelX's own MCP client layer.

registry  - which MCP servers exist and how to start them
policy    - which roles may call which tools, and which need approval
audit     - an append-only record of every tool call, with secrets redacted
manager   - connects to every server, discovers capabilities, routes calls
"""

from sentinelx.mcp_client.manager import MCPConnectionManager, ToolCallResult
from sentinelx.mcp_client.policy import PolicyDecision, ToolPolicy
from sentinelx.mcp_client.registry import DEFAULT_SERVERS, ServerSpec

__all__ = [
    "DEFAULT_SERVERS",
    "MCPConnectionManager",
    "PolicyDecision",
    "ServerSpec",
    "ToolCallResult",
    "ToolPolicy",
]
