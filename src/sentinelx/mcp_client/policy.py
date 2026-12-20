"""Tool permissions: who may call what, and what needs a person's approval.

Every tool falls into one class:

  read      - looks at data, changes nothing (search logs, look up a hash)
  case      - writes SentinelX's own bookkeeping (open an incident, add evidence)
  response  - asks for an action against a real system (isolate a host)

Every caller has a role:

  viewer    - read tools only
  analyst   - read and case tools, may *request* response actions
  agent     - the AI agent: read tools only; it proposes, it never writes
  workflow  - the deterministic investigation pipeline: read and case tools
  admin     - same as analyst (approval decisions happen in the API, not here)

Response-class tools never run without an approval decision recorded by a
person, and even then SentinelX only records the request.
Unknown tools are denied: an allowlist, not a blocklist.
"""

from dataclasses import dataclass

READ = "read"
CASE = "case"
RESPONSE = "response"

TOOL_CLASSES: dict[str, dict[str, str]] = {
    "sentinelx-siem": {
        name: READ
        for name in (
            "count_events",
            "get_events_by_ip",
            "get_events_by_user",
            "get_failed_logins",
            "get_successful_logins",
            "search_logs",
            "get_event_details",
            "correlate_ip_activity",
            "get_detection_alerts",
        )
    },
    "sentinelx-threat-intel": {
        name: READ
        for name in (
            "lookup_ip_reputation",
            "check_domain_reputation",
            "lookup_file_hash",
            "check_known_exploited_vulnerability",
            "enrich_indicators",
        )
    },
    "sentinelx-network": {
        name: READ
        for name in (
            "get_network_activity_by_ip",
            "get_connection_history",
            "identify_unusual_ports",
            "summarise_network_flows",
            "get_dns_queries",
            "detect_beaconing",
            "detect_port_scan",
        )
    },
    "sentinelx-endpoint": {
        name: READ
        for name in (
            "lookup_user_endpoint",
            "get_endpoint_alerts",
            "get_process_history",
            "get_user_activity",
            "get_file_events",
            "get_account_changes",
            "get_endpoint_status",
        )
    },
    "sentinelx-incident-response": {
        "get_incident": READ,
        "list_incidents": READ,
        "generate_incident_report": READ,
        "list_approved_changes": READ,
        "get_approval_status": READ,
        "create_incident": CASE,
        "update_incident": CASE,
        "assign_severity": CASE,
        "add_evidence": CASE,
        "request_response_approval": RESPONSE,
    },
    "sentinelx-anomaly": {"get_anomalies": READ, "score_ip_activity": READ},
    "sentinelx-knowledge": {"search_knowledge": READ, "get_knowledge_document": READ},
}

ROLE_CLASSES = {
    "viewer": {READ},
    "agent": {READ},
    "workflow": {READ, CASE, RESPONSE},
    "analyst": {READ, CASE, RESPONSE},
    "admin": {READ, CASE, RESPONSE},
}


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    tool_class: str | None
    reason: str
    # request_response_approval only *records* a request, so it is allowed for
    # workflow/analyst; this flag tells callers the outcome waits on a person.
    needs_human_approval: bool = False


class ToolPolicy:
    def __init__(self, tool_classes: dict[str, dict[str, str]] | None = None):
        self.tool_classes = tool_classes or TOOL_CLASSES

    def classify(self, server: str, tool: str) -> str | None:
        return self.tool_classes.get(server, {}).get(tool)

    def check(self, role: str, server: str, tool: str) -> PolicyDecision:
        tool_class = self.classify(server, tool)
        if tool_class is None:
            return PolicyDecision(False, None, f"{server}.{tool} is not on the allowlist.")
        if role not in ROLE_CLASSES:
            return PolicyDecision(False, tool_class, f"Unknown role {role!r}.")
        if tool_class not in ROLE_CLASSES[role]:
            return PolicyDecision(
                False, tool_class, f"Role {role!r} may not call {tool_class} tools."
            )
        return PolicyDecision(
            True,
            tool_class,
            "allowed",
            needs_human_approval=tool_class == RESPONSE,
        )

    def allowed_tools(self, role: str) -> dict[str, frozenset[str]]:
        classes = ROLE_CLASSES.get(role, set())
        return {
            server: frozenset(t for t, c in tools.items() if c in classes)
            for server, tools in self.tool_classes.items()
        }
