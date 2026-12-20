"""Mock threat-intelligence MCP server.

Threat intelligence answers "what does the wider world know about this
indicator?" for an IP address, domain, file hash or vulnerability. Real
services (VirusTotal, AbuseIPDB, AlienVault OTX, the CISA KEV catalogue) need
API keys and have quotas, so this lab answers from fictional local data that
matches the synthetic attacks. Every answer says simulated=true.

An "unknown" answer only means the indicator is absent from the sample data.
It never means the indicator is safe.

Transports: by default the server speaks MCP over stdio, started by the host
as a child process. With --transport http it becomes a network service on
Streamable HTTP, protected by OAuth (see sentinelx.mcp_auth):

  python -m sentinelx.servers.threat_intel_server --transport http --port 8765

enrich_indicators shows three of MCP's longer-running-call features: progress
notifications, cancellation and elicitation (asking the person a question in
the middle of a tool call).
"""

import argparse
import ipaddress
import json
import logging
import os
import re

import anyio
from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Context
from pydantic import BaseModel, Field

from sentinelx.servers.common import check_ipv4
from sentinelx.synthetic.company import (
    ATTACKER_IPS,
    CREDENTIAL_MISUSE_IP,
    MALICIOUS_DOMAINS,
    MALICIOUS_HASHES,
    SAAS_SERVICES,
)

SERVER_NAME = "sentinelx-threat-intel"
log = logging.getLogger(SERVER_NAME)

SOURCE = "SentinelX mock threat-intelligence data"
UNKNOWN = "No entry in the local mock dataset; this does not mean the {kind} is safe."
KINDS = {"ip": "IP", "domain": "domain", "sha256": "file"}

MOCK_REPUTATION = {
    ATTACKER_IPS["brute_force"]: {
        "label": "suspicious",
        "confidence": 70,
        "reason": "Included in SentinelX's simulated brute-force scenario.",
        "tags": ["vpn-bruteforce"],
    },
    ATTACKER_IPS["password_spray"]: {
        "label": "suspicious",
        "confidence": 70,
        "reason": "Included in SentinelX's simulated password-spray scenario.",
        "tags": ["password-spray"],
    },
    ATTACKER_IPS["exfil_server"]: {
        "label": "malicious",
        "confidence": 90,
        "reason": "Simulated attacker server that receives stolen files.",
        "tags": ["exfiltration"],
    },
    ATTACKER_IPS["malware_c2"]: {
        "label": "malicious",
        "confidence": 95,
        "reason": "Simulated command-and-control server for the SimLoader malware.",
        "tags": ["c2", "SimLoader"],
    },
}
# Known-good services get a reputation too, so lookups are not all "bad".
for _domain, _ip in SAAS_SERVICES.items():
    MOCK_REPUTATION[_ip] = {
        "label": "benign",
        "confidence": 80,
        "reason": f"Simulated cloud service used by employees ({_domain}).",
        "tags": ["saas"],
    }
# 192.0.2.50 and 203.0.113.99 are deliberately absent: real feeds often know
# nothing about an attacker's address, and the investigation must cope.
assert CREDENTIAL_MISUSE_IP not in MOCK_REPUTATION
assert ATTACKER_IPS["injection_probe"] not in MOCK_REPUTATION

# A tiny offline sample in the shape of the CISA Known Exploited
# Vulnerabilities catalogue. Check https://www.cisa.gov/known-exploited-vulnerabilities-catalog
# for the authoritative list; these entries are only examples.
KEV_SAMPLE = {
    "CVE-2021-44228": {"vendor": "Apache", "product": "Log4j2", "name": "Log4Shell"},
    "CVE-2023-4966": {"vendor": "Citrix", "product": "NetScaler ADC and Gateway"},
}
# Python's is_private also counts the documentation ranges the lab uses for
# "internet" addresses, so list the genuinely internal ranges explicitly.
INTERNAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_PATTERN = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


def _verdict(indicator_type: str, value: str, match: dict | None, **extra) -> dict:
    return {
        "indicator_type": indicator_type,
        "indicator": value,
        "source": SOURCE,
        "simulated": True,
        "found": match is not None,
        "label": match["label"] if match else "unknown",
        "confidence": match.get("confidence") if match else None,
        "reason": match["reason"] if match else UNKNOWN.format(kind=KINDS[indicator_type]),
        **extra,
    }


def lookup_ip_reputation(ip: str) -> dict:
    """Look up an IP in fictional local data; this is not a real reputation check."""
    ip = check_ipv4(ip)
    if any(ipaddress.ip_address(ip) in net for net in INTERNAL_NETWORKS):
        result = _verdict("ip", ip, None)
        result["label"] = "not_applicable"
        result["reason"] = "Private (internal) address: public reputation does not apply."
        return {"ip": ip, **result}
    match = MOCK_REPUTATION.get(ip)
    return {"ip": ip, **_verdict("ip", ip, match, tags=match["tags"] if match else [])}


def check_domain_reputation(domain: str) -> dict:
    """Look up a domain name in fictional local data."""
    domain = domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(domain):
        raise ValueError(f"{domain!r} is not a valid domain name.")
    if domain in MALICIOUS_DOMAINS:
        info = MALICIOUS_DOMAINS[domain]
        match = {"label": "malicious", "confidence": 90, "reason": info["reason"]}
        return _verdict(
            "domain",
            domain,
            match,
            category=info["category"],
            resolves_to=info["resolves_to"],
        )
    if domain in SAAS_SERVICES:
        match = {"label": "benign", "confidence": 80, "reason": "Simulated company cloud service."}
        return _verdict("domain", domain, match, resolves_to=SAAS_SERVICES[domain])
    return _verdict("domain", domain, None)


def lookup_file_hash(sha256: str) -> dict:
    """Look up a file's SHA-256 hash in fictional local malware data."""
    sha256 = sha256.strip().lower()
    if not SHA256_PATTERN.match(sha256):
        raise ValueError("Expected a SHA-256 hash: 64 hexadecimal characters.")
    info = MALICIOUS_HASHES.get(sha256)
    if info:
        match = {"label": "malicious", "confidence": 95, "reason": info["reason"]}
        return _verdict("sha256", sha256, match, file_name=info["file_name"], family=info["family"])
    return _verdict("sha256", sha256, None)


def check_known_exploited_vulnerability(cve_id: str) -> dict:
    """Check a CVE ID against a small offline sample shaped like CISA's KEV catalogue."""
    cve_id = cve_id.strip().upper()
    if not CVE_PATTERN.match(cve_id):
        raise ValueError("Expected a CVE ID such as CVE-2021-44228.")
    entry = KEV_SAMPLE.get(cve_id)
    return {
        "cve_id": cve_id,
        "source": "Offline sample of the CISA KEV catalogue",
        "simulated": True,
        "in_sample": entry is not None,
        "entry": entry,
        "message": (
            "Listed in the offline sample. Confirm details in the live CISA catalogue."
            if entry
            else "Not in the small offline sample; check the live CISA catalogue."
        ),
    }


def get_sources() -> str:
    return json.dumps(
        {
            "source": SOURCE,
            "simulated": True,
            "indicator_types": ["ip", "domain", "sha256", "cve"],
            "known_ips": len(MOCK_REPUTATION),
            "known_domains": len(MALICIOUS_DOMAINS) + len(SAAS_SERVICES),
            "known_hashes": len(MALICIOUS_HASHES),
        },
        indent=2,
    )


# ----- bulk enrichment: progress, cancellation, elicitation -----------------

CONFIRM_ABOVE = 20  # more indicators than this and the server asks first
MAX_INDICATORS = 200  # a hard ceiling no answer can lift
# Real intel APIs are rate limited, so each lookup waits a little. Tests set
# this to 0 or raise it to have time to cancel mid-way.
STEP_DELAY = float(os.environ.get("SENTINELX_INTEL_STEP_DELAY", "0.05"))
# Counters the tests read to prove a cancelled call really stopped working.
ENRICHMENT_STATS = {"started": 0, "completed": 0, "cancelled": 0}


class BulkConfirmation(BaseModel):
    """What the server asks when a batch is large. Elicitation schemas must be flat
    and use only primitive types (string, number, integer, boolean, enum), so a
    client can render them as a simple form."""

    include_all: bool = Field(
        description=f"Look up every indicator (true) or only the first {CONFIRM_ABOVE} (false)."
    )


def classify_indicator(value: str) -> str:
    text = value.strip()
    if CVE_PATTERN.match(text.upper()):
        return "cve"
    if SHA256_PATTERN.match(text.lower()):
        return "sha256"
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        return "domain"


LOOKUPS = {
    "ip": lambda v: lookup_ip_reputation(v),
    "domain": lambda v: check_domain_reputation(v),
    "sha256": lambda v: lookup_file_hash(v),
    "cve": lambda v: check_known_exploited_vulnerability(v),
}


async def _confirm_large_batch(ctx: Context, count: int) -> tuple[bool, str]:
    """Ask the person whether to process a large batch. Returns (include_all, outcome).

    Elicitation only works if the client said at connect time that it can show
    questions to a person. A client that can't, or a person who declines or
    closes the dialog, gets the safe default: only the first CONFIRM_ABOVE.
    """
    caps = ctx.client_capabilities
    if caps is None or caps.elicitation is None:
        return False, "not_supported"
    answer = await ctx.elicit(
        f"{count} indicators were submitted. Looking up more than {CONFIRM_ABOVE} at once "
        "uses a lot of threat-intel quota. Look up all of them?",
        BulkConfirmation,
    )
    if answer.action == "accept" and answer.data is not None:
        return answer.data.include_all, "accepted"
    return False, answer.action  # "decline" or "cancel"


async def enrich_indicators(indicators: list[str], ctx: Context) -> dict:
    """Look up many indicators (IPs, domains, SHA-256 hashes, CVEs) in one call.

    Reports progress after each lookup and can be cancelled part-way. For more
    than 20 indicators it asks the person first (elicitation).
    """
    cleaned = [i.strip() for i in indicators if isinstance(i, str) and i.strip()]
    if not cleaned:
        raise ValueError("Give at least one indicator.")
    if len(cleaned) > MAX_INDICATORS:
        raise ValueError(f"At most {MAX_INDICATORS} indicators per call.")

    confirmation = "not_needed"
    selected = cleaned
    if len(cleaned) > CONFIRM_ABOVE:
        include_all, confirmation = await _confirm_large_batch(ctx, len(cleaned))
        if not include_all:
            selected = cleaned[:CONFIRM_ABOVE]

    ENRICHMENT_STATS["started"] += 1
    results, total = [], len(selected)
    try:
        for done, value in enumerate(selected, start=1):
            kind = classify_indicator(value)
            try:
                results.append({"kind": kind, **LOOKUPS[kind](value)})
            except ValueError as error:  # one bad indicator must not sink the batch
                results.append({"kind": kind, "indicator": value, "error": str(error)})
            # notifications/progress: only sent if the client asked for it by
            # putting a progressToken in the request; otherwise this is a no-op.
            await ctx.report_progress(done, total, f"Looked up {value}")
            # A checkpoint: if the client cancelled, the cancellation is raised
            # here and the loop stops instead of burning quota for nobody.
            await anyio.sleep(STEP_DELAY)
    except anyio.get_cancelled_exc_class():
        ENRICHMENT_STATS["cancelled"] += 1
        log.info("enrich_indicators cancelled after %d of %d lookups", len(results), total)
        raise  # always re-raise a cancellation, never swallow it
    ENRICHMENT_STATS["completed"] += 1

    flagged = [r for r in results if r.get("label") in ("malicious", "suspicious")]
    return {
        "submitted": len(cleaned),
        "looked_up": total,
        "skipped": len(cleaned) - total,
        "confirmation": confirmation,
        "flagged": len(flagged),
        "simulated": True,
        "results": results,
    }


# ----- the server object ------------------------------------------------------

TOOLS = (
    lookup_ip_reputation,
    check_domain_reputation,
    lookup_file_hash,
    check_known_exploited_vulnerability,
    enrich_indicators,
)


def create_server(auth: AuthSettings | None = None, token_verifier=None) -> MCPServer:
    """Build the MCP server. The same tools are served over stdio or HTTP; only
    the HTTP form takes auth settings, because only it is reachable by others."""
    server = MCPServer(SERVER_NAME, auth=auth, token_verifier=token_verifier)
    for tool in TOOLS:
        server.add_tool(tool)
    server.resource(
        "threatintel://sources",
        name="Threat Intelligence Sources",
        description="Which indicator types this mock service covers.",
        mime_type="application/json",
    )(get_sources)
    return server


mcp = create_server()


def http_app(resource_url: str, host: str = "127.0.0.1"):
    """The Streamable HTTP app with OAuth, as an ASGI application."""
    from sentinelx.mcp_auth.resource_server import ResourceServerConfig

    config = ResourceServerConfig.from_env(resource_url)
    server = create_server(config.auth_settings(), config.token_verifier())
    return server.streamable_http_app(host=host)


def main() -> None:
    from sentinelx.servers.common import run_server

    parser = argparse.ArgumentParser(description="SentinelX mock threat-intel MCP server")
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.transport == "stdio":
        run_server(mcp)  # stdio, with tracing when the host turns it on
        return
    import uvicorn

    from sentinelx.telemetry import configure_telemetry

    # Over HTTP the trace still arrives in each request's _meta, so this
    # server's spans join the host's trace just as they do over stdio.
    configure_telemetry(mcp.name)

    url = os.environ.get("SENTINELX_THREAT_INTEL_URL", f"http://{args.host}:{args.port}/mcp")
    uvicorn.run(http_app(url, args.host), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
