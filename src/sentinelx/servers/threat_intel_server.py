"""Mock threat-intelligence MCP server.

Threat intelligence answers "what does the wider world know about this
indicator?" for an IP address, domain, file hash or vulnerability. Real
services (VirusTotal, AbuseIPDB, AlienVault OTX, the CISA KEV catalogue) need
API keys and have quotas, so this lab answers from fictional local data that
matches the synthetic attacks. Every answer says simulated=true.

An "unknown" answer only means the indicator is absent from the sample data.
It never means the indicator is safe.
"""

import ipaddress
import json
import re

from mcp.server import MCPServer

from sentinelx.servers.common import check_ipv4
from sentinelx.synthetic.company import (
    ATTACKER_IPS,
    CREDENTIAL_MISUSE_IP,
    MALICIOUS_DOMAINS,
    MALICIOUS_HASHES,
    SAAS_SERVICES,
)

mcp = MCPServer("sentinelx-threat-intel")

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


@mcp.tool()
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


@mcp.tool()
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


@mcp.tool()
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


@mcp.tool()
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


@mcp.resource(
    "threatintel://sources",
    name="Threat Intelligence Sources",
    description="Which indicator types this mock service covers.",
    mime_type="application/json",
)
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


if __name__ == "__main__":
    from sentinelx.servers.common import run_server

    run_server(mcp)
