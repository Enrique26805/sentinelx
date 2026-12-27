"""Network-analysis MCP server over Arclight Logistics' synthetic flow logs.

A flow record is a one-line summary of a connection: who talked to whom, on
which port, how many bytes each way and for how long. Real tools such as
Zeek produce similar records. This server never captures live traffic; it
only reads the lab's pre-generated file.
"""

import json
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

from mcp.server import MCPServer

from sentinelx.config import data_path
from sentinelx.log_records import usable_flow
from sentinelx.servers.common import (
    check_ipv4,
    check_limit,
    in_range,
    load_jsonl,
    page,
    parse_time,
    skipped_note,
)
from sentinelx.synthetic.company import EXPECTED_PORTS, SERVER_IPS, WORKSTATION_IPS

mcp = MCPServer("sentinelx-network")

KNOWN_HOSTS = {ip: name for name, ip in {**SERVER_IPS, **WORKSTATION_IPS}.items()}
SOURCE = "SentinelX synthetic network flows"


def flow_file() -> Path:
    return data_path("network", "flows.jsonl")


def load_flows() -> list[dict]:
    return load_jsonl(flow_file(), usable_flow)


def _name(ip: str) -> str | None:
    return KNOWN_HOSTS.get(ip)


@mcp.tool()
def get_network_activity_by_ip(ip: str) -> dict:
    """Summarise every simulated connection to or from one IP address."""
    ip = check_ipv4(ip)
    flows = [f for f in load_flows() if ip in (f["src_ip"], f["dst_ip"])]
    if not flows:
        return {
            "ip": ip,
            "source": SOURCE,
            "simulated": True,
            "found": False,
            "activity": None,
            "message": (
                "No flows involve this IP in the lab data; this does not mean the IP is safe."
            ),
        }
    stats: dict[tuple, dict] = {}
    for f in flows:
        outbound = f["src_ip"] == ip
        key = (f["dst_ip"] if outbound else f["src_ip"], f["dst_port"], f["protocol"])
        row = stats.setdefault(key, {"flows": 0, "bytes_sent_by_ip": 0, "bytes_received_by_ip": 0})
        row["flows"] += 1
        row["bytes_sent_by_ip"] += f["bytes_out"] if outbound else f["bytes_in"]
        row["bytes_received_by_ip"] += f["bytes_in"] if outbound else f["bytes_out"]
    by_flows = sorted(stats, key=lambda k: stats[k]["flows"], reverse=True)
    by_bytes = sorted(
        stats,
        key=lambda k: stats[k]["bytes_sent_by_ip"] + stats[k]["bytes_received_by_ip"],
        reverse=True,
    )
    (top_peer, top_port, top_protocol) = by_flows[0]
    shown = list(dict.fromkeys(by_bytes[:8] + by_flows[:8]))
    activity = {
        "connection_count": len(flows),
        "outbound": sum(1 for f in flows if f["src_ip"] == ip),
        "inbound": sum(1 for f in flows if f["dst_ip"] == ip),
        "bytes_sent_by_ip": sum(r["bytes_sent_by_ip"] for r in stats.values()),
        "bytes_received_by_ip": sum(r["bytes_received_by_ip"] for r in stats.values()),
        "first_seen": flows[0]["timestamp"],
        "last_seen": flows[-1]["timestamp"],
        "destination_host": _name(top_peer) or top_peer,
        "destination_port": top_port,
        "protocol": top_protocol,
        "peers": [
            {
                "ip": peer,
                "host": _name(peer),
                "port": port,
                "protocol": proto,
                **stats[(peer, port, proto)],
            }
            for (peer, port, proto) in shown
        ],
        "observation": "Computed from simulated flow records, not live network telemetry.",
    }
    return {"ip": ip, "source": SOURCE, "simulated": True, "found": True, "activity": activity}


@mcp.tool()
def get_connection_history(
    ip: str, start: str | None = None, end: str | None = None, limit: int = 100
) -> dict:
    """Return the flow records for one IP, oldest first, optionally in a time range."""
    ip = check_ipv4(ip)
    check_limit(limit)
    flows = [
        f
        for f in load_flows()
        if ip in (f["src_ip"], f["dst_ip"]) and in_range(f["timestamp"], start, end)
    ]
    return {"ip": ip, **page(flows, limit), "flows": flows[:limit]}


@mcp.tool()
def identify_unusual_ports(ip: str | None = None) -> dict:
    """List connections on ports outside the company's normal set.

    The normal set is the network://baseline/ports resource. An unusual port is
    worth a look, not proof of an attack: remote desktop (3389) is unusual here
    but IT uses it legitimately.
    """
    if ip is not None:
        ip = check_ipv4(ip)
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for f in load_flows():
        if f["dst_port"] in EXPECTED_PORTS:
            continue
        if ip is not None and ip not in (f["src_ip"], f["dst_ip"]):
            continue
        groups[(f["src_ip"], f["dst_ip"], f["dst_port"])].append(f)
    findings = [
        {
            "src_ip": src,
            "src_host": _name(src),
            "dst_ip": dst,
            "dst_host": _name(dst),
            "dst_port": port,
            "flows": len(rows),
            "first_seen": rows[0]["timestamp"],
            "last_seen": rows[-1]["timestamp"],
        }
        for (src, dst, port), rows in groups.items()
    ]
    findings.sort(key=lambda r: r["first_seen"])
    return {"expected_ports": sorted(EXPECTED_PORTS), "count": len(findings), "findings": findings}


@mcp.tool()
def summarise_network_flows(start: str | None = None, end: str | None = None) -> dict:
    """Summarise traffic in a time range: top talkers, top ports, largest uploads."""
    flows = [f for f in load_flows() if in_range(f["timestamp"], start, end)]
    uploads = defaultdict(int)
    for f in flows:
        uploads[(f["src_ip"], f["dst_ip"])] += f["bytes_out"]
    largest = sorted(uploads.items(), key=lambda kv: kv[1], reverse=True)[:5]
    return {
        "start": start,
        "end": end,
        "flow_count": len(flows),
        "top_sources": Counter(f["src_ip"] for f in flows).most_common(5),
        "top_ports": Counter(f["dst_port"] for f in flows).most_common(5),
        "largest_uploads": [
            {"src_ip": s, "src_host": _name(s), "dst_ip": d, "dst_host": _name(d), "bytes": b}
            for (s, d), b in largest
        ],
    }


@mcp.tool()
def get_dns_queries(ip: str | None = None, domain: str | None = None, limit: int = 100) -> dict:
    """Return DNS lookups, filtered by the asking IP and/or the domain name."""
    check_limit(limit)
    if ip is not None:
        ip = check_ipv4(ip)
    rows = [
        {
            "timestamp": f["timestamp"],
            "src_ip": f["src_ip"],
            "src_host": _name(f["src_ip"]),
            "query": f["dns_query"],
        }
        for f in load_flows()
        if f["dns_query"]
        and (ip is None or f["src_ip"] == ip)
        and (domain is None or f["dns_query"] == domain.lower().rstrip("."))
    ]
    return {**page(rows, limit), "queries": rows[:limit]}


@mcp.tool()
def detect_beaconing(min_connections: int = 10, max_jitter_seconds: float = 5.0) -> dict:
    """Find hosts that contact the same outside address at a near-constant interval.

    Malware often "checks in" with its controller every N seconds. Human
    browsing is irregular, so a very steady rhythm stands out.
    """
    by_pair: dict[tuple, list] = defaultdict(list)
    for f in load_flows():
        if f["dst_ip"] in KNOWN_HOSTS or f["dst_port"] == 53:
            continue
        by_pair[(f["src_ip"], f["dst_ip"], f["dst_port"])].append(parse_time(f["timestamp"]))
    findings = []
    for (src, dst, port), times in by_pair.items():
        if len(times) < min_connections:
            continue
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
        mean = sum(gaps) / len(gaps)
        jitter = max(abs(g - mean) for g in gaps)
        if jitter <= max_jitter_seconds and mean > 0:
            findings.append(
                {
                    "src_ip": src,
                    "src_host": _name(src),
                    "dst_ip": dst,
                    "dst_port": port,
                    "connections": len(times),
                    "interval_seconds": round(mean, 1),
                    "max_jitter_seconds": round(jitter, 1),
                    "first_seen": times[0].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "last_seen": times[-1].strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
    return {"count": len(findings), "findings": findings, **skipped_note(flow_file())}


@mcp.tool()
def detect_port_scan(min_targets: int = 20, window_seconds: int = 300) -> dict:
    """Find sources that touch many (host, port) pairs within a short window.

    Scans by the same source that are further apart than the window are listed
    separately, so an approved scan cannot stand in for a later, unapproved one.
    """
    if min_targets < 2 or window_seconds < 1:
        raise ValueError("min_targets must be >= 2 and window_seconds >= 1.")
    window = timedelta(seconds=window_seconds)
    by_src: dict[str, list[dict]] = defaultdict(list)
    for f in load_flows():
        by_src[f["src_ip"]].append(f)
    findings = []
    for src, flows in by_src.items():
        left = 0
        bursts: list[tuple[int, int]] = []  # first and last flow of each scan
        for right in range(len(flows)):
            while (
                parse_time(flows[right]["timestamp"]) - parse_time(flows[left]["timestamp"])
                > window
            ):
                left += 1
            targets = {(f["dst_ip"], f["dst_port"]) for f in flows[left : right + 1]}
            if len(targets) < min_targets:
                continue
            previous_end = parse_time(flows[bursts[-1][1]]["timestamp"]) if bursts else None
            if previous_end and parse_time(flows[left]["timestamp"]) - previous_end <= window:
                bursts[-1] = (bursts[-1][0], right)
            else:
                bursts.append((left, right))
        for first, last in bursts:
            findings.append(
                {
                    "src_ip": src,
                    "src_host": _name(src),
                    "distinct_targets": len(
                        {(f["dst_ip"], f["dst_port"]) for f in flows[first : last + 1]}
                    ),
                    "first_seen": flows[first]["timestamp"],
                    "last_seen": flows[last]["timestamp"],
                }
            )
    return {
        "min_targets": min_targets,
        "window_seconds": window_seconds,
        "count": len(findings),
        "findings": findings,
        **skipped_note(flow_file()),
    }


@mcp.resource(
    "network://baseline/ports",
    name="Normal Ports",
    description="Destination ports Arclight Logistics' network normally uses.",
    mime_type="application/json",
)
def get_port_baseline() -> str:
    return json.dumps({"expected_ports": sorted(EXPECTED_PORTS)}, indent=2)


@mcp.resource(
    "network://hosts",
    name="Known Internal Hosts",
    description="IP address to hostname map for the company's own systems.",
    mime_type="application/json",
)
def get_known_hosts() -> str:
    return json.dumps(KNOWN_HOSTS, indent=2)


if __name__ == "__main__":
    from sentinelx.servers.common import run_server

    run_server(mcp)
