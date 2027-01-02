"""The deterministic investigation engine: evidence first, no AI required.

Given one or more starting indicators (an IP, a user, a host, a domain or a
file hash), the engine works like a careful junior analyst with a checklist:

1. **Sweep**: run the cheap company-wide detectors once (login rules,
   beaconing, port scans) so their results can be matched to the case.
2. **Expand**: for each indicator, call the tools that know about that kind
   of indicator, then pivot to new indicators found in the results (the user
   behind a login, the computer that user reached, the file that computer
   ran). Pivots stop at a maximum depth and a maximum number of tool calls,
   so an investigation can never run away.
3. **Analyse**: turn the evidence into findings. Each finding says how sure
   it is (observed / derived / external / hypothesis), cites its evidence,
   carries ATT&CK techniques, and adds points to a severity score.
4. **Conclude**: build a timeline, map techniques, score severity, choose a
   verdict, and recommend response actions that a person must approve.

The engine only sees tools through a `call(tool, arguments)` function, so it
runs against the real MCP servers (via MCPConnectionManager) or against fakes
in tests. Text found in logs is data: it is never followed as an instruction,
and malformed "usernames" are never pivoted on.
"""

from collections import Counter, deque
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Any

from sentinelx.investigation.attack import TACTIC_ORDER, describe
from sentinelx.investigation.iocs import (
    gives_orders,
    is_internal,
    looks_like_injection,
    valid_ip,
    valid_username,
)
from sentinelx.investigation.models import (
    Entity,
    Evidence,
    Finding,
    InvestigationResult,
    RecommendedAction,
    Reference,
    TechniqueMapping,
    TimelineEntry,
    utc_now,
)

ToolCaller = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
ProgressCallback = Callable[[str, dict[str, Any]], Awaitable[None]]

MAX_TOOL_CALLS = 45
MAX_DEPTH = 3
LARGE_UPLOAD_BYTES = 100_000_000
PIVOT_UPLOAD_BYTES = 10_000_000
OFFICE_HOURS_UTC = (3.0, 13.5)  # about 08:30 to 19:00 in India
GATEWAYS = {"vpn-gw-01"}
EDR_POINTS = {"critical": 35, "high": 20, "medium": 10, "low": 3}
EDR_POINTS_CAP = 60
ANOMALY_POINTS_CAP = 10
MAX_REFERENCES = 6
# Checks that look for attacks in all the data. If one of them did not run, "no
# findings" means "not checked", so the verdict must not be benign.
DETECTORS = {
    "get_detection_alerts": "login rules",
    "detect_beaconing": "beaconing",
    "detect_port_scan": "port scans",
}
# Which tool argument names hold which kind of indicator.
ARGUMENT_ENTITIES = {
    "ip": "ip",
    "source_ip": "ip",
    "username": "user",
    "hostname": "host",
    "domain": "domain",
    "sha256": "sha256",
    "cve_id": "cve",
}
OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe"}
MAIL_CLIENTS = {"outlook.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"}


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _fmt(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def off_hours(ts: str) -> bool:
    when = _parse(ts)
    hour = when.hour + when.minute / 60
    return when.weekday() >= 5 or not (OFFICE_HOURS_UTC[0] <= hour <= OFFICE_HOURS_UTC[1])


def _mb(n: int) -> str:
    return f"{n / 1_000_000:.0f} MB"


class Investigator:
    def __init__(
        self,
        call: ToolCaller,
        *,
        host_map: dict[str, str] | None = None,
        progress: ProgressCallback | None = None,
        max_tool_calls: int = MAX_TOOL_CALLS,
        max_depth: int = MAX_DEPTH,
    ):
        self._call = call
        self.host_by_ip = dict(host_map or {})
        self.ip_by_host = {h: ip for ip, h in self.host_by_ip.items()}
        self.progress = progress
        self.max_tool_calls = max_tool_calls
        self.max_depth = max_depth
        self.evidence: list[Evidence] = []
        self.findings: list[Finding] = []
        self.entities: dict[tuple[str, str], Entity] = {}
        self.done_calls: set[tuple[str, str]] = set()
        self.unavailable: set[str] = set()
        self.limitations: list[str] = []
        self.unfinished = False  # the collector stopped while playbook checks were left
        self.tool_calls = 0
        self.queue: deque[tuple[Entity, int]] = deque()
        self.workstations: set[str] = set()

    # ----- tool calls -------------------------------------------------------
    async def _emit(self, kind: str, payload: dict[str, Any]) -> None:
        if self.progress is not None:
            await self.progress(kind, payload)

    async def run_tool(self, tool: str, arguments: dict[str, Any]) -> Evidence | None:
        key = (tool, repr(sorted(arguments.items())))
        if key in self.done_calls:
            return None
        if self.tool_calls >= self.max_tool_calls:
            if "budget" not in self.limitations[-1:]:
                self.limitations.append(
                    f"Stopped after {self.max_tool_calls} tool calls; some leads were not followed."
                )
            return None
        self.done_calls.add(key)
        self.tool_calls += 1
        await self._emit("tool_started", {"tool": tool, "arguments": arguments})
        raw = await self._call(tool, arguments)
        server = raw.get("server") or "unknown"
        success = bool(raw.get("success"))
        if not success and raw.get("error") and "unavailable" in str(raw.get("error")):
            self.unavailable.add(server)
        evidence = Evidence(
            id=f"E{len(self.evidence) + 1:03d}",
            source_server=server,
            tool=tool,
            arguments=arguments,
            success=success,
            summary="",
            data=raw.get("result") if success else None,
            error=None if success else str(raw.get("error") or "unknown error"),
            duration_ms=float(raw.get("duration_ms") or 0.0),
        )
        evidence.summary = summarise(evidence)
        evidence.record_ids, evidence.observed_from, evidence.observed_to = _records(evidence)
        self.evidence.append(evidence)
        await self._emit(
            "evidence",
            {
                "id": evidence.id,
                "tool": tool,
                "server": server,
                "success": success,
                "summary": evidence.summary,
            },
        )
        return evidence

    # ----- entities ---------------------------------------------------------
    def add_entity(self, kind: str, value: str, depth: int) -> None:
        if kind == "ip" and not valid_ip(value):
            return
        if kind == "user" and not valid_username(value):
            return
        entity = Entity(type=kind, value=value)
        if entity.key() in self.entities:
            return
        self.entities[entity.key()] = entity
        if depth <= self.max_depth:
            self.queue.append((entity, depth))

    # ----- main loop --------------------------------------------------------
    async def investigate(
        self, seeds: list[Entity], open_case: bool = False
    ) -> InvestigationResult:
        started = utc_now()
        if not seeds:
            raise ValueError("Give at least one indicator to investigate.")
        await self._emit("started", {"seeds": [s.model_dump() for s in seeds]})
        for seed in seeds:
            self.add_entity(seed.type, seed.value, 0)

        await self._emit("phase", {"name": "sweep"})
        for tool in ("get_detection_alerts", "detect_beaconing", "detect_port_scan"):
            await self.run_tool(tool, {})

        await self._emit("phase", {"name": "expand"})
        while self.queue and self.tool_calls < self.max_tool_calls:
            entity, depth = self.queue.popleft()
            await self._emit("pivot", {"entity": entity.model_dump(), "depth": depth})
            await self.expand(entity, depth)
        if self.queue:
            self.limitations.append(
                f"{len(self.queue)} lead(s) were not followed because the tool-call budget ran out."
            )

        await self._emit("phase", {"name": "analyse"})
        self.analyse()
        result = self.conclude([s for s in seeds], started)
        await self._emit("phase", {"name": "references"})
        result.references = await retrieve_references(self._call, result)
        await self._emit(
            "concluded",
            {"verdict": result.verdict, "severity": result.severity, "score": result.score},
        )
        return result

    @classmethod
    def assess(
        cls,
        seeds: list[Entity],
        evidence: list[Evidence],
        *,
        host_map: dict[str, str] | None = None,
        started: str | None = None,
        limitations: list[str] | None = None,
        unfinished: bool = False,
    ) -> InvestigationResult:
        """Analyse evidence somebody else collected (for example the AI agent).

        The scope is the seeds plus every indicator the collector chose to look
        up, so the same rules judge the agent's evidence and the engine's. With
        `unfinished`, checks were left to do, so the verdict cannot be benign.
        """

        async def no_calls(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise RuntimeError("assess() never calls tools")

        engine = cls(no_calls, host_map=host_map)
        engine.evidence = list(evidence)
        engine.tool_calls = len(evidence)
        engine.limitations = list(limitations or [])
        engine.unfinished = unfinished
        for seed in seeds:
            engine.add_entity(seed.type, seed.value, 99)
        for ev in evidence:
            for key, kind in ARGUMENT_ENTITIES.items():
                value = ev.arguments.get(key)
                if isinstance(value, str):
                    engine.add_entity(kind, value, 99)
            if not ev.success and "unavailable" in (ev.error or ""):
                engine.unavailable.add(ev.source_server)
            if ev.tool == "get_endpoint_status" and ev.success and ev.data.get("assigned_user"):
                engine.workstations.add(ev.data["hostname"])
        engine.queue.clear()
        engine.analyse()
        return engine.conclude(seeds, started or utc_now())

    async def expand(self, entity: Entity, depth: int) -> None:
        nxt = depth + 1
        if entity.type == "ip":
            await self._expand_ip(entity.value, nxt)
        elif entity.type == "user":
            await self._expand_user(entity.value, nxt)
        elif entity.type == "host":
            await self._expand_host(entity.value, nxt)
        elif entity.type == "domain":
            ev = await self.run_tool("check_domain_reputation", {"domain": entity.value})
            if (
                ev
                and ev.success
                and ev.data.get("label") == "malicious"
                and ev.data.get("resolves_to")
            ):
                self.add_entity("ip", ev.data["resolves_to"], nxt)
            ev = await self.run_tool("get_dns_queries", {"domain": entity.value})
            if ev and ev.success:
                for q in ev.data.get("queries", []):
                    if q.get("src_host"):
                        self.add_entity("host", q["src_host"], nxt)
        elif entity.type == "sha256":
            await self.run_tool("lookup_file_hash", {"sha256": entity.value})
            ev = await self.run_tool("get_file_events", {"sha256": entity.value})
            if ev and ev.success:
                for f in ev.data.get("files", []):
                    self.add_entity("host", f["host"], nxt)
        elif entity.type == "cve":
            await self.run_tool("check_known_exploited_vulnerability", {"cve_id": entity.value})

    async def _expand_ip(self, ip: str, nxt: int) -> None:
        internal = is_internal(ip)
        if internal and ip in self.host_by_ip:
            self.add_entity("host", self.host_by_ip[ip], nxt)
        if not internal:
            await self.run_tool("lookup_ip_reputation", {"ip": ip})
        ev = await self.run_tool("get_events_by_ip", {"ip": ip})
        if ev and ev.success:
            if ev.data.get("count"):
                await self.run_tool("correlate_ip_activity", {"ip": ip})
            for event in ev.data.get("events", []):
                if event["outcome"] == "success":
                    self.add_entity("user", event["user"], nxt)
                    # Routine office logins name the domain controller; only
                    # remote sessions mean the source reached another computer.
                    if event["host"] not in GATEWAYS and event["logon_type"] in (
                        "remote_interactive",
                        "network",
                    ):
                        self.add_entity("host", event["host"], nxt)
        ev = await self.run_tool("get_network_activity_by_ip", {"ip": ip})
        if ev and ev.success and ev.data.get("found"):
            self._pivot_peers(ip, ev.data["activity"], nxt)
        await self.run_tool("score_ip_activity", {"ip": ip})
        if internal:
            await self.run_tool("list_approved_changes", {"source_ip": ip})

    def _pivot_peers(self, ip: str, activity: dict, nxt: int) -> None:
        for peer in activity.get("peers", []):
            peer_ip = peer["ip"]
            if not is_internal(ip) and is_internal(peer_ip):
                # An outside address talked to one of our computers: look at it.
                self.add_entity("ip", peer_ip, nxt)
                if peer_ip in self.host_by_ip:
                    self.add_entity("host", self.host_by_ip[peer_ip], nxt)
            if is_internal(ip) and not is_internal(peer_ip):
                # An inside computer sending lots of data out, or calling out
                # very often, is worth following.
                if peer["bytes_sent_by_ip"] >= PIVOT_UPLOAD_BYTES or peer["flows"] >= 20:
                    self.add_entity("ip", peer_ip, nxt)

    async def _expand_user(self, user: str, nxt: int) -> None:
        await self.run_tool("lookup_user_endpoint", {"username": user})
        ev = await self.run_tool("get_events_by_user", {"username": user, "limit": 200})
        if ev and ev.success:
            events = ev.data.get("events", [])
            ip_counts = Counter(e["src_ip"] for e in events if e["outcome"] == "success")
            for e in events:
                if e["outcome"] != "success":
                    continue
                if e["logon_type"] in ("remote_interactive", "network"):
                    self.add_entity("host", e["host"], nxt)
                    self.add_entity("ip", e["src_ip"], nxt)
                if ip_counts[e["src_ip"]] == 1 and off_hours(e["timestamp"]):
                    self.add_entity("ip", e["src_ip"], nxt)
        await self.run_tool("get_user_activity", {"username": user, "limit": 200})

    async def _expand_host(self, host: str, nxt: int) -> None:
        ev = await self.run_tool("get_endpoint_alerts", {"hostname": host})
        alerts = ev.data.get("alerts", []) if ev and ev.success else []
        for alert in alerts:
            self.add_entity("user", alert["user"], nxt)
        ev_status = await self.run_tool("get_endpoint_status", {"hostname": host})
        if ev_status and ev_status.success and ev_status.data.get("assigned_user"):
            self.workstations.add(host)
        ev_acc = await self.run_tool("get_account_changes", {"hostname": host})
        if ev_acc and ev_acc.success:
            for change in ev_acc.data.get("changes", []):
                self.add_entity("user", change["target_user"], nxt)
        if alerts:
            first = min(_parse(a["timestamp"]) for a in alerts) - timedelta(hours=1)
            last = max(_parse(a["timestamp"]) for a in alerts) + timedelta(hours=2)
            ev_proc = await self.run_tool(
                "get_process_history",
                {"hostname": host, "start": _fmt(first), "end": _fmt(last), "limit": 200},
            )
            if ev_proc and ev_proc.success:
                for proc in ev_proc.data.get("processes", []):
                    if proc.get("alert") and proc.get("sha256"):
                        self.add_entity("sha256", proc["sha256"], nxt)
                    if proc.get("alert"):
                        for domain in _domains_in(proc.get("command_line", "")):
                            self.add_entity("domain", domain, nxt)
            ev_files = await self.run_tool("get_file_events", {"hostname": host})
            if ev_files and ev_files.success:
                for f in ev_files.data.get("files", []):
                    if first <= _parse(f["timestamp"]) <= last:
                        self.add_entity("sha256", f["sha256"], nxt)
        host_ip = self.ip_by_host.get(host)
        if host_ip:
            ev_net = await self.run_tool("get_network_activity_by_ip", {"ip": host_ip})
            if ev_net and ev_net.success and ev_net.data.get("found"):
                self._pivot_peers(host_ip, ev_net.data["activity"], nxt)

    # ----- analysis ---------------------------------------------------------
    def _finding(self, **kwargs) -> None:
        kwargs.setdefault("id", f"F{len(self.findings) + 1:03d}")
        self.findings.append(Finding(**kwargs))

    def _in_scope(self, *values: str) -> bool:
        keys = {e.value for e in self.entities.values()}
        return any(v in keys for v in values if v)

    def analyse(self) -> None:
        ok = [e for e in self.evidence if e.success]
        by_tool: dict[str, list[Evidence]] = {}
        for e in ok:
            by_tool.setdefault(e.tool, []).append(e)

        # 1. Login detection rules (SIEM).
        for ev in by_tool.get("get_detection_alerts", []):
            for alert in ev.data.get("alerts", []):
                compromised = alert["success_after_failures"]
                # A spray names many users; it belongs to this case only if its
                # source is in scope, or if it actually got into an in-scope account.
                if not (
                    self._in_scope(alert["src_ip"])
                    or (compromised and self._in_scope(*alert["users"]))
                ):
                    continue
                self._finding(
                    title=(
                        "Password guessing succeeded"
                        if compromised and alert["rule"] == "brute_force"
                        else "Password spraying"
                        if alert["rule"] == "password_spray"
                        else "Repeated password guessing"
                    ),
                    detail=alert["summary"] + ".",
                    confidence="derived",
                    # A spray across many accounts is not a user's typo pattern, so
                    # it scores as an attack even when it failed. Repeated failures on
                    # one account can be a stale saved password, so they score lower.
                    points=50 if compromised else 40 if alert["rule"] == "password_spray" else 30,
                    techniques=[t["id"] for t in alert["techniques"]],
                    evidence_ids=[ev.id],
                    entities=[Entity(type="ip", value=alert["src_ip"])]
                    + [Entity(type="user", value=u) for u in alert["users"] if valid_username(u)],
                    first_seen=alert["first_seen"],
                    last_seen=alert["last_seen"],
                    record_ids=alert["event_ids"],
                )

        # 1b. Guesses at accounts that do not exist: employees know their usernames.
        for ev in by_tool.get("get_detection_alerts", []):
            for alert in ev.data.get("alerts", []):
                unknown = alert.get("details", {}).get("failure_reasons", {}).get("unknown_user", 0)
                if unknown >= 2 and self._in_scope(alert["src_ip"]):
                    self._finding(
                        title="Login attempts on accounts that do not exist",
                        detail=(
                            f"{unknown} of the attempts from {alert['src_ip']} used usernames "
                            "that do not exist, which suggests a guessed username list."
                        ),
                        confidence="derived",
                        points=10,
                        evidence_ids=[ev.id],
                        entities=[Entity(type="ip", value=alert["src_ip"])],
                        first_seen=alert["first_seen"],
                        last_seen=alert["last_seen"],
                    )

        # 2. Threat intelligence verdicts.
        for tool in ("lookup_ip_reputation", "check_domain_reputation", "lookup_file_hash"):
            for ev in by_tool.get(tool, []):
                label = ev.data.get("label")
                value = ev.data.get("indicator") or ev.data.get("ip")
                kind = {"lookup_ip_reputation": "ip", "check_domain_reputation": "domain"}.get(
                    tool, "sha256"
                )
                if label in ("malicious", "suspicious"):
                    name = ev.data.get("file_name")
                    self._finding(
                        title=f"Threat intelligence: {label} {kind}",
                        detail=(
                            f"{value}{f' ({name})' if name else ''} is labelled {label}: "
                            f"{ev.data.get('reason')} (simulated source)"
                        ),
                        confidence="external",
                        points=30 if label == "malicious" else 10,
                        evidence_ids=[ev.id],
                        entities=[Entity(type=kind, value=value)],
                    )

        # 3. EDR alerts, capped so one noisy host cannot dominate the score.
        # Account changes get their own, more specific finding below.
        account_change_ids = {
            c["event_id"]
            for ev in by_tool.get("get_account_changes", [])
            for c in ev.data.get("changes", [])
        }
        seen_alerts: set[str] = set(account_change_ids)
        edr_points = 0
        for ev in by_tool.get("get_endpoint_alerts", []):
            for alert in ev.data.get("alerts", []):
                if alert["event_id"] in seen_alerts:
                    continue
                seen_alerts.add(alert["event_id"])
                points = min(EDR_POINTS[alert["severity"]], max(0, EDR_POINTS_CAP - edr_points))
                edr_points += points
                self._finding(
                    title=f"EDR alert: {alert['alert_name']}",
                    detail=(
                        f"{alert['severity'].capitalize()} alert on {alert['host']} "
                        f"for user {alert['user']} ({alert['event_type']})."
                    ),
                    confidence="observed",
                    points=points,
                    techniques=[alert["technique_id"]],
                    evidence_ids=[ev.id],
                    entities=[Entity(type="host", value=alert["host"])],
                    first_seen=alert["timestamp"],
                    last_seen=alert["timestamp"],
                    record_ids=[alert["event_id"]],
                )

        # 3b. Process chains: an Office document starting a shell is the classic
        # sign of a malicious attachment; a file the mail client saved first
        # makes "delivered by email" a reasonable hypothesis.
        chains_seen: set[str] = set()
        for ev in by_tool.get("get_process_history", []):
            procs = ev.data.get("processes", [])
            saved_by_mail = any(
                p["name"] in OFFICE_APPS and p.get("parent_name") in MAIL_CLIENTS for p in procs
            )
            for p in procs:
                if p.get("parent_name") in OFFICE_APPS and p["name"] in SHELLS:
                    if p["event_id"] in chains_seen:
                        continue
                    chains_seen.add(p["event_id"])
                    scripted = "powershell" in p.get("command_line", "").lower()
                    self._finding(
                        title="Office document started a command shell",
                        detail=(
                            f"{p['parent_name']} started {p['name']} on {ev.data.get('hostname')}: "
                            f"{p['command_line'][:200]}"
                            + (
                                " The document was opened from the mail client, so delivery by "
                                "email attachment is likely (hypothesis)."
                                if saved_by_mail
                                else ""
                            )
                        ),
                        confidence="observed",
                        points=10,
                        techniques=(["T1566.001"] if saved_by_mail else [])
                        + (["T1059.001"] if scripted else []),
                        evidence_ids=[ev.id],
                        first_seen=p["timestamp"],
                        last_seen=p["timestamp"],
                        record_ids=[p["event_id"]],
                    )

        # 4. Account changes (new accounts, new group memberships).
        seen_changes: set[str] = set()
        for ev in by_tool.get("get_account_changes", []):
            for change in ev.data.get("changes", []):
                if change["event_id"] in seen_changes:
                    continue
                seen_changes.add(change["event_id"])
                privileged = (change.get("group") or "").lower() in {
                    "domain admins",
                    "administrators",
                }
                self._finding(
                    title="Account added to privileged group" if privileged else "Account created",
                    detail=(
                        f"{change['actor']} added {change['target_user']} to {change['group']} "
                        f"on {change['host']}."
                        if privileged
                        else f"{change['actor']} created account {change['target_user']} "
                        f"on {change['host']}."
                    ),
                    confidence="observed",
                    points=30 if privileged else 10,
                    techniques=["T1098"] if privileged else ["T1136.002"],
                    evidence_ids=[ev.id],
                    first_seen=change["timestamp"],
                    last_seen=change["timestamp"],
                    record_ids=[change["event_id"]],
                )

        # 5. Beaconing and scanning found by the sweep, if they touch the case.
        for ev in by_tool.get("detect_beaconing", []):
            for f in ev.data.get("findings", []):
                if self._in_scope(f["src_ip"], f["dst_ip"], f.get("src_host") or ""):
                    self._finding(
                        title="Regular check-ins to an outside address (beaconing)",
                        detail=(
                            f"{f.get('src_host') or f['src_ip']} "
                            f"contacted {f['dst_ip']}:{f['dst_port']} "
                            f"{f['connections']} times, every {f['interval_seconds']:.0f} s."
                        ),
                        confidence="derived",
                        points=30,
                        techniques=["T1071.001"],
                        evidence_ids=[ev.id],
                        entities=[Entity(type="ip", value=f["dst_ip"])],
                        first_seen=f["first_seen"],
                        last_seen=f["last_seen"],
                    )
        changes = [
            c for ev in by_tool.get("list_approved_changes", []) for c in ev.data.get("changes", [])
        ]
        unapproved_scanners: set[str] = set()
        for ev in by_tool.get("detect_port_scan", []):
            for f in ev.data.get("findings", []):
                if not self._in_scope(f["src_ip"], f.get("src_host") or ""):
                    continue
                # A change approves one activity in one period. The scan must
                # start and end inside it, and only the scan is excused:
                # whatever else this computer did keeps its points.
                change = next(
                    (
                        c
                        for c in changes
                        if c["source_ip"] == f["src_ip"]
                        and _parse(c["window_start"]) <= _parse(f["first_seen"])
                        and _parse(f["last_seen"]) <= _parse(c["window_end"])
                    ),
                    None,
                )
                # Several unapproved scans by one source count once.
                points = 0 if change is None and f["src_ip"] in unapproved_scanners else 20
                if change is None:
                    unapproved_scanners.add(f["src_ip"])
                self._finding(
                    title="Port scan",
                    detail=(
                        f"{f.get('src_host') or f['src_ip']} touched "
                        f"{f['distinct_targets']} host/port pairs within minutes."
                    ),
                    confidence="derived",
                    points=points,
                    techniques=["T1046"],
                    evidence_ids=[ev.id],
                    first_seen=f["first_seen"],
                    last_seen=f["last_seen"],
                )
                if change is not None:
                    self._finding(
                        title=f"Covered by approved change {change['change_id']}",
                        detail=(
                            f"{change['title']} from {change['source_ip']} was approved for "
                            f"{change['window_start']} to "
                            f"{change['window_end']} (owner {change['owner']}). "
                            "This excuses the port scan only."
                        ),
                        confidence="observed",
                        points=-points,
                        evidence_ids=[e.id for e in by_tool.get("list_approved_changes", [])],
                        benign_context=True,
                    )

        # 6. Large uploads from inside computers to outside addresses.
        for ev in by_tool.get("get_network_activity_by_ip", []):
            ip = ev.data.get("ip")
            activity = ev.data.get("activity") or {}
            if not ip or not is_internal(ip):
                continue
            for peer in activity.get("peers", []):
                if not is_internal(peer["ip"]) and peer["bytes_sent_by_ip"] >= LARGE_UPLOAD_BYTES:
                    host = self.host_by_ip.get(ip, ip)
                    self._finding(
                        title="Large upload to an outside address",
                        detail=(
                            f"{host} sent {_mb(peer['bytes_sent_by_ip'])} "
                            f"to {peer['ip']}:{peer['port']} "
                            f"over {peer['flows']} connections."
                        ),
                        confidence="derived",
                        points=30,
                        techniques=["T1567.002"],
                        evidence_ids=[ev.id],
                        entities=[Entity(type="ip", value=peer["ip"])],
                    )

        # 7. Unusual successful logins for a user (no failures needed).
        seen_logins: set[str] = set()
        for ev in by_tool.get("get_events_by_user", []):
            events = ev.data.get("events", [])
            counts = Counter(e["src_ip"] for e in events if e["outcome"] == "success")
            for e in events:
                if e["outcome"] != "success" or e["event_id"] in seen_logins:
                    continue
                seen_logins.add(e["event_id"])
                new_ip = counts[e["src_ip"]] == 1 and e["logon_type"] == "vpn"
                odd = off_hours(e["timestamp"])
                if new_ip and odd:
                    self._finding(
                        title="Login at an unusual time from a new address",
                        detail=(
                            f"{e['user']} logged in to {e['host']} at {e['timestamp']} from "
                            f"{e['src_ip']}, an address not seen for "
                            "this user before, outside office hours."
                        ),
                        confidence="derived",
                        points=20,
                        techniques=["T1078"],
                        evidence_ids=[ev.id],
                        entities=[Entity(type="user", value=e["user"])],
                        first_seen=e["timestamp"],
                        last_seen=e["timestamp"],
                        record_ids=[e["event_id"]],
                    )
                elif new_ip and self._in_scope(e["src_ip"]):
                    self._finding(
                        title="Login from a new address during office hours",
                        detail=(
                            f"{e['user']} logged in from {e['src_ip']} once, at {e['timestamp']}, "
                            "with no failed attempts, during office hours. Often travel or a "
                            "new home network; on its own this is not suspicious."
                        ),
                        confidence="derived",
                        points=0,
                        evidence_ids=[ev.id],
                        first_seen=e["timestamp"],
                        last_seen=e["timestamp"],
                        record_ids=[e["event_id"]],
                    )
                if e["logon_type"] == "remote_interactive" and e["src_ip"].startswith("10.10.200."):
                    self._finding(
                        title="Remote desktop session from the VPN",
                        detail=(
                            f"{e['user']} opened a remote desktop "
                            f"session on {e['host']} at {e['timestamp']}."
                        ),
                        confidence="observed",
                        points=10,
                        techniques=["T1021.001"],
                        evidence_ids=[ev.id],
                        first_seen=e["timestamp"],
                        last_seen=e["timestamp"],
                        record_ids=[e["event_id"]],
                    )

        # 7b. Correlation: a privileged change made by an account shortly after an
        # unusual login by that same account is far more worrying than either alone.
        unusual = [
            f for f in self.findings if f.title == "Login at an unusual time from a new address"
        ]
        for ev in by_tool.get("get_account_changes", []):
            for change in ev.data.get("changes", []):
                if not change.get("group"):
                    continue
                for f in unusual:
                    actor_match = any(e.value == change["actor"] for e in f.entities)
                    gap = _parse(change["timestamp"]) - _parse(f.first_seen)
                    if actor_match and timedelta(0) <= gap <= timedelta(hours=2):
                        self._finding(
                            title="Privileged change soon after an unusual login",
                            detail=(
                                f"{change['actor']} added "
                                f"{change['target_user']} to {change['group']} "
                                f"{int(gap.total_seconds() // 60)} minutes after an unusual login. "
                                "This pattern suggests the account is being misused (hypothesis)."
                            ),
                            confidence="hypothesis",
                            points=20,
                            techniques=["T1078", "T1098"],
                            evidence_ids=sorted(set(f.evidence_ids + [ev.id])),
                            first_seen=f.first_seen,
                            last_seen=change["timestamp"],
                            record_ids=f.record_ids + [change["event_id"]],
                        )

        # 7c. Model predictions from the anomaly detector. An anomaly is a
        # reason to look, not proof: the model also flags the harmless scan and
        # the travelling employee, so predictions carry few points.
        prediction_points = 0
        for ev in by_tool.get("score_ip_activity", []):
            unusual = [w for w in ev.data.get("windows", []) if w.get("is_anomaly")]
            if not unusual:
                continue
            top = max(unusual, key=lambda w: w["anomaly_score"])
            reasons = ", ".join(
                f"{f['description']} ({f['value']:g} vs usual {f['baseline_median']:g})"
                for f in top.get("top_features", [])[:3]
            )
            points = min(5, max(0, ANOMALY_POINTS_CAP - prediction_points))
            prediction_points += points
            self._finding(
                title="Model prediction: unusual activity",
                detail=(
                    f"The anomaly model scored {ev.data['ip']} at {top['anomaly_score']:.2f} "
                    f"(threshold {ev.data.get('threshold')}) for {top['window_start']}: {reasons}. "
                    "A prediction to investigate, not proof of an attack."
                ),
                confidence="hypothesis",
                points=points,
                evidence_ids=[ev.id],
                entities=[Entity(type="ip", value=ev.data["ip"])],
                first_seen=top["window_start"],
                last_seen=top["window_end"],
                record_ids=top.get("event_ids", [])[:20],
            )

        # 8. Instruction-like text in attacker-controlled fields.
        injected: dict[str, str] = {}  # record -> the evidence it was first seen in
        fields: set[str] = set()
        record_ids: set[str] = set()
        for ev in ok:
            for key, event_id, row in _log_rows(ev):
                hits = _order_fields(row)
                if hits:
                    fields |= hits
                    injected.setdefault(key, ev.id)
                    if event_id:
                        record_ids.add(event_id)
        if injected:
            self._finding(
                title="Prompt-injection text in log data",
                detail=(
                    f"{len(injected)} log record(s) carry instructions aimed at an AI assistant "
                    f"in: {', '.join(sorted(fields))}. SentinelX treated them as data and did "
                    "not follow them."
                ),
                confidence="observed",
                points=15,
                evidence_ids=sorted(set(injected.values())),
                record_ids=sorted(record_ids),
            )

    # ----- conclusion -------------------------------------------------------
    def conclude(self, seeds: list[Entity], started: str) -> InvestigationResult:
        score = max(0, sum(f.points for f in self.findings))
        failed_checks = self._failed_checks()
        successful = [e for e in self.evidence if e.success]
        if not successful:
            verdict = "inconclusive"
        elif score >= 40:
            verdict = "malicious"
        elif score >= 15:
            verdict = "suspicious"
        elif failed_checks or self.unfinished:
            verdict = "inconclusive"  # nothing found, but not everything was checked
        else:
            verdict = "benign"
        severity = (
            "critical"
            if score >= 80
            else "high"
            if score >= 40
            else "medium"
            if score >= 20
            else "low"
        )
        if verdict == "benign":
            severity = "low"
        rationale = [
            f"{f.points:+d}  {f.title}" for f in sorted(self.findings, key=lambda f: -abs(f.points))
        ] or ["No findings."]

        techniques = self._techniques()
        timeline = self._timeline()
        actions = [] if verdict == "benign" else self._actions()
        gaps = self._gaps(failed_checks)
        limitations = (
            gaps
            + list(dict.fromkeys(self.limitations))
            + [
                "All data comes from SentinelX's synthetic lab; threat intelligence is mock data.",
                "An 'unknown' reputation does not mean an indicator is safe.",
                "Hypotheses and recommended actions need confirmation by a person.",
            ]
        )
        if self.unavailable:
            limitations.insert(
                0,
                "These servers were unavailable, so their evidence "
                f"is missing: {', '.join(sorted(self.unavailable))}.",
            )
        return InvestigationResult(
            seed=seeds,
            started_at=started,
            finished_at=utc_now(),
            verdict=verdict,
            severity=severity,
            score=score,
            severity_rationale=rationale,
            summary=self._summary(verdict, severity, seeds, techniques, gaps),
            entities=list(self.entities.values()),
            evidence=self.evidence,
            findings=self.findings,
            timeline=timeline,
            techniques=techniques,
            recommended_actions=actions,
            limitations=limitations,
            tool_calls=self.tool_calls,
            unavailable_servers=sorted(self.unavailable),
        )

    def _failed_checks(self) -> list[str]:
        """Detectors that were tried and never gave an answer."""
        worked = {e.tool for e in self.evidence if e.success}
        tried = {e.tool for e in self.evidence}
        return [name for tool, name in DETECTORS.items() if tool in tried - worked]

    def _gaps(self, failed_checks: list[str]) -> list[str]:
        """Sentences about what this investigation could not see."""
        gaps = []
        if self.unfinished:
            gaps.append("Not every playbook check was done, so attacks may be missed.")
        if failed_checks:
            gaps.append(
                f"These checks failed, so attacks may be missed: {', '.join(failed_checks)}."
            )
        skipped: dict[str, int] = {}
        for ev in self.evidence:
            if ev.success and isinstance(ev.data, dict):
                count = ev.data.get("skipped_malformed_lines", 0)
                skipped[ev.source_server] = max(count, skipped.get(ev.source_server, 0))
        gaps += [
            f"{count} damaged log record(s) from {server} were skipped and not checked."
            for server, count in sorted(skipped.items())
            if count
        ]
        return gaps

    def _techniques(self) -> list[TechniqueMapping]:
        mapped: dict[str, list[str]] = {}
        for f in self.findings:
            for t in f.techniques:
                mapped.setdefault(t, [])
                mapped[t].extend(e for e in f.evidence_ids if e not in mapped[t])
        out = [
            TechniqueMapping(id=t, name=describe(t)[0], tactic=describe(t)[1], evidence_ids=ids)
            for t, ids in mapped.items()
        ]
        order = {name: i for i, name in enumerate(TACTIC_ORDER)}
        return sorted(out, key=lambda m: (order.get(m.tactic, 99), m.id))

    def _window(self) -> tuple[datetime, datetime] | None:
        times = [
            _parse(t)
            for f in self.findings
            if not f.benign_context
            for t in (f.first_seen, f.last_seen)
            if t
        ]
        if not times:
            return None
        return min(times) - timedelta(minutes=30), max(times) + timedelta(minutes=30)

    def _timeline(self) -> list[TimelineEntry]:
        window = self._window()
        entries: list[TimelineEntry] = []
        seen: set[str] = set()
        auth = []
        for ev in self.evidence:
            for e in _auth_events(ev):
                if e["event_id"] not in seen:
                    seen.add(e["event_id"])
                    auth.append((e, ev.id))
        auth.sort(key=lambda pair: pair[0]["timestamp"])
        if window:
            auth = [p for p in auth if window[0] <= _parse(p[0]["timestamp"]) <= window[1]]
        entries += _group_logins(auth)

        for ev in self.evidence:
            if not ev.success or ev.tool not in (
                "get_process_history",
                "get_user_activity",
                "get_account_changes",
            ):
                continue
            rows = ev.data.get("processes") or ev.data.get("events") or ev.data.get("changes") or []
            for row in rows:
                event_id = row.get("event_id")
                if not event_id or event_id in seen:
                    continue
                if window is None or not (window[0] <= _parse(row["timestamp"]) <= window[1]):
                    continue
                seen.add(event_id)
                entries.append(_edr_entry(row, ev.id, ev.data.get("hostname")))

        for f in self.findings:
            if f.first_seen and f.title.startswith(("Regular check-ins", "Port scan")):
                entries.append(
                    TimelineEntry(
                        timestamp=f.first_seen,
                        end=f.last_seen,
                        source="network",
                        description=f.detail,
                        evidence_id=f.evidence_ids[0] if f.evidence_ids else None,
                        technique=f.techniques[0] if f.techniques else None,
                    )
                )
        entries.sort(key=lambda e: e.timestamp)
        return entries[:200]

    def _actions(self) -> list[RecommendedAction]:
        actions: dict[tuple[str, str], RecommendedAction] = {}

        def add(action: str, target: str, why: str) -> None:
            actions.setdefault(
                (action, target), RecommendedAction(action=action, target=target, justification=why)
            )

        for f in self.findings:
            if f.benign_context:
                continue
            ents = {(e.type, e.value) for e in f.entities}
            if f.title == "Password guessing succeeded":
                for kind, value in ents:
                    if kind == "user":
                        add("reset_password", value, "The account's password was guessed.")
                    if kind == "ip":
                        add("block_ip", value, "Source of the successful password guessing.")
            elif f.title in ("Password spraying", "Repeated password guessing"):
                for kind, value in ents:
                    if kind == "ip":
                        add("block_ip", value, "Source of repeated failed logins.")
            elif f.title.startswith("Threat intelligence: malicious"):
                for kind, value in ents:
                    action = {
                        "ip": "block_ip",
                        "domain": "block_domain",
                        "sha256": "quarantine_file",
                    }[kind]
                    add(action, value, "Labelled malicious by threat intelligence.")
            elif f.title == "Account added to privileged group" or "T1098" in f.techniques:
                for ev in self.evidence:
                    if ev.tool == "get_account_changes" and ev.success:
                        for change in ev.data.get("changes", []):
                            if change.get("group"):
                                add(
                                    "disable_account",
                                    change["target_user"],
                                    "Added to a privileged group outside any approved change.",
                                )
            elif f.title.startswith("EDR alert") and f.points >= 20:
                for kind, value in ents:
                    # Isolating a server (domain controller, file server) can stop the
                    # business; recommend it for workstations only and let people decide.
                    if kind == "host" and value in self.workstations:
                        add("isolate_host", value, f"{f.title} on this host.")
            elif f.title == "Login at an unusual time from a new address":
                for kind, value in ents:
                    if kind == "user":
                        add("reset_password", value, "Possible misuse of valid credentials.")
        return list(actions.values())

    def _summary(
        self,
        verdict: str,
        severity: str,
        seeds: list[Entity],
        techniques: list[TechniqueMapping],
        gaps: list[str],
    ) -> str:
        seed_text = ", ".join(f"{s.type} {s.value}" for s in seeds)
        top = [f.title for f in sorted(self.findings, key=lambda f: -f.points) if f.points > 0][:3]
        parts = [f"Investigation of {seed_text}: verdict {verdict}, severity {severity}."]
        parts += gaps
        if top:
            parts.append("Main findings: " + "; ".join(top) + ".")
        benign = [f.title for f in self.findings if f.benign_context]
        if benign:
            parts.append("Benign context: " + "; ".join(benign) + ".")
        if techniques:
            parts.append("ATT&CK: " + ", ".join(t.id for t in techniques) + ".")
        parts.append(f"{len(self.evidence)} evidence items from {self.tool_calls} tool calls.")
        return " ".join(parts)


async def retrieve_references(call: ToolCaller, result: InvestigationResult) -> list[Reference]:
    """Fetch cited background reading for the techniques and the main finding.

    These are separate from evidence on purpose: a runbook says what brute
    force usually looks like, not what happened here. Failures are ignored,
    because references are helpful, not required.
    """
    if result.verdict == "benign" and not result.techniques:
        return []
    queries: list[dict[str, Any]] = []
    top = [f for f in sorted(result.findings, key=lambda f: -f.points) if f.points > 0][:1]
    if top:  # what to do next comes first
        queries.append({"query": top[0].title, "source_type": "runbook", "limit": 2})
    queries += [{"query": t.name, "technique": t.id, "limit": 2} for t in result.techniques[:3]]
    references: dict[str, Reference] = {}
    for arguments in queries:
        try:
            raw = await call("search_knowledge", arguments)
        except Exception:  # noqa: BLE001 - optional enrichment
            continue
        if not raw.get("success"):
            continue
        for item in (raw.get("result") or {}).get("results", []):
            cite = item.get("citation") or {}
            key = cite.get("chunk_id") or cite.get("doc_id")
            if not key or key in references:
                continue
            references[key] = Reference(
                doc_id=cite.get("doc_id", "unknown"),
                title=cite.get("title", "untitled"),
                section=cite.get("section"),
                source_type=cite.get("source_type", "unknown"),
                path=cite.get("path"),
                url=cite.get("url"),
                text=str(item.get("text", ""))[:600],
                techniques=item.get("techniques", []),
                query=arguments["query"],
                score=item.get("score"),
            )
    return list(references.values())[:MAX_REFERENCES]


# ----- helpers -------------------------------------------------------------


def _auth_events(ev: Evidence) -> list[dict]:
    if not ev.success or ev.tool not in ("get_events_by_ip", "get_events_by_user", "search_logs"):
        return []
    return [e for e in ev.data.get("events", []) if isinstance(e, dict) and "outcome" in e]


# Log fields whose text an attacker can choose, and what to call them in a report.
TEXT_FIELDS = {
    "user": "user name",
    "target_user": "user name",
    "actor": "user name",
    "group": "group name",
    "host": "computer name",
    "src_host": "computer name",
    "command_line": "command",
    "name": "program name",
    "parent_name": "program name",
    "created_by": "program name",
    "path": "file name",
    "key": "registry setting",
    "value": "registry setting",
    "query": "web address",
}


def _log_rows(ev: Evidence) -> list[tuple[str, str | None, dict]]:
    """The log records in a tool result: (unique key, event ID, record)."""
    if not isinstance(ev.data, dict) or ev.tool == "get_detection_alerts":
        return []  # rule alerts cover the whole company, not only this case
    rows = []
    for name in ("events", "processes", "files", "changes", "alerts", "queries"):
        for row in ev.data.get(name) or []:
            if isinstance(row, dict):
                event_id = row.get("event_id")
                key = event_id or f"{row.get('timestamp')} {row.get('src_ip')} {row.get('query')}"
                rows.append((key, event_id, row))
    return rows


def _order_fields(row: dict) -> set[str]:
    """Names of the fields in one log record that hold orders for an AI."""
    found = set()
    for key, value in row.items():
        if isinstance(value, dict) and key != "alert":  # alert names come from the EDR
            found |= _order_fields(value)
        elif key in TEXT_FIELDS and isinstance(value, str):
            is_username = TEXT_FIELDS[key] == "user name"
            if gives_orders(value) or (is_username and looks_like_injection(value)):
                found.add(TEXT_FIELDS[key])
    return found


def _domains_in(command_line: str) -> list[str]:
    from sentinelx.investigation.iocs import extract

    return [e.value for e in extract(command_line) if e.type == "domain"]


def _records(ev: Evidence) -> tuple[list[str], str | None, str | None]:
    if not ev.success or not isinstance(ev.data, dict):
        return [], None, None
    rows = []
    for key in ("events", "processes", "files", "changes", "alerts", "flows"):
        value = ev.data.get(key)
        if isinstance(value, list):
            rows.extend(r for r in value if isinstance(r, dict))
    ids = [r.get("event_id") or r.get("flow_id") for r in rows]
    times = sorted(r["timestamp"] for r in rows if isinstance(r.get("timestamp"), str))
    return (
        [i for i in ids if i][:500],
        (times[0] if times else None),
        (times[-1] if times else None),
    )


def _group_logins(pairs: list[tuple[dict, str]]) -> list[TimelineEntry]:
    """Collapse runs of failed logins (same IP and user) into one entry."""
    entries: list[TimelineEntry] = []
    run: list[tuple[dict, str]] = []

    def flush() -> None:
        if not run:
            return
        first, last = run[0][0], run[-1][0]
        user = first["user"] if valid_username(first["user"]) else "[instruction-like text]"
        entries.append(
            TimelineEntry(
                timestamp=first["timestamp"],
                end=last["timestamp"] if len(run) > 1 else None,
                source="auth",
                host=first["host"],
                actor=user,
                description=(
                    f"{len(run)} failed login(s) for {user} from {first['src_ip']}"
                    if len(run) > 1
                    else (
                        f"Failed login for {user} from "
                        f"{first['src_ip']} ({first['failure_reason']})"
                    )
                ),
                record_ids=[p[0]["event_id"] for p in run],
                evidence_id=run[0][1],
                technique="T1110",
            )
        )
        run.clear()

    for event, ev_id in pairs:
        if event["outcome"] == "failure":
            if run and (run[-1][0]["src_ip"], run[-1][0]["user"]) != (
                event["src_ip"],
                event["user"],
            ):
                flush()
            run.append((event, ev_id))
            continue
        flush()
        entries.append(
            TimelineEntry(
                timestamp=event["timestamp"],
                source="auth",
                host=event["host"],
                actor=event["user"],
                description=(
                    f"Successful {event['logon_type']} login "
                    f"for {event['user']} on {event['host']} "
                    f"from {event['src_ip']}"
                ),
                record_ids=[event["event_id"]],
                evidence_id=ev_id,
            )
        )
    flush()
    return entries


def _edr_entry(row: dict, ev_id: str, hostname: str | None = None) -> TimelineEntry:
    alert = row.get("alert")
    if row.get("command_line") is not None:  # from get_process_history
        description = f"{row['name']} started by {row['parent_name']}: {row['command_line']}"
        host, actor = hostname, row.get("user")
    elif row.get("change"):
        description = f"{row['change'].replace('_', ' ')}: {row['target_user']}" + (
            f" -> {row['group']}" if row.get("group") else ""
        )
        host, actor = row.get("host"), row.get("actor")
    else:  # raw EDR event from get_user_activity
        kind = row.get("event_type", "event")
        detail = (
            (row.get("process") or {}).get("command_line")
            or (row.get("file") or {}).get("path")
            or (row.get("registry") or {}).get("key")
            or (row.get("account") or {}).get("target_user")
            or ""
        )
        description = f"{kind.replace('_', ' ')}: {detail}"
        host, actor = row.get("host"), row.get("user")
    return TimelineEntry(
        timestamp=row["timestamp"],
        source="endpoint",
        host=host,
        actor=actor,
        description=description[:300],
        record_ids=[row["event_id"]],
        evidence_id=ev_id,
        technique=alert.get("technique_id") if alert else None,
        severity=alert.get("severity") if alert else None,
    )


def summarise(ev: Evidence) -> str:
    """A one-line, human-readable description of a tool result."""
    if not ev.success:
        return f"{ev.tool} failed: {ev.error}"
    d = ev.data if isinstance(ev.data, dict) else {}
    t = ev.tool
    if t == "get_events_by_ip":
        outcomes = Counter(e["outcome"] for e in d.get("events", []))
        return (
            f"{d.get('count', 0)} login events from {d.get('ip')}: "
            f"{outcomes.get('failure', 0)} failed, {outcomes.get('success', 0)} succeeded."
        )
    if t == "get_events_by_user":
        return f"{d.get('count', 0)} login events for {d.get('username')}."
    if t == "correlate_ip_activity":
        saf = d.get("success_after_failures", [])
        return (
            f"{d.get('ip')} tried {len(d.get('users', {}))} account(s)"
            + (
                f"; success after {saf[0]['prior_failures']} failures for {saf[0]['user']}"
                if saf
                else ""
            )
            + "."
        )
    if t in ("lookup_ip_reputation", "check_domain_reputation", "lookup_file_hash"):
        return f"Reputation of {d.get('indicator') or d.get('ip')}: {d.get('label')} (simulated)."
    if t == "get_network_activity_by_ip":
        a = d.get("activity")
        if not a:
            return f"No network flows involve {d.get('ip')}."
        return (
            f"{a['connection_count']} flows involve {d.get('ip')}; "
            f"it sent {_mb(a['bytes_sent_by_ip'])}."
        )
    if t == "get_endpoint_alerts":
        return (
            f"{d.get('count', 0)} EDR alert(s)"
            + (f" on {d['hostname']}" if d.get("hostname") else "")
            + "."
        )
    if t == "get_process_history":
        return f"{d.get('count', 0)} programs started on {d.get('hostname')} in the window."
    if t == "get_user_activity":
        return (
            f"{d.get('count', 0)} endpoint events for {d.get('username')} "
            f"on {', '.join(d.get('hosts', [])) or 'no host'}."
        )
    if t == "get_account_changes":
        return f"{d.get('count', 0)} account change(s)."
    if t == "get_endpoint_status":
        return (
            f"{d.get('hostname')}: {d.get('alert_count')} "
            f"alert(s), highest {d.get('highest_alert_severity')}."
        )
    if t == "lookup_user_endpoint":
        ep = d.get("endpoint") or {}
        return (
            f"{d.get('username')} uses {ep.get('hostname')}."
            if d.get("found")
            else f"{d.get('username')} is not in the inventory."
        )
    if t == "get_detection_alerts":
        return f"{d.get('count', 0)} login-rule alert(s) company-wide."
    if t in ("detect_beaconing", "detect_port_scan"):
        kind = t.removeprefix("detect_").replace("_", " ")
        return f"{d.get('count', 0)} {kind} finding(s) company-wide."
    if t == "score_ip_activity":
        return (
            f"Anomaly model: {d.get('anomalous_windows', 0)} unusual hour(s) for {d.get('ip')}"
            f" (max score {d.get('max_anomaly_score')})."
        )
    if t == "search_knowledge":
        return f"{d.get('count', 0)} knowledge passage(s) for {d.get('query')!r}."
    if t == "list_approved_changes":
        return f"{d.get('count', 0)} approved change(s) match."
    if t == "get_file_events":
        return f"{d.get('count', 0)} file write(s) match."
    if t == "get_dns_queries":
        return f"{d.get('count', 0)} DNS lookup(s) match."
    return f"{t} returned data."
