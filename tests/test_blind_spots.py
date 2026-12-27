"""Two ways an attack could hide in plain sight, both found by red-team tests.

1. An approved port scan used to excuse everything else the scanner did.
2. One damaged log record used to switch a detector off for the whole company.
"""

import asyncio
import json

import pytest

from sentinelx.investigation import Entity, investigate_local
from sentinelx.investigation.engine import Investigator
from sentinelx.investigation.models import Evidence
from sentinelx.log_records import usable_endpoint_event, usable_flow, usable_login
from sentinelx.synthetic.company import WORKSTATION_IPS
from sentinelx.synthetic.generate import write_lab

SCANNER = "10.10.1.5"
SPRAYER = "203.0.113.77"
LOGS = {
    "login": ("siem/auth_events.jsonl", usable_login),
    "flow": ("network/flows.jsonl", usable_flow),
    "endpoint": ("endpoint/endpoint_events.jsonl", usable_endpoint_event),
}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELX_DATA_DIR", str(tmp_path))
    write_lab(tmp_path)
    return tmp_path


def read(lab, kind):
    lines = (lab / LOGS[kind][0]).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def write(lab, kind, rows):
    text = "\n".join(json.dumps(row) for row in rows) + "\n"
    (lab / LOGS[kind][0]).write_text(text, encoding="utf-8")


def add_flows(lab, *changes):
    rows = read(lab, "flow")
    base = {**rows[0], "dns_query": None, "protocol": "TCP", "bytes_out": 60, "bytes_in": 60}
    rows += [{**base, "flow_id": f"flw-test{n}", **change} for n, change in enumerate(changes)]
    write(lab, "flow", sorted(rows, key=lambda row: row["timestamp"]))


def investigate(ip):
    return asyncio.run(investigate_local([Entity(type="ip", value=ip)]))


# --- 1. The approved scanner -------------------------------------------------


@pytest.mark.parametrize("when", ["2026-10-08T10:30:00Z", "2026-10-08T15:00:00Z"])
def test_approved_scan_does_not_excuse_an_upload(lab, when):
    upload = {"timestamp": when, "dst_port": 443, "bytes_out": 600_000_000}
    add_flows(
        lab,
        {**upload, "src_ip": SCANNER, "dst_ip": "198.51.100.231"},
        {**upload, "src_ip": WORKSTATION_IPS["WS-002"], "dst_ip": "198.51.100.232"},
    )
    scanner, workstation = investigate(SCANNER), investigate(WORKSTATION_IPS["WS-002"])
    assert workstation.verdict == "suspicious"
    assert scanner.verdict == workstation.verdict  # no better treatment for the scanner
    assert any("CHG-1042" in f.title for f in scanner.findings)  # the scan is still excused


def scan(start_hour, start_minute, ports=30, seconds=2):
    begin = start_hour * 3600 + start_minute * 60
    times = [begin + n * seconds for n in range(ports)]
    return [
        {
            "timestamp": f"2026-10-08T{t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d}Z",
            "src_ip": SCANNER,
            "dst_ip": WORKSTATION_IPS["WS-001"],
            "dst_port": 1000 + n,
        }
        for n, t in enumerate(times)
    ]


@pytest.mark.parametrize(
    "start", [(15, 0, 30, 2), (11, 29, 30, 4)], ids=["later", "runs-past-the-end"]
)
def test_a_scan_outside_the_approved_time_is_not_excused(lab, start):
    add_flows(lab, *scan(*start))
    result = investigate(SCANNER)
    assert result.verdict == "suspicious"
    scans = [f for f in result.findings if f.title == "Port scan"]
    assert len(scans) == 2  # the smaller scan is not hidden behind the approved one
    assert sum(f.benign_context for f in result.findings) == 1


def test_a_second_scan_inside_the_approved_time_is_excused(lab):
    add_flows(lab, *scan(10, 30))
    assert investigate(SCANNER).verdict == "benign"


# --- 2. Damaged records ------------------------------------------------------


def without(record, field):
    return {key: value for key, value in record.items() if key != field}


@pytest.mark.parametrize(
    "damage",
    [
        lambda r: without(r, "src_ip"),
        lambda r: without(r, "user"),
        lambda r: {**r, "src_ip": ["203.0.113.1"]},
        lambda r: {**r, "timestamp": "yesterday"},
        lambda r: {**r, "timestamp": "2026-10-08T10:00:00"},  # no time zone
        lambda r: {**r, "timestamp": 1},
    ],
)
def test_a_damaged_login_does_not_hide_an_attack(lab, damage):
    before = investigate(SPRAYER)
    rows = read(lab, "login")
    write(lab, "login", [*rows, damage({**rows[0], "outcome": "failure"})])
    after = investigate(SPRAYER)
    assert (after.verdict, after.score) == (before.verdict, before.score) == ("malicious", 65)
    assert "1 damaged log record(s) from sentinelx-siem" in after.summary
    assert "1 damaged log record(s) from sentinelx-siem" in after.limitations[0]
    assert "damaged" not in before.summary


@pytest.mark.parametrize("kind", ["flow", "endpoint"])
def test_damaged_network_and_endpoint_records_are_skipped_and_reported(lab, kind):
    rows = read(lab, kind)
    write(lab, kind, [*rows, without(rows[0], "timestamp")])
    result = asyncio.run(investigate_local([Entity(type="host", value="WS-004")]))
    assert (result.verdict, result.severity) == ("malicious", "critical")
    assert "1 damaged log record(s)" in result.summary


@pytest.mark.parametrize("kind", LOGS)
def test_every_ordinary_record_is_usable(lab, kind):
    assert all(LOGS[kind][1](row) for row in read(lab, kind))


def test_a_login_with_an_empty_username_or_no_reason_still_counts(lab):
    login = read(lab, "login")[0]
    assert usable_login({**login, "user": ""})
    assert usable_login(without(login, "failure_reason"))


@pytest.mark.parametrize(
    "change",
    [
        {"process": None},
        {"process": {"name": "cmd.exe"}},
        {"alert": {"name": "x", "severity": "huge", "technique_id": "T1"}},
        {"alert": "x"},
    ],
)
def test_endpoint_events_with_a_broken_part_are_refused(lab, change):
    event = next(e for e in read(lab, "endpoint") if e["event_type"] == "process_start")
    assert usable_endpoint_event(event)
    assert not usable_endpoint_event({**event, **change})


def evidence(number, tool, success):
    return Evidence(
        id=f"E{number:03d}",
        source_server="sentinelx-siem",
        tool=tool,
        arguments={},
        success=success,
        summary="",
        data={"count": 0} if success else None,
        error=None if success else "'src_ip'",
        duration_ms=1.0,
    )


def test_a_failed_detector_is_never_called_benign():
    seed = [Entity(type="ip", value="203.0.113.250")]
    failed = evidence(1, "get_detection_alerts", False)
    lookup = evidence(2, "get_events_by_ip", True)
    result = Investigator.assess(seed, [failed, lookup])
    assert result.verdict == "inconclusive"
    assert "These checks failed, so attacks may be missed: login rules." in result.summary

    retried = evidence(3, "get_detection_alerts", True)
    assert Investigator.assess(seed, [failed, lookup, retried]).verdict == "benign"
