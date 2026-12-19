"""Tests for the anomaly and knowledge MCP servers and their registration."""

import asyncio
import json

import pytest

from sentinelx.mcp_client import MCPConnectionManager, ToolPolicy
from sentinelx.mcp_client.registry import DEFAULT_SERVERS
from sentinelx.servers import anomaly_server, knowledge_server
from sentinelx.synthetic.company import ATTACKER_IPS, CREDENTIAL_MISUSE_IP


def test_get_anomalies_returns_explained_flagged_windows():
    result = anomaly_server.get_anomalies(limit=5)
    assert result["simulated"] is True
    assert "not proof of an attack" in result["interpretation"]
    assert 0 < len(result["windows"]) <= 5
    for window in result["windows"]:
        assert window["is_anomaly"]
        assert window["anomaly_score"] >= result["threshold"]
        assert window["top_features"]
    scores = [w["anomaly_score"] for w in result["windows"]]
    assert scores == sorted(scores, reverse=True)


def test_include_normal_shows_windows_below_the_threshold():
    result = anomaly_server.get_anomalies(limit=50, include_normal=True)
    assert any(not w["is_anomaly"] for w in result["windows"])


@pytest.mark.parametrize("ip", [ATTACKER_IPS["brute_force"], CREDENTIAL_MISUSE_IP])
def test_score_ip_activity_flags_attack_sources(ip):
    result = anomaly_server.score_ip_activity(ip)
    assert result["found"]
    assert result["anomalous_windows"] >= 1
    assert result["windows"][0]["event_ids"]


def test_score_ip_activity_for_an_unseen_ip_and_bad_input():
    assert anomaly_server.score_ip_activity("192.0.2.123")["found"] is False
    with pytest.raises(ValueError):
        anomaly_server.score_ip_activity("not-an-ip")
    with pytest.raises(ValueError):
        anomaly_server.get_anomalies(limit=0)


def test_model_card_resource_lists_features():
    card = json.loads(anomaly_server.get_model_card())
    assert card["model"] == "IsolationForest"
    assert "auth_failures" in card["feature_names"]


def test_search_knowledge_returns_citations_and_a_notice():
    result = knowledge_server.search_knowledge("password spraying detection", limit=3)
    assert "not evidence" in result["notice"]
    assert result["count"] == 3
    assert all(r["citation"]["doc_id"] for r in result["results"])
    filtered = knowledge_server.search_knowledge("steps", source_type="runbook", limit=2)
    assert all(r["citation"]["source_type"] == "runbook" for r in filtered["results"])


def test_knowledge_input_validation():
    with pytest.raises(ValueError):
        knowledge_server.search_knowledge("x", limit=11)
    with pytest.raises(ValueError):
        knowledge_server.get_knowledge_document("../etc/passwd")
    with pytest.raises(ValueError):
        knowledge_server.get_knowledge_document("no-such-doc")


def test_get_knowledge_document_and_index():
    doc = knowledge_server.get_knowledge_document("T1110.001")
    assert doc["url"].startswith("https://attack.mitre.org/")
    index = json.loads(knowledge_server.get_index())
    assert index["stats"]["documents"] == len(index["documents"]) >= 30


def test_servers_are_registered_and_read_only_for_the_agent():
    names = {spec.name for spec in DEFAULT_SERVERS}
    assert {"sentinelx-anomaly", "sentinelx-knowledge"} <= names
    allowed = ToolPolicy().allowed_tools("agent")
    assert allowed["sentinelx-anomaly"] == {"get_anomalies", "score_ip_activity"}
    assert allowed["sentinelx-knowledge"] == {"search_knowledge", "get_knowledge_document"}


def test_agent_role_can_call_both_servers_over_mcp():
    specs = tuple(
        s for s in DEFAULT_SERVERS if s.name in {"sentinelx-anomaly", "sentinelx-knowledge"}
    )

    async def scenario():
        async with MCPConnectionManager(servers=specs, call_timeout=60) as manager:
            assert all(h["healthy"] for h in manager.health())
            catalog = {t["name"] for t in manager.tool_catalog("agent")}
            assert {"get_anomalies", "score_ip_activity", "search_knowledge"} <= catalog
            scored = await manager.call(
                "score_ip_activity", {"ip": ATTACKER_IPS["brute_force"]}, "agent"
            )
            assert scored.success, scored.error
            assert scored.result["anomalous_windows"] >= 1
            found = await manager.call(
                "search_knowledge", {"query": "T1110.001 brute force", "limit": 2}, "agent"
            )
            assert found.success, found.error
            assert found.result["results"][0]["kind"] == "retrieved_knowledge"

    asyncio.run(scenario())
