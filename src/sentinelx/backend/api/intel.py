"""Read-only lookups served by the MCP servers: anomalies, threat intel, knowledge.

The API does not reimplement any of these: it asks the MCP servers through
the app's long-lived gateway (see gateway.py), with the read-only "viewer"
role, and translates tool errors into HTTP status codes.
"""

import json
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status

from sentinelx.backend import schemas
from sentinelx.backend.auth import Viewer

router = APIRouter(tags=["intel"])

THREAT_INTEL_TOOLS = {
    "ip": ("lookup_ip_reputation", "ip"),
    "domain": ("check_domain_reputation", "domain"),
    "sha256": ("lookup_file_hash", "sha256"),
    "cve": ("check_known_exploited_vulnerability", "cve_id"),
}


async def call_tool(request: Request, tool: str, arguments: dict[str, Any]) -> Any:
    try:
        outcome = await request.app.state.gateway.call(tool, arguments)
    except ConnectionError as error:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(error)) from error
    if outcome.get("success"):
        return outcome.get("result")
    error = str(outcome.get("error") or "Tool failed.")
    if outcome.get("denied"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, error)
    if "unavailable" in error or "Timed out" in error:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, error)
    raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, error)  # the tool rejected the input


@router.get("/anomalies", response_model=schemas.AnomalyList)
async def list_anomalies(
    _: Viewer,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
    include_normal: bool = False,
) -> schemas.AnomalyList:
    """The most unusual (source IP, hour) windows from the Isolation Forest model.

    An anomaly means "unlike the baseline", not "malicious".
    """
    result = await call_tool(
        request, "get_anomalies", {"limit": limit, "include_normal": include_normal}
    )
    try:
        card = json.loads(
            await request.app.state.gateway.read_resource(
                "sentinelx-anomaly", "anomaly://model-card"
            )
        )
    except Exception:  # the card is a nice-to-have; the scores still stand
        card = None
    return schemas.AnomalyList.model_validate({**result, "model_card": card})


@router.get("/anomalies/ip/{ip}", response_model=schemas.IpAnomalies)
async def anomalies_for_ip(_: Viewer, request: Request, ip: str) -> schemas.IpAnomalies:
    return schemas.IpAnomalies.model_validate(
        await call_tool(request, "score_ip_activity", {"ip": ip})
    )


@router.get("/threat-intel", response_model=schemas.ThreatIntelResult)
async def threat_intel(
    _: Viewer,
    request: Request,
    type: schemas.IndicatorType,  # noqa: A002 - the query parameter is called "type"
    value: Annotated[str, Query(min_length=1, max_length=256)],
) -> schemas.ThreatIntelResult:
    """Look one indicator up in SentinelX's mock threat intelligence (not a real feed)."""
    tool, argument = THREAT_INTEL_TOOLS[type]
    result = await call_tool(request, tool, {argument: value})
    if type == "cve":
        entry = result.get("entry")
        return schemas.ThreatIntelResult(
            type="cve",
            value=result.get("cve_id", value),
            found=bool(result.get("in_sample")),
            label="known_exploited" if entry else "unknown",
            confidence=None,
            reason=result.get("message", ""),
            tags=[],
            simulated=bool(result.get("simulated", True)),
            source=result.get("source", ""),
            details=result,
        )
    return schemas.ThreatIntelResult(
        type=type,
        value=result.get("indicator", value),
        found=bool(result.get("found")),
        label=str(result.get("label", "unknown")),
        confidence=result.get("confidence"),
        reason=str(result.get("reason", "")),
        tags=list(result.get("tags") or []),
        simulated=bool(result.get("simulated", True)),
        source=str(result.get("source", "")),
        details=result,
    )


@router.get("/knowledge/search", response_model=schemas.KnowledgeSearch)
async def search_knowledge(
    _: Viewer,
    request: Request,
    q: Annotated[str, Query(min_length=1, max_length=1000)],
    limit: Annotated[int, Query(ge=1, le=10)] = 5,
    source_type: str | None = None,
    technique: str | None = None,
) -> schemas.KnowledgeSearch:
    """Cited passages from ATT&CK summaries, runbooks and past incidents (RAG retrieval)."""
    arguments: dict[str, Any] = {"query": q, "limit": limit}
    if source_type:
        arguments["source_type"] = source_type
    if technique:
        arguments["technique"] = technique
    return schemas.KnowledgeSearch.model_validate(
        await call_tool(request, "search_knowledge", arguments)
    )


@router.get("/knowledge/documents/{doc_id}")
async def get_knowledge_document(_: Viewer, request: Request, doc_id: str) -> dict[str, Any]:
    return await call_tool(request, "get_knowledge_document", {"doc_id": doc_id})


@router.get("/mcp/servers", response_model=list[schemas.McpServerHealth])
async def mcp_servers(_: Viewer, request: Request) -> list[schemas.McpServerHealth]:
    """Each MCP server's health, transport, tool count and call statistics."""
    return [
        schemas.McpServerHealth.model_validate(s) for s in await request.app.state.gateway.health()
    ]


@router.get("/mcp/tools", response_model=list[schemas.McpTool])
async def mcp_tools(_: Viewer, request: Request) -> list[schemas.McpTool]:
    """Every tool the servers offer, with its permission class (read, case, response)."""
    return [schemas.McpTool.model_validate(t) for t in await request.app.state.gateway.catalog()]
