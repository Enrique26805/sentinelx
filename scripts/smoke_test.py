"""Smoke-test a running SentinelX stack (docker compose up) end to end.

Uses only the Python standard library, so it runs anywhere:

  python scripts/smoke_test.py            # defaults: API on :8000, dashboard on :3000

It checks, in order: the API is healthy, alerts import from the synthetic
lab, an investigation runs to a correct verdict with a case filed and cited
references, the vector store holds the knowledge base, and the dashboard
shows live data from the API. Exit code 0 means every check passed.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

# Talk to localhost directly even if a proxy is configured.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(
    method: str, url: str, body: dict | None = None, timeout: float = 15
) -> tuple[int, str]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with OPENER.open(req, timeout=timeout) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def wait_until(check, what: str, timeout: float = 180) -> None:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            if check():
                print(f"ok   {what}")
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError) as error:
            last = error
        time.sleep(2)
    sys.exit(f"FAIL {what} (last error: {last})")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--dashboard", default="http://127.0.0.1:3000")
    parser.add_argument("--qdrant", default="http://127.0.0.1:6333")
    args = parser.parse_args()
    api = args.api.rstrip("/") + "/api/v1"

    wait_until(lambda: request("GET", f"{api}/health")[0] == 200, "API is healthy")

    status, body = request("POST", f"{api}/alerts/import")
    assert status == 200, body
    print(f"ok   alerts imported: {json.loads(body)}")

    status, body = request(
        "POST",
        f"{api}/investigations",
        {"request": "Investigate login activity from 203.0.113.45", "open_case": True},
    )
    assert status == 202, body
    investigation_id = json.loads(body)["id"]
    result: dict = {}

    def finished() -> bool:
        nonlocal result
        result = json.loads(request("GET", f"{api}/investigations/{investigation_id}")[1])
        return result["status"] in ("completed", "failed")

    wait_until(finished, f"investigation {investigation_id} finished")
    report = result.get("report") or {}
    assert result["status"] == "completed", result
    assert (report["verdict"], report["severity"]) == ("malicious", "critical"), report["summary"]
    assert report["case_ref"], "no incident case was filed"
    assert report["unavailable_servers"] == [], report["unavailable_servers"]
    assert report["references"], "no knowledge references were retrieved"
    print(
        f"ok   verdict {report['verdict']} / {report['severity']}, case {report['case_ref']}, "
        f"{report['tool_calls']} tool calls, {len(report['references'])} references"
    )

    collections = json.loads(request("GET", f"{args.qdrant}/collections")[1])["result"]
    names = [c["name"] for c in collections["collections"]]
    assert names, "Qdrant has no collections; the knowledge server did not use it"
    print(f"ok   Qdrant collections: {names}")

    def dashboard_live() -> bool:
        status, html = request("GET", f"{args.dashboard.rstrip('/')}/alerts")
        return status == 200 and "Live backend" in html and "203.0.113.45" in html

    wait_until(dashboard_live, "dashboard shows live alerts from the API")
    print("All smoke checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
