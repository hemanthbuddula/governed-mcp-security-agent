from datetime import datetime, timezone
from typing import Any

from fastmcp import FastMCP
from app.cache import cache

mcp = FastMCP("Governed-Security-MCP")

# Mock enterprise incident dataset (safe for public GitHub)
MOCK_INCIDENTS: dict[str, dict[str, Any]] = {
    "INC-1042": {
        "id": "INC-1042",
        "severity": "High",
        "title": "Suspected Phishing URL Click in Finance Tenant",
        "status": "Open",
        "entities": {"user": "analyst@contoso-demo.com", "ip": "203.0.113.45", "domain": "login-verify-demo.net"},
        "created_at": "2026-12-18T09:15:00Z",
    },
    "INC-1088": {
        "id": "INC-1088",
        "severity": "Medium",
        "title": "DLP Policy Alert: External Upload Attempt",
        "status": "Investigating",
        "entities": {"user": "ops@contoso-demo.com", "policy": "PII-Strict-v3"},
        "created_at": "2026-12-19T14:30:00Z",
    },
}

AUDIT_LOG: list[dict[str, Any]] = []


def _record_audit(tool: str, actor: str, details: dict[str, Any]) -> None:
    AUDIT_LOG.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "actor": actor,
        "details": details,
    })


@mcp.tool()
def fetch_incident_context(incident_id: str, actor: str = "security-agent") -> dict[str, Any]:
    """Read-only: Fetch structured incident context with Redis caching."""
    cache_key = f"incident:{incident_id}"
    cached = cache.get(cache_key)
    if cached:
        _record_audit("fetch_incident_context", actor, {"incident_id": incident_id, "cache_hit": True})
        return {**cached, "_cache_hit": True}

    incident = MOCK_INCIDENTS.get(incident_id)
    if not incident:
        return {"error": f"Incident {incident_id} not found."}

    cache.set(cache_key, incident)
    _record_audit("fetch_incident_context", actor, {"incident_id": incident_id, "cache_hit": False})
    return {**incident, "_cache_hit": False}


@mcp.tool()
def search_similar_cases(keyword: str, actor: str = "security-agent") -> list[dict[str, Any]]:
    """Read-only: Retrieve historical incidents matching a keyword."""
    kw = keyword.lower()
    matches = [
        inc for inc in MOCK_INCIDENTS.values()
        if kw in inc["title"].lower() or kw in str(inc["entities"]).lower()
    ]
    _record_audit("search_similar_cases", actor, {"keyword": keyword, "count": len(matches)})
    return matches


@mcp.tool()
def validate_kql_syntax(query: str, actor: str = "security-agent") -> dict[str, Any]:
    """Read-only guardrail: Validate KQL query for safety and basic syntax."""
    blocked_keywords = [".drop", ".delete", ".alter", ".purge"]
    lowered = query.lower()
    violations = [kw for kw in blocked_keywords if kw in lowered]

    if violations:
        result = {"valid": False, "reason": f"Blocked mutating KQL operators: {violations}"}
    elif "|" not in query and "take" not in lowered:
        result = {"valid": True, "warning": "Consider adding '| take 100' to bound response size."}
    else:
        result = {"valid": True, "warning": None}

    _record_audit("validate_kql_syntax", actor, {"valid": result["valid"]})
    return result


@mcp.tool()
def escalate_incident_with_approval(
    incident_id: str,
    new_severity: str,
    justification: str,
    human_approved: bool = False,
    actor: str = "security-agent",
) -> dict[str, Any]:
    """Gated write action: Requires explicit human_approved=True before mutating state."""
    if incident_id not in MOCK_INCIDENTS:
        return {"error": f"Incident {incident_id} not found."}

    if not human_approved:
        _record_audit("escalate_incident_blocked", actor, {"incident_id": incident_id, "requested": new_severity})
        return {
            "status": "approval_required",
            "message": "Action blocked by governance policy. Re-invoke with human_approved=True after analyst review.",
            "proposed_change": {"incident_id": incident_id, "new_severity": new_severity, "justification": justification},
        }

    previous = MOCK_INCIDENTS[incident_id]["severity"]
    MOCK_INCIDENTS[incident_id]["severity"] = new_severity
    _record_audit(
        "escalate_incident_executed",
        actor,
        {"incident_id": incident_id, "from": previous, "to": new_severity, "justification": justification},
    )
    return {
        "status": "executed",
        "incident_id": incident_id,
        "previous_severity": previous,
        "new_severity": new_severity,
    }


@mcp.tool()
def get_audit_trail(limit: int = 20) -> list[dict[str, Any]]:
    """Read-only: Return the most recent auditable tool execution records."""
    return AUDIT_LOG[-limit:]


if __name__ == "__main__":
    mcp.run()