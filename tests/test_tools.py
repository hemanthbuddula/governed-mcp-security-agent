from app.mcp_server import (
    escalate_incident_with_approval,
    fetch_incident_context,
    validate_kql_syntax,
)


def test_fetch_incident_caching():
    first = fetch_incident_context("INC-1042")
    second = fetch_incident_context("INC-1042")
    assert first["id"] == "INC-1042"
    assert second["_cache_hit"] is True


def test_kql_blocks_mutating_operator():
    res = validate_kql_syntax(".drop table SecurityEvents")
    assert res["valid"] is False


def test_escalation_requires_human_approval():
    blocked = escalate_incident_with_approval("INC-1088", "High", "Confirmed PII leak", human_approved=False)
    assert blocked["status"] == "approval_required"
    executed = escalate_incident_with_approval("INC-1088", "High", "Confirmed PII leak", human_approved=True)
    assert executed["status"] == "executed"