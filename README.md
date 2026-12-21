# Governed MCP Security Agent

A production-style **Model Context Protocol (MCP)** server demonstrating least-privilege security investigation tooling, Redis response caching, KQL safety guardrails, auditable tool contracts, and **human-in-the-loop (HITL)** gating for mutating actions.

## Architecture
```mermaid
flowchart LR
    Agent[AI Agent / LLM Client] --> MCP[FastMCP Server]
    MCP --> Guard[KQL Guardrail & HITL Gate]
    MCP --> Cache[(Redis Cache)]
    MCP --> Audit[(Audit Trail)]
    Guard -->|Read-only| Cache
    Guard -->|Approved Write| State[(Incident State)]
```

## Tools Exposed
| Tool | Access | Description |
| :--- | :--- | :--- |
| `fetch_incident_context` | Read-only | Fetches incident details with Redis caching (TTL 300s). |
| `search_similar_cases` | Read-only | Keyword retrieval across historical incidents. |
| `validate_kql_syntax` | Guardrail | Blocks destructive KQL operators (`.drop`, `.delete`, `.alter`, `.purge`). |
| `escalate_incident_with_approval` | Gated Write | Refuses to execute unless `human_approved=True`. |
| `get_audit_trail` | Read-only | Returns structured execution audit logs. |

## Quick Start
```bash
pip install -r requirements.txt
pytest
docker compose up --build
```