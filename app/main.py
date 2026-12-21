from fastapi import FastAPI
from app.mcp_server import AUDIT_LOG, MOCK_INCIDENTS

app = FastAPI(title="Governed MCP Security Agent", version="1.0.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/incidents")
def list_incidents() -> list[dict]:
    return list(MOCK_INCIDENTS.values())


@app.get("/audit")
def list_audit() -> list[dict]:
    return AUDIT_LOG[-25:]