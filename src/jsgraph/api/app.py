"""JSGraph REST API and dashboard host.

    uvicorn jsgraph.api.app:app --port 8099
"""
from __future__ import annotations

from pathlib import Path

try:
    from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
    from fastapi.responses import FileResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
except ImportError as e:  # pragma: no cover
    raise SystemExit("API needs FastAPI: pip install 'jsgraph[api]'") from e

import asyncio
from collections import defaultdict
from datetime import datetime, timezone

from jsgraph.analysis.analyze import analyze_text
from jsgraph.analysis.export import export_graph
from jsgraph.analysis.leads import generate as generate_leads
from jsgraph.analysis.leads import posture as build_posture
from jsgraph.core.graph import GraphError, GraphStore
from jsgraph.core.schema import node_types, relation_types

WEB = Path(__file__).parent.parent / "web"
store = GraphStore()
app = FastAPI(title="JSGraph", version="0.1.0",
              description="JavaScript intelligence and relationship mapping")


class Hub:
    """Tiny per-project pub/sub for the realtime activity feed."""

    def __init__(self) -> None:
        self._rooms: dict[str, set[WebSocket]] = defaultdict(set)

    async def join(self, project: str, ws: WebSocket) -> None:
        await ws.accept()
        self._rooms[project].add(ws)

    def leave(self, project: str, ws: WebSocket) -> None:
        self._rooms[project].discard(ws)

    async def publish(self, project: str, event: dict) -> None:
        event = {"ts": datetime.now(timezone.utc).isoformat(), **event}
        dead = []
        for ws in list(self._rooms.get(project, ())):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.leave(project, ws)


hub = Hub()


def _ensure(project: str) -> str:
    store.ensure_project(project)
    return project


def _guard(fn, *a, **k):
    try:
        return fn(*a, **k)
    except GraphError as e:
        raise HTTPException(status_code=400, detail=str(e))


class AnalyzeIn(BaseModel):
    name: str
    source: str
    target: str | None = None


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": "0.1.0"}


@app.get("/api/schema")
def schema() -> dict:
    return {"node_types": node_types(), "relation_types": relation_types()}


@app.get("/api/{project}/stats")
def stats(project: str) -> dict:
    return store.stats(_ensure(project))


@app.get("/api/{project}/graph")
def graph(project: str, limit: int = Query(3000, le=20000)) -> dict:
    """Cytoscape-ready elements: nodes and edges."""
    g = store.graph(_ensure(project), limit)
    elements = {
        "nodes": [{"data": {"id": n["id"], "label": n["label"], "type": n["type"],
                            "key": n["key"], "confidence": n["confidence"]}}
                  for n in g["nodes"]],
        "edges": [{"data": {"id": e["id"], "source": e["source_id"], "target": e["target_id"],
                            "relation": e["relation"]}}
                  for e in g["edges"]],
    }
    return {"elements": elements, "counts": {"nodes": len(g["nodes"]), "edges": len(g["edges"])}}


@app.get("/api/{project}/model")
def model(project: str, limit: int = Query(20000, le=100000)) -> dict:
    """Full graph: nodes with attributes, evidence counts and an evidence head,
    plus every edge with attributes. One call that drives every client view."""
    return store.model(_ensure(project), limit)


@app.get("/api/{project}/leads")
def leads(project: str, limit: int = Query(500, le=5000)) -> list[dict]:
    """Ranked, evidence-anchored testing leads: what to test and how."""
    return generate_leads(store.model(_ensure(project)))[:limit]


@app.get("/api/{project}/posture")
def posture(project: str) -> dict:
    """One-glance security posture summary for the overview."""
    return build_posture(store.model(_ensure(project)))


@app.get("/api/{project}/nodes")
def nodes(project: str, q: str = "", type: str | None = None, limit: int = 200) -> list[dict]:
    return store.search(_ensure(project), q, node_type=type, limit=limit)


@app.get("/api/{project}/nodes/{node_id}")
def node(project: str, node_id: str) -> dict:
    d = store.get_node(_ensure(project), node_id)
    if d is None:
        raise HTTPException(status_code=404, detail="node not found")
    d["neighbors"] = store.neighbors(project, d["id"])
    return d


@app.get("/api/{project}/findings")
def findings(project: str) -> list[dict]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(store.list_findings(_ensure(project)), key=lambda f: order.get(f["severity"], 5))


@app.get("/api/{project}/export")
def export(project: str, fmt: str = "json") -> PlainTextResponse:
    content = _guard(export_graph, store, _ensure(project), fmt)
    media = "application/xml" if fmt == "graphml" else "application/json"
    return PlainTextResponse(content, media_type=media)


@app.post("/api/{project}/analyze")
async def analyze(project: str, body: AnalyzeIn) -> dict:
    result = _guard(analyze_text, store, _ensure(project), body.name,
                    body.source, target=body.target)
    await hub.publish(project, {"event": "file.analyzed", "file": result.get("file"),
                                "counts": result.get("counts", {})})
    try:
        p = build_posture(store.model(project))
        await hub.publish(project, {"event": "posture", "leads_total": p["leads_total"],
                                    "leads_by_severity": p["leads_by_severity"],
                                    "secrets_live": p["secrets_live"]})
    except Exception:
        pass
    return result


@app.websocket("/ws/{project}")
async def ws(websocket: WebSocket, project: str) -> None:
    """Live activity feed: new files analyzed, posture changes, heartbeats."""
    await hub.join(project, websocket)
    try:
        await websocket.send_json({"event": "connected", "project": project,
                                   "ts": datetime.now(timezone.utc).isoformat()})
        while True:
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=25)
            except asyncio.TimeoutError:
                await websocket.send_json({"event": "ping"})
    except WebSocketDisconnect:
        pass
    finally:
        hub.leave(project, websocket)


if (WEB / "assets").exists():
    app.mount("/assets", StaticFiles(directory=WEB / "assets"), name="assets")

if WEB.exists():
    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB / "index.html")


def main() -> None:  # pragma: no cover
    import uvicorn
    from jsgraph.config import settings
    uvicorn.run("jsgraph.api.app:app", host=settings.api_host, port=settings.api_port)


if __name__ == "__main__":  # pragma: no cover
    main()
