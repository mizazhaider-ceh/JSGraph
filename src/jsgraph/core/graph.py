"""GraphStore: dedup-safe node/edge writes with evidence, plus queries."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import and_, func, or_, select

from jsgraph.core.models import Edge, Evidence, Finding, Node, Project
from jsgraph.core.schema import Confidence, NodeType, RelationType
from jsgraph.db.session import init_db, session_scope


class GraphError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def node_dict(n: Node) -> dict[str, Any]:
    return {"id": n.id, "type": n.type, "key": n.key, "label": n.label,
            "attributes": n.attributes or {}, "confidence": round(n.confidence, 4),
            "observation_count": n.observation_count,
            "first_seen": n.first_seen.isoformat(), "last_seen": n.last_seen.isoformat()}


def edge_dict(e: Edge) -> dict[str, Any]:
    return {"id": e.id, "source_id": e.source_id, "relation": e.relation,
            "target_id": e.target_id, "attributes": e.attributes or {},
            "confidence": round(e.confidence, 4)}


class GraphStore:
    def __init__(self, database_url: str | None = None):
        init_db(database_url)

    def ensure_project(self, name: str) -> str:
        with session_scope() as s:
            p = s.scalar(select(Project).where(Project.name == name))
            if p is None:
                p = Project(name=name)
                s.add(p)
                s.flush()
            return p.id

    def _pid(self, s, project: str) -> str:
        p = s.scalar(select(Project).where(or_(Project.name == project, Project.id == project)))
        if p is None:
            raise GraphError(f"unknown project {project!r}")
        return p.id

    # ---- writes -------------------------------------------------------------
    def add_node(self, project: str, node_type: str, key: str, *, label: str | None = None,
                 attributes: dict | None = None, confidence: float = Confidence.STATIC,
                 evidence: dict | None = None) -> dict:
        try:
            NodeType(node_type)
        except ValueError as e:
            raise GraphError(f"unknown node type {node_type!r}") from e
        attributes = attributes or {}
        with session_scope() as s:
            pid = self._pid(s, project)
            n = s.scalar(select(Node).where(and_(
                Node.project_id == pid, Node.type == node_type, Node.key == key)))
            if n is None:
                n = Node(project_id=pid, type=node_type, key=key, label=label or key,
                         attributes=attributes, confidence=Confidence.clamp(confidence))
                s.add(n)
                s.flush()
            else:
                merged = {**(n.attributes or {}), **attributes}
                n.attributes = merged
                n.confidence = Confidence.combine(n.confidence, confidence)
                n.observation_count += 1
                n.last_seen = _now()
                if label:
                    n.label = label
            if evidence:
                s.add(Evidence(project_id=pid, node_id=n.id,
                               kind=evidence.get("kind", "source"), source=evidence.get("source"),
                               line=evidence.get("line"), snippet=evidence.get("snippet"),
                               analyzer=evidence.get("analyzer", "extractor")))
            s.flush()
            return node_dict(n)

    def add_edge(self, project: str, source_id: str, relation: str, target_id: str, *,
                 attributes: dict | None = None, confidence: float = Confidence.STATIC) -> dict:
        try:
            RelationType(relation)
        except ValueError as e:
            raise GraphError(f"unknown relation {relation!r}") from e
        with session_scope() as s:
            pid = self._pid(s, project)
            e = s.scalar(select(Edge).where(and_(
                Edge.project_id == pid, Edge.source_id == source_id,
                Edge.relation == relation, Edge.target_id == target_id)))
            if e is None:
                e = Edge(project_id=pid, source_id=source_id, relation=relation,
                         target_id=target_id, attributes=attributes or {},
                         confidence=Confidence.clamp(confidence))
                s.add(e)
                s.flush()
            else:
                e.confidence = Confidence.combine(e.confidence, confidence)
                e.observation_count += 1
                if attributes:
                    e.attributes = {**(e.attributes or {}), **attributes}
            s.flush()
            return edge_dict(e)

    def add_finding(self, project: str, title: str, *, category: str = "", severity: str = "info",
                    confidence: float = 0.5, node_id: str | None = None, note: str = "") -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            f = Finding(project_id=pid, title=title, category=category, severity=severity,
                        confidence=confidence, node_id=node_id, note=note)
            s.add(f)
            s.flush()
            return {"id": f.id, "title": f.title, "severity": f.severity, "status": f.status}

    # ---- reads --------------------------------------------------------------
    def get_node(self, project: str, node_id: str) -> dict | None:
        with session_scope() as s:
            pid = self._pid(s, project)
            n = s.get(Node, node_id)
            if n is None or n.project_id != pid:
                if ":" in node_id:
                    t, _, k = node_id.partition(":")
                    n = s.scalar(select(Node).where(and_(
                        Node.project_id == pid, Node.type == t, Node.key == k)))
                if n is None:
                    return None
            d = node_dict(n)
            d["evidence"] = [
                {"kind": e.kind, "source": e.source, "line": e.line, "snippet": e.snippet,
                 "analyzer": e.analyzer}
                for e in s.scalars(select(Evidence).where(Evidence.node_id == n.id)).all()]
            return d

    def search(self, project: str, query: str = "", *, node_type: str | None = None,
               limit: int = 100) -> list[dict]:
        with session_scope() as s:
            pid = self._pid(s, project)
            stmt = select(Node).where(Node.project_id == pid)
            if node_type:
                stmt = stmt.where(Node.type == node_type)
            if query:
                like = f"%{query.lower()}%"
                stmt = stmt.where(or_(func.lower(Node.key).like(like),
                                      func.lower(Node.label).like(like)))
            stmt = stmt.order_by(Node.last_seen.desc()).limit(limit)
            return [node_dict(n) for n in s.scalars(stmt).all()]

    def neighbors(self, project: str, node_id: str, *, relation: str | None = None,
                  limit: int = 200) -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            out = select(Edge).where(and_(Edge.project_id == pid, Edge.source_id == node_id))
            inc = select(Edge).where(and_(Edge.project_id == pid, Edge.target_id == node_id))
            if relation:
                out = out.where(Edge.relation == relation)
                inc = inc.where(Edge.relation == relation)
            edges = list(s.scalars(out.limit(limit)).all()) + list(s.scalars(inc.limit(limit)).all())
            ids = {e.source_id for e in edges} | {e.target_id for e in edges}
            nodes = {n.id: node_dict(n)
                     for n in s.scalars(select(Node).where(Node.id.in_(ids))).all()}
            return {"node_id": node_id, "edges": [edge_dict(e) for e in edges], "nodes": nodes}

    def graph(self, project: str, limit: int = 2000) -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            nodes = s.scalars(select(Node).where(Node.project_id == pid).limit(limit)).all()
            edges = s.scalars(select(Edge).where(Edge.project_id == pid).limit(limit * 4)).all()
            return {"nodes": [node_dict(n) for n in nodes], "edges": [edge_dict(e) for e in edges]}

    def model(self, project: str, limit: int = 20000) -> dict:
        """Full graph with node attributes, evidence counts and an evidence head.

        One call that powers every client-side view: every node carries its
        attributes, how many evidence rows back it, and the first source
        reference (file + line + snippet) so a view can cite provenance without
        a second round trip.
        """
        with session_scope() as s:
            pid = self._pid(s, project)
            nodes = s.scalars(select(Node).where(Node.project_id == pid).limit(limit)).all()
            edges = s.scalars(select(Edge).where(Edge.project_id == pid)).all()
            ev_counts = dict(s.execute(
                select(Evidence.node_id, func.count()).where(Evidence.project_id == pid)
                .group_by(Evidence.node_id)).all())
            heads: dict[str, dict] = {}
            for e in s.scalars(select(Evidence).where(Evidence.project_id == pid)
                               .order_by(Evidence.line)).all():
                heads.setdefault(e.node_id, {"source": e.source, "line": e.line,
                                             "snippet": e.snippet, "analyzer": e.analyzer})
            out = []
            for n in nodes:
                d = node_dict(n)
                d["evidence_count"] = ev_counts.get(n.id, 0)
                d["evidence_head"] = heads.get(n.id)
                out.append(d)
            return {"nodes": out, "edges": [edge_dict(e) for e in edges]}

    def list_findings(self, project: str) -> list[dict]:
        with session_scope() as s:
            pid = self._pid(s, project)
            rows = s.scalars(select(Finding).where(Finding.project_id == pid)).all()
            return [{"id": f.id, "title": f.title, "category": f.category, "severity": f.severity,
                     "confidence": f.confidence, "status": f.status, "node_id": f.node_id}
                    for f in rows]

    def stats(self, project: str) -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            by_type = dict(s.execute(
                select(Node.type, func.count()).where(Node.project_id == pid)
                .group_by(Node.type)).all())
            edges = s.scalar(select(func.count()).select_from(Edge).where(Edge.project_id == pid))
            ev = s.scalar(select(func.count()).select_from(Evidence).where(Evidence.project_id == pid))
            return {"nodes_by_type": by_type, "nodes_total": sum(by_type.values()),
                    "edges": edges, "evidence": ev}
