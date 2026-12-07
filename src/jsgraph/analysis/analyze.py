"""Orchestrator: analyze one JavaScript file and populate the intelligence graph.

Turns extracted items into nodes and relationships, each carrying a source evidence
reference (file + line + snippet). Builds the cross-file structure the blueprint cares
about: jsfile -> function, jsfile/function -> endpoint -> parameter, jsfile -> dependency,
plus websockets, routes, secrets and security signals.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from jsgraph.analysis.extractor import Analysis, analyze as extract
from jsgraph.core.graph import GraphStore
from jsgraph.core.schema import Confidence, NodeType, RelationType


def _file_key(url: str) -> str:
    if "://" in url:
        s = urlsplit(url)
        return f"{s.netloc}{s.path or '/'}"
    return url.lstrip("./") or url


def _ev(file_key: str, item, analyzer="extractor") -> dict:
    return {"kind": "source", "source": file_key, "line": item.line,
            "snippet": item.snippet, "analyzer": analyzer}


def analyze_file(store: GraphStore, project: str, *, url: str, source: str,
                 target: str | None = None, analyzer: str = "extractor") -> dict:
    """Analyze one JS file's source and write it into the graph. Returns a summary."""
    store.ensure_project(project)
    a: Analysis = extract(source)
    fkey = _file_key(url)

    jsfile = store.add_node(project, NodeType.JSFILE.value, fkey, label=fkey,
                            attributes={"url": url, "bytes": len(source),
                                        "counts": a.counts()}, confidence=Confidence.VERIFIED)
    fid = jsfile["id"]

    if target:
        tnode = store.add_node(project, NodeType.TARGET.value, target, label=target,
                               confidence=Confidence.VERIFIED)
        store.add_edge(project, tnode["id"], RelationType.SERVES.value, fid)
        store.add_edge(project, fid, RelationType.DISCOVERED_FROM.value, tnode["id"])

    func_ids: dict[str, str] = {}
    for it in a.functions:
        name = it.data["name"]
        node = store.add_node(project, NodeType.FUNCTION.value, f"{name}@{fkey}", label=name,
                              attributes={"form": it.data.get("form"), "file": fkey, "line": it.line},
                              confidence=it.confidence, evidence=_ev(fkey, it))
        func_ids[name] = node["id"]
        store.add_edge(project, fid, RelationType.DEFINES.value, node["id"])
        store.add_edge(project, fid, RelationType.CONTAINS.value, node["id"])

    for it in a.classes:
        node = store.add_node(project, NodeType.CLASS.value, f"{it.data['name']}@{fkey}",
                              label=it.data["name"], attributes={"file": fkey, "line": it.line},
                              confidence=it.confidence, evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.CONTAINS.value, node["id"])

    for it in a.variables:
        node = store.add_node(project, NodeType.VARIABLE.value, f"{it.data['name']}@{fkey}",
                              label=it.data["name"], attributes={"file": fkey, "line": it.line,
                              "notable": it.data.get("notable")}, confidence=it.confidence,
                              evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.CONTAINS.value, node["id"])

    # endpoints + api grouping + parameters
    for it in a.endpoints:
        host = it.data.get("host")
        path = it.data["path"]
        method = it.data.get("method", "ANY")
        ekey = f"{method} {(host or '')}{path}"
        enode = store.add_node(project, NodeType.ENDPOINT.value, ekey, label=f"{method} {path}",
                               attributes={k: v for k, v in it.data.items() if k != "raw"},
                               confidence=it.confidence, evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.REQUESTS.value, enode["id"],
                       attributes={"via": it.data.get("via")}, confidence=it.confidence)

        if path.startswith("/api") or it.data.get("graphql"):
            segs = [p for p in path.split("/") if p]
            base = "/" + "/".join(segs[:2]) if segs else "/api"
            apikey = f"{host or ''}{base}"
            anode = store.add_node(project, NodeType.API.value, apikey, label=base,
                                   attributes={"host": host} if host else {},
                                   confidence=it.confidence)
            store.add_edge(project, anode["id"], RelationType.CONTAINS_ENDPOINT.value, enode["id"])

        raw = it.data.get("raw", "")
        qs = urlsplit(raw if "://" in raw else f"x://x{raw if raw.startswith('/') else '/' + raw}").query
        for pname in parse_qs(qs):
            pnode = store.add_node(project, NodeType.PARAMETER.value, f"{ekey}#{pname}",
                                   label=pname, attributes={"name": pname, "location": "query"},
                                   confidence=Confidence.STATIC)
            store.add_edge(project, enode["id"], RelationType.HAS_PARAMETER.value, pnode["id"])

    for it in a.websockets:
        node = store.add_node(project, NodeType.WEBSOCKET.value, it.data["url"],
                              label=it.data["url"], attributes=it.data,
                              confidence=it.confidence, evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.CONNECTS_WS.value, node["id"])

    for it in a.routes:
        node = store.add_node(project, NodeType.ROUTE.value, it.data["path"],
                              label=it.data["path"], attributes={"line": it.line},
                              confidence=it.confidence, evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.REFERENCES.value, node["id"])

    for it in a.imports:
        spec = it.data["spec"]
        if it.data["relative"]:
            node = store.add_node(project, NodeType.MODULE.value, spec, label=spec,
                                  attributes={"relative": True}, confidence=it.confidence,
                                  evidence=_ev(fkey, it))
            store.add_edge(project, fid, RelationType.IMPORTS.value, node["id"])
        else:
            node = store.add_node(project, NodeType.DEPENDENCY.value, it.data["package"],
                                  label=it.data["package"], attributes={"spec": spec},
                                  confidence=it.confidence, evidence=_ev(fkey, it))
            store.add_edge(project, fid, RelationType.DEPENDS_ON.value, node["id"])

    for it in a.secrets:
        skey = f"{it.data['type']}:{it.data['masked']}@{fkey}"
        node = store.add_node(project, NodeType.SECRET.value, skey,
                              label=f"{it.data['type']} ({it.data['masked']})",
                              attributes=it.data, confidence=it.confidence, evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.EXPOSES.value, node["id"])
        if not it.data.get("likely_placeholder"):
            store.add_finding(project, f"Potential {it.data['type']} in {fkey}",
                              category="secret-exposure", severity="high",
                              confidence=it.confidence, node_id=node["id"],
                              note=f"line {it.line}: {it.snippet}")

    for it in a.signals:
        skey = f"{it.data['signal']}@{fkey}:{it.line}"
        node = store.add_node(project, NodeType.SIGNAL.value, skey,
                              label=it.data["signal"], attributes={**it.data, "file": fkey, "line": it.line},
                              confidence=it.confidence, evidence=_ev(fkey, it))
        store.add_edge(project, fid, RelationType.HAS_SIGNAL.value, node["id"])

    return {"file": fkey, "counts": a.counts(), "node_id": fid}


def analyze_text(store: GraphStore, project: str, name: str, source: str, **kw) -> dict:
    return analyze_file(store, project, url=name, source=source, **kw)
