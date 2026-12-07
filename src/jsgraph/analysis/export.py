"""Graph export (json | graphml)."""
from __future__ import annotations

import json

from jsgraph.core.graph import GraphStore


def export_graph(store: GraphStore, project: str, fmt: str = "json") -> str:
    g = store.graph(project)
    if fmt == "json":
        return json.dumps(g, indent=2, default=str)
    if fmt == "graphml":
        def esc(x):
            return (str(x).replace("&", "&amp;").replace("<", "&lt;")
                    .replace(">", "&gt;").replace('"', "&quot;"))
        out = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
               '<key id="type" for="node" attr.name="type" attr.type="string"/>',
               '<key id="label" for="node" attr.name="label" attr.type="string"/>',
               '<key id="rel" for="edge" attr.name="relation" attr.type="string"/>',
               '<graph edgedefault="directed">']
        for n in g["nodes"]:
            out.append(f'<node id="{esc(n["id"])}"><data key="type">{esc(n["type"])}</data>'
                       f'<data key="label">{esc(n["label"])}</data></node>')
        for i, e in enumerate(g["edges"]):
            out.append(f'<edge id="e{i}" source="{esc(e["source_id"])}" target="{esc(e["target_id"])}">'
                       f'<data key="rel">{esc(e["relation"])}</data></edge>')
        out.append("</graph></graphml>")
        return "\n".join(out)
    raise ValueError(f"unknown format {fmt!r} (json|graphml)")
