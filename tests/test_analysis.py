"""Extractor, analyzer, graph and discovery tests."""
from __future__ import annotations

from pathlib import Path

import pytest

from jsgraph.analysis.analyze import analyze_text
from jsgraph.analysis.extractor import analyze as extract
from jsgraph.core.graph import GraphStore
from jsgraph.core.schema import NodeType
from jsgraph.discovery.html import discover_js, find_sourcemap

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample" / "app.js"


@pytest.fixture()
def store(tmp_path):
    g = GraphStore(f"sqlite:///{tmp_path}/j.db")
    g.ensure_project("t")
    return g


def test_extractor_finds_functions_and_endpoints():
    a = extract(SAMPLE.read_text())
    fnames = {f.data["name"] for f in a.functions}
    assert {"loginUser", "getUserProfile", "renderProfile", "openNext"} <= fnames
    paths = {e.data["path"] for e in a.endpoints}
    assert "/api/v2/auth/login" in paths
    assert any("/api/v2/users" in p for p in paths)
    # method detection from fetch options
    login = [e for e in a.endpoints if e.data["path"] == "/api/v2/auth/login"][0]
    assert login.data["method"] == "POST"
    assert all(e.line > 0 and e.snippet for e in a.endpoints)   # every item is grounded


def test_extractor_classes_imports_websocket():
    a = extract(SAMPLE.read_text())
    assert any(c.data["name"] == "Dashboard" for c in a.classes)
    pkgs = {i.data["package"] for i in a.imports}
    assert "axios" in pkgs
    assert any(i.data["relative"] for i in a.imports)           # ./router.js
    assert any("realtime" in w.data["url"] for w in a.websockets)


def test_extractor_secrets_classified():
    a = extract(SAMPLE.read_text())
    types = {s.data["type"] for s in a.secrets}
    assert "google_api_key" in types or "bearer_token" in types
    # the "your_api_key_here" value must be flagged as a placeholder
    assert any(s.data.get("likely_placeholder") for s in a.secrets)
    # masked, never raw
    assert all("masked" in s.data for s in a.secrets)


def test_extractor_security_signals():
    a = extract(SAMPLE.read_text())
    sigs = {s.data["signal"] for s in a.signals}
    assert "dom-xss-innerHTML" in sigs
    assert "open-redirect" in sigs


def test_analyze_builds_graph_with_relationships(store):
    analyze_text(store, "t", "app.js", SAMPLE.read_text(), target="example.com")
    stats = store.stats("t")
    for t in (NodeType.JSFILE.value, NodeType.FUNCTION.value, NodeType.ENDPOINT.value,
              NodeType.DEPENDENCY.value, NodeType.WEBSOCKET.value, NodeType.SIGNAL.value):
        assert stats["nodes_by_type"].get(t, 0) >= 1
    assert stats["edges"] > 0 and stats["evidence"] > 0

    # the jsfile REQUESTS the login endpoint (base-URL var is not statically resolved)
    ep = store.get_node("t", "endpoint:POST /api/v2/auth/login")
    assert ep is not None
    neigh = store.neighbors("t", ep["id"])
    assert any(e["relation"] == "REQUESTS" for e in neigh["edges"])
    assert ep["evidence"] and ep["evidence"][0]["line"] > 0      # traceable to source


def test_analyze_dedups_across_files(store):
    src = SAMPLE.read_text()
    analyze_text(store, "t", "app.js", src, target="example.com")
    n1 = store.stats("t")["nodes_total"]
    analyze_text(store, "t", "app.js", src, target="example.com")   # same file again
    assert store.stats("t")["nodes_total"] == n1                    # no duplicates


def test_placeholder_secret_not_a_finding(store):
    analyze_text(store, "t", "app.js", SAMPLE.read_text(), target="example.com")
    titles = [f["title"] for f in store.list_findings("t")]
    # a real-looking secret yields a finding; the placeholder must not
    assert not any("your_api_key_here" in t for t in titles)


def test_discover_js_from_html():
    html = """<html><head>
      <script src="/static/app.js"></script>
      <script src="https://cdn.example.com/vendor.js"></script>
      <link rel="modulepreload" href="/static/chunk.mjs">
      <script>import x from "/static/inline-mod.js"; console.log(1)</script>
    </head></html>"""
    d = discover_js(html, base_url="https://example.com")
    urls = {s["url"] for s in d["scripts"]}
    assert "https://example.com/static/app.js" in urls
    assert "https://cdn.example.com/vendor.js" in urls
    assert any(u.endswith("chunk.mjs") for u in urls)
    assert len(d["inline"]) == 1


def test_find_sourcemap():
    assert find_sourcemap("code;\n//# sourceMappingURL=app.js.map") == "app.js.map"
    assert find_sourcemap("no map here") is None
