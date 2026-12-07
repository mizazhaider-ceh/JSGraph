"""Lead engine tests: ranked testing leads from the graph model."""
from __future__ import annotations

import pytest

from jsgraph.analysis.analyze import analyze_text
from jsgraph.analysis.leads import generate, posture
from jsgraph.core.graph import GraphStore

JS = """
const API = 'https://api.example.com';
// IDOR-ish + SSRF-ish + redirect-ish params
fetch(`${API}/api/v2/users?id=1&url=http://x&next=/home`);
fetch('/api/v2/admin?debug=true', {method: 'DELETE'});
const el = document.getElementById('o');
el.innerHTML = location.hash;                 // dom-xss sink
eval(userInput);                              // dynamic eval
window.location = params.get('returnTo');     // open redirect
localStorage.setItem('token', jwt);           // insecure storage
const ws = new WebSocket('wss://api.example.com/socket');
import axios from 'axios';
const awsKey = 'AKIAZ7XYQ8R2MNPQ4TUV';          // real-looking secret
const apiKey = 'your_api_key_here';             // placeholder (name triggers detection)
"""


@pytest.fixture()
def model(tmp_path):
    g = GraphStore(f"sqlite:///{tmp_path}/j.db")
    g.ensure_project("t")
    analyze_text(g, "t", "app.js", JS, target="example.com")
    return g.model("t")


def test_generate_returns_ranked_leads(model):
    leads = generate(model)
    assert leads, "expected leads from a rich sample"
    scores = [l["score"] for l in leads]
    assert scores == sorted(scores, reverse=True), "leads must be ranked by score"
    for l in leads:
        assert l["vuln_class"] and l["severity"] in {"critical", "high", "medium", "low", "info"}
        assert l["tests"], "every lead carries at least one test"


def test_param_signatures_match_vuln_classes(model):
    classes = {l["vuln_class"] for l in generate(model)}
    # id/url/returnTo params and sinks should surface these classes
    assert any("IDOR" in c or "BOLA" in c for c in classes)
    assert "SSRF" in classes
    assert "Open Redirect" in classes


def test_signals_become_leads(model):
    leads = generate(model)
    classes = {l["vuln_class"] for l in leads}
    assert "DOM XSS" in classes
    assert any("eval" in c.lower() or "code injection" in c.lower() for c in classes)


def test_secret_severity_split(model):
    secret_leads = [l for l in generate(model) if l["vuln_class"] == "Secret Exposure"]
    sevs = {l["severity"] for l in secret_leads}
    # the AKIA key is high, the placeholder is low
    assert "high" in sevs and "low" in sevs


def test_dependency_lead_is_advisory_not_asserted(model):
    dep = [l for l in generate(model) if l["vuln_class"].startswith("Supply-chain")]
    assert dep, "axios import should yield a dependency lead"
    assert dep[0]["severity"] == "info"
    assert any("advisor" in t["technique"].lower() or "version" in t["technique"].lower()
               for t in dep[0]["tests"])


def test_every_lead_has_evidence_location(model):
    for l in generate(model):
        # file/line come from evidence head or node attributes
        assert l["file"] is not None or l["target_type"] in {"dependency"}


def test_posture_summary(model):
    p = posture(model)
    assert p["leads_total"] == len(generate(model))
    assert p["secrets_total"] >= 2 and p["secrets_live"] >= 1
    assert sum(p["leads_by_severity"].values()) == p["leads_total"]
    assert p["top_leads"] and len(p["top_leads"]) <= 8


def test_websocket_lead(model):
    classes = {l["vuln_class"] for l in generate(model)}
    assert "WebSocket Security" in classes
