"""JSGraph CLI.

    jsgraph analyze ./app.js --target example.com -p acme
    jsgraph analyze ./dist   --target example.com -p acme    # whole directory
    jsgraph discover index.html --base https://example.com
    jsgraph status -p acme
    jsgraph nodes --type endpoint -p acme
    jsgraph node <id> -p acme
    jsgraph findings -p acme
    jsgraph export json -p acme
"""
from __future__ import annotations

import json
import os
from pathlib import Path

try:
    import typer
except ImportError:  # pragma: no cover
    raise SystemExit("CLI needs typer: pip install 'jsgraph[cli]'")

from jsgraph.analysis.analyze import analyze_text
from jsgraph.core.graph import GraphStore
from jsgraph.discovery.html import discover_js

app = typer.Typer(no_args_is_help=True, add_completion=False, help="JSGraph CLI")

_JS_EXT = (".js", ".mjs", ".cjs")


def _store() -> GraphStore:
    return GraphStore()


def _project(p: str) -> str:
    return p or os.environ.get("JSGRAPH_PROJECT", "default")


def _out(data) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


@app.command()
def analyze(
    path: str,
    target: str = typer.Option("", "--target", "-t", help="authorized origin/app"),
    project: str = typer.Option("", "--project", "-p"),
):
    """Analyze a .js file or a directory of JavaScript into the graph."""
    s = _store(); p = _project(project); s.ensure_project(p)
    root = Path(path)
    files: list[Path] = []
    if root.is_dir():
        files = [f for f in root.rglob("*") if f.suffix in _JS_EXT and f.is_file()]
    elif root.is_file():
        files = [root]
    else:
        raise typer.BadParameter(f"not found: {path}")
    results = []
    for f in files:
        try:
            src = f.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            results.append({"file": str(f), "error": str(e)})
            continue
        name = str(f.relative_to(root)) if root.is_dir() else f.name
        results.append(analyze_text(s, p, name, src, target=target or None))
    _out({"analyzed": len(results), "files": results, "stats": s.stats(p)})


@app.command()
def discover(
    html_file: str,
    base: str = typer.Option("", "--base", "-b", help="base URL to resolve relative srcs"),
):
    """List JavaScript resources referenced by an HTML file."""
    html = Path(html_file).read_text(encoding="utf-8", errors="replace")
    _out(discover_js(html, base))


@app.command()
def status(project: str = typer.Option("", "--project", "-p")):
    """Graph statistics for a project."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out({"project": p, **s.stats(p)})


@app.command()
def nodes(
    type: str = typer.Option("", "--type", "-t"),
    query: str = typer.Option("", "--query", "-q"),
    limit: int = 100,
    project: str = typer.Option("", "--project", "-p"),
):
    """Search nodes."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.search(p, query, node_type=type or None, limit=limit))


@app.command()
def node(node_id: str, project: str = typer.Option("", "--project", "-p")):
    """Inspect one node with its evidence (id or 'type:key')."""
    s = _store(); p = _project(project); s.ensure_project(p)
    d = s.get_node(p, node_id)
    if d is None:
        raise typer.BadParameter("node not found")
    _out({**d, "neighbors": s.neighbors(p, d["id"])})


@app.command()
def findings(project: str = typer.Option("", "--project", "-p")):
    """List security findings."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.list_findings(p))


@app.command()
def leads(project: str = typer.Option("", "--project", "-p"),
          limit: int = typer.Option(50, "--limit", "-n"),
          vuln_class: str = typer.Option("", "--class", "-c",
                                         help="filter by vuln class substring")):
    """Ranked testing leads: what to test and how, from the graph."""
    from jsgraph.analysis.leads import generate as gen
    s = _store(); p = _project(project); s.ensure_project(p)
    rows = gen(s.model(p))
    if vuln_class:
        rows = [r for r in rows if vuln_class.lower() in r["vuln_class"].lower()]
    _out(rows[:limit])


@app.command()
def posture(project: str = typer.Option("", "--project", "-p")):
    """Security posture summary (lead counts by severity and class)."""
    from jsgraph.analysis.leads import posture as build
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(build(s.model(p)))


@app.command()
def export(fmt: str = typer.Argument("json", help="json|graphml"),
           project: str = typer.Option("", "--project", "-p")):
    """Export the graph (json|graphml)."""
    from jsgraph.analysis.export import export_graph
    s = _store(); p = _project(project); s.ensure_project(p)
    typer.echo(export_graph(s, p, fmt))


if __name__ == "__main__":  # pragma: no cover
    app()
