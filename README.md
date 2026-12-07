<p align="center">
  <img src="docs/img/logo-banner.svg" alt="JSGraph" width="820" />
</p>

<h1 align="center">JSGraph</h1>

<p align="center"><b>JavaScript intelligence. Connected.</b><br/>Discover, analyze, connect and understand an application's JavaScript.</p>

<p align="center">
  <img src="https://img.shields.io/badge/tests-passing-2ea043" alt="tests" />
  <img src="https://img.shields.io/badge/python-3.11%2B-3b82f6" alt="python" />
  <img src="https://img.shields.io/badge/analysis-AST%20%2B%20heuristic-8b5cf6" alt="analysis" />
  <img src="https://img.shields.io/badge/storage-SQLite%20%7C%20PostgreSQL-36d1b7" alt="storage" />
  <img src="https://img.shields.io/badge/license-MIT-6b7785" alt="license" />
</p>

JSGraph takes the JavaScript of an authorized web application, understands what is inside it, discovers how the pieces connect, and turns that into an interactive, evidence backed intelligence graph. It is more than a JS URL collector or a regex secret scanner. Every important connection in the graph carries a source reference: the file, the line, and the snippet it came from.

<p align="center">
  <img src="docs/img/graph.svg" alt="What JSGraph connects" width="960" />
</p>

## What it does

You discover forty JavaScript files on an authorized target. Inside them are API endpoints, routes, functions, auth logic, libraries, parameters, websockets, configuration and sometimes secrets. Reading them by hand is slow. JSGraph extracts, analyzes, connects and visualizes that automatically, so you can see the application's structure instead of scrolling through minified bundles.

```
app.js  ──DEFINES──▶  loginUser()  ──REQUESTS──▶  POST /api/v2/auth/login
dashboard.js  ──REQUESTS──▶  GET /api/v2/orders  ──HAS_PARAMETER──▶  status
app.js  ──DEPENDS_ON──▶  axios            app.js  ──HAS_SIGNAL──▶  DOM XSS sink (innerHTML, line 31)
```

## How it is different

| A typical JS recon tool | JSGraph |
| --- | --- |
| A list of JS URLs | A connected graph of files, functions, endpoints and parameters |
| Regex only | Anchored heuristics now, tree-sitter AST backend when installed |
| A flat secret dump | Secrets classified as likely real or placeholder, masked, never raw |
| No provenance | Every node traces to a file, line and source snippet |
| "Here are the endpoints" | A ranked lead engine that tells you what to test and how, with payloads |
| Static text output | A live dashboard (dark and light), interactive graph, JSON, GraphML, SARIF-ready findings |
| Read-only | Analyze new files from the browser and watch the graph update in realtime |

## The lead engine: what to test, and how

Finding endpoints is the easy half. JSGraph reads the whole graph and produces **ranked, evidence-anchored testing leads**: a vulnerability class to probe, where it lives, why it looks interesting, and concrete techniques, payload starting points and reference sources.

It reasons over parameter names, endpoint paths and methods, DOM sinks, secrets, websockets and dependencies to surface:

IDOR / BOLA, SSRF, open redirect, reflected and DOM XSS, path traversal / LFI, SQL and NoSQL injection, SSTI, command injection, JSONP abuse, mass assignment and privilege flags, GraphQL introspection, insecure web storage, wildcard `postMessage`, websocket auth and origin flaws, exposed secrets, and dependency advisory checks.

```bash
jsgraph leads -p demo                 # ranked leads: what to test
jsgraph leads -p demo --class SSRF    # only SSRF leads
jsgraph posture -p demo               # lead counts by severity and class
```

Each lead is an **investigation suggestion grounded in observed code, never a confirmed finding**. Payloads are starting points to adapt against an authorized target and verify. A dependency is never called vulnerable without a version and advisory. Every lead carries the file, line and snippet it came from, and in the dashboard each endpoint hands you ready-to-run `curl`, `ffuf` and `nuclei` commands.

## Realtime and in-browser analysis

The dashboard is live. Paste a JavaScript file into the **Analyze** panel and JSGraph extracts it, wires up the graph, regenerates leads and pushes the result to every open browser over a WebSocket — a green **live** pill, an activity feed, and counts that update as the model grows. No rebuild, no refresh.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[all,dev]"

jsgraph analyze examples/sample --target example.com -p demo
uvicorn jsgraph.api.app:app --port 8099
```

Open `http://127.0.0.1:8099/?project=demo` for the graph explorer. Storage is SQLite with no setup. Set `JSGRAPH_DATABASE_URL` to use PostgreSQL.

## Using it

Analyze a single file, a whole build directory, or discover scripts from a page.

```bash
jsgraph analyze ./app.js           --target example.com -p acme
jsgraph analyze ./dist             --target example.com -p acme   # recurse a folder
jsgraph discover index.html --base https://example.com            # list JS resources
```

Then explore what was found.

```bash
jsgraph status   -p acme                 # counts by node type
jsgraph nodes --type endpoint -p acme    # every discovered API endpoint
jsgraph node "endpoint:GET /api/v2/orders" -p acme   # one node with its evidence
jsgraph findings -p acme                 # secrets and security signals
jsgraph export graphml -p acme > acme.graphml
```

<p align="center">
  <img src="docs/img/ui-overview.png" alt="JSGraph overview dashboard" width="900" />
</p>
<p align="center"><i>The overview: live posture, leads by severity, nodes by type, top testing targets. Dark and light themes.</i></p>

<p align="center">
  <img src="docs/img/ui-leads.png" alt="Leads — what to test" width="900" />
</p>
<p align="center"><i>Leads &middot; what to test: ranked, evidence-anchored targets with techniques, copyable payloads and references.</i></p>

<p align="center">
  <img src="docs/img/ui-detail.png" alt="Node detail with attack commands" width="900" />
</p>
<p align="center"><i>Every node opens to its evidence, relationships, testing leads and ready-to-run attack commands (curl, ffuf, nuclei).</i></p>

<p align="center">
  <img src="docs/img/ui-graph.png" alt="Interactive graph" width="440" />
  <img src="docs/img/ui-explorer.png" alt="Flow explorer" width="440" />
</p>
<p align="center"><i>Interactive Cytoscape graph and the offline flow explorer: source &rarr; relationship &rarr; target.</i></p>

## What it extracts

Each item is captured with a line number and a source snippet, so the graph is traceable rather than asserted.

| Area | Extracted |
| --- | --- |
| Structure | functions, arrow functions, classes, notable config variables |
| API | fetch, axios, XMLHttpRequest and jQuery calls, methods, path literals, GraphQL |
| Parameters | query parameters tied to their endpoint |
| Realtime | WebSocket and socket.io connections |
| Routing | client side application routes |
| Dependencies | ES imports, require and dynamic imports, package and relative modules |
| Secrets | AWS, Google, Slack, Stripe, GitHub tokens, JWTs, private keys, generic key assignments, each masked and classified as real or placeholder |
| Security signals | DOM XSS sinks, unsafe HTML insertion, eval and dynamic code, insecure redirects, wildcard postMessage, sensitive data in web storage |

## The ontology

**Node types.** target, jsfile, inline_script, source_map, source_file, function, class, variable, endpoint, api, parameter, websocket, route, dependency, module, secret, security_signal, finding, evidence.

**Relationships.** CONTAINS, DEFINES, CALLS, REQUESTS, CONTAINS_ENDPOINT, HAS_PARAMETER, CONNECTS_WS, REFERENCES, IMPORTS, DEPENDS_ON, EXPOSES, HAS_SIGNAL, DISCOVERED_FROM, MAPS_TO, SUPPORTED_BY, SERVES.

## Architecture

<p align="center">
  <img src="docs/img/architecture.svg" alt="Architecture" width="960" />
</p>

A property graph over relational storage, SQLite for local work and PostgreSQL for larger engagements, with no interface change. The analysis engine has an always available heuristic extractor and an optional tree-sitter AST backend for precise functions and the call graph.

## Evidence and honesty

1. Every endpoint, function, secret and signal node carries a source reference: file, line and snippet.
2. Secrets are masked and classified. A value like `your_api_key_here` is marked as a placeholder and does not become a finding.
3. A dependency is never labelled vulnerable without version and advisory evidence.
4. Security signals are investigation leads with source evidence, not confirmed vulnerabilities.
5. Confidence rises from heuristic to AST confirmed to cross checked.

## Testing

```bash
pytest -q
```

Covers the extractor (functions, endpoints with method detection, classes, imports, websockets, secret classification, security signals, all line anchored), the analyzer and graph (relationships, evidence, dedup across repeated analysis), and HTML discovery.

## Roadmap

| Phase | Deliverable | State |
| --- | --- | --- |
| 1 | Foundation, scope and JS discovery | done |
| 2 | AST analysis and source extraction | done (heuristic), AST backend optional |
| 3 | API, function and dependency intelligence | done |
| 4 | Relationship engine and graph storage | done |
| 5 | Interactive graph explorer | done |
| 6 | Security analysis and evidence | done |
| 7 | Lead engine, realtime feed, in-browser analysis | done |
| 8 | Change detection and SARIF reporting | next |
| 9 | AI intelligence assistant over the graph | next |
| 10 | Performance, tree-sitter call graph, stable release | next |

Build the graph and evidence architecture before adding AI. With accurate underlying intelligence, an AI assistant over the graph becomes far more useful.

## Authorized use only

JSGraph is for authorized security research and development. Analyze only applications you are permitted to test. It never attempts to use discovered credentials.
