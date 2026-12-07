"""Lead engine: turn the JavaScript intelligence graph into ranked testing leads.

This is the "what do I test, and how" layer. It reads the graph model
(endpoints, parameters, security signals, secrets, websockets, dependencies,
GraphQL surface) and emits ranked, evidence-anchored leads: a vulnerability
class to probe, where it lives, why it looks interesting, and concrete
techniques, payload starting points and reference sources to run against it.

Honesty contract (AGENTS.md section 5 / resource doctrine):
  A lead is an investigation suggestion grounded in observed code, never a
  confirmed vulnerability. Every lead carries the file, line and snippet it
  came from. Payload hints are starting points to adapt against an authorized
  target and verify, not proof of anything. Dependency leads point at an
  advisory lookup; they never assert a package is vulnerable without a version
  and advisory.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

# --- severity weights -------------------------------------------------------
SEV_WEIGHT = {"critical": 100, "high": 78, "medium": 52, "low": 30, "info": 15}


@dataclass
class Test:
    technique: str
    detail: str
    payloads: list[str] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)


@dataclass
class Lead:
    id: str
    title: str
    vuln_class: str
    severity: str
    score: int
    target_id: str
    target_type: str
    target_label: str
    file: str | None
    line: int | None
    snippet: str | None
    confidence: float
    why: list[str]
    tests: list[dict]


# --- reference shorthands ---------------------------------------------------
PATT = "PayloadsAllTheThings"  # ~/bughunt-setup/repos/PayloadsAllTheThings
PS = "PortSwigger Web Security Academy"
HT = "HackTricks"


# --- parameter name signatures ---------------------------------------------
# each: (compiled regex over the param name, vuln_class, severity, [why tags])
_PARAM_RULES: list[tuple[re.Pattern, str, str, list[str]]] = [
    (re.compile(r"(?i)^(id|.*_id|uid|pid|oid|gid|docid|rowid|no|num|account|acct|"
                r"order|invoice|user|customer|member|profile|object|record|ref)$"),
     "IDOR / BOLA", "high", ["object reference", "authz-per-object"]),
    (re.compile(r"(?i)(redirect|redir|return(url)?|returnto|next|dest(ination)?|"
                r"continue|url|u|goto|forward|callback|back|out|link|to)$"),
     "Open Redirect", "medium", ["user-controlled navigation target"]),
    (re.compile(r"(?i)(url|uri|dest|target|host|server|site|domain|webhook|proxy|"
                r"fetch|feed|rss|img(url)?|image|load|resource|endpoint|api|xml|"
                r"callback|next|data|path|file)$"),
     "SSRF", "high", ["server-side fetch of a user value"]),
    (re.compile(r"(?i)(q|query|search|s|term|keyword|name|title|msg|message|comment|"
                r"content|body|text|desc(ription)?|html|data|value|input|note|bio)$"),
     "Reflected / Stored XSS", "medium", ["user text likely rendered"]),
    (re.compile(r"(?i)(file|filename|path|dir|folder|doc|document|download|load|"
                r"include|page|view|read|template|lang|locale|log|conf(ig)?)$"),
     "Path Traversal / LFI", "high", ["filesystem path from a user value"]),
    (re.compile(r"(?i)(q|query|filter|where|sort|order(by)?|group|column|col|field|"
                r"table|select|search|id|name)$"),
     "SQL / NoSQL Injection", "medium", ["value likely reaches a query"]),
    (re.compile(r"(?i)(template|tpl|tmpl|view|render|format|pattern|expr|preview)$"),
     "SSTI", "medium", ["value reaches a template engine"]),
    (re.compile(r"(?i)(callback|cb|jsonp|json_callback)$"),
     "JSONP / XSS", "medium", ["callback reflected into script context"]),
    (re.compile(r"(?i)(cmd|command|exec|run|ping|host|ip|domain|action|func|method)$"),
     "Command Injection", "high", ["value may reach a shell / OS call"]),
    (re.compile(r"(?i)(token|key|secret|password|passwd|pwd|auth|session|sid|jwt|"
                r"apikey|access|signature|hash|otp|code)$"),
     "Sensitive Parameter", "medium", ["secret material in the request"]),
    (re.compile(r"(?i)(role|admin|is_admin|debug|test|internal|priv|level|access|"
                r"grant|perm(ission)?|scope|enabled?|active|verified)$"),
     "Privilege / Mass Assignment", "high", ["client-controlled authorization flag"]),
    (re.compile(r"(?i)(page|limit|offset|size|count|per_page|start|end|from|take)$"),
     "Pagination / Resource Abuse", "low", ["enumeration and heavy-query surface"]),
]

_HTML_SINK = Test(
    "DOM XSS via HTML sink",
    "Trace the value written into the sink back to a source (location.hash/"
    "search, name, postMessage, referrer, a server field). If attacker-"
    "controlled and unsanitized, it executes in the page.",
    ['#<img src=x onerror=alert(document.domain)>', '?x=<svg/onload=alert(1)>',
     '"><script>alert(1)</script>'],
    [f"{PS}: DOM-based XSS", f"{PATT}/XSS Injection", "DOMPurify sink hardening"])
_EVAL_SINK = Test(
    "Dynamic code execution",
    "Determine whether any argument is attacker-influenced. Reaching eval / "
    "new Function / setTimeout(string) with user data is client-side RCE.",
    ['";alert(document.domain);//', 'constructor.constructor("alert(1)")()'],
    [f"{HT}: Dynamic code execution", f"{PATT}/XSS Injection"])

# signal id -> (vuln_class, severity, test)
_SIGNAL_RULES: dict[str, tuple[str, str, Test]] = {
    "dom-xss-innerHTML": ("DOM XSS", "high", _HTML_SINK),
    "dom-xss-outerHTML": ("DOM XSS", "high", _HTML_SINK),
    "dom-xss-insertAdjacentHTML": ("DOM XSS", "high", _HTML_SINK),
    "dom-xss-documentWrite": ("DOM XSS", "high", _HTML_SINK),
    "dynamic-function": ("Code Injection (new Function)", "high", _EVAL_SINK),
    "settimeout-string": ("Code Injection (setTimeout string)", "medium", _EVAL_SINK),
    "dom-xss-jquery-html": ("DOM XSS", "high", Test(
        "DOM-based XSS via jQuery .html()/append sink",
        "Trace the sink's input back to a source (location.hash/search, "
        "postMessage, name). If attacker-controlled data reaches it unsanitized, "
        "it executes in the page.",
        ['#<img src=x onerror=alert(document.domain)>',
         '?x=<svg/onload=alert(1)>', 'javascript:alert(1)'],
        [f"{PS}: DOM-based XSS", f"{PATT}/XSS Injection", "DOMPurify bypass notes"])),
    "react-dangerous-html": ("DOM XSS", "high", Test(
        "React dangerouslySetInnerHTML sink",
        "Find which prop/state feeds the __html value and whether it is "
        "user-reachable and unsanitized.",
        ['<img src=x onerror=alert(1)>', '<iframe srcdoc="<script>alert(1)</script>">'],
        [f"{PS}: Cross-site scripting", "React docs: dangerouslySetInnerHTML"])),
    "dynamic-eval": ("Code Injection (eval)", "high", Test(
        "Dynamic code execution via eval/Function/setTimeout(string)",
        "Determine whether any argument is attacker-influenced. Reaching eval "
        "with user data is client-side RCE / full XSS.",
        ['";alert(document.domain);//', 'constructor.constructor("alert(1)")()'],
        [f"{HT}: Dynamic code execution", f"{PATT}/XSS Injection"])),
    "open-redirect": ("Open Redirect", "medium", Test(
        "Open redirect via location assignment",
        "Check if the redirect target is validated. Unvalidated targets enable "
        "phishing and can chain to SSRF/token theft via OAuth redirect_uri.",
        ['//evil.example', 'https://evil.example', '/\\evil.example',
         'https:evil.example', '%2F%2Fevil.example'],
        [f"{PATT}/Open Redirect", f"{PS}: OAuth redirect_uri abuse"])),
    "open-redirect-replace": ("Open Redirect", "medium", Test(
        "Open redirect via location.replace()",
        "Same as location assignment; replace() hides the hop from history.",
        ['//evil.example', 'https://evil.example%2F@trusted.example'],
        [f"{PATT}/Open Redirect"])),
    "postmessage-wildcard": ("postMessage Origin Flaw", "medium", Test(
        "postMessage sent/received with wildcard origin",
        "Sending with '*' leaks data to any embedder; a receiver with no origin "
        "check trusts any sender. Audit both the handler and targetOrigin.",
        ['window.postMessage({token:"x"},"*")',
         'frame.contentWindow.postMessage(payload,"*")'],
        [f"{PS}: postMessage vulnerabilities", f"{HT}: PostMessage"])),
    "insecure-storage": ("Sensitive Data in Web Storage", "low", Test(
        "Secret material in localStorage/sessionStorage",
        "Tokens in web storage are reachable by any XSS and persist. Confirm "
        "what is stored and whether httpOnly cookies would be safer.",
        ['localStorage.getItem("token")', 'JSON.parse(localStorage.user)'],
        [f"{HT}: Web storage", f"{PS}: Token storage"])),
}

# endpoint path signatures -> (label tag, bonus score, [why])
_PATH_HINTS: list[tuple[re.Pattern, str, int, list[str]]] = [
    (re.compile(r"(?i)/(admin|administrator|manage|console|backoffice)\b"),
     "admin surface", 22, ["admin / privileged area"]),
    (re.compile(r"(?i)/(internal|private|debug|test|dev|staging|_internal)\b"),
     "internal surface", 18, ["non-public / internal naming"]),
    (re.compile(r"(?i)/(actuator|metrics|health|env|heapdump|trace|jolokia)\b"),
     "actuator/debug", 20, ["framework debug/telemetry endpoint"]),
    (re.compile(r"(?i)/(login|auth|signin|session|token|oauth|sso|register|signup|"
                r"password|reset|forgot|verify|mfa|otp)\b"),
     "auth flow", 16, ["authentication / account flow"]),
    (re.compile(r"(?i)/(users?|accounts?|members?|customers?|profiles?|orgs?|teams?)\b"),
     "user objects", 14, ["per-user object access (IDOR surface)"]),
    (re.compile(r"(?i)/(upload|file|import|export|attachment|avatar|media|document)\b"),
     "file I/O", 14, ["file upload / download surface"]),
    (re.compile(r"(?i)/(payment|billing|invoice|order|cart|checkout|refund|wallet|fund)\b"),
     "money path", 16, ["payment / financial logic"]),
    (re.compile(r"(?i)/(graphql|gql)\b"), "graphql", 18, ["GraphQL endpoint"]),
    (re.compile(r"(?i)/(key|secret|credential|config|setting|\.env|backup|dump)\b"),
     "sensitive data", 20, ["secret / config exposure path"]),
    (re.compile(r"(?i)/(v\d|api)\b"), "api", 6, ["versioned API surface"]),
]

_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_SUSPECT_HOST = re.compile(r"(?i)(localhost|127\.0\.0\.1|169\.254|\.internal|\.local|"
                           r"10\.|192\.168|metadata)")


def _index(model: dict):
    nodes = {n["id"]: n for n in model["nodes"]}
    out: dict[str, list] = {}
    inc: dict[str, list] = {}
    for e in model["edges"]:
        out.setdefault(e["source_id"], []).append(e)
        inc.setdefault(e["target_id"], []).append(e)
    return nodes, out, inc


def _loc(node: dict) -> tuple[str | None, int | None, str | None]:
    head = node.get("evidence_head") or {}
    attrs = node.get("attributes") or {}
    return (head.get("source") or attrs.get("file"),
            head.get("line") or attrs.get("line"),
            head.get("snippet"))


def _bump(sev: str, steps: int = 1) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    i = min(len(order) - 1, max(0, order.index(sev) + steps))
    return order[i]


def generate(model: dict) -> list[dict]:
    """Produce ranked leads from a graph model ({nodes, edges})."""
    nodes, out_edges, inc_edges = _index(model)
    leads: list[Lead] = []

    def push(**kw):
        sev = kw["severity"]
        base = SEV_WEIGHT.get(sev, 15)
        conf = kw.get("confidence", 0.5)
        bonus = kw.pop("bonus", 0)
        score = int(min(100, base * (0.6 + 0.4 * conf) + bonus))
        tests = [asdict(t) if isinstance(t, Test) else t for t in kw.pop("tests", [])]
        leads.append(Lead(score=score, tests=tests, **kw))

    # --- endpoints: path hints + method + which params hang off them --------
    for n in model["nodes"]:
        if n["type"] != "endpoint":
            continue
        attrs = n.get("attributes") or {}
        method = (attrs.get("method") or "ANY").upper()
        path = attrs.get("path") or ""
        host = attrs.get("host")
        file, line, snip = _loc(n)
        why, bonus, tags = [], 0, []
        for rx, tag, b, reasons in _PATH_HINTS:
            if rx.search(path):
                tags.append(tag)
                bonus += b
                why += reasons
        sev = "low"
        if any(t in tags for t in ("admin surface", "sensitive data", "actuator/debug")):
            sev = "high"
        elif any(t in tags for t in ("auth flow", "money path", "user objects",
                                     "file I/O", "graphql")):
            sev = "medium"
        if method in _STATE_METHODS:
            why.append(f"state-changing ({method}) — verify authorization & CSRF")
            bonus += 8
        if host and _SUSPECT_HOST.search(host):
            why.append(f"points at internal/metadata host {host}")
            bonus += 14
            sev = _bump(sev)
        # only emit an endpoint lead when something makes it interesting
        if tags or method in _STATE_METHODS or (host and _SUSPECT_HOST.search(host)):
            tests = [Test(
                "Authorization & method probe",
                f"Replay {method} {path} without / with a low-privilege session and "
                "across users. Try method override and verify server-side authz.",
                [f"{method} {path}", "X-HTTP-Method-Override: PUT",
                 "swap session cookie / Authorization header"],
                [f"{PS}: Access control", f"{PATT}/Insecure Direct Object References"])]
            if "graphql" in tags:
                tests.append(Test(
                    "GraphQL introspection & abuse",
                    "Run an introspection query; enumerate mutations and hidden "
                    "fields; test batching and alias-based brute force / DoS.",
                    ['{"query":"{__schema{types{name}}}"}',
                     "query batching []  ·  alias amplification"],
                    [f"{PS}: GraphQL API vulnerabilities", f"{HT}: GraphQL"]))
            push(id=f"ep:{n['id']}",
                 title=f"{method} {path or '/'}" + (f"  @{host}" if host else ""),
                 vuln_class="Attack-surface endpoint",
                 severity=sev, target_id=n["id"], target_type="endpoint",
                 target_label=n["label"], file=file, line=line, snippet=snip,
                 confidence=n.get("confidence", 0.5),
                 why=why or ["request the application makes"], tests=tests, bonus=bonus)

    # --- parameters: name-signature matching -------------------------------
    for n in model["nodes"]:
        if n["type"] != "parameter":
            continue
        pname = (n.get("attributes") or {}).get("name") or n["label"]
        # find the endpoint this param hangs off (incoming HAS_PARAMETER)
        ep = None
        for e in inc_edges.get(n["id"], []):
            if e["relation"] == "HAS_PARAMETER":
                ep = nodes.get(e["source_id"])
                break
        ep_attrs = (ep or {}).get("attributes") or {}
        ep_label = ep["label"] if ep else "(endpoint)"
        file, line, snip = _loc(ep or n)
        for rx, vclass, sev, reasons in _PARAM_RULES:
            if not rx.search(pname):
                continue
            method = (ep_attrs.get("method") or "").upper()
            bonus = 6 if method in _STATE_METHODS else 0
            tests = _param_tests(vclass, pname)
            push(id=f"param:{n['id']}:{vclass}",
                 title=f"{pname} → {vclass}",
                 vuln_class=vclass, severity=sev,
                 target_id=n["id"], target_type="parameter",
                 target_label=f"{pname}  on  {ep_label}",
                 file=file, line=line, snippet=snip,
                 confidence=n.get("confidence", 0.4),
                 why=reasons + ([f"on {ep_label}"] if ep else []),
                 tests=tests, bonus=bonus)

    # --- security signals ---------------------------------------------------
    for n in model["nodes"]:
        if n["type"] != "security_signal":
            continue
        sid = (n.get("attributes") or {}).get("signal") or n["label"]
        rule = _SIGNAL_RULES.get(sid)
        file, line, snip = _loc(n)
        if rule:
            vclass, sev, test = rule
            push(id=f"sig:{n['id']}", title=f"{vclass}: {sid}",
                 vuln_class=vclass, severity=sev, target_id=n["id"],
                 target_type="security_signal", target_label=sid,
                 file=file, line=line, snippet=snip,
                 confidence=n.get("confidence", 0.4),
                 why=["static sink observed in source — trace to a source"],
                 tests=[test], bonus=6)

    # --- secrets ------------------------------------------------------------
    for n in model["nodes"]:
        if n["type"] != "secret":
            continue
        attrs = n.get("attributes") or {}
        placeholder = attrs.get("likely_placeholder")
        stype = attrs.get("type") or n["label"]
        file, line, snip = _loc(n)
        sev = "low" if placeholder else "high"
        why = (["looks like a placeholder — confirm before reporting"] if placeholder
               else ["live-looking credential shipped to the client"])
        push(id=f"secret:{n['id']}", title=f"Exposed {stype}"
             + (" (placeholder?)" if placeholder else ""),
             vuln_class="Secret Exposure", severity=sev,
             target_id=n["id"], target_type="secret", target_label=stype,
             file=file, line=line, snippet=snip,
             confidence=n.get("confidence", 0.4),
             why=why,
             tests=[Test(
                 "Validate and scope the credential",
                 "Confirm the value is real and test what it unlocks with least "
                 "privilege; never use discovered creds beyond authorized scope. "
                 "Check for the same key in git history.",
                 ["aws sts get-caller-identity (if AWS)",
                  "decode JWT at jwt.io · check alg=none / weak secret",
                  "trufflehog / gitleaks over the repo history"],
                 [f"{HT}: Hardcoded secrets", "truffleHog", "gitleaks"])])

    # --- websockets ---------------------------------------------------------
    for n in model["nodes"]:
        if n["type"] != "websocket":
            continue
        file, line, snip = _loc(n)
        push(id=f"ws:{n['id']}", title=f"WebSocket: {n['label']}",
             vuln_class="WebSocket Security", severity="medium",
             target_id=n["id"], target_type="websocket", target_label=n["label"],
             file=file, line=line, snippet=snip,
             confidence=n.get("confidence", 0.5),
             why=["realtime channel — auth, origin and message trust often weak"],
             tests=[Test(
                 "WebSocket auth, origin & injection",
                 "Check whether the handshake authenticates, whether Origin is "
                 "enforced (CSWSH), and whether messages are trusted without "
                 "server-side authorization or validation.",
                 ['Origin: https://evil.example on the handshake',
                  'replay another user\'s session over the socket',
                  'inject XSS/SQLi inside a message frame'],
                 [f"{PS}: WebSockets security", f"{HT}: WebSocket"])])

    # --- dependencies: advisory lookup (never asserted vulnerable) ----------
    for n in model["nodes"]:
        if n["type"] != "dependency":
            continue
        attrs = n.get("attributes") or {}
        pkg = n["label"]
        spec = attrs.get("spec") or ""
        importers = len(inc_edges.get(n["id"], []))
        file, line, snip = _loc(n)
        push(id=f"dep:{n['id']}", title=f"Dependency: {pkg}",
             vuln_class="Supply-chain / Dependency", severity="info",
             target_id=n["id"], target_type="dependency", target_label=pkg,
             file=file, line=line, snippet=snip,
             confidence=n.get("confidence", 0.5),
             why=[f"imported via `{spec}`" if spec else "third-party package",
                  "verify version against advisories before claiming a CVE"],
             tests=[Test(
                 "Version & advisory check",
                 "Resolve the installed version, then look it up against known "
                 "advisories. A public PoC proves the class, not this target — "
                 "adapt and verify.",
                 [f"npm ls {pkg}  ·  npm audit",
                  f"searchsploit {pkg}",
                  f"GitHub Advisory Database: {pkg}  ·  osv.dev query"],
                 ["NVD", "GitHub Security Advisories", "Snyk / osv.dev"])],
             bonus=min(10, importers * 2))

    leads.sort(key=lambda l: l.score, reverse=True)
    return [asdict(l) for l in leads]


def _param_tests(vclass: str, pname: str) -> list[Test]:
    v = vclass.lower()
    if "idor" in v or "bola" in v:
        return [Test("Object-reference tampering",
                     f"Increment/decrement/swap `{pname}` across accounts; try "
                     "sequential, GUID and encoded IDs; compare responses.",
                     [f"{pname}=1 → {pname}=2", f"{pname}=<other user's id>",
                      "base64/rot and re-encode the id"],
                     [f"{PS}: IDOR", f"{PATT}/Insecure Direct Object References"])]
    if "open redirect" in v:
        return [Test("Redirect target abuse",
                     f"Point `{pname}` at an external origin and bypass filters.",
                     ['//evil.example', 'https:evil.example', '/\\/evil.example',
                      'https://trusted.example.evil.example', '%2f%2fevil.example'],
                     [f"{PATT}/Open Redirect", f"{PS}: DOM-based open redirect"])]
    if "ssrf" in v:
        return [Test("Server-side request forcing",
                     f"Make `{pname}` resolve to internal infra and cloud metadata.",
                     ['http://169.254.169.254/latest/meta-data/',
                      'http://127.0.0.1:80', 'http://[::1]/', 'file:///etc/passwd',
                      'http://localhost%2f@trusted.example/'],
                     [f"{PATT}/Server Side Request Forgery", f"{PS}: SSRF", f"{HT}: SSRF"])]
    if "xss" in v or "jsonp" in v:
        return [Test("Injection into HTML/JS context",
                     f"Reflect markers through `{pname}`; escalate to a script-"
                     "executing payload per the rendered context.",
                     ['"><img src=x onerror=alert(document.domain)>',
                      '</script><script>alert(1)</script>', "';alert(1);//",
                      '{{constructor.constructor("alert(1)")()}}'],
                     [f"{PS}: XSS", f"{PATT}/XSS Injection"])]
    if "path traversal" in v or "lfi" in v:
        return [Test("Path traversal / file read",
                     f"Break out of the intended directory via `{pname}`.",
                     ['../../../../etc/passwd', '..%2f..%2f..%2fetc%2fpasswd',
                      '....//....//etc/passwd', 'php://filter/convert.base64-encode/resource='],
                     [f"{PATT}/Directory Traversal", f"{PS}: Path traversal"])]
    if "sql" in v or "nosql" in v:
        return [Test("Injection into the data layer",
                     f"Probe `{pname}` for SQL and NoSQL operator injection.",
                     ["' OR '1'='1", "') OR SLEEP(5)-- -", '{"$ne":null}',
                      '{"$gt":""}', "1;WAITFOR DELAY '0:0:5'--"],
                     [f"{PATT}/SQL Injection", f"{PATT}/NoSQL Injection", "sqlmap"])]
    if "ssti" in v:
        return [Test("Template injection",
                     f"Send template syntax through `{pname}` and look for evaluation.",
                     ['${7*7}', '{{7*7}}', '#{7*7}', '<%= 7*7 %>', '{{7*"7"}}'],
                     [f"{PATT}/Server Side Template Injection", "tplmap"])]
    if "command" in v:
        return [Test("OS command injection",
                     f"Append shell metacharacters to `{pname}` and watch for "
                     "out-of-band or timing signals.",
                     [';id', '|id', '`id`', '$(id)', '&& ping -c3 OOB_HOST'],
                     [f"{PATT}/Command Injection", "interactsh for OOB"])]
    if "mass assignment" in v or "privilege" in v:
        return [Test("Mass assignment / privilege flag",
                     f"Add `{pname}` to the request body even if the UI hides it.",
                     [f'"{pname}":true', f'"{pname}":"admin"', f'"{pname}":1'],
                     [f"{PS}: Mass assignment", f"{PATT}/Mass Assignment"])]
    if "pagination" in v or "resource abuse" in v:
        return [Test("Enumeration & heavy-query abuse",
                     f"Push `{pname}` to extremes to enumerate or exhaust resources.",
                     [f'{pname}=0', f'{pname}=99999999', f'{pname}=-1'],
                     [f"{PS}: Business logic", "rate-limit testing"])]
    # sensitive / default
    return [Test("Handle the sensitive value carefully",
                 f"`{pname}` carries secret material; check transport, logging, "
                 "predictability and whether it is verified server-side.",
                 [f'tamper {pname} / replay across sessions',
                  'look for the value in responses, logs, referers'],
                 [f"{PS}: Authentication", f"{HT}: Tokens"])]


def posture(model: dict) -> dict:
    """A one-glance security posture summary for the dashboard header cards."""
    counts: dict[str, int] = {}
    for n in model["nodes"]:
        counts[n["type"]] = counts.get(n["type"], 0) + 1
    secrets = [n for n in model["nodes"] if n["type"] == "secret"]
    real_secrets = [n for n in secrets
                    if not (n.get("attributes") or {}).get("likely_placeholder")]
    leads = generate(model)
    by_sev: dict[str, int] = {}
    for ld in leads:
        by_sev[ld["severity"]] = by_sev.get(ld["severity"], 0) + 1
    by_class: dict[str, int] = {}
    for ld in leads:
        by_class[ld["vuln_class"]] = by_class.get(ld["vuln_class"], 0) + 1
    return {
        "counts": counts,
        "leads_total": len(leads),
        "leads_by_severity": by_sev,
        "leads_by_class": by_class,
        "secrets_total": len(secrets),
        "secrets_live": len(real_secrets),
        "top_leads": leads[:8],
    }
