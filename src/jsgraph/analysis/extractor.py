"""Heuristic JavaScript extractor.

Pulls structured intelligence out of JavaScript source with line numbers and a source
snippet for every item, so each graph node can be traced back to real evidence. This is
the always-available backend (no native deps). An AST backend (tree-sitter) refines
functions and the call graph when installed; see astbackend.py.

Design note: these are anchored heuristics, not guesses. Each match carries the source
line and a trimmed snippet, and secrets are classified as likely real vs placeholder so
the graph never asserts a credential it cannot show.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

from jsgraph.core.schema import Confidence


@dataclass
class Item:
    kind: str
    line: int
    snippet: str
    confidence: float
    data: dict = field(default_factory=dict)


@dataclass
class Analysis:
    functions: list[Item] = field(default_factory=list)
    classes: list[Item] = field(default_factory=list)
    variables: list[Item] = field(default_factory=list)
    endpoints: list[Item] = field(default_factory=list)
    websockets: list[Item] = field(default_factory=list)
    routes: list[Item] = field(default_factory=list)
    imports: list[Item] = field(default_factory=list)
    secrets: list[Item] = field(default_factory=list)
    signals: list[Item] = field(default_factory=list)

    def counts(self) -> dict:
        return {k: len(v) for k, v in self.__dict__.items()}


# ---- regexes ---------------------------------------------------------------
_RE_FUNC_DECL = re.compile(r"\bfunction\s*\*?\s+([A-Za-z_$][\w$]*)\s*\(")
_RE_ARROW = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>")
_RE_FUNC_EXPR = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?function\b")
_RE_CLASS = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)")
_RE_CONFIG = re.compile(r"\b(?:const|let|var)\s+([A-Z][A-Z0-9_]{2,}|config|CONFIG|settings|apiConfig|env|ENV)\s*=")

_RE_FETCH = re.compile(r"\bfetch\(\s*[`'\"]([^`'\"]+)[`'\"]")
_RE_FETCH_METHOD = re.compile(
    r"\bfetch\(\s*[`'\"]([^`'\"]+)[`'\"]\s*,\s*\{[^}]*?method\s*:\s*[`'\"](\w+)", re.S)
_RE_AXIOS = re.compile(r"\baxios\.(get|post|put|delete|patch|head|options)\(\s*[`'\"]([^`'\"]+)[`'\"]")
_RE_AXIOS_CFG = re.compile(r"\baxios\(\s*\{[^}]*?url\s*:\s*[`'\"]([^`'\"]+)[`'\"]", re.S)
_RE_XHR = re.compile(r"\.open\(\s*[`'\"](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[`'\"]\s*,\s*[`'\"]([^`'\"]+)[`'\"]", re.I)
_RE_JQ = re.compile(r"\$\.(get|post|ajax|getJSON)\(\s*[`'\"]([^`'\"]+)[`'\"]")
_RE_PATH_STR = re.compile(r"[`'\"](/(?:api|rest|graphql|v\d+|auth|users?|admin|account|orders?|internal)[^`'\" \t\r\n]*)[`'\"]")
_RE_ABS_API = re.compile(r"[`'\"](https?://[A-Za-z0-9.\-:]+(/(?:api|rest|graphql|v\d+)[^`'\" \t\r\n]*))[`'\"]")

_RE_WS = re.compile(r"\bnew\s+WebSocket\(\s*[`'\"]([^`'\"]+)[`'\"]")
_RE_SOCKETIO = re.compile(r"\bio\(\s*[`'\"]([^`'\"]*)[`'\"]")

_RE_ROUTE_JSX = re.compile(r"<Route\b[^>]*\bpath=[`'\"]([^`'\"]+)[`'\"]")
_RE_ROUTE_CFG = re.compile(r"\bpath\s*:\s*[`'\"](/[^`'\"]*)[`'\"]")

_RE_IMPORT = re.compile(r"\bimport\s+(?:[^'\";]+?\s+from\s+)?[`'\"]([^`'\"]+)[`'\"]")
_RE_REQUIRE = re.compile(r"\brequire\(\s*[`'\"]([^`'\"]+)[`'\"]\s*\)")
_RE_DYN_IMPORT = re.compile(r"\bimport\(\s*[`'\"]([^`'\"]+)[`'\"]\s*\)")

_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-_\.=]{12,}")),
    ("generic_secret", re.compile(
        r"(?i)\b(\w*(?:apikey|api[_-]?key|accesskey|secret|token|password|passwd|auth|credential|key))\b"
        r"[`'\"]?\s*[:=]\s*[`'\"]([^`'\"\s]{8,})[`'\"]")),
]
_PLACEHOLDER_HINTS = ("example", "xxxx", "your_", "your-", "placeholder", "changeme",
                      "change_me", "dummy", "test", "sample", "<", "{{", "redacted", "abc123",
                      "process.env", "import.meta")

_SIGNAL_PATTERNS = [
    ("dom-xss-innerHTML", "DOM XSS sink", re.compile(r"\.innerHTML\s*=")),
    ("dom-xss-outerHTML", "DOM XSS sink", re.compile(r"\.outerHTML\s*=")),
    ("dom-xss-insertAdjacentHTML", "DOM XSS sink", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("dom-xss-documentWrite", "DOM XSS sink", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("dom-xss-jquery-html", "DOM XSS sink", re.compile(r"\.html\(\s*[^)'\"]")),
    ("react-dangerous-html", "unsafe HTML insertion", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("dynamic-eval", "dynamic code execution", re.compile(r"\beval\s*\(")),
    ("dynamic-function", "dynamic code execution", re.compile(r"\bnew\s+Function\s*\(")),
    ("settimeout-string", "dynamic code execution", re.compile(r"\bsetTimeout\(\s*[`'\"]")),
    ("open-redirect", "insecure redirect", re.compile(r"\blocation(?:\.href)?\s*=\s*[A-Za-z_$]")),
    ("open-redirect-replace", "insecure redirect", re.compile(r"\blocation\.replace\(\s*[A-Za-z_$]")),
    ("postmessage-wildcard", "insecure postMessage", re.compile(r"\.postMessage\([^,]+,\s*[`'\"]\*")),
    ("insecure-storage", "sensitive data in web storage",
     re.compile(r"(?i)(?:local|session)Storage\.setItem\(\s*[`'\"][^`'\"]*(token|password|secret|jwt|auth)")),
]

_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}


def _line_index(text: str) -> list[int]:
    offs = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            offs.append(i + 1)
    return offs


def _lineno(offsets: list[int], pos: int) -> int:
    return bisect.bisect_right(offsets, pos)


def _snippet(text: str, offsets: list[int], pos: int, maxlen: int = 160) -> str:
    ln = _lineno(offsets, pos)
    start = offsets[ln - 1]
    end = offsets[ln] if ln < len(offsets) else len(text)
    return text[start:end].strip()[:maxlen]


def _mask(value: str) -> str:
    if len(value) <= 8:
        return value[0] + "***"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


_RE_INTERP = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]\w*")


def _norm_path(url: str) -> tuple[str, str | None]:
    """Return (path, host) from a url or path/template-literal string.

    Template interpolations (`${API_BASE}`, `${id}`) are stripped so a path like
    `${API_BASE}/api/v2/users/${id}` normalizes to `/api/v2/users`."""
    host = None
    s = _RE_INTERP.sub("", url)
    m = re.match(r"https?://([^/]+)(/.*)?$", s)
    if m:
        host = m.group(1)
        s = m.group(2) or "/"
    s = s.split("?")[0].split("#")[0]
    if not s.startswith("/"):
        idx = s.find("/")
        s = s[idx:] if idx != -1 else "/" + s
    s = re.sub(r"/{2,}", "/", s)
    if len(s) > 1:
        s = s.rstrip("/")
    return s or "/", host


def analyze(text: str, *, max_context: int = 160) -> Analysis:
    a = Analysis()
    offs = _line_index(text)

    def add(bucket, kind, pos, conf, data):
        bucket.append(Item(kind=kind, line=_lineno(offs, pos),
                           snippet=_snippet(text, offs, pos, max_context),
                           confidence=conf, data=data))

    # functions / classes / notable variables
    for m in _RE_FUNC_DECL.finditer(text):
        add(a.functions, "function", m.start(1), Confidence.STATIC, {"name": m.group(1), "form": "declaration"})
    for m in _RE_ARROW.finditer(text):
        add(a.functions, "function", m.start(1), Confidence.STATIC, {"name": m.group(1), "form": "arrow"})
    for m in _RE_FUNC_EXPR.finditer(text):
        add(a.functions, "function", m.start(1), Confidence.STATIC, {"name": m.group(1), "form": "expression"})
    for m in _RE_CLASS.finditer(text):
        add(a.classes, "class", m.start(1), Confidence.STATIC, {"name": m.group(1)})
    for m in _RE_CONFIG.finditer(text):
        add(a.variables, "variable", m.start(1), Confidence.GUESS, {"name": m.group(1), "notable": True})

    # endpoints (API calls + path literals)
    seen_ep: set[tuple[str, str]] = set()

    def add_endpoint(url, method, pos, conf, via):
        path, host = _norm_path(url)
        key = (method, (host or "") + path)
        if key in seen_ep:
            return
        seen_ep.add(key)
        data = {"method": method, "path": path, "via": via, "raw": url}
        if host:
            data["host"] = host
        if "graphql" in path.lower():
            data["graphql"] = True
        add(a.endpoints, "endpoint", pos, conf, data)

    method_for: dict[str, str] = {}
    for m in _RE_FETCH_METHOD.finditer(text):
        method_for[m.group(1)] = m.group(2).upper()
    for m in _RE_FETCH.finditer(text):
        url = m.group(1)
        add_endpoint(url, method_for.get(url, "GET"), m.start(1), Confidence.STATIC, "fetch")
    for m in _RE_AXIOS.finditer(text):
        add_endpoint(m.group(2), m.group(1).upper(), m.start(2), Confidence.STATIC, "axios")
    for m in _RE_AXIOS_CFG.finditer(text):
        add_endpoint(m.group(1), "ANY", m.start(1), Confidence.STATIC, "axios")
    for m in _RE_XHR.finditer(text):
        add_endpoint(m.group(2), m.group(1).upper(), m.start(2), Confidence.STATIC, "xhr")
    for m in _RE_JQ.finditer(text):
        verb = m.group(1).lower()
        method = "POST" if verb == "post" else "GET"
        add_endpoint(m.group(2), method, m.start(2), Confidence.STATIC, "jquery")
    for m in _RE_ABS_API.finditer(text):
        add_endpoint(m.group(1), "ANY", m.start(1), Confidence.GUESS, "url-literal")
    for m in _RE_PATH_STR.finditer(text):
        add_endpoint(m.group(1), "ANY", m.start(1), Confidence.GUESS, "path-literal")

    # websockets
    for m in _RE_WS.finditer(text):
        add(a.websockets, "websocket", m.start(1), Confidence.STATIC, {"url": m.group(1)})
    for m in _RE_SOCKETIO.finditer(text):
        add(a.websockets, "websocket", m.start(1), Confidence.GUESS, {"url": m.group(1) or "(default origin)", "lib": "socket.io"})

    # client routes
    seen_routes = set()
    for rx in (_RE_ROUTE_JSX, _RE_ROUTE_CFG):
        for m in rx.finditer(text):
            p = m.group(1)
            if p in seen_routes or not p.startswith("/"):
                continue
            seen_routes.add(p)
            add(a.routes, "route", m.start(1), Confidence.GUESS, {"path": p})

    # imports / dependencies
    seen_imp = set()
    for rx, kind in ((_RE_IMPORT, "import"), (_RE_REQUIRE, "require"), (_RE_DYN_IMPORT, "dynamic-import")):
        for m in rx.finditer(text):
            spec = m.group(1)
            if spec in seen_imp:
                continue
            seen_imp.add(spec)
            relative = spec.startswith(".") or spec.startswith("/")
            pkg = spec
            if not relative:
                parts = spec.split("/")
                pkg = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
            add(a.imports, "import", m.start(1), Confidence.STATIC,
                {"spec": spec, "package": pkg, "relative": relative, "form": kind})

    # secrets (specific patterns first; generic one skips spans already matched)
    secret_spans: list[tuple[int, int]] = []
    for stype, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            has_val = bool(m.lastindex and m.lastindex >= 2)
            value = m.group(2) if has_val else m.group(0)
            vstart = m.start(2) if has_val else m.start()
            vend = m.end(2) if has_val else m.end()
            if any(s <= vstart < e or s < vend <= e for s, e in secret_spans):
                continue  # already captured by a more specific pattern
            secret_spans.append((vstart, vend))
            low = value.lower()
            placeholder = any(h in low for h in _PLACEHOLDER_HINTS)
            add(a.secrets, "secret", m.start(), Confidence.GUESS if placeholder else Confidence.STATIC,
                {"type": stype, "masked": _mask(value), "likely_placeholder": placeholder})

    # security signals
    for sid, cls, rx in _SIGNAL_PATTERNS:
        for m in rx.finditer(text):
            add(a.signals, "security_signal", m.start(), Confidence.GUESS,
                {"signal": sid, "class": cls})

    return a
