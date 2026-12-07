"""Discover JavaScript resources from HTML.

Extracts external script srcs, module/preload links, inline scripts, and source-map
references, resolved against a base URL and deduplicated, with the discovery source
recorded for provenance.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

_RE_SCRIPT_SRC = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.I)
_RE_SCRIPT_INLINE = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.I | re.S)
_RE_MODULE_LINK = re.compile(
    r"<link\b[^>]*\brel\s*=\s*[\"'](?:modulepreload|preload)[\"'][^>]*\bhref\s*=\s*[\"']([^\"']+)[\"']", re.I)
_RE_IMPORT_IN_INLINE = re.compile(r"\bimport\s*(?:[^'\"]+\s+from\s+)?[\"']([^\"']+\.m?js)[\"']")
_RE_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")


def discover_js(html: str, base_url: str = "") -> dict:
    """Return {'scripts': [...], 'inline': [...], 'modules': [...]} discovered in HTML."""
    scripts: list[dict] = []
    seen: set[str] = set()

    def push(target, src, kind):
        url = urljoin(base_url, src) if base_url else src
        if url in seen:
            return
        seen.add(url)
        is_js = url.split("?")[0].endswith((".js", ".mjs", ".cjs")) or "javascript" in src
        target.append({"url": url, "source": kind, "is_js": is_js})

    for m in _RE_SCRIPT_SRC.finditer(html):
        push(scripts, m.group(1), "script-src")
    for m in _RE_MODULE_LINK.finditer(html):
        push(scripts, m.group(1), "module-preload")

    inline = []
    for i, m in enumerate(_RE_SCRIPT_INLINE.finditer(html)):
        body = m.group(1).strip()
        if not body:
            continue
        inline.append({"index": i, "bytes": len(body), "source": "inline", "body": body})
        for im in _RE_IMPORT_IN_INLINE.finditer(body):
            push(scripts, im.group(1), "inline-import")

    return {"scripts": scripts, "inline": inline,
            "count": len(scripts) + len(inline)}


def find_sourcemap(js_source: str) -> str | None:
    m = None
    for m in _RE_SOURCEMAP.finditer(js_source):
        pass
    return m.group(1) if m else None
