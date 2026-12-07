"""The JSGraph ontology: node and relationship types for JavaScript intelligence."""
from __future__ import annotations

from enum import Enum

SCHEMA_VERSION = "1.0"


class NodeType(str, Enum):
    TARGET = "target"            # authorized application / origin
    JSFILE = "jsfile"            # a JavaScript resource
    INLINE = "inline_script"     # inline <script> block
    SOURCEMAP = "source_map"     # .map file
    SOURCEFILE = "source_file"   # original module recovered from a source map
    FUNCTION = "function"        # function / method
    CLASS = "class"              # class
    VARIABLE = "variable"        # notable variable / constant / config object
    ENDPOINT = "endpoint"        # API endpoint referenced in code
    API = "api"                  # API base / group (e.g. /api/v2)
    PARAMETER = "parameter"      # request parameter
    WEBSOCKET = "websocket"      # websocket endpoint
    ROUTE = "route"              # client-side application route
    DEPENDENCY = "dependency"    # third-party package / library
    MODULE = "module"            # internal module referenced via import
    SECRET = "secret"            # potentially sensitive value
    SIGNAL = "security_signal"   # security-relevant code pattern (e.g. DOM XSS sink)
    FINDING = "finding"          # curated security finding
    EVIDENCE = "evidence"        # source reference / artifact


class RelationType(str, Enum):
    CONTAINS = "CONTAINS"                 # jsfile -> function/class/variable
    DEFINES = "DEFINES"                   # jsfile -> function (declaration site)
    CALLS = "CALLS"                       # function -> function (call graph)
    REQUESTS = "REQUESTS"                 # function/jsfile -> endpoint (fetch/axios/xhr)
    CONTAINS_ENDPOINT = "CONTAINS_ENDPOINT"  # api -> endpoint
    HAS_PARAMETER = "HAS_PARAMETER"       # endpoint -> parameter
    CONNECTS_WS = "CONNECTS_WS"           # function/jsfile -> websocket
    REFERENCES = "REFERENCES"             # jsfile -> route/endpoint/jsfile
    IMPORTS = "IMPORTS"                   # jsfile -> dependency/module
    DEPENDS_ON = "DEPENDS_ON"             # jsfile -> dependency (package)
    EXPOSES = "EXPOSES"                   # jsfile -> secret
    HAS_SIGNAL = "HAS_SIGNAL"             # jsfile/function -> security_signal
    DISCOVERED_FROM = "DISCOVERED_FROM"   # jsfile -> target/source
    MAPS_TO = "MAPS_TO"                   # jsfile -> source_file (via source map)
    SUPPORTED_BY = "SUPPORTED_BY"         # node -> evidence
    SERVES = "SERVES"                     # target -> jsfile
    RELATED_TO = "RELATED_TO"             # generic


class Confidence:
    """Float in [0, 1]. Landmarks for JS static analysis."""
    GUESS = 0.3          # heuristic / regex-only inference
    STATIC = 0.6         # clearly present in source (regex with strong anchor)
    AST = 0.8            # confirmed by AST parse
    VERIFIED = 0.95      # cross-checked (e.g. source map + usage)

    @staticmethod
    def clamp(v: float) -> float:
        return max(0.0, min(1.0, float(v)))

    @staticmethod
    def combine(a: float, b: float) -> float:
        a, b = Confidence.clamp(a), Confidence.clamp(b)
        return Confidence.clamp(1.0 - (1.0 - a) * (1.0 - b))


def node_types() -> list[str]:
    return [t.value for t in NodeType]


def relation_types() -> list[str]:
    return [r.value for r in RelationType]
