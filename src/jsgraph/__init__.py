"""JSGraph — JavaScript intelligence, analysis and relationship mapping.

Take JavaScript from an authorized application, understand what is inside it, discover
how components connect, and turn that into an evidence-backed intelligence graph:
files -> functions -> endpoints -> parameters, plus dependencies, routes, websockets,
secrets and security-relevant patterns, each with a source reference.
"""

from jsgraph.core.schema import NodeType, RelationType, Confidence
from jsgraph.core.graph import GraphStore

__all__ = ["NodeType", "RelationType", "Confidence", "GraphStore", "__version__"]
__version__ = "0.1.0"
