"""Export attack graphs to GraphML format for visualization tools."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Union

import networkx as nx

from attackgraph.graph import AttackGraph

logger = logging.getLogger(__name__)


def export_graphml(
    graph: AttackGraph,
    output: Union[str, Path, None] = None,
) -> str:
    """Export an attack graph to GraphML format.

    GraphML is supported by visualization tools like Gephi, yEd, and Cytoscape.

    Node attributes: ip, hostname, os, criticality, network_zone, services (comma-sep).
    Edge attributes: cve_id, cvss, technique_id, probability.

    Args:
        graph: The attack graph to export.
        output: Optional file path to write to. If None, returns GraphML string.

    Returns:
        GraphML XML string.
    """
    # Create a clean copy without non-serializable attributes
    export_graph = nx.DiGraph()

    for node, data in graph.graph.nodes(data=True):
        clean_data = {
            "ip": str(data.get("ip", "")),
            "hostname": str(data.get("hostname", "")),
            "os": str(data.get("os", "")),
            "criticality": float(data.get("criticality", 0.5)),
            "network_zone": str(data.get("network_zone", "default")),
            "services": ",".join(data.get("services", [])),
        }
        export_graph.add_node(node, **clean_data)

    for u, v, data in graph.graph.edges(data=True):
        clean_data = {
            "cve_id": str(data.get("cve_id", "")),
            "cvss": float(data.get("cvss", 0.0)),
            "technique_id": str(data.get("technique_id", "")),
            "probability": float(data.get("probability", 0.5)),
        }
        export_graph.add_edge(u, v, **clean_data)

    # Generate GraphML string
    from io import BytesIO

    buf = BytesIO()
    nx.write_graphml(export_graph, buf)
    graphml_str = buf.getvalue().decode("utf-8")

    if output is not None:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(graphml_str, encoding="utf-8")
        logger.info("Exported attack graph to GraphML: %s", output_path)

    return graphml_str
