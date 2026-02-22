"""Attack graph representation wrapping NetworkX DiGraph."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

import networkx as nx

from attackgraph.models import Asset, AttackStep

logger = logging.getLogger(__name__)


class AttackGraph:
    """Directed graph of assets (nodes) and attack steps (edges).

    Wraps a NetworkX DiGraph where:
    - Nodes represent assets, keyed by asset ID.
    - Edges represent feasible attack steps between assets.
    """

    def __init__(self) -> None:
        self._graph: nx.DiGraph = nx.DiGraph()
        self._assets: Dict[str, Asset] = {}
        self._steps: List[AttackStep] = []

    @property
    def graph(self) -> nx.DiGraph:
        """Access the underlying NetworkX DiGraph."""
        return self._graph

    @property
    def assets(self) -> Dict[str, Asset]:
        """All assets in the graph, keyed by ID."""
        return dict(self._assets)

    @property
    def attack_steps(self) -> List[AttackStep]:
        """All attack steps (edges) in the graph."""
        return list(self._steps)

    @property
    def node_count(self) -> int:
        """Number of nodes (assets) in the graph."""
        return self._graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        """Number of edges (attack steps) in the graph."""
        return self._graph.number_of_edges()

    def add_asset(self, asset: Asset) -> None:
        """Add an asset as a node in the graph.

        Args:
            asset: The asset to add.
        """
        self._assets[asset.id] = asset
        self._graph.add_node(
            asset.id,
            ip=asset.ip,
            hostname=asset.hostname,
            os=asset.os,
            criticality=asset.criticality,
            network_zone=asset.network_zone,
            services=asset.services,
        )
        logger.debug("Added asset node: %s (%s)", asset.id, asset.ip)

    def add_attack_path(self, step: AttackStep) -> None:
        """Add an attack step as a directed edge.

        Args:
            step: The attack step to add.

        Raises:
            ValueError: If source or target asset is not in the graph.
        """
        if step.source_asset not in self._assets:
            raise ValueError(f"Source asset '{step.source_asset}' not in graph")
        if step.target_asset not in self._assets:
            raise ValueError(f"Target asset '{step.target_asset}' not in graph")

        self._steps.append(step)
        self._graph.add_edge(
            step.source_asset,
            step.target_asset,
            cve_id=step.vulnerability.cve_id,
            cvss=step.vulnerability.cvss,
            technique_id=step.technique_id,
            probability=step.probability,
            step=step,
        )
        logger.debug(
            "Added attack path: %s -> %s via %s",
            step.source_asset,
            step.target_asset,
            step.vulnerability.cve_id,
        )

    def build(self, assets: List[Asset], steps: List[AttackStep]) -> None:
        """Build the graph from lists of assets and attack steps.

        Args:
            assets: List of assets to add as nodes.
            steps: List of attack steps to add as edges.
        """
        for asset in assets:
            self.add_asset(asset)
        for step in steps:
            self.add_attack_path(step)
        logger.info(
            "Built attack graph: %d nodes, %d edges",
            self.node_count,
            self.edge_count,
        )

    def reachable_from(self, asset_id: str) -> Set[str]:
        """Find all assets reachable from a given starting asset.

        Args:
            asset_id: The starting asset ID.

        Returns:
            Set of reachable asset IDs (excluding the starting asset).

        Raises:
            ValueError: If asset_id is not in the graph.
        """
        if asset_id not in self._graph:
            raise ValueError(f"Asset '{asset_id}' not in graph")
        descendants = nx.descendants(self._graph, asset_id)
        return descendants

    def critical_paths(
        self, target: str, source: Optional[str] = None
    ) -> List[List[str]]:
        """Find all simple paths to a target asset.

        If source is given, find paths from source to target.
        Otherwise, find paths from all nodes with in-degree 0 (entry points)
        or from all other nodes.

        Args:
            target: The target asset ID.
            source: Optional source asset ID.

        Returns:
            List of paths, where each path is a list of asset IDs.

        Raises:
            ValueError: If target (or source) is not in the graph.
        """
        if target not in self._graph:
            raise ValueError(f"Target asset '{target}' not in graph")

        if source is not None:
            if source not in self._graph:
                raise ValueError(f"Source asset '{source}' not in graph")
            return list(nx.all_simple_paths(self._graph, source, target))

        # Find entry points (nodes with in-degree 0 or all non-target nodes)
        entry_points = [
            n for n in self._graph.nodes() if self._graph.in_degree(n) == 0 and n != target
        ]
        if not entry_points:
            entry_points = [n for n in self._graph.nodes() if n != target]

        all_paths: List[List[str]] = []
        for ep in entry_points:
            paths = list(nx.all_simple_paths(self._graph, ep, target))
            all_paths.extend(paths)

        return all_paths

    def get_edge_data(self, source: str, target: str) -> Optional[Dict[str, Any]]:
        """Get edge data between two assets.

        Args:
            source: Source asset ID.
            target: Target asset ID.

        Returns:
            Edge data dictionary or None if no edge exists.
        """
        return self._graph.get_edge_data(source, target)

    def get_neighbors(self, asset_id: str) -> List[str]:
        """Get successor (target) asset IDs from a given asset.

        Args:
            asset_id: The asset ID.

        Returns:
            List of successor asset IDs.
        """
        if asset_id not in self._graph:
            raise ValueError(f"Asset '{asset_id}' not in graph")
        return list(self._graph.successors(asset_id))

    def get_predecessors(self, asset_id: str) -> List[str]:
        """Get predecessor (source) asset IDs that can reach a given asset.

        Args:
            asset_id: The asset ID.

        Returns:
            List of predecessor asset IDs.
        """
        if asset_id not in self._graph:
            raise ValueError(f"Asset '{asset_id}' not in graph")
        return list(self._graph.predecessors(asset_id))

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the entire graph to a dictionary.

        Returns:
            Dictionary with 'assets', 'attack_steps', and 'metadata' keys.
        """
        return {
            "metadata": {
                "node_count": self.node_count,
                "edge_count": self.edge_count,
            },
            "assets": {aid: a.to_dict() for aid, a in self._assets.items()},
            "attack_steps": [s.to_dict() for s in self._steps],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AttackGraph:
        """Deserialize an AttackGraph from a dictionary.

        Args:
            data: Dictionary with 'assets' and 'attack_steps' keys.

        Returns:
            Reconstructed AttackGraph.
        """
        graph = cls()
        for asset_data in data.get("assets", {}).values():
            graph.add_asset(Asset.from_dict(asset_data))
        for step_data in data.get("attack_steps", []):
            graph.add_attack_path(AttackStep.from_dict(step_data))
        return graph
