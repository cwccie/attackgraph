"""Risk scoring for attack graph nodes and paths."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import numpy as np

from attackgraph.graph import AttackGraph

logger = logging.getLogger(__name__)


class RiskScorer:
    """Assign risk scores to assets and attack paths in an attack graph.

    Scoring factors:
    - CVSS scores of vulnerabilities on each asset
    - Path length to critical assets (shorter = higher risk)
    - Asset criticality weighting
    - Cumulative probability along paths

    Attributes:
        graph: The attack graph to score.
        asset_scores: Computed risk scores per asset ID.
        path_scores: Computed risk scores per path.
    """

    def __init__(self, graph: AttackGraph) -> None:
        self.graph = graph
        self.asset_scores: Dict[str, float] = {}
        self.path_scores: List[Dict[str, Any]] = []

    def score_assets(self) -> Dict[str, float]:
        """Compute risk scores for each asset.

        Score = max_vuln_cvss * criticality * exposure_factor

        Where exposure_factor increases with in-degree (more attack vectors)
        and decreases with distance from entry points.

        Returns:
            Dictionary mapping asset IDs to risk scores (0.0-10.0).
        """
        self.asset_scores = {}
        nx_graph = self.graph.graph

        for asset_id, asset in self.graph.assets.items():
            # Base score from vulnerabilities
            if asset.vulns:
                max_cvss = max(v.cvss for v in asset.vulns)
                avg_cvss = np.mean([v.cvss for v in asset.vulns])
                vuln_score = 0.7 * max_cvss + 0.3 * avg_cvss
            else:
                vuln_score = 0.0

            # Criticality weighting
            criticality = asset.criticality

            # Exposure factor from in-degree
            in_degree = nx_graph.in_degree(asset_id)
            exposure = min(1.0 + (in_degree * 0.2), 2.0)

            # Compute final score, capped at 10.0
            score = min(vuln_score * criticality * exposure, 10.0)
            self.asset_scores[asset_id] = round(score, 2)

        logger.info("Scored %d assets", len(self.asset_scores))
        return dict(self.asset_scores)

    def score_path(self, path: List[str]) -> float:
        """Compute a risk score for a single attack path.

        Score = cumulative_probability * target_criticality * max_cvss_in_path
        Adjusted by path length (shorter paths are more dangerous).

        Args:
            path: List of asset IDs forming the path.

        Returns:
            Path risk score (0.0-10.0).
        """
        if len(path) < 2:
            return 0.0

        cumulative_prob = 1.0
        max_cvss = 0.0

        for i in range(len(path) - 1):
            edge_data = self.graph.get_edge_data(path[i], path[i + 1])
            if edge_data:
                cumulative_prob *= edge_data.get("probability", 0.5)
                cvss = edge_data.get("cvss", 0.0)
                if cvss > max_cvss:
                    max_cvss = cvss

        # Target criticality
        target_id = path[-1]
        assets = self.graph.assets
        target_criticality = assets[target_id].criticality if target_id in assets else 0.5

        # Path length penalty (shorter = more dangerous)
        length_factor = 1.0 / (1.0 + 0.1 * (len(path) - 2))

        score = cumulative_prob * target_criticality * max_cvss * length_factor * 10.0
        return round(min(score, 10.0), 2)

    def score_paths(
        self, target: str, source: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Score all paths to a target asset.

        Args:
            target: Target asset ID.
            source: Optional source asset ID.

        Returns:
            List of dictionaries with 'path', 'score', 'probability', 'length' keys,
            sorted by score descending.
        """
        paths = self.graph.critical_paths(target, source=source)
        self.path_scores = []

        for path in paths:
            score = self.score_path(path)

            # Compute cumulative probability
            cumulative_prob = 1.0
            for i in range(len(path) - 1):
                edge_data = self.graph.get_edge_data(path[i], path[i + 1])
                if edge_data:
                    cumulative_prob *= edge_data.get("probability", 0.5)

            self.path_scores.append(
                {
                    "path": path,
                    "score": score,
                    "probability": round(cumulative_prob, 4),
                    "length": len(path) - 1,
                }
            )

        self.path_scores.sort(key=lambda p: p["score"], reverse=True)
        logger.info("Scored %d paths to target '%s'", len(self.path_scores), target)
        return self.path_scores

    def highest_risk_assets(self, top_n: int = 5) -> List[Dict[str, Any]]:
        """Get the highest risk assets.

        Args:
            top_n: Number of top assets to return.

        Returns:
            List of dicts with 'asset_id', 'score', 'criticality', 'vuln_count' keys.
        """
        if not self.asset_scores:
            self.score_assets()

        sorted_assets = sorted(
            self.asset_scores.items(), key=lambda x: x[1], reverse=True
        )

        results = []
        assets = self.graph.assets
        for asset_id, score in sorted_assets[:top_n]:
            asset = assets.get(asset_id)
            results.append(
                {
                    "asset_id": asset_id,
                    "score": score,
                    "criticality": asset.criticality if asset else 0.0,
                    "vuln_count": len(asset.vulns) if asset else 0,
                }
            )
        return results

    def to_dict(self) -> Dict[str, Any]:
        """Serialize scoring results to dictionary."""
        return {
            "asset_scores": dict(self.asset_scores),
            "path_scores": list(self.path_scores),
        }
