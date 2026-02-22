"""Attack graph builder — computes feasible attack paths from topology and vulnerability data."""

from __future__ import annotations

import logging
from typing import Dict, List, Optional, Set, Tuple

from attackgraph.graph import AttackGraph
from attackgraph.mitre_mapping import MitreMapper
from attackgraph.models import Asset, AttackStep, AttackVector, Vulnerability

logger = logging.getLogger(__name__)

# Network reachability rules per attack vector
# Maps attack vector to the set of (source_zone, target_zone) pairs that are reachable
_DEFAULT_ZONE_REACHABILITY: Dict[str, Set[Tuple[str, str]]] = {}


class AttackGraphBuilder:
    """Builds an attack graph from topology and vulnerability scan results.

    Determines feasible attack paths based on:
    - Network reachability between assets (zone-based or explicit topology)
    - Vulnerable services on target assets
    - Attack vector constraints (network/adjacent/local/physical per CVSS)

    Attributes:
        topology: Adjacency mapping of asset IDs — {asset_id: [reachable_asset_ids]}.
        assets: Mapping of asset IDs to Asset objects.
        vulnerabilities: Mapping of asset IDs to their vulnerabilities.
    """

    def __init__(
        self,
        topology: Optional[Dict[str, List[str]]] = None,
        assets: Optional[List[Asset]] = None,
        vulnerabilities: Optional[Dict[str, List[Vulnerability]]] = None,
    ) -> None:
        self.topology: Dict[str, List[str]] = topology or {}
        self._assets: Dict[str, Asset] = {}
        self._vulnerabilities: Dict[str, List[Vulnerability]] = vulnerabilities or {}
        self._mapper = MitreMapper()

        if assets:
            for asset in assets:
                self._assets[asset.id] = asset

    def set_topology(self, topology: Dict[str, List[str]]) -> None:
        """Set the network topology adjacency map.

        Args:
            topology: Mapping of asset ID to list of reachable asset IDs.
        """
        self.topology = topology

    def add_asset(self, asset: Asset) -> None:
        """Register an asset.

        Args:
            asset: The asset to add.
        """
        self._assets[asset.id] = asset

    def add_vulnerabilities(self, asset_id: str, vulns: List[Vulnerability]) -> None:
        """Associate vulnerabilities with an asset.

        Args:
            asset_id: The asset these vulnerabilities belong to.
            vulns: List of vulnerabilities.
        """
        if asset_id not in self._vulnerabilities:
            self._vulnerabilities[asset_id] = []
        self._vulnerabilities[asset_id].extend(vulns)

    def _is_reachable(self, source_id: str, target_id: str) -> bool:
        """Check if target is network-reachable from source per topology."""
        if source_id in self.topology:
            return target_id in self.topology[source_id]
        return False

    def _can_exploit(
        self, source: Asset, target: Asset, vuln: Vulnerability
    ) -> bool:
        """Determine if source can exploit a vulnerability on target.

        Checks:
        1. Network reachability (topology)
        2. Attack vector feasibility
        3. Affected service presence on target

        Args:
            source: The attacking asset.
            target: The target asset.
            vuln: The vulnerability to exploit.

        Returns:
            True if the attack step is feasible.
        """
        # Check network reachability
        if not self._is_reachable(source.id, target.id):
            return False

        # Check attack vector constraints
        if vuln.attack_vector == AttackVector.PHYSICAL:
            # Physical access required — not feasible over network
            return False
        elif vuln.attack_vector == AttackVector.LOCAL:
            # Local access required — only if source is the same host or has shell access
            # Simplified: only if same network zone and adjacent in topology
            if source.network_zone != target.network_zone:
                return False
        elif vuln.attack_vector == AttackVector.ADJACENT:
            # Adjacent network required
            if source.network_zone != target.network_zone:
                return False

        # Check that the target has the affected service
        if vuln.affected_service and not target.has_service(vuln.affected_service):
            return False

        return True

    def _compute_probability(self, vuln: Vulnerability) -> float:
        """Compute exploitation probability from CVSS score.

        Simple heuristic: probability = cvss / 10.0, scaled by attack vector.

        Args:
            vuln: The vulnerability.

        Returns:
            Probability between 0.0 and 1.0.
        """
        base_prob = vuln.cvss / 10.0

        # Adjust by attack vector (network is easier than local)
        vector_multiplier = {
            AttackVector.NETWORK: 1.0,
            AttackVector.ADJACENT: 0.8,
            AttackVector.LOCAL: 0.5,
            AttackVector.PHYSICAL: 0.1,
        }
        prob = base_prob * vector_multiplier.get(vuln.attack_vector, 0.5)
        return min(max(prob, 0.01), 0.99)

    def build(
        self,
        assets: Optional[List[Asset]] = None,
        vulns: Optional[Dict[str, List[Vulnerability]]] = None,
    ) -> AttackGraph:
        """Build the attack graph.

        Iterates over all (source, target) pairs from the topology and all
        vulnerabilities on each target to determine feasible attack steps.

        Args:
            assets: Optional list of assets (overrides previously added assets).
            vulns: Optional vulnerability mapping (overrides previously added vulns).

        Returns:
            Constructed AttackGraph.
        """
        if assets:
            self._assets.clear()
            for asset in assets:
                self._assets[asset.id] = asset

        if vulns:
            self._vulnerabilities = vulns

        # Merge vulnerabilities into assets
        for asset_id, vuln_list in self._vulnerabilities.items():
            if asset_id in self._assets:
                # Avoid duplicates
                existing_cves = {v.cve_id for v in self._assets[asset_id].vulns}
                for v in vuln_list:
                    if v.cve_id not in existing_cves:
                        self._assets[asset_id].vulns.append(v)
                        existing_cves.add(v.cve_id)

        graph = AttackGraph()
        all_assets = list(self._assets.values())

        # Add all assets as nodes
        for asset in all_assets:
            graph.add_asset(asset)

        # Compute feasible attack steps
        step_count = 0
        for source_id, reachable_ids in self.topology.items():
            if source_id not in self._assets:
                logger.warning("Source asset '%s' in topology but not in asset list", source_id)
                continue

            source = self._assets[source_id]
            for target_id in reachable_ids:
                if target_id not in self._assets:
                    logger.warning(
                        "Target asset '%s' in topology but not in asset list", target_id
                    )
                    continue

                target = self._assets[target_id]

                # Check each vulnerability on the target
                for vuln in target.vulns:
                    if self._can_exploit(source, target, vuln):
                        technique_id = self._mapper.map_vulnerability(vuln)
                        probability = self._compute_probability(vuln)

                        step = AttackStep(
                            source_asset=source_id,
                            target_asset=target_id,
                            vulnerability=vuln,
                            technique_id=technique_id,
                            probability=probability,
                        )
                        graph.add_attack_path(step)
                        step_count += 1

        logger.info(
            "Built attack graph: %d assets, %d feasible attack steps",
            len(all_assets),
            step_count,
        )
        return graph
