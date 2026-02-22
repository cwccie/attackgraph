"""Tests for AttackGraphBuilder."""

from __future__ import annotations

from attackgraph.builder import AttackGraphBuilder
from attackgraph.graph import AttackGraph
from attackgraph.models import Asset, AttackVector, Vulnerability


class TestAttackGraphBuilder:
    """Test attack graph building from topology and vulnerabilities."""

    def test_build_sample_topology(self, all_assets, sample_topology):
        builder = AttackGraphBuilder(
            topology=sample_topology,
            assets=all_assets,
        )
        graph = builder.build()
        assert graph.node_count == 5
        assert graph.edge_count > 0

    def test_build_produces_edges(self, sample_graph: AttackGraph):
        """The sample graph should have multiple attack paths."""
        assert sample_graph.edge_count >= 3

    def test_firewall_to_webserver(self, sample_graph: AttackGraph):
        """Firewall can reach webserver — webserver has network-vector vulns on http."""
        edge = sample_graph.get_edge_data("firewall", "webserver")
        assert edge is not None
        assert edge["cvss"] > 0

    def test_webserver_to_appserver(self, sample_graph: AttackGraph):
        """Webserver can reach appserver — appserver has SMB vuln (network vector)."""
        edge = sample_graph.get_edge_data("webserver", "appserver")
        assert edge is not None

    def test_appserver_to_database(self, sample_graph: AttackGraph):
        """Appserver can reach database — database has MySQL vuln."""
        edge = sample_graph.get_edge_data("appserver", "database")
        assert edge is not None

    def test_local_vector_cross_zone_blocked(self, sample_topology):
        """Local attack vector should be blocked across different network zones."""
        # Webserver (dmz) -> appserver (internal) with local-only vuln
        local_vuln = Vulnerability(
            cve_id="CVE-2024-LOCAL",
            cvss=7.0,
            affected_service="ssh/22",
            attack_vector=AttackVector.LOCAL,
        )
        assets = [
            Asset(id="webserver", ip="10.0.1.10", services=["http/80"], network_zone="dmz"),
            Asset(
                id="appserver",
                ip="10.0.2.20",
                services=["ssh/22"],
                vulns=[local_vuln],
                network_zone="internal",
            ),
        ]
        builder = AttackGraphBuilder(
            topology={"webserver": ["appserver"]},
            assets=assets,
        )
        graph = builder.build()
        edge = graph.get_edge_data("webserver", "appserver")
        assert edge is None  # Should not have an edge

    def test_local_vector_same_zone_allowed(self):
        """Local attack vector in same zone should be allowed."""
        local_vuln = Vulnerability(
            cve_id="CVE-2024-LOCAL",
            cvss=7.0,
            affected_service="ssh/22",
            attack_vector=AttackVector.LOCAL,
        )
        assets = [
            Asset(id="a1", ip="10.0.1.1", services=["ssh/22"], network_zone="internal"),
            Asset(
                id="a2",
                ip="10.0.1.2",
                services=["ssh/22"],
                vulns=[local_vuln],
                network_zone="internal",
            ),
        ]
        builder = AttackGraphBuilder(
            topology={"a1": ["a2"]},
            assets=assets,
        )
        graph = builder.build()
        edge = graph.get_edge_data("a1", "a2")
        assert edge is not None

    def test_physical_vector_always_blocked(self):
        """Physical attack vector should never produce a network edge."""
        phys_vuln = Vulnerability(
            cve_id="CVE-2024-PHYS",
            cvss=6.0,
            affected_service="usb",
            attack_vector=AttackVector.PHYSICAL,
        )
        assets = [
            Asset(id="a1", ip="10.0.1.1", services=["usb"]),
            Asset(id="a2", ip="10.0.1.2", services=["usb"], vulns=[phys_vuln]),
        ]
        builder = AttackGraphBuilder(
            topology={"a1": ["a2"]},
            assets=assets,
        )
        graph = builder.build()
        assert graph.edge_count == 0

    def test_service_mismatch_blocks_exploit(self):
        """Vulnerability on a service not present on target should not create edge."""
        vuln = Vulnerability(
            cve_id="CVE-2024-SVC",
            cvss=8.0,
            affected_service="oracle/1521",
            attack_vector=AttackVector.NETWORK,
        )
        assets = [
            Asset(id="a1", ip="10.0.1.1", services=["http/80"]),
            Asset(
                id="a2",
                ip="10.0.1.2",
                services=["http/80", "ssh/22"],
                vulns=[vuln],
            ),
        ]
        builder = AttackGraphBuilder(
            topology={"a1": ["a2"]},
            assets=assets,
        )
        graph = builder.build()
        assert graph.edge_count == 0

    def test_no_topology_no_edges(self, all_assets):
        """Without topology, no edges should be created."""
        builder = AttackGraphBuilder(topology={}, assets=all_assets)
        graph = builder.build()
        assert graph.node_count == 5
        assert graph.edge_count == 0

    def test_add_vulnerabilities_method(self):
        """Test adding vulnerabilities via method."""
        vuln = Vulnerability(
            cve_id="CVE-2024-ADD",
            cvss=7.0,
            affected_service="http/80",
            attack_vector=AttackVector.NETWORK,
        )
        builder = AttackGraphBuilder(
            topology={"a1": ["a2"]},
            assets=[
                Asset(id="a1", ip="1.1.1.1", services=["http/80"]),
                Asset(id="a2", ip="2.2.2.2", services=["http/80"]),
            ],
        )
        builder.add_vulnerabilities("a2", [vuln])
        graph = builder.build()
        assert graph.edge_count == 1

    def test_probability_computed(self, sample_graph: AttackGraph):
        """All edges should have probability between 0.01 and 0.99."""
        for step in sample_graph.attack_steps:
            assert 0.01 <= step.probability <= 0.99

    def test_technique_id_assigned(self, sample_graph: AttackGraph):
        """All edges should have a technique ID assigned."""
        for step in sample_graph.attack_steps:
            assert step.technique_id.startswith("T")

    def test_set_topology(self):
        builder = AttackGraphBuilder()
        builder.set_topology({"a": ["b"]})
        assert builder.topology == {"a": ["b"]}

    def test_add_asset_method(self):
        builder = AttackGraphBuilder()
        a = Asset(id="x", ip="1.2.3.4")
        builder.add_asset(a)
        assert "x" in builder._assets
