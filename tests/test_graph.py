"""Tests for AttackGraph."""

from __future__ import annotations

import pytest

from attackgraph.graph import AttackGraph
from attackgraph.models import Asset, AttackStep, Vulnerability


class TestAttackGraphConstruction:
    """Test graph construction methods."""

    def test_empty_graph(self):
        g = AttackGraph()
        assert g.node_count == 0
        assert g.edge_count == 0

    def test_add_asset(self, firewall_asset: Asset):
        g = AttackGraph()
        g.add_asset(firewall_asset)
        assert g.node_count == 1
        assert "firewall" in g.assets

    def test_add_multiple_assets(self, all_assets: list):
        g = AttackGraph()
        for a in all_assets:
            g.add_asset(a)
        assert g.node_count == 5

    def test_add_attack_path(self, webserver_asset: Asset, appserver_asset: Asset, smb_vuln):
        g = AttackGraph()
        g.add_asset(webserver_asset)
        g.add_asset(appserver_asset)
        step = AttackStep(
            source_asset="webserver",
            target_asset="appserver",
            vulnerability=smb_vuln,
            technique_id="T1210",
            probability=0.9,
        )
        g.add_attack_path(step)
        assert g.edge_count == 1

    def test_add_attack_path_missing_source(self, webserver_asset: Asset, rce_vuln):
        g = AttackGraph()
        g.add_asset(webserver_asset)
        step = AttackStep(
            source_asset="nonexistent",
            target_asset="webserver",
            vulnerability=rce_vuln,
        )
        with pytest.raises(ValueError, match="Source asset"):
            g.add_attack_path(step)

    def test_add_attack_path_missing_target(self, firewall_asset: Asset, rce_vuln):
        g = AttackGraph()
        g.add_asset(firewall_asset)
        step = AttackStep(
            source_asset="firewall",
            target_asset="nonexistent",
            vulnerability=rce_vuln,
        )
        with pytest.raises(ValueError, match="Target asset"):
            g.add_attack_path(step)

    def test_build_method(self):
        a1 = Asset(id="a1", ip="1.1.1.1", services=["http/80"])
        a2 = Asset(
            id="a2",
            ip="2.2.2.2",
            services=["http/80"],
            vulns=[Vulnerability(cve_id="CVE-2024-0001", cvss=7.0, affected_service="http/80")],
        )
        step = AttackStep(
            source_asset="a1",
            target_asset="a2",
            vulnerability=a2.vulns[0],
        )
        g = AttackGraph()
        g.build([a1, a2], [step])
        assert g.node_count == 2
        assert g.edge_count == 1


class TestAttackGraphQueries:
    """Test graph query methods."""

    def test_reachable_from(self, simple_graph: AttackGraph):
        reachable = simple_graph.reachable_from("a1")
        assert "a2" in reachable
        assert "a3" in reachable
        assert "a1" not in reachable

    def test_reachable_from_leaf(self, simple_graph: AttackGraph):
        reachable = simple_graph.reachable_from("a3")
        assert len(reachable) == 0

    def test_reachable_from_nonexistent(self, simple_graph: AttackGraph):
        with pytest.raises(ValueError, match="Asset"):
            simple_graph.reachable_from("nonexistent")

    def test_critical_paths_with_source(self, simple_graph: AttackGraph):
        paths = simple_graph.critical_paths("a3", source="a1")
        assert len(paths) == 1
        assert paths[0] == ["a1", "a2", "a3"]

    def test_critical_paths_no_source(self, simple_graph: AttackGraph):
        paths = simple_graph.critical_paths("a3")
        assert len(paths) >= 1
        # a1 is an entry point (in-degree 0)
        assert any(p[0] == "a1" for p in paths)

    def test_critical_paths_nonexistent_target(self, simple_graph: AttackGraph):
        with pytest.raises(ValueError, match="Target asset"):
            simple_graph.critical_paths("nonexistent")

    def test_critical_paths_nonexistent_source(self, simple_graph: AttackGraph):
        with pytest.raises(ValueError, match="Source asset"):
            simple_graph.critical_paths("a3", source="nonexistent")

    def test_get_edge_data(self, simple_graph: AttackGraph):
        data = simple_graph.get_edge_data("a1", "a2")
        assert data is not None
        assert data["cve_id"] == "CVE-2024-0001"
        assert data["probability"] == 0.8

    def test_get_edge_data_missing(self, simple_graph: AttackGraph):
        data = simple_graph.get_edge_data("a1", "a3")
        assert data is None

    def test_get_neighbors(self, simple_graph: AttackGraph):
        neighbors = simple_graph.get_neighbors("a1")
        assert neighbors == ["a2"]

    def test_get_neighbors_leaf(self, simple_graph: AttackGraph):
        neighbors = simple_graph.get_neighbors("a3")
        assert neighbors == []

    def test_get_predecessors(self, simple_graph: AttackGraph):
        preds = simple_graph.get_predecessors("a2")
        assert preds == ["a1"]

    def test_get_predecessors_root(self, simple_graph: AttackGraph):
        preds = simple_graph.get_predecessors("a1")
        assert preds == []

    def test_neighbors_nonexistent(self, simple_graph: AttackGraph):
        with pytest.raises(ValueError):
            simple_graph.get_neighbors("bad")

    def test_predecessors_nonexistent(self, simple_graph: AttackGraph):
        with pytest.raises(ValueError):
            simple_graph.get_predecessors("bad")


class TestAttackGraphSerialization:
    """Test serialization/deserialization."""

    def test_to_dict(self, simple_graph: AttackGraph):
        d = simple_graph.to_dict()
        assert d["metadata"]["node_count"] == 3
        assert d["metadata"]["edge_count"] == 2
        assert "a1" in d["assets"]
        assert len(d["attack_steps"]) == 2

    def test_from_dict(self, simple_graph: AttackGraph):
        d = simple_graph.to_dict()
        g2 = AttackGraph.from_dict(d)
        assert g2.node_count == simple_graph.node_count
        assert g2.edge_count == simple_graph.edge_count

    def test_roundtrip(self, simple_graph: AttackGraph):
        d = simple_graph.to_dict()
        g2 = AttackGraph.from_dict(d)
        d2 = g2.to_dict()
        assert d["metadata"] == d2["metadata"]
        assert len(d["attack_steps"]) == len(d2["attack_steps"])

    def test_properties(self, simple_graph: AttackGraph):
        assert simple_graph.node_count == 3
        assert simple_graph.edge_count == 2
        assert len(simple_graph.assets) == 3
        assert len(simple_graph.attack_steps) == 2

    def test_assets_returns_copy(self, simple_graph: AttackGraph):
        assets = simple_graph.assets
        assets["new_key"] = None
        assert "new_key" not in simple_graph.assets

    def test_attack_steps_returns_copy(self, simple_graph: AttackGraph):
        steps = simple_graph.attack_steps
        steps.append(None)
        assert len(simple_graph.attack_steps) == 2
