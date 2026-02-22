"""Tests for RiskScorer."""

from __future__ import annotations

import pytest

from attackgraph.graph import AttackGraph
from attackgraph.scoring import RiskScorer


class TestAssetScoring:
    """Test asset-level risk scoring."""

    def test_score_assets_returns_all(self, sample_graph: AttackGraph):
        scorer = RiskScorer(sample_graph)
        scores = scorer.score_assets()
        assert len(scores) == sample_graph.node_count

    def test_score_all_non_negative(self, sample_graph: AttackGraph):
        scorer = RiskScorer(sample_graph)
        scores = scorer.score_assets()
        for score in scores.values():
            assert score >= 0.0

    def test_score_max_ten(self, sample_graph: AttackGraph):
        scorer = RiskScorer(sample_graph)
        scores = scorer.score_assets()
        for score in scores.values():
            assert score <= 10.0

    def test_database_high_risk(self, sample_graph: AttackGraph):
        """Database (criticality=1.0, CVSS 9.1) should score high."""
        scorer = RiskScorer(sample_graph)
        scores = scorer.score_assets()
        assert scores["database"] > 5.0

    def test_firewall_low_risk(self, sample_graph: AttackGraph):
        """Firewall has no vulns, should score 0."""
        scorer = RiskScorer(sample_graph)
        scores = scorer.score_assets()
        assert scores["firewall"] == 0.0

    def test_asset_without_vulns_scores_zero(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        scores = scorer.score_assets()
        assert scores["a1"] == 0.0

    def test_highest_risk_assets(self, sample_graph: AttackGraph):
        scorer = RiskScorer(sample_graph)
        scorer.score_assets()
        top = scorer.highest_risk_assets(top_n=3)
        assert len(top) == 3
        assert top[0]["score"] >= top[1]["score"]
        assert top[1]["score"] >= top[2]["score"]

    def test_highest_risk_auto_scores(self, sample_graph: AttackGraph):
        """highest_risk_assets should auto-compute if not already scored."""
        scorer = RiskScorer(sample_graph)
        top = scorer.highest_risk_assets(top_n=2)
        assert len(top) == 2
        assert scorer.asset_scores  # Should have been populated


class TestPathScoring:
    """Test path-level risk scoring."""

    def test_score_path_simple(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        score = scorer.score_path(["a1", "a2", "a3"])
        assert score > 0.0
        assert score <= 10.0

    def test_score_path_single_node(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        score = scorer.score_path(["a1"])
        assert score == 0.0

    def test_score_path_empty(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        score = scorer.score_path([])
        assert score == 0.0

    def test_score_paths_to_target(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        scored = scorer.score_paths("a3")
        assert len(scored) >= 1
        assert scored[0]["path"][-1] == "a3"

    def test_score_paths_sorted_descending(self, sample_graph: AttackGraph):
        scorer = RiskScorer(sample_graph)
        scored = scorer.score_paths("database")
        if len(scored) > 1:
            for i in range(len(scored) - 1):
                assert scored[i]["score"] >= scored[i + 1]["score"]

    def test_score_paths_with_source(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        scored = scorer.score_paths("a3", source="a1")
        assert len(scored) == 1
        assert scored[0]["path"] == ["a1", "a2", "a3"]

    def test_path_score_includes_probability(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        scored = scorer.score_paths("a3", source="a1")
        assert scored[0]["probability"] == pytest.approx(0.56, abs=0.01)  # 0.8 * 0.7

    def test_path_score_includes_length(self, simple_graph: AttackGraph):
        scorer = RiskScorer(simple_graph)
        scored = scorer.score_paths("a3", source="a1")
        assert scored[0]["length"] == 2

    def test_shorter_path_higher_score(self):
        """Shorter paths should score higher (all else equal).

        Uses low CVSS and low probability to avoid hitting the 10.0 cap.
        """
        from attackgraph.models import Asset, AttackStep, Vulnerability

        g = AttackGraph()
        vuln = Vulnerability(cve_id="CVE-X", cvss=4.0, affected_service="http/80")

        for i in range(5):
            g.add_asset(Asset(
                id=f"n{i}", ip=f"10.0.0.{i}", services=["http/80"],
                criticality=0.5,
                vulns=[vuln] if i > 0 else [],
            ))

        # Direct: n0 -> n4
        g.add_attack_path(AttackStep(
            source_asset="n0", target_asset="n4", vulnerability=vuln,
            probability=0.5,
        ))
        # Long: n0 -> n1 -> n2 -> n3 -> n4
        for src, tgt in [("n0", "n1"), ("n1", "n2"), ("n2", "n3"), ("n3", "n4")]:
            g.add_attack_path(AttackStep(
                source_asset=src, target_asset=tgt, vulnerability=vuln,
                probability=0.5,
            ))

        scorer = RiskScorer(g)
        scored = scorer.score_paths("n4", source="n0")
        # The shorter path (1 hop) should score higher than the longer (4 hops)
        short = [s for s in scored if s["length"] == 1][0]
        long = [s for s in scored if s["length"] == 4][0]
        assert short["score"] > long["score"]


class TestScorerSerialization:
    """Test scorer output serialization."""

    def test_to_dict(self, sample_graph: AttackGraph):
        scorer = RiskScorer(sample_graph)
        scorer.score_assets()
        scorer.score_paths("database")
        d = scorer.to_dict()
        assert "asset_scores" in d
        assert "path_scores" in d
