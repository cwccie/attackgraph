"""Tests for export formats."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from attackgraph.exporters.graphml_export import export_graphml
from attackgraph.exporters.json_export import export_json
from attackgraph.graph import AttackGraph


class TestJSONExporter:
    """Test JSON export."""

    def test_export_string(self, simple_graph: AttackGraph):
        result = export_json(simple_graph)
        data = json.loads(result)
        assert data["metadata"]["node_count"] == 3
        assert data["metadata"]["edge_count"] == 2

    def test_export_with_scores(self, simple_graph: AttackGraph):
        result = export_json(simple_graph, include_scores=True)
        data = json.loads(result)
        assert "scores" in data
        assert "asset_scores" in data["scores"]

    def test_export_to_file(self, simple_graph: AttackGraph):
        with tempfile.TemporaryDirectory() as tmpdir:
            outpath = Path(tmpdir) / "graph.json"
            export_json(simple_graph, output=str(outpath))
            assert outpath.exists()
            data = json.loads(outpath.read_text())
            assert data["metadata"]["node_count"] == 3

    def test_export_assets_present(self, simple_graph: AttackGraph):
        result = export_json(simple_graph)
        data = json.loads(result)
        assert "a1" in data["assets"]
        assert "a2" in data["assets"]
        assert "a3" in data["assets"]

    def test_export_attack_steps_present(self, simple_graph: AttackGraph):
        result = export_json(simple_graph)
        data = json.loads(result)
        assert len(data["attack_steps"]) == 2


class TestGraphMLExporter:
    """Test GraphML export."""

    def test_export_string(self, simple_graph: AttackGraph):
        result = export_graphml(simple_graph)
        assert "graphml" in result.lower()
        assert "a1" in result
        assert "a2" in result

    def test_export_to_file(self, simple_graph: AttackGraph):
        with tempfile.TemporaryDirectory() as tmpdir:
            outpath = Path(tmpdir) / "graph.graphml"
            export_graphml(simple_graph, output=str(outpath))
            assert outpath.exists()
            content = outpath.read_text()
            assert "graphml" in content.lower()

    def test_export_contains_edge_attrs(self, simple_graph: AttackGraph):
        result = export_graphml(simple_graph)
        assert "cve_id" in result
        assert "cvss" in result
        assert "probability" in result

    def test_export_contains_node_attrs(self, simple_graph: AttackGraph):
        result = export_graphml(simple_graph)
        assert "ip" in result
        assert "criticality" in result
