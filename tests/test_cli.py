"""Tests for CLI commands."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from attackgraph.cli import cli


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def sample_files():
    """Create temporary topology and vulnerability files.

    Assets use IP-based IDs (10_0_1_10, etc.) to match what the generic CSV
    parser generates, so the builder merges them correctly.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        # Topology YAML — asset IDs match the CSV parser output (ip with . -> _)
        topo = {
            "topology": {
                "10_0_0_1": ["10_0_1_10"],
                "10_0_1_10": ["10_0_2_20"],
                "10_0_2_20": ["10_0_2_30"],
            },
            "assets": {
                "fw": {
                    "id": "10_0_0_1",
                    "ip": "10.0.0.1",
                    "hostname": "firewall",
                    "services": ["http/443"],
                    "criticality": 0.9,
                    "network_zone": "perimeter",
                },
                "web": {
                    "id": "10_0_1_10",
                    "ip": "10.0.1.10",
                    "hostname": "webserver",
                    "services": ["http/80", "http/443"],
                    "criticality": 0.7,
                    "network_zone": "dmz",
                },
                "app": {
                    "id": "10_0_2_20",
                    "ip": "10.0.2.20",
                    "hostname": "appserver",
                    "services": ["http/8080", "smb/445"],
                    "criticality": 0.8,
                    "network_zone": "internal",
                },
                "db": {
                    "id": "10_0_2_30",
                    "ip": "10.0.2.30",
                    "hostname": "database",
                    "services": ["mysql/3306"],
                    "criticality": 1.0,
                    "network_zone": "internal",
                },
            },
        }
        topo_path = Path(tmpdir) / "topology.yaml"
        topo_path.write_text(yaml.dump(topo))

        # Vulnerability CSV — IPs match the topology assets
        vuln_csv = (
            "ip,cve_id,cvss,service,attack_vector,description\n"
            "10.0.1.10,CVE-2024-0001,9.8,http/80,network,Remote code execution in web server\n"
            "10.0.2.20,CVE-2024-0002,8.5,smb/445,network,SMB buffer overflow\n"
            "10.0.2.30,CVE-2024-0003,9.1,mysql/3306,network,MySQL RCE\n"
        )
        vuln_path = Path(tmpdir) / "vulns.csv"
        vuln_path.write_text(vuln_csv)

        yield tmpdir, str(topo_path), str(vuln_path)


class TestCLIBuild:
    """Test the build command."""

    def test_build_to_stdout(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        result = runner.invoke(cli, ["build", "-t", topo_path, "-V", vuln_path])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["metadata"]["node_count"] == 4

    def test_build_to_file(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        output = str(Path(tmpdir) / "output.json")
        result = runner.invoke(
            cli, ["build", "-t", topo_path, "-V", vuln_path, "-o", output]
        )
        assert result.exit_code == 0
        assert Path(output).exists()

    def test_build_with_graphml(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        output = str(Path(tmpdir) / "output.json")
        graphml = str(Path(tmpdir) / "output.graphml")
        result = runner.invoke(
            cli,
            ["build", "-t", topo_path, "-V", vuln_path, "-o", output, "--graphml", graphml],
        )
        assert result.exit_code == 0
        assert Path(graphml).exists()

    def test_build_has_edges(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        result = runner.invoke(cli, ["build", "-t", topo_path, "-V", vuln_path])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["metadata"]["edge_count"] > 0


class TestCLIScore:
    """Test the score command."""

    def test_score_command(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        graph_file = str(Path(tmpdir) / "graph.json")

        # First build
        runner.invoke(cli, ["build", "-t", topo_path, "-V", vuln_path, "-o", graph_file])

        # Then score
        result = runner.invoke(cli, ["score", graph_file])
        assert result.exit_code == 0
        assert "Risk Scores" in result.output


class TestCLIPaths:
    """Test the paths command."""

    def test_paths_command(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        graph_file = str(Path(tmpdir) / "graph.json")

        # First build
        runner.invoke(cli, ["build", "-t", topo_path, "-V", vuln_path, "-o", graph_file])

        # Then find paths
        result = runner.invoke(cli, ["paths", graph_file, "--target", "10_0_2_30"])
        assert result.exit_code == 0
        assert "Attack Paths" in result.output

    def test_paths_no_results(self, runner, sample_files):
        tmpdir, topo_path, vuln_path = sample_files
        graph_file = str(Path(tmpdir) / "graph.json")

        runner.invoke(cli, ["build", "-t", topo_path, "-V", vuln_path, "-o", graph_file])

        # fw has no incoming paths
        result = runner.invoke(cli, ["paths", graph_file, "--target", "10_0_0_1"])
        assert result.exit_code == 0


class TestCLIHelp:
    """Test CLI help output."""

    def test_main_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "attackgraph" in result.output

    def test_build_help(self, runner):
        result = runner.invoke(cli, ["build", "--help"])
        assert result.exit_code == 0
        assert "--topology" in result.output

    def test_score_help(self, runner):
        result = runner.invoke(cli, ["score", "--help"])
        assert result.exit_code == 0

    def test_paths_help(self, runner):
        result = runner.invoke(cli, ["paths", "--help"])
        assert result.exit_code == 0
        assert "--target" in result.output
