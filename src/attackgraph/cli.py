"""Command-line interface for attackgraph."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import click
import yaml

from attackgraph.builder import AttackGraphBuilder
from attackgraph.exporters.graphml_export import export_graphml
from attackgraph.exporters.json_export import export_json
from attackgraph.graph import AttackGraph
from attackgraph.models import Asset
from attackgraph.parsers.generic_csv import parse_generic_csv
from attackgraph.parsers.nessus import parse_nessus_csv
from attackgraph.scoring import RiskScorer

logger = logging.getLogger(__name__)


def _setup_logging(verbose: bool) -> None:
    """Configure logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _load_topology(path: str) -> dict:
    """Load topology from YAML or JSON file."""
    p = Path(path)
    content = p.read_text(encoding="utf-8")
    if p.suffix in (".yml", ".yaml"):
        return yaml.safe_load(content)
    return json.loads(content)


def _load_graph(path: str) -> AttackGraph:
    """Load a previously exported attack graph from JSON."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return AttackGraph.from_dict(data)


@click.group()
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging.")
def cli(verbose: bool) -> None:
    """attackgraph - Attack graph construction and risk analysis."""
    _setup_logging(verbose)


@cli.command()
@click.option(
    "--topology",
    "-t",
    required=True,
    type=click.Path(exists=True),
    help="Topology file (YAML or JSON) with adjacency map and optional asset definitions.",
)
@click.option(
    "--vulns",
    "-V",
    required=True,
    type=click.Path(exists=True),
    help="Vulnerability scan file (Nessus CSV or generic CSV).",
)
@click.option(
    "--format",
    "-f",
    "fmt",
    type=click.Choice(["nessus", "generic"]),
    default="generic",
    help="Vulnerability scan format.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default=None,
    help="Output file path (JSON). Prints to stdout if not specified.",
)
@click.option(
    "--graphml",
    type=click.Path(),
    default=None,
    help="Also export to GraphML format at this path.",
)
def build(topology: str, vulns: str, fmt: str, output: str, graphml: str) -> None:
    """Build an attack graph from topology and vulnerability data."""
    # Load topology
    topo_data = _load_topology(topology)
    adjacency = topo_data.get("topology", topo_data.get("adjacency", {}))
    asset_defs = topo_data.get("assets", {})

    # Parse vulnerability scan
    if fmt == "nessus":
        scan_assets, vuln_map = parse_nessus_csv(vulns)
    else:
        scan_assets, vuln_map = parse_generic_csv(vulns)

    # Build asset list: merge topology definitions with scan results
    assets_by_id: dict = {}
    for asset_data in asset_defs.values() if isinstance(asset_defs, dict) else asset_defs:
        if isinstance(asset_data, dict):
            asset = Asset.from_dict(asset_data)
            assets_by_id[asset.id] = asset

    for scan_asset in scan_assets:
        if scan_asset.id not in assets_by_id:
            assets_by_id[scan_asset.id] = scan_asset
        else:
            # Merge services
            existing = assets_by_id[scan_asset.id]
            for svc in scan_asset.services:
                if svc not in existing.services:
                    existing.services.append(svc)

    # Build graph
    builder = AttackGraphBuilder(
        topology=adjacency,
        assets=list(assets_by_id.values()),
        vulnerabilities=vuln_map,
    )
    graph = builder.build()

    # Export
    json_str = export_json(graph, output=output, include_scores=True)
    if output is None:
        click.echo(json_str)
    else:
        click.echo(f"Attack graph written to {output}")
        click.echo(f"  Nodes: {graph.node_count}, Edges: {graph.edge_count}")

    if graphml:
        export_graphml(graph, output=graphml)
        click.echo(f"GraphML export written to {graphml}")


@cli.command()
@click.argument("graph_file", type=click.Path(exists=True))
@click.option("--top", "-n", default=10, help="Number of top assets to show.")
def score(graph_file: str, top: int) -> None:
    """Score assets in an existing attack graph."""
    graph = _load_graph(graph_file)
    scorer = RiskScorer(graph)
    scorer.score_assets()

    click.echo(f"\nRisk Scores ({graph.node_count} assets, {graph.edge_count} attack paths):")
    click.echo("-" * 60)

    top_assets = scorer.highest_risk_assets(top_n=top)
    for entry in top_assets:
        click.echo(
            f"  {entry['asset_id']:20s}  Score: {entry['score']:6.2f}  "
            f"Criticality: {entry['criticality']:.1f}  Vulns: {entry['vuln_count']}"
        )


@cli.command()
@click.argument("graph_file", type=click.Path(exists=True))
@click.option("--target", "-t", required=True, help="Target asset ID.")
@click.option("--source", "-s", default=None, help="Source asset ID (optional).")
@click.option("--top", "-n", default=10, help="Number of top paths to show.")
def paths(graph_file: str, target: str, source: str, top: int) -> None:
    """Find and score attack paths to a target asset."""
    graph = _load_graph(graph_file)
    scorer = RiskScorer(graph)
    scored_paths = scorer.score_paths(target, source=source)

    click.echo(f"\nAttack Paths to '{target}':")
    click.echo("-" * 60)

    if not scored_paths:
        click.echo("  No paths found.")
        return

    for i, entry in enumerate(scored_paths[:top], 1):
        path_str = " -> ".join(entry["path"])
        click.echo(
            f"  {i}. Score: {entry['score']:6.2f}  "
            f"Prob: {entry['probability']:.4f}  "
            f"Hops: {entry['length']}  "
            f"Path: {path_str}"
        )


if __name__ == "__main__":
    cli()
