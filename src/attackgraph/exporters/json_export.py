"""Export attack graphs to JSON format."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, Union

from attackgraph.graph import AttackGraph
from attackgraph.scoring import RiskScorer

logger = logging.getLogger(__name__)


def export_json(
    graph: AttackGraph,
    output: Union[str, Path, None] = None,
    include_scores: bool = False,
    indent: int = 2,
) -> str:
    """Export an attack graph to JSON.

    Args:
        graph: The attack graph to export.
        output: Optional file path to write to. If None, returns JSON string.
        include_scores: If True, include risk scores in the output.
        indent: JSON indentation level.

    Returns:
        JSON string representation.
    """
    data: Dict[str, Any] = graph.to_dict()

    if include_scores:
        scorer = RiskScorer(graph)
        data["scores"] = {
            "asset_scores": scorer.score_assets(),
        }

    json_str = json.dumps(data, indent=indent, default=str)

    if output is not None:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json_str, encoding="utf-8")
        logger.info("Exported attack graph to JSON: %s", output_path)

    return json_str
