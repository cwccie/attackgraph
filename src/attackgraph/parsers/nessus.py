"""Parse Nessus CSV export files into Asset and Vulnerability objects."""

from __future__ import annotations

import csv
import io
import logging
from pathlib import Path
from typing import Dict, List, Tuple, Union

from attackgraph.models import Asset, AttackVector, Vulnerability

logger = logging.getLogger(__name__)

# Nessus CSV column names (standard export)
NESSUS_COLUMNS = {
    "host": "Host",
    "ip": "IP",  # Sometimes "Host" is the IP
    "port": "Port",
    "protocol": "Protocol",
    "name": "Name",
    "synopsis": "Synopsis",
    "description": "Description",
    "solution": "Solution",
    "risk": "Risk",
    "cvss": "CVSS v3.0 Base Score",
    "cvss_v2": "CVSS v2.0 Base Score",
    "cve": "CVE",
    "plugin_id": "Plugin ID",
}

# Risk level to fallback CVSS mapping
RISK_CVSS_MAP = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 3.0,
    "none": 0.0,
}


def _parse_attack_vector(description: str) -> AttackVector:
    """Infer attack vector from Nessus description text."""
    desc_lower = description.lower()
    if any(kw in desc_lower for kw in ["local", "privilege escalation", "locally"]):
        return AttackVector.LOCAL
    if any(kw in desc_lower for kw in ["adjacent", "same network segment"]):
        return AttackVector.ADJACENT
    if any(kw in desc_lower for kw in ["physical access"]):
        return AttackVector.PHYSICAL
    return AttackVector.NETWORK


def parse_nessus_csv(
    source: Union[str, Path, io.StringIO],
) -> Tuple[List[Asset], Dict[str, List[Vulnerability]]]:
    """Parse a Nessus CSV export into assets and vulnerabilities.

    Handles the standard Nessus CSV export format. Groups vulnerabilities
    by host IP address.

    Args:
        source: File path or StringIO object containing Nessus CSV data.

    Returns:
        Tuple of (list of Assets, dict mapping asset IDs to vulnerability lists).
    """
    if isinstance(source, (str, Path)):
        with open(source, "r", encoding="utf-8-sig") as f:
            content = f.read()
        reader = csv.DictReader(io.StringIO(content))
    else:
        reader = csv.DictReader(source)

    assets_by_ip: Dict[str, Asset] = {}
    vulns_by_asset: Dict[str, List[Vulnerability]] = {}

    for row in reader:
        # Extract IP — try multiple column names
        ip = (
            row.get("IP", "")
            or row.get("Host", "")
            or row.get("host", "")
            or row.get("ip", "")
        ).strip()
        if not ip:
            continue

        # Get or create asset
        asset_id = ip.replace(".", "_")
        if asset_id not in assets_by_ip:
            hostname = row.get("Host", row.get("host", ip))
            if hostname == ip:
                hostname = ""
            assets_by_ip[asset_id] = Asset(
                id=asset_id,
                ip=ip,
                hostname=hostname,
            )
            vulns_by_asset[asset_id] = []

        asset = assets_by_ip[asset_id]

        # Extract port/service
        port = row.get("Port", row.get("port", "0")).strip()
        protocol = row.get("Protocol", row.get("protocol", "tcp")).strip()
        service_str = f"{protocol}/{port}" if port and port != "0" else ""
        if service_str and service_str not in asset.services:
            asset.services.append(service_str)

        # Extract CVE
        cve = row.get("CVE", row.get("cve", "")).strip()
        if not cve:
            # Use plugin ID as identifier if no CVE
            plugin_id = row.get("Plugin ID", row.get("plugin_id", "")).strip()
            if not plugin_id:
                continue
            cve = f"NESSUS-{plugin_id}"

        # Extract CVSS score
        cvss_str = (
            row.get("CVSS v3.0 Base Score", "")
            or row.get("CVSS v2.0 Base Score", "")
            or row.get("cvss", "")
            or row.get("CVSS", "")
        ).strip()

        if cvss_str:
            try:
                cvss = float(cvss_str)
            except ValueError:
                cvss = 0.0
        else:
            # Fallback to risk level
            risk = row.get("Risk", row.get("risk", "none")).strip().lower()
            cvss = RISK_CVSS_MAP.get(risk, 0.0)

        if cvss <= 0.0:
            continue  # Skip informational findings

        # Extract description
        description = (
            row.get("Synopsis", "")
            or row.get("Description", "")
            or row.get("Name", "")
            or row.get("description", "")
            or row.get("name", "")
            or ""
        ).strip()

        # Determine attack vector
        full_desc = f"{description} {row.get('Description', '')}".strip()
        attack_vector = _parse_attack_vector(full_desc)

        vuln = Vulnerability(
            cve_id=cve,
            cvss=cvss,
            affected_service=service_str,
            attack_vector=attack_vector,
            description=description[:500],  # Truncate long descriptions
        )

        # Avoid duplicate CVEs per asset
        existing_cves = {v.cve_id for v in vulns_by_asset[asset_id]}
        if cve not in existing_cves:
            vulns_by_asset[asset_id].append(vuln)

    assets = list(assets_by_ip.values())
    logger.info(
        "Parsed Nessus CSV: %d assets, %d total vulnerabilities",
        len(assets),
        sum(len(v) for v in vulns_by_asset.values()),
    )
    return assets, vulns_by_asset
