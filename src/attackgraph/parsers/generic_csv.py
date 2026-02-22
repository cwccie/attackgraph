"""Parse generic vulnerability scan CSV files."""

from __future__ import annotations

import csv
import io
import logging
from pathlib import Path
from typing import Dict, List, Tuple, Union

from attackgraph.models import Asset, AttackVector, Vulnerability

logger = logging.getLogger(__name__)

# Expected columns in generic CSV format
REQUIRED_COLUMNS = {"ip", "cve_id", "cvss"}
OPTIONAL_COLUMNS = {
    "hostname",
    "os",
    "service",
    "port",
    "protocol",
    "attack_vector",
    "description",
    "criticality",
    "network_zone",
}


def parse_generic_csv(
    source: Union[str, Path, io.StringIO],
) -> Tuple[List[Asset], Dict[str, List[Vulnerability]]]:
    """Parse a generic vulnerability scan CSV.

    Expected columns:
    - ip (required): Host IP address
    - cve_id (required): CVE identifier
    - cvss (required): CVSS score
    - hostname (optional): Hostname
    - os (optional): Operating system
    - service (optional): Affected service (e.g., "http/80")
    - port (optional): Port number
    - protocol (optional): Protocol (tcp/udp)
    - attack_vector (optional): network/adjacent/local/physical
    - description (optional): Vulnerability description
    - criticality (optional): Asset criticality (0.0-1.0)
    - network_zone (optional): Network zone name

    Args:
        source: File path or StringIO object.

    Returns:
        Tuple of (assets, vulnerability mapping).

    Raises:
        ValueError: If required columns are missing.
    """
    if isinstance(source, (str, Path)):
        with open(source, "r", encoding="utf-8-sig") as f:
            content = f.read()
        reader = csv.DictReader(io.StringIO(content))
    else:
        reader = csv.DictReader(source)

    if reader.fieldnames is None:
        raise ValueError("CSV file appears to be empty")

    fields = {f.strip().lower() for f in reader.fieldnames}
    missing = REQUIRED_COLUMNS - fields
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    assets_by_ip: Dict[str, Asset] = {}
    vulns_by_asset: Dict[str, List[Vulnerability]] = {}

    for row in reader:
        # Normalize keys to lowercase
        row = {k.strip().lower(): v.strip() for k, v in row.items()}

        ip = row.get("ip", "").strip()
        cve_id = row.get("cve_id", "").strip()
        cvss_str = row.get("cvss", "0").strip()

        if not ip or not cve_id:
            continue

        try:
            cvss = float(cvss_str)
        except ValueError:
            logger.warning("Invalid CVSS value '%s' for %s, skipping", cvss_str, cve_id)
            continue

        if cvss <= 0.0:
            continue

        asset_id = ip.replace(".", "_")

        # Build service string
        service = row.get("service", "").strip()
        if not service:
            port = row.get("port", "").strip()
            protocol = row.get("protocol", "tcp").strip()
            if port:
                service = f"{protocol}/{port}"

        # Parse attack vector
        av_str = row.get("attack_vector", "network").strip().lower()
        try:
            attack_vector = AttackVector(av_str)
        except ValueError:
            attack_vector = AttackVector.NETWORK

        # Get or create asset
        if asset_id not in assets_by_ip:
            hostname = row.get("hostname", "").strip()
            os_name = row.get("os", "").strip()
            criticality_str = row.get("criticality", "0.5").strip()
            try:
                criticality = float(criticality_str)
            except ValueError:
                criticality = 0.5
            network_zone = row.get("network_zone", "default").strip()

            assets_by_ip[asset_id] = Asset(
                id=asset_id,
                ip=ip,
                hostname=hostname,
                os=os_name,
                criticality=min(max(criticality, 0.0), 1.0),
                network_zone=network_zone,
            )
            vulns_by_asset[asset_id] = []

        asset = assets_by_ip[asset_id]
        if service and service not in asset.services:
            asset.services.append(service)

        description = row.get("description", "").strip()

        vuln = Vulnerability(
            cve_id=cve_id,
            cvss=cvss,
            affected_service=service,
            attack_vector=attack_vector,
            description=description[:500],
        )

        existing_cves = {v.cve_id for v in vulns_by_asset[asset_id]}
        if cve_id not in existing_cves:
            vulns_by_asset[asset_id].append(vuln)

    assets = list(assets_by_ip.values())
    logger.info(
        "Parsed generic CSV: %d assets, %d total vulnerabilities",
        len(assets),
        sum(len(v) for v in vulns_by_asset.values()),
    )
    return assets, vulns_by_asset
