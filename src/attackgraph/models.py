"""Core data models for attack graph construction."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import List

logger = logging.getLogger(__name__)


class AttackVector(Enum):
    """CVSS v3 attack vector values."""

    NETWORK = "network"
    ADJACENT = "adjacent"
    LOCAL = "local"
    PHYSICAL = "physical"


@dataclass
class Vulnerability:
    """A vulnerability discovered on an asset.

    Attributes:
        cve_id: CVE identifier (e.g., CVE-2024-1234).
        cvss: CVSS v3 base score (0.0-10.0).
        affected_service: Service or port this vulnerability affects.
        attack_vector: CVSS attack vector classification.
        description: Optional human-readable description.
    """

    cve_id: str
    cvss: float
    affected_service: str
    attack_vector: AttackVector = AttackVector.NETWORK
    description: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.cvss <= 10.0:
            raise ValueError(f"CVSS score must be 0.0-10.0, got {self.cvss}")
        if isinstance(self.attack_vector, str):
            self.attack_vector = AttackVector(self.attack_vector.lower())

    def to_dict(self) -> dict:
        """Serialize to dictionary."""
        return {
            "cve_id": self.cve_id,
            "cvss": self.cvss,
            "affected_service": self.affected_service,
            "attack_vector": self.attack_vector.value,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Vulnerability:
        """Deserialize from dictionary."""
        return cls(
            cve_id=data["cve_id"],
            cvss=float(data["cvss"]),
            affected_service=data["affected_service"],
            attack_vector=AttackVector(data.get("attack_vector", "network")),
            description=data.get("description", ""),
        )


@dataclass
class Asset:
    """A network asset (host, device, server).

    Attributes:
        id: Unique identifier for this asset.
        ip: IP address.
        hostname: Human-readable hostname.
        os: Operating system description.
        services: List of running services/ports (e.g., ["http/80", "ssh/22"]).
        vulns: List of vulnerabilities on this asset.
        criticality: Asset criticality weight (0.0-1.0). Higher = more important.
        network_zone: Network zone or segment this asset belongs to.
    """

    id: str
    ip: str
    hostname: str = ""
    os: str = ""
    services: List[str] = field(default_factory=list)
    vulns: List[Vulnerability] = field(default_factory=list)
    criticality: float = 0.5
    network_zone: str = "default"

    def __post_init__(self) -> None:
        if not 0.0 <= self.criticality <= 1.0:
            raise ValueError(f"Criticality must be 0.0-1.0, got {self.criticality}")

    def has_service(self, service: str) -> bool:
        """Check if this asset runs a given service (case-insensitive prefix match)."""
        service_lower = service.lower()
        for svc in self.services:
            if svc.lower().startswith(service_lower) or service_lower in svc.lower():
                return True
        return False

    def to_dict(self) -> dict:
        """Serialize to dictionary."""
        return {
            "id": self.id,
            "ip": self.ip,
            "hostname": self.hostname,
            "os": self.os,
            "services": list(self.services),
            "vulns": [v.to_dict() for v in self.vulns],
            "criticality": self.criticality,
            "network_zone": self.network_zone,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Asset:
        """Deserialize from dictionary."""
        vulns = [Vulnerability.from_dict(v) for v in data.get("vulns", [])]
        return cls(
            id=data["id"],
            ip=data["ip"],
            hostname=data.get("hostname", ""),
            os=data.get("os", ""),
            services=data.get("services", []),
            vulns=vulns,
            criticality=data.get("criticality", 0.5),
            network_zone=data.get("network_zone", "default"),
        )


@dataclass
class AttackStep:
    """A single step in an attack path — an edge in the attack graph.

    Attributes:
        source_asset: ID of the asset the attacker is pivoting from.
        target_asset: ID of the asset being attacked.
        vulnerability: The vulnerability being exploited.
        technique_id: MITRE ATT&CK technique ID (e.g., T1210).
        probability: Estimated probability of successful exploitation (0.0-1.0).
    """

    source_asset: str
    target_asset: str
    vulnerability: Vulnerability
    technique_id: str = ""
    probability: float = 0.5

    def __post_init__(self) -> None:
        if not 0.0 <= self.probability <= 1.0:
            raise ValueError(f"Probability must be 0.0-1.0, got {self.probability}")

    def to_dict(self) -> dict:
        """Serialize to dictionary."""
        return {
            "source_asset": self.source_asset,
            "target_asset": self.target_asset,
            "vulnerability": self.vulnerability.to_dict(),
            "technique_id": self.technique_id,
            "probability": self.probability,
        }

    @classmethod
    def from_dict(cls, data: dict) -> AttackStep:
        """Deserialize from dictionary."""
        return cls(
            source_asset=data["source_asset"],
            target_asset=data["target_asset"],
            vulnerability=Vulnerability.from_dict(data["vulnerability"]),
            technique_id=data.get("technique_id", ""),
            probability=data.get("probability", 0.5),
        )
