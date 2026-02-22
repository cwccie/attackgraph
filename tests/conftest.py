"""Shared test fixtures: sample topology (5 assets) and vulnerability fixtures."""

from __future__ import annotations

import pytest

from attackgraph.builder import AttackGraphBuilder
from attackgraph.graph import AttackGraph
from attackgraph.models import Asset, AttackStep, AttackVector, Vulnerability

# ──────────────────────────────────────────────────
# Vulnerability Fixtures
# ──────────────────────────────────────────────────


@pytest.fixture
def rce_vuln() -> Vulnerability:
    """Remote code execution on web service."""
    return Vulnerability(
        cve_id="CVE-2024-1001",
        cvss=9.8,
        affected_service="http/80",
        attack_vector=AttackVector.NETWORK,
        description="Remote code execution via buffer overflow in HTTP server",
    )


@pytest.fixture
def sqli_vuln() -> Vulnerability:
    """SQL injection vulnerability."""
    return Vulnerability(
        cve_id="CVE-2024-1002",
        cvss=8.5,
        affected_service="http/443",
        attack_vector=AttackVector.NETWORK,
        description="SQL injection in login form allows data exfiltration",
    )


@pytest.fixture
def privesc_vuln() -> Vulnerability:
    """Local privilege escalation."""
    return Vulnerability(
        cve_id="CVE-2024-1003",
        cvss=7.8,
        affected_service="ssh/22",
        attack_vector=AttackVector.LOCAL,
        description="Local privilege escalation via kernel exploit",
    )


@pytest.fixture
def smb_vuln() -> Vulnerability:
    """SMB remote code execution."""
    return Vulnerability(
        cve_id="CVE-2024-1004",
        cvss=9.0,
        affected_service="smb/445",
        attack_vector=AttackVector.NETWORK,
        description="Remote code execution via SMB protocol vulnerability",
    )


@pytest.fixture
def rdp_vuln() -> Vulnerability:
    """RDP vulnerability."""
    return Vulnerability(
        cve_id="CVE-2024-1005",
        cvss=8.1,
        affected_service="rdp/3389",
        attack_vector=AttackVector.NETWORK,
        description="Remote code execution in RDP service",
    )


@pytest.fixture
def weak_cred_vuln() -> Vulnerability:
    """Default credentials."""
    return Vulnerability(
        cve_id="CVE-2024-1006",
        cvss=6.5,
        affected_service="ssh/22",
        attack_vector=AttackVector.NETWORK,
        description="Default credentials allow unauthorized access",
    )


@pytest.fixture
def db_vuln() -> Vulnerability:
    """Database vulnerability."""
    return Vulnerability(
        cve_id="CVE-2024-1007",
        cvss=9.1,
        affected_service="mysql/3306",
        attack_vector=AttackVector.NETWORK,
        description="Remote code execution in MySQL server",
    )


# ──────────────────────────────────────────────────
# Asset Fixtures (5-asset topology)
# ──────────────────────────────────────────────────


@pytest.fixture
def firewall_asset() -> Asset:
    """Perimeter firewall."""
    return Asset(
        id="firewall",
        ip="10.0.0.1",
        hostname="fw-01",
        os="PAN-OS",
        services=["http/443", "ssh/22"],
        criticality=0.9,
        network_zone="dmz",
    )


@pytest.fixture
def webserver_asset(rce_vuln: Vulnerability, sqli_vuln: Vulnerability) -> Asset:
    """Public-facing web server."""
    return Asset(
        id="webserver",
        ip="10.0.1.10",
        hostname="web-01",
        os="Ubuntu 22.04",
        services=["http/80", "http/443", "ssh/22"],
        vulns=[rce_vuln, sqli_vuln],
        criticality=0.7,
        network_zone="dmz",
    )


@pytest.fixture
def appserver_asset(privesc_vuln: Vulnerability, smb_vuln: Vulnerability) -> Asset:
    """Internal application server."""
    return Asset(
        id="appserver",
        ip="10.0.2.20",
        hostname="app-01",
        os="Windows Server 2022",
        services=["http/8080", "smb/445", "ssh/22", "rdp/3389"],
        vulns=[privesc_vuln, smb_vuln],
        criticality=0.8,
        network_zone="internal",
    )


@pytest.fixture
def database_asset(db_vuln: Vulnerability) -> Asset:
    """Internal database server."""
    return Asset(
        id="database",
        ip="10.0.2.30",
        hostname="db-01",
        os="Ubuntu 22.04",
        services=["mysql/3306", "ssh/22"],
        vulns=[db_vuln],
        criticality=1.0,
        network_zone="internal",
    )


@pytest.fixture
def workstation_asset(weak_cred_vuln: Vulnerability, rdp_vuln: Vulnerability) -> Asset:
    """Employee workstation."""
    return Asset(
        id="workstation",
        ip="10.0.3.50",
        hostname="ws-01",
        os="Windows 11",
        services=["rdp/3389", "ssh/22", "smb/445"],
        vulns=[weak_cred_vuln, rdp_vuln],
        criticality=0.3,
        network_zone="corporate",
    )


@pytest.fixture
def all_assets(
    firewall_asset: Asset,
    webserver_asset: Asset,
    appserver_asset: Asset,
    database_asset: Asset,
    workstation_asset: Asset,
) -> list:
    """All 5 assets in the sample topology."""
    return [firewall_asset, webserver_asset, appserver_asset, database_asset, workstation_asset]


# ──────────────────────────────────────────────────
# Topology Fixture
# ──────────────────────────────────────────────────


@pytest.fixture
def sample_topology() -> dict:
    """Network topology adjacency map.

    firewall -> webserver (DMZ ingress)
    webserver -> appserver (DMZ to internal)
    appserver -> database (internal lateral)
    appserver -> workstation (internal lateral)
    webserver -> workstation (DMZ to corporate)
    workstation -> appserver (corporate to internal)
    """
    return {
        "firewall": ["webserver"],
        "webserver": ["appserver", "workstation"],
        "appserver": ["database", "workstation"],
        "workstation": ["appserver"],
    }


# ──────────────────────────────────────────────────
# Built Graph Fixtures
# ──────────────────────────────────────────────────


@pytest.fixture
def sample_graph(all_assets: list, sample_topology: dict) -> AttackGraph:
    """Pre-built attack graph from the 5-asset topology."""
    builder = AttackGraphBuilder(
        topology=sample_topology,
        assets=all_assets,
    )
    return builder.build()


@pytest.fixture
def simple_graph() -> AttackGraph:
    """Minimal 3-node attack graph for unit tests."""
    graph = AttackGraph()

    a1 = Asset(id="a1", ip="1.1.1.1", services=["http/80"])
    a2 = Asset(
        id="a2",
        ip="2.2.2.2",
        services=["http/80"],
        vulns=[
            Vulnerability(
                cve_id="CVE-2024-0001",
                cvss=8.0,
                affected_service="http/80",
                attack_vector=AttackVector.NETWORK,
            )
        ],
    )
    a3 = Asset(
        id="a3",
        ip="3.3.3.3",
        services=["ssh/22"],
        criticality=1.0,
        vulns=[
            Vulnerability(
                cve_id="CVE-2024-0002",
                cvss=9.0,
                affected_service="ssh/22",
                attack_vector=AttackVector.NETWORK,
            )
        ],
    )

    graph.add_asset(a1)
    graph.add_asset(a2)
    graph.add_asset(a3)

    step1 = AttackStep(
        source_asset="a1",
        target_asset="a2",
        vulnerability=a2.vulns[0],
        technique_id="T1190",
        probability=0.8,
    )
    step2 = AttackStep(
        source_asset="a2",
        target_asset="a3",
        vulnerability=a3.vulns[0],
        technique_id="T1210",
        probability=0.7,
    )

    graph.add_attack_path(step1)
    graph.add_attack_path(step2)

    return graph
