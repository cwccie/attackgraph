"""Tests for data models."""

from __future__ import annotations

import pytest

from attackgraph.models import Asset, AttackStep, AttackVector, Vulnerability


class TestVulnerability:
    """Tests for Vulnerability model."""

    def test_create_basic(self):
        v = Vulnerability(cve_id="CVE-2024-0001", cvss=7.5, affected_service="http/80")
        assert v.cve_id == "CVE-2024-0001"
        assert v.cvss == 7.5
        assert v.attack_vector == AttackVector.NETWORK

    def test_cvss_validation_low(self):
        with pytest.raises(ValueError, match="CVSS score must be 0.0-10.0"):
            Vulnerability(cve_id="CVE-2024-0001", cvss=-1.0, affected_service="http/80")

    def test_cvss_validation_high(self):
        with pytest.raises(ValueError, match="CVSS score must be 0.0-10.0"):
            Vulnerability(cve_id="CVE-2024-0001", cvss=11.0, affected_service="http/80")

    def test_cvss_boundary_zero(self):
        v = Vulnerability(cve_id="CVE-2024-0001", cvss=0.0, affected_service="http/80")
        assert v.cvss == 0.0

    def test_cvss_boundary_ten(self):
        v = Vulnerability(cve_id="CVE-2024-0001", cvss=10.0, affected_service="http/80")
        assert v.cvss == 10.0

    def test_attack_vector_string_coercion(self):
        v = Vulnerability(
            cve_id="CVE-2024-0001",
            cvss=5.0,
            affected_service="ssh/22",
            attack_vector="local",
        )
        assert v.attack_vector == AttackVector.LOCAL

    def test_attack_vector_string_coercion_uppercase(self):
        v = Vulnerability(
            cve_id="CVE-2024-0001",
            cvss=5.0,
            affected_service="ssh/22",
            attack_vector="NETWORK",
        )
        assert v.attack_vector == AttackVector.NETWORK

    def test_to_dict(self, rce_vuln: Vulnerability):
        d = rce_vuln.to_dict()
        assert d["cve_id"] == "CVE-2024-1001"
        assert d["cvss"] == 9.8
        assert d["attack_vector"] == "network"
        assert "description" in d

    def test_from_dict(self):
        data = {
            "cve_id": "CVE-2024-9999",
            "cvss": 6.0,
            "affected_service": "ftp/21",
            "attack_vector": "adjacent",
            "description": "FTP buffer overflow",
        }
        v = Vulnerability.from_dict(data)
        assert v.cve_id == "CVE-2024-9999"
        assert v.attack_vector == AttackVector.ADJACENT

    def test_roundtrip_serialization(self, rce_vuln: Vulnerability):
        d = rce_vuln.to_dict()
        v2 = Vulnerability.from_dict(d)
        assert v2.cve_id == rce_vuln.cve_id
        assert v2.cvss == rce_vuln.cvss
        assert v2.attack_vector == rce_vuln.attack_vector


class TestAsset:
    """Tests for Asset model."""

    def test_create_basic(self):
        a = Asset(id="test", ip="10.0.0.1")
        assert a.id == "test"
        assert a.ip == "10.0.0.1"
        assert a.criticality == 0.5
        assert a.network_zone == "default"

    def test_criticality_validation_low(self):
        with pytest.raises(ValueError, match="Criticality must be 0.0-1.0"):
            Asset(id="test", ip="10.0.0.1", criticality=-0.1)

    def test_criticality_validation_high(self):
        with pytest.raises(ValueError, match="Criticality must be 0.0-1.0"):
            Asset(id="test", ip="10.0.0.1", criticality=1.5)

    def test_has_service_exact(self, webserver_asset: Asset):
        assert webserver_asset.has_service("http/80")

    def test_has_service_prefix(self, webserver_asset: Asset):
        assert webserver_asset.has_service("http")

    def test_has_service_case_insensitive(self, webserver_asset: Asset):
        assert webserver_asset.has_service("HTTP")

    def test_has_service_missing(self, webserver_asset: Asset):
        assert not webserver_asset.has_service("mysql")

    def test_to_dict(self, firewall_asset: Asset):
        d = firewall_asset.to_dict()
        assert d["id"] == "firewall"
        assert d["ip"] == "10.0.0.1"
        assert d["criticality"] == 0.9
        assert "http/443" in d["services"]

    def test_from_dict(self):
        data = {
            "id": "srv1",
            "ip": "192.168.1.1",
            "hostname": "server-1",
            "os": "CentOS 8",
            "services": ["http/80"],
            "vulns": [
                {"cve_id": "CVE-2024-0001", "cvss": 5.0, "affected_service": "http/80"}
            ],
            "criticality": 0.8,
            "network_zone": "dmz",
        }
        a = Asset.from_dict(data)
        assert a.id == "srv1"
        assert len(a.vulns) == 1
        assert a.vulns[0].cve_id == "CVE-2024-0001"

    def test_roundtrip_serialization(self, webserver_asset: Asset):
        d = webserver_asset.to_dict()
        a2 = Asset.from_dict(d)
        assert a2.id == webserver_asset.id
        assert a2.ip == webserver_asset.ip
        assert len(a2.vulns) == len(webserver_asset.vulns)


class TestAttackStep:
    """Tests for AttackStep model."""

    def test_create_basic(self, rce_vuln: Vulnerability):
        step = AttackStep(
            source_asset="a1",
            target_asset="a2",
            vulnerability=rce_vuln,
        )
        assert step.source_asset == "a1"
        assert step.target_asset == "a2"
        assert step.probability == 0.5

    def test_probability_validation_low(self, rce_vuln: Vulnerability):
        with pytest.raises(ValueError, match="Probability must be 0.0-1.0"):
            AttackStep(
                source_asset="a1",
                target_asset="a2",
                vulnerability=rce_vuln,
                probability=-0.1,
            )

    def test_probability_validation_high(self, rce_vuln: Vulnerability):
        with pytest.raises(ValueError, match="Probability must be 0.0-1.0"):
            AttackStep(
                source_asset="a1",
                target_asset="a2",
                vulnerability=rce_vuln,
                probability=1.5,
            )

    def test_to_dict(self, rce_vuln: Vulnerability):
        step = AttackStep(
            source_asset="a1",
            target_asset="a2",
            vulnerability=rce_vuln,
            technique_id="T1210",
            probability=0.9,
        )
        d = step.to_dict()
        assert d["source_asset"] == "a1"
        assert d["technique_id"] == "T1210"
        assert d["probability"] == 0.9
        assert d["vulnerability"]["cve_id"] == "CVE-2024-1001"

    def test_roundtrip_serialization(self, rce_vuln: Vulnerability):
        step = AttackStep(
            source_asset="fw",
            target_asset="web",
            vulnerability=rce_vuln,
            technique_id="T1190",
            probability=0.85,
        )
        d = step.to_dict()
        step2 = AttackStep.from_dict(d)
        assert step2.source_asset == step.source_asset
        assert step2.technique_id == step.technique_id
        assert step2.probability == step.probability


class TestAttackVector:
    """Tests for AttackVector enum."""

    def test_all_values(self):
        assert AttackVector.NETWORK.value == "network"
        assert AttackVector.ADJACENT.value == "adjacent"
        assert AttackVector.LOCAL.value == "local"
        assert AttackVector.PHYSICAL.value == "physical"

    def test_from_string(self):
        assert AttackVector("network") == AttackVector.NETWORK
        assert AttackVector("local") == AttackVector.LOCAL
