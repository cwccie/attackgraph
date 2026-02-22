"""Tests for vulnerability scan parsers."""

from __future__ import annotations

import io

import pytest

from attackgraph.models import AttackVector
from attackgraph.parsers.generic_csv import parse_generic_csv
from attackgraph.parsers.nessus import parse_nessus_csv


class TestGenericCSVParser:
    """Test generic CSV parser."""

    def test_parse_basic(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss,service,description\n"
            "10.0.0.1,CVE-2024-0001,8.0,http/80,Web server RCE\n"
            "10.0.0.1,CVE-2024-0002,6.5,ssh/22,SSH weak auth\n"
            "10.0.0.2,CVE-2024-0003,9.0,mysql/3306,MySQL overflow\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert len(assets) == 2
        assert len(vulns) == 2
        assert len(vulns["10_0_0_1"]) == 2
        assert len(vulns["10_0_0_2"]) == 1

    def test_parse_with_attack_vector(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss,service,attack_vector\n"
            "10.0.0.1,CVE-2024-0001,7.0,ssh/22,local\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert vulns["10_0_0_1"][0].attack_vector == AttackVector.LOCAL

    def test_parse_with_asset_metadata(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss,hostname,os,criticality,network_zone,service\n"
            "10.0.0.1,CVE-2024-0001,7.0,web-01,Ubuntu,0.8,dmz,http/80\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert assets[0].hostname == "web-01"
        assert assets[0].os == "Ubuntu"
        assert assets[0].criticality == 0.8
        assert assets[0].network_zone == "dmz"

    def test_parse_skips_zero_cvss(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss\n"
            "10.0.0.1,CVE-2024-0001,0.0\n"
            "10.0.0.1,CVE-2024-0002,7.0\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert len(vulns["10_0_0_1"]) == 1

    def test_parse_deduplicates_cves(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss\n"
            "10.0.0.1,CVE-2024-0001,7.0\n"
            "10.0.0.1,CVE-2024-0001,7.0\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert len(vulns["10_0_0_1"]) == 1

    def test_parse_port_protocol_columns(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss,port,protocol\n"
            "10.0.0.1,CVE-2024-0001,7.0,80,tcp\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert "tcp/80" in assets[0].services

    def test_missing_required_columns(self):
        csv_data = io.StringIO("hostname,description\nweb-01,Some vuln\n")
        with pytest.raises(ValueError, match="Missing required columns"):
            parse_generic_csv(csv_data)

    def test_empty_csv(self):
        csv_data = io.StringIO("")
        with pytest.raises(ValueError, match="empty"):
            parse_generic_csv(csv_data)

    def test_invalid_cvss_skipped(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss\n"
            "10.0.0.1,CVE-2024-0001,not_a_number\n"
            "10.0.0.1,CVE-2024-0002,7.0\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert len(vulns["10_0_0_1"]) == 1

    def test_services_accumulated(self):
        csv_data = io.StringIO(
            "ip,cve_id,cvss,service\n"
            "10.0.0.1,CVE-2024-0001,7.0,http/80\n"
            "10.0.0.1,CVE-2024-0002,6.0,ssh/22\n"
        )
        assets, vulns = parse_generic_csv(csv_data)
        assert "http/80" in assets[0].services
        assert "ssh/22" in assets[0].services


class TestNessusCSVParser:
    """Test Nessus CSV parser."""

    def test_parse_basic(self):
        csv_data = io.StringIO(
            "IP,Port,Protocol,CVE,CVSS v3.0 Base Score,Synopsis,Risk\n"
            "10.0.0.1,80,tcp,CVE-2024-0001,8.0,Web server RCE,High\n"
            "10.0.0.1,22,tcp,CVE-2024-0002,6.5,SSH vuln,Medium\n"
            "10.0.0.2,3306,tcp,CVE-2024-0003,9.0,MySQL overflow,Critical\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        assert len(assets) == 2
        assert len(vulns["10_0_0_1"]) == 2
        assert len(vulns["10_0_0_2"]) == 1

    def test_parse_service_extraction(self):
        csv_data = io.StringIO(
            "IP,Port,Protocol,CVE,CVSS v3.0 Base Score,Synopsis,Risk\n"
            "10.0.0.1,443,tcp,CVE-2024-0001,7.0,HTTPS vuln,High\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        assert "tcp/443" in assets[0].services

    def test_parse_risk_fallback_cvss(self):
        """When no CVSS score, use Risk level."""
        csv_data = io.StringIO(
            "IP,Port,Protocol,CVE,Risk,Synopsis\n"
            "10.0.0.1,80,tcp,CVE-2024-0001,Critical,Critical vuln\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        assert vulns["10_0_0_1"][0].cvss == 9.5

    def test_parse_plugin_id_fallback(self):
        """When no CVE, use Nessus Plugin ID."""
        csv_data = io.StringIO(
            "IP,Port,Protocol,Plugin ID,CVSS v3.0 Base Score,Synopsis,Risk\n"
            "10.0.0.1,80,tcp,12345,7.0,Some finding,High\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        assert vulns["10_0_0_1"][0].cve_id == "NESSUS-12345"

    def test_parse_skips_informational(self):
        csv_data = io.StringIO(
            "IP,Port,Protocol,CVE,Risk,Synopsis\n"
            "10.0.0.1,80,tcp,,None,Informational finding\n"
            "10.0.0.1,80,tcp,CVE-2024-0001,High,Real vuln\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        # The informational finding (no CVE, Risk=None) should be skipped
        assert len(vulns.get("10_0_0_1", [])) == 1

    def test_parse_deduplicates(self):
        csv_data = io.StringIO(
            "IP,Port,Protocol,CVE,CVSS v3.0 Base Score,Synopsis,Risk\n"
            "10.0.0.1,80,tcp,CVE-2024-0001,8.0,Vuln 1,High\n"
            "10.0.0.1,80,tcp,CVE-2024-0001,8.0,Vuln 1 dupe,High\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        assert len(vulns["10_0_0_1"]) == 1

    def test_attack_vector_inference(self):
        csv_data = io.StringIO(
            "IP,Port,Protocol,CVE,CVSS v3.0 Base Score,Synopsis,Description,Risk\n"
            "10.0.0.1,22,tcp,CVE-2024-LOCAL,7.0,Priv esc,Local privilege escalation,High\n"
        )
        assets, vulns = parse_nessus_csv(csv_data)
        assert vulns["10_0_0_1"][0].attack_vector == AttackVector.LOCAL
