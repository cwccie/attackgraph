"""Tests for MITRE ATT&CK mapping."""

from __future__ import annotations

from attackgraph.mitre_mapping import MitreMapper
from attackgraph.models import Vulnerability


class TestMitreMapper:
    """Test CVE to ATT&CK technique mapping."""

    def setup_method(self):
        self.mapper = MitreMapper()

    def test_rce_maps_to_t1210(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0001",
            cvss=9.0,
            affected_service="smb/445",
            description="Remote code execution via SMB buffer overflow",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1210"

    def test_sqli_maps_to_t1190(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0002",
            cvss=8.0,
            affected_service="http/80",
            description="SQL injection in web application login form",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1190"

    def test_privesc_maps_to_t1068(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0003",
            cvss=7.5,
            affected_service="kernel",
            description="Local privilege escalation via kernel exploit",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1068"

    def test_default_creds_maps_to_t1078(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0004",
            cvss=6.0,
            affected_service="ssh/22",
            description="Default credentials allow unauthorized access",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1078"

    def test_vpn_maps_to_t1133(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0005",
            cvss=8.5,
            affected_service="vpn",
            description="Pulse Secure VPN authentication bypass",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1133"

    def test_service_based_http(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0006",
            cvss=5.0,
            affected_service="http/80",
            description="",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1190"

    def test_service_based_smb(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0007",
            cvss=5.0,
            affected_service="smb/445",
            description="",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1210"

    def test_service_based_rdp(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0008",
            cvss=5.0,
            affected_service="rdp/3389",
            description="",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1210"

    def test_service_based_mysql(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0009",
            cvss=5.0,
            affected_service="mysql/3306",
            description="",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1210"

    def test_default_mapping(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-0010",
            cvss=5.0,
            affected_service="unknown_service",
            description="",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1210"

    def test_map_multiple(self):
        vulns = [
            Vulnerability(
                cve_id="CVE-2024-0001",
                cvss=9.0,
                affected_service="http/80",
                description="SQL injection vulnerability",
            ),
            Vulnerability(
                cve_id="CVE-2024-0002",
                cvss=7.0,
                affected_service="ssh/22",
                description="Remote code execution in SSH daemon",
            ),
        ]
        result = self.mapper.map_vulnerabilities(vulns)
        assert len(result) == 2
        assert "CVE-2024-0001" in result
        assert "CVE-2024-0002" in result

    def test_get_technique_name(self):
        assert self.mapper.get_technique_name("T1190") == "Exploit Public-Facing Application"
        assert self.mapper.get_technique_name("T1210") == "Exploitation of Remote Services"

    def test_get_technique_name_unknown(self):
        assert self.mapper.get_technique_name("T9999") == "Unknown Technique"

    def test_get_all_techniques(self):
        techniques = self.mapper.get_all_techniques()
        assert len(techniques) >= 10
        assert "T1190" in techniques
        assert "T1210" in techniques

    def test_command_injection_maps_to_t1059(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-CMD",
            cvss=8.0,
            affected_service="http/80",
            description="OS command injection via user input",
        )
        result = self.mapper.map_vulnerability(vuln)
        # Could map to T1059 or T1190 since both have "command injection"
        assert result in ("T1059", "T1190")

    def test_xss_maps_to_t1190(self):
        vuln = Vulnerability(
            cve_id="CVE-2024-XSS",
            cvss=6.0,
            affected_service="http/80",
            description="Cross-site scripting in search field",
        )
        assert self.mapper.map_vulnerability(vuln) == "T1190"

    def test_custom_mapper(self):
        custom_map = {
            "T9001": {
                "name": "Custom Technique",
                "keywords": ["custom", "special"],
            }
        }
        mapper = MitreMapper(technique_map=custom_map)
        vuln = Vulnerability(
            cve_id="CVE-CUSTOM",
            cvss=5.0,
            affected_service="http/80",
            description="A custom special vulnerability",
        )
        assert mapper.map_vulnerability(vuln) == "T9001"
