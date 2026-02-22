"""Map CVEs and attack steps to MITRE ATT&CK techniques using heuristics."""

from __future__ import annotations

import logging
from typing import Dict, List, Optional

from attackgraph.models import Vulnerability

logger = logging.getLogger(__name__)

# MITRE ATT&CK technique mappings based on vulnerability type heuristics
TECHNIQUE_MAP: Dict[str, Dict[str, str]] = {
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "keywords": ["sqli", "sql injection", "xss", "cross-site", "injection",
                      "web application", "http", "deserialization", "ssrf",
                      "command injection", "path traversal", "lfi", "rfi"],
    },
    "T1210": {
        "name": "Exploitation of Remote Services",
        "keywords": ["rce", "remote code execution", "remote command",
                      "buffer overflow", "heap overflow", "stack overflow",
                      "use after free", "smb", "rdp", "ssh", "vnc",
                      "remote exploit", "network service"],
    },
    "T1068": {
        "name": "Exploitation for Privilege Escalation",
        "keywords": ["privilege escalation", "privesc", "local privilege",
                      "elevation of privilege", "setuid", "sudo",
                      "kernel exploit", "root access", "admin access"],
    },
    "T1078": {
        "name": "Valid Accounts",
        "keywords": ["default credentials", "hardcoded password", "weak password",
                      "credential", "authentication bypass", "auth bypass",
                      "default password", "brute force"],
    },
    "T1133": {
        "name": "External Remote Services",
        "keywords": ["vpn", "citrix", "pulse secure", "fortinet",
                      "remote access", "gateway", "sslvpn"],
    },
    "T1211": {
        "name": "Exploitation for Defense Evasion",
        "keywords": ["evasion", "bypass", "sandbox escape", "av bypass",
                      "antivirus bypass", "edr bypass", "waf bypass"],
    },
    "T1203": {
        "name": "Exploitation for Client Execution",
        "keywords": ["client-side", "browser exploit", "pdf exploit",
                      "office exploit", "macro", "phishing", "drive-by"],
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "keywords": ["command injection", "os command", "shell injection",
                      "code injection", "eval injection", "template injection"],
    },
    "T1021": {
        "name": "Remote Services",
        "keywords": ["lateral movement", "pass the hash", "psexec",
                      "wmi", "winrm", "dcom"],
    },
    "T1505": {
        "name": "Server Software Component",
        "keywords": ["webshell", "web shell", "backdoor", "implant",
                      "trojan", "malware"],
    },
}

# Service-to-technique mapping for when description is insufficient
SERVICE_TECHNIQUE_MAP: Dict[str, str] = {
    "http": "T1190",
    "https": "T1190",
    "web": "T1190",
    "smb": "T1210",
    "rdp": "T1210",
    "ssh": "T1210",
    "vnc": "T1210",
    "ftp": "T1210",
    "telnet": "T1210",
    "mysql": "T1210",
    "mssql": "T1210",
    "postgres": "T1210",
    "oracle": "T1210",
    "vpn": "T1133",
    "sslvpn": "T1133",
}


class MitreMapper:
    """Map vulnerabilities and attack steps to MITRE ATT&CK technique IDs.

    Uses keyword heuristics on CVE descriptions and affected service names
    to assign the most likely ATT&CK technique.
    """

    def __init__(
        self,
        technique_map: Optional[Dict[str, Dict[str, str]]] = None,
        service_map: Optional[Dict[str, str]] = None,
    ) -> None:
        self._technique_map = technique_map or TECHNIQUE_MAP
        self._service_map = service_map or SERVICE_TECHNIQUE_MAP

    def map_vulnerability(self, vuln: Vulnerability) -> str:
        """Map a single vulnerability to a MITRE ATT&CK technique ID.

        Priority:
        1. Keyword matching on CVE description
        2. Service-based mapping
        3. Default to T1210 (Exploitation of Remote Services)

        Args:
            vuln: The vulnerability to map.

        Returns:
            MITRE ATT&CK technique ID (e.g., "T1210").
        """
        # Try description-based matching
        if vuln.description:
            technique = self._match_description(vuln.description)
            if technique:
                logger.debug(
                    "Mapped %s to %s via description", vuln.cve_id, technique
                )
                return technique

        # Try CVE ID pattern matching
        technique = self._match_cve_id(vuln.cve_id)
        if technique:
            logger.debug("Mapped %s to %s via CVE ID", vuln.cve_id, technique)
            return technique

        # Try service-based mapping
        if vuln.affected_service:
            technique = self._match_service(vuln.affected_service)
            if technique:
                logger.debug(
                    "Mapped %s to %s via service '%s'",
                    vuln.cve_id,
                    technique,
                    vuln.affected_service,
                )
                return technique

        # Default
        logger.debug("Mapped %s to T1210 (default)", vuln.cve_id)
        return "T1210"

    def map_vulnerabilities(self, vulns: List[Vulnerability]) -> Dict[str, str]:
        """Map multiple vulnerabilities to technique IDs.

        Args:
            vulns: List of vulnerabilities.

        Returns:
            Dict mapping CVE IDs to technique IDs.
        """
        return {v.cve_id: self.map_vulnerability(v) for v in vulns}

    def get_technique_name(self, technique_id: str) -> str:
        """Get the human-readable name for a technique ID.

        Args:
            technique_id: MITRE ATT&CK technique ID.

        Returns:
            Technique name or "Unknown Technique".
        """
        if technique_id in self._technique_map:
            return self._technique_map[technique_id]["name"]
        return "Unknown Technique"

    def _match_description(self, description: str) -> Optional[str]:
        """Match a CVE description against technique keywords.

        Returns the technique with the most keyword matches.
        """
        desc_lower = description.lower()
        best_technique: Optional[str] = None
        best_count = 0

        for technique_id, info in self._technique_map.items():
            count = sum(1 for kw in info["keywords"] if kw in desc_lower)
            if count > best_count:
                best_count = count
                best_technique = technique_id

        return best_technique if best_count > 0 else None

    def _match_cve_id(self, cve_id: str) -> Optional[str]:
        """Attempt to match based on CVE ID patterns (placeholder for enrichment)."""
        # Future: could query a CVE database for enrichment
        return None

    def _match_service(self, service: str) -> Optional[str]:
        """Map an affected service name to a technique."""
        service_lower = service.lower().split("/")[0]  # Handle "http/80" format
        return self._service_map.get(service_lower)

    def get_all_techniques(self) -> Dict[str, str]:
        """Get all known technique IDs and their names.

        Returns:
            Dict mapping technique IDs to names.
        """
        return {tid: info["name"] for tid, info in self._technique_map.items()}
