# ============================================================
# SecureMerge Guardian — Scanner Tests
# These tests validate report parsing behavior, empty handling,
# severity sorting, and mocked artifact retrieval logic.
# ============================================================

import unittest
from unittest.mock import MagicMock, patch

from agent import scanner


class TestScanner(unittest.TestCase):
    """Unit tests for scanner.py parsing and ordering behavior."""

    def test_parse_sast_report(self) -> None:
        """Assert a valid SAST report is normalized into one finding."""
        report = {
            "vulnerabilities": [
                {
                    "name": "SQL Injection",
                    "severity": "High",
                    "description": "Unsanitized SQL query.",
                    "location": {"file": "app/db.py", "start_line": 42},
                    "identifiers": [{"name": "CVE-2021-9999"}],
                }
            ]
        }
        findings = scanner.parse_report(report, changed_files={"app/db.py"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "SQL Injection")
        self.assertEqual(findings[0]["file"], "app/db.py")
        self.assertEqual(findings[0]["line"], 42)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["cve"], "CVE-2021-9999")

    def test_empty_report(self) -> None:
        """Assert empty vulnerability arrays return an empty findings list."""
        findings = scanner.parse_report({"vulnerabilities": []}, changed_files={"app/db.py"})
        self.assertEqual(findings, [])

    def test_severity_sort(self) -> None:
        """Assert get_findings sorts vulnerabilities with critical first."""
        sast_report = {
            "vulnerabilities": [
                {
                    "name": "Weak Hash",
                    "severity": "medium",
                    "location": {"file": "app/hash.py", "start_line": 10},
                    "description": "MD5 usage.",
                }
            ]
        }
        secret_report = {
            "vulnerabilities": [
                {
                    "name": "Hardcoded Secret",
                    "severity": "critical",
                    "location": {"file": "config/settings.py", "start_line": 17},
                    "description": "API key in source.",
                }
            ]
        }
        project = MagicMock()
        with patch(
            "agent.scanner._download_report_artifact",
            side_effect=[sast_report, secret_report],
        ):
            findings = scanner.get_findings(
                project,
                pipeline_id=101,
                changed_files={"app/hash.py", "config/settings.py"},
            )
        self.assertEqual([finding["severity"] for finding in findings], ["critical", "medium"])


if __name__ == "__main__":
    unittest.main()

