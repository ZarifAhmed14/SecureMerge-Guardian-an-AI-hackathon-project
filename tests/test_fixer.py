# ============================================================
# SecureMerge Guardian — Fixer Tests
# These tests validate prompt construction, Claude response
# parsing, and the no-findings fast path.
# ============================================================

import unittest
from unittest.mock import MagicMock, patch

from agent import fixer


class TestFixer(unittest.TestCase):
    """Unit tests for fixer.py prompt and response behavior."""

    def test_prompt_construction(self) -> None:
        """Assert prompt includes findings details and scoped diff context."""
        findings = [
            {
                "type": "SQL Injection",
                "file": "app/db.py",
                "line": 42,
                "severity": "high",
                "description": "User input reaches raw SQL query.",
                "cve": "CVE-2021-9999",
            }
        ]
        diff = "\n".join(
            [
                "diff --git a/app/db.py b/app/db.py",
                "@@ -40,4 +40,4 @@",
                " def get_user(user_input):",
                "-    query = f\"SELECT * FROM users WHERE name = '{user_input}'\"",
                "+    query = \"SELECT * FROM users WHERE name = %s\"",
                "     return execute(query)",
            ]
        )
        project = MagicMock()
        project.path_with_namespace = "group/securemerge-guardian"
        prompt = fixer.build_prompt(findings, diff, project=project, mr_iid=12)

        self.assertIn("SQL Injection", prompt)
        self.assertIn("FILE: app/db.py", prompt)
        self.assertIn("SELECT * FROM users", prompt)
        self.assertIn("mr_iid=12", prompt)

    def test_parse_claude_response(self) -> None:
        """Assert FILE blocks are converted into a file-to-content dictionary."""
        response_text = (
            "FILE: app/db.py\n"
            "---\n"
            "def safe_query():\n"
            "    return True\n"
            "---\n"
            "FILE: config/settings.py\n"
            "---\n"
            "API_KEY = os.getenv('API_KEY')\n"
            "---\n"
        )
        fixes = fixer.parse_claude_response(response_text)
        self.assertIn("app/db.py", fixes)
        self.assertIn("config/settings.py", fixes)
        self.assertIn("def safe_query()", fixes["app/db.py"])

    def test_empty_findings(self) -> None:
        """Assert Claude is not called when findings list is empty."""
        project = MagicMock()
        with patch("agent.fixer._call_claude") as mocked_call:
            fixes = fixer.generate_fixes([], diff="", project=project, mr_iid=12)
        self.assertEqual(fixes, {})
        mocked_call.assert_not_called()


if __name__ == "__main__":
    unittest.main()

