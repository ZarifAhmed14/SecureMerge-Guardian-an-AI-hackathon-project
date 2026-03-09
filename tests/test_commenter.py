# ============================================================
# SecureMerge Guardian — Commenter Tests
# These tests validate markdown formatting, clean comments,
# and duplicate-comment prevention by commit SHA.
# ============================================================

import unittest
from unittest.mock import MagicMock

from agent import commenter


class TestCommenter(unittest.TestCase):
    """Unit tests for commenter.py behavior."""

    def test_comment_format_with_findings(self) -> None:
        """Assert finding report includes table, severity badge, and commit SHA."""
        project = MagicMock()
        project.web_url = "https://gitlab.com/example/securemerge-guardian"
        findings = [
            {
                "severity": "critical",
                "type": "SQL Injection",
                "file": "app/db.py",
                "line": 42,
            }
        ]
        fixes = {"app/db.py": "def safe_query():\n    pass\n"}
        body = commenter.build_comment_body(project, findings, fixes, commit_sha="abc1234")

        self.assertIn("| Severity | Type | File | Line |", body)
        self.assertIn("🔴 Critical", body)
        self.assertIn("abc1234", body)
        self.assertIn("What Was Fixed", body)

    def test_comment_format_clean(self) -> None:
        """Assert clean comment is short and contains the clean status marker."""
        body = commenter.build_clean_comment()
        self.assertIn("CLEAN ✅", body)
        self.assertIn("No security findings were detected", body)

    def test_no_duplicate_comment(self) -> None:
        """Assert posting is skipped when same commit SHA comment already exists."""
        project = MagicMock()
        project.web_url = "https://gitlab.com/example/securemerge-guardian"
        merge_request = MagicMock()
        existing_note = MagicMock()
        existing_note.body = "Commit SHA: `abc1234`"
        merge_request.notes.list.return_value = [existing_note]
        project.mergerequests.get.return_value = merge_request

        result = commenter.post_comment(
            project=project,
            mr_iid=5,
            findings=[{"severity": "high", "type": "Secret", "file": "settings.py", "line": 9}],
            fixes={},
            commit_sha="abc1234",
        )

        self.assertIsNone(result)
        merge_request.notes.create.assert_not_called()


if __name__ == "__main__":
    unittest.main()

