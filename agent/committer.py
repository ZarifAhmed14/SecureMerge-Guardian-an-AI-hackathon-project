# ============================================================
# SecureMerge Guardian — Committer
# This module takes AI-generated file content and creates one
# GitLab commit on the MR branch with all fixed files.
# ============================================================

from __future__ import annotations

from typing import Any, Dict, List, Optional


def _build_commit_message(file_paths: List[str]) -> str:
    """Build the standardized commit message for security auto-fixes."""
    # Join file paths so reviewers can quickly see what changed.
    changed_files = ", ".join(file_paths)
    return (
        "security: auto-fix vulnerabilities via SecureMerge Guardian\n\n"
        "Fixed by AI agent. Review changes before merging.\n"
        f"Files changed: {changed_files}"
    )


def commit_fixes(project: Any, branch: str, fixes: Dict[str, str]) -> Optional[str]:
    """Commit all fixed files in one commit and return the commit SHA."""
    # Avoid empty commits when there are no generated fixes.
    if not fixes:
        return None
    if not branch:
        raise ValueError("A target branch is required to commit fixes.")

    # Convert the fixes dictionary into GitLab commit actions.
    actions = []
    for file_path, content in fixes.items():
        actions.append({"action": "update", "file_path": file_path, "content": content})

    # Create one commit so all security fixes stay grouped together.
    payload = {
        "branch": branch,
        "commit_message": _build_commit_message(list(fixes.keys())),
        "actions": actions,
    }
    commit = project.commits.create(payload)
    return getattr(commit, "id", None)

