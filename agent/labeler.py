# ============================================================
# SecureMerge Guardian — Labeler
# This module maps the highest finding severity to a project
# label, ensures the label exists, removes old security labels,
# and applies a single current security label to the MR.
# ============================================================

from __future__ import annotations

from typing import Any, Dict, List

# Severity order is shared with scanner/fixer behavior.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# These are the required label names.
LABEL_BY_SEVERITY = {
    "critical": "security::critical",
    "high": "security::high",
    "medium": "security::medium",
    "low": "security::low",
    "clean": "security::clean",
}

# Colors follow the requested red/orange/yellow/green scheme.
LABEL_COLORS = {
    "security::critical": "#E03131",
    "security::high": "#FF922B",
    "security::medium": "#FCC419",
    "security::low": "#82C91E",
    "security::clean": "#2F9E44",
}


def _severity_rank(severity: str) -> int:
    """Return sort rank where lower numbers are more severe."""
    # Normalize case to keep ranking stable across scanner outputs.
    return SEVERITY_ORDER.get((severity or "").lower(), 99)


def _highest_severity(findings: List[Dict[str, Any]]) -> str:
    """Return the most severe level present in a findings list."""
    # If nothing was found, mark the MR as clean.
    if not findings:
        return "clean"
    ordered = sorted(findings, key=lambda finding: _severity_rank(finding.get("severity", "")))
    return str(ordered[0].get("severity", "clean")).lower()


def _ensure_label(project: Any, label_name: str, color: str) -> None:
    """Create the label in the project if it does not already exist."""
    # Check first to avoid unnecessary create calls.
    existing = project.labels.list(search=label_name, get_all=True)
    if any(getattr(label, "name", "") == label_name for label in existing):
        return
    # Create with a short description to keep label intent clear.
    try:
        project.labels.create(
            {
                "name": label_name,
                "color": color,
                "description": "Applied by SecureMerge Guardian security agent.",
            }
        )
    except Exception:
        # Ignore race-condition failures where another process created it first.
        return


def apply_label(project: Any, mr_iid: int, findings: List[Dict[str, Any]]) -> str:
    """Apply one severity label to the MR after removing prior security labels."""
    severity = _highest_severity(findings)
    label_name = LABEL_BY_SEVERITY.get(severity, LABEL_BY_SEVERITY["clean"])

    # Ensure the target label exists before assignment.
    _ensure_label(project, label_name, LABEL_COLORS[label_name])

    # Fetch MR and remove any stale security::* labels.
    merge_request = project.mergerequests.get(mr_iid)
    existing_labels = list(getattr(merge_request, "labels", []) or [])
    non_security_labels = [label for label in existing_labels if not str(label).startswith("security::")]

    # Apply only the newest security label plus any unrelated existing labels.
    merge_request.labels = non_security_labels + [label_name]
    merge_request.save()
    return label_name

