# ============================================================
# SecureMerge Guardian — Pipeline Trigger
# This module creates a fresh pipeline for the MR branch after
# security fixes are committed so CI re-validates the changes.
# ============================================================

from __future__ import annotations

from typing import Any, Dict


def retrigger_pipeline(project: Any, branch: str) -> Dict[str, Any]:
    """Create a new pipeline for the branch and return its ID and URL."""
    # Prevent invalid API calls when branch context is missing.
    if not branch:
        raise ValueError("A branch name is required to trigger a pipeline.")

    # Trigger CI on the updated branch so security jobs run again.
    pipeline = project.pipelines.create({"ref": branch})
    pipeline_url = getattr(pipeline, "web_url", "")
    print(f"Re-triggered pipeline: {pipeline_url}")
    return {"id": getattr(pipeline, "id", None), "url": pipeline_url}

