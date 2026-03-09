# ============================================================
# SecureMerge Guardian — Main Entrypoint
# This module reads trigger context, initializes the GitLab
# client, orchestrates scanning/fixing/commenting steps, and
# prints a final run summary for logs.
# ============================================================

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Optional, Set, Tuple

# Support both "python -m agent.main" and "python agent/main.py".
try:
    from . import commenter, committer, fixer, labeler, pipeline_trigger, scanner
except ImportError:
    import commenter  # type: ignore
    import committer  # type: ignore
    import fixer  # type: ignore
    import labeler  # type: ignore
    import pipeline_trigger  # type: ignore
    import scanner  # type: ignore


def _load_trigger_payload() -> Dict[str, Any]:
    """Load trigger payload JSON from env var or stdin."""
    # Prefer explicit env payload when running locally or in tests.
    raw_payload = os.getenv("TRIGGER_PAYLOAD", "").strip()
    if raw_payload:
        return json.loads(raw_payload)

    # Fall back to stdin for event-driven runs in automation platforms.
    if not sys.stdin.isatty():
        stdin_payload = sys.stdin.read().strip()
        if stdin_payload:
            return json.loads(stdin_payload)
    return {}


def _extract_context(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Extract runtime context values from payload and env fallbacks."""
    # Pull project and MR context from common webhook fields.
    project_id = (
        payload.get("project_id")
        or payload.get("project", {}).get("id")
        or os.getenv("PROJECT_ID")
    )
    mr_iid = (
        payload.get("mr_iid")
        or payload.get("merge_request", {}).get("iid")
        or payload.get("object_attributes", {}).get("iid")
        or os.getenv("MR_IID")
    )
    branch = (
        payload.get("branch")
        or payload.get("ref")
        or payload.get("merge_request", {}).get("source_branch")
        or os.getenv("BRANCH_NAME")
    )
    pipeline_id = (
        payload.get("pipeline_id")
        or payload.get("pipeline", {}).get("id")
        or payload.get("object_attributes", {}).get("id")
        or os.getenv("PIPELINE_ID")
    )
    return {"project_id": project_id, "mr_iid": mr_iid, "branch": branch, "pipeline_id": pipeline_id}


def _load_local_env() -> None:
    """Load .env values before extracting runtime context."""
    # Load dotenv early so PROJECT_ID/MR_IID fallbacks are available.
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv()


def _init_project(project_id: Any) -> Any:
    """Initialize python-gitlab client and fetch project object."""
    # Import lazily so unit tests do not require external dependencies.
    import gitlab

    # Read connection settings from env after dotenv has been loaded.
    gitlab_url = os.getenv("GITLAB_URL", "https://gitlab.com")
    gitlab_token = os.getenv("GITLAB_TOKEN", "").strip()
    if not gitlab_token:
        raise ValueError("GITLAB_TOKEN is required.")

    # Build client and fetch project once for downstream modules.
    client = gitlab.Gitlab(gitlab_url, private_token=gitlab_token)
    return client.projects.get(project_id)


def _get_mr_context(project: Any, mr_iid: Any) -> Tuple[Optional[Any], str, str, Set[str]]:
    """Fetch MR object, branch, and unified diff text with changed files."""
    if not mr_iid:
        return None, "", "", set()

    # Read full MR changes so scanner and fixer can scope their work.
    merge_request = project.mergerequests.get(mr_iid)
    changes = merge_request.changes().get("changes", []) or []
    changed_files: Set[str] = set()
    diff_chunks = []
    for change in changes:
        new_path = change.get("new_path") or change.get("old_path")
        old_path = change.get("old_path") or new_path
        if not new_path:
            continue
        changed_files.add(new_path)
        diff_chunks.append(f"diff --git a/{old_path} b/{new_path}")
        diff_chunks.append(change.get("diff", ""))

    # Return MR + source branch + unified diff payload.
    return merge_request, merge_request.source_branch, "\n".join(diff_chunks), changed_files


def _count_fixed_findings(findings: list[Dict[str, Any]], fixes: Dict[str, str]) -> int:
    """Estimate how many findings were addressed based on fixed file paths."""
    # Treat findings in files with generated fixes as addressed.
    fixed_files = set(fixes.keys())
    return sum(1 for finding in findings if finding.get("file") in fixed_files)


def _print_summary(
    findings_count: int,
    fixed_count: int,
    applied_label: Optional[str],
    commit_sha: Optional[str],
    comment_url: Optional[str],
    pipeline_id: Optional[Any],
    short_circuit: bool = False,
) -> None:
    """Print a clean, consistent summary block for run logs."""
    print("=== SecureMerge Guardian Summary ===")
    print(f"Issues found: {findings_count}")
    print(f"Issues fixed: {fixed_count}")
    if short_circuit:
        print("Short-circuit: no findings, skipped fix/commit/label/retrigger API calls.")
        return
    print(f"Applied label: {applied_label or 'not applied'}")
    print(f"Commit SHA: {commit_sha or 'none'}")
    print(f"MR comment URL: {comment_url or 'not posted'}")
    print(f"New pipeline ID: {pipeline_id or 'not triggered'}")


def _run_clean_path(project: Any, mr_iid: int) -> int:
    """Post a clean comment and exit early when no findings are detected."""
    # Post clean status to MR and avoid unnecessary API calls.
    commenter.post_comment(project, mr_iid, [], {}, None)
    _print_summary(
        findings_count=0,
        fixed_count=0,
        applied_label=None,
        commit_sha=None,
        comment_url=None,
        pipeline_id=None,
        short_circuit=True,
    )
    return 0


def _run_findings_path(
    project: Any,
    mr_iid: int,
    branch: str,
    findings: list[Dict[str, Any]],
    diff_text: str,
    context: Dict[str, Any],
) -> int:
    """Run fix/commit/label/comment/retrigger steps for non-empty findings."""
    # Generate fixes from Claude and commit them back to the MR branch.
    fixes = fixer.generate_fixes(findings, diff_text, project, context["mr_iid"])
    commit_sha = committer.commit_fixes(project, branch, fixes)

    # Update MR severity label and publish the detailed report.
    applied_label = labeler.apply_label(project, mr_iid, findings)
    comment_url = commenter.post_comment(project, mr_iid, findings, fixes, commit_sha)

    # Re-run CI only when there is a new commit to validate.
    pipeline_id = None
    if commit_sha:
        pipeline_id = pipeline_trigger.retrigger_pipeline(project, branch).get("id")

    # Print final stats for this run.
    _print_summary(
        findings_count=len(findings),
        fixed_count=_count_fixed_findings(findings, fixes),
        applied_label=applied_label,
        commit_sha=commit_sha,
        comment_url=comment_url,
        pipeline_id=pipeline_id,
    )
    return 0


def main() -> int:
    """Run SecureMerge Guardian end-to-end for one trigger payload."""
    try:
        # Load .env first so context extraction can read fallback values.
        _load_local_env()

        # Load trigger context and ensure required keys exist.
        payload = _load_trigger_payload()
        context = _extract_context(payload)
        if not context["project_id"]:
            raise ValueError("project_id is required in payload or environment.")
        if not context["mr_iid"]:
            raise ValueError("mr_iid is required in payload or environment.")

        # Initialize project and collect MR diff context.
        project = _init_project(context["project_id"])
        _, mr_branch, diff_text, changed_files = _get_mr_context(project, context["mr_iid"])
        branch = context["branch"] or mr_branch

        # Step 1: scan artifacts and keep only MR-scoped findings.
        findings = scanner.get_findings(project, int(context["pipeline_id"] or 0), changed_files=changed_files)

        # Green optimization: short-circuit when there are no findings.
        if not findings:
            return _run_clean_path(project, int(context["mr_iid"]))
        return _run_findings_path(
            project=project,
            mr_iid=int(context["mr_iid"]),
            branch=branch,
            findings=findings,
            diff_text=diff_text,
            context=context,
        )
    except Exception as exc:
        # Emit a clear error line so failures are visible in logs.
        print(f"SecureMerge Guardian failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Exit with explicit status code for CI visibility.
    raise SystemExit(main())
