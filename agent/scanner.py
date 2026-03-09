# ============================================================
# SecureMerge Guardian — Scanner
# This module downloads GitLab security artifacts (SAST and
# Secret Detection), parses vulnerabilities into a normalized
# format, and returns findings sorted by severity.
# ============================================================

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set

# This order is used for both filtering and sorting findings.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# This regex extracts CVE IDs from identifier fields.
CVE_PATTERN = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)


def _severity_rank(severity: str) -> int:
    """Return a numeric rank for severity where lower means more severe."""
    # Normalize to lowercase so sort behavior is consistent.
    return SEVERITY_ORDER.get((severity or "").lower(), 99)


def _extract_cve(identifiers: Iterable[Dict[str, Any]]) -> str:
    """Extract the first CVE identifier found in scanner metadata."""
    # Iterate through common identifier fields because scanner formats vary.
    for identifier in identifiers or []:
        values = [
            str(identifier.get("name", "")),
            str(identifier.get("value", "")),
            str(identifier.get("url", "")),
            str(identifier.get("type", "")),
        ]
        # Return the first valid CVE token if any field contains it.
        for value in values:
            match = CVE_PATTERN.search(value)
            if match:
                return match.group(1).upper()
    return ""


def _normalize_finding(vulnerability: Dict[str, Any]) -> Dict[str, Any]:
    """Convert one raw GitLab vulnerability object into a stable schema."""
    # Pull location details first because fields differ by report type.
    location = vulnerability.get("location", {}) or {}
    file_path = location.get("file") or location.get("path") or vulnerability.get("file") or ""
    line = location.get("start_line") or location.get("line") or 0
    severity = str(vulnerability.get("severity", "unknown")).lower()

    # Build the final normalized dictionary consumed by other modules.
    return {
        "type": vulnerability.get("name") or vulnerability.get("message") or "Unknown Vulnerability",
        "file": file_path,
        "line": int(line) if str(line).isdigit() else 0,
        "severity": severity,
        "description": vulnerability.get("description") or vulnerability.get("message") or "",
        "cve": _extract_cve(vulnerability.get("identifiers", [])),
    }


def parse_report(report_data: Dict[str, Any], changed_files: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    """Parse a security report into normalized findings."""
    findings: List[Dict[str, Any]] = []
    vulnerabilities = report_data.get("vulnerabilities", []) or []
    scoped_files = set(changed_files or set())

    # Parse each vulnerability and keep only files relevant to the MR diff.
    for vulnerability in vulnerabilities:
        finding = _normalize_finding(vulnerability)
        if not finding["file"]:
            continue
        # Green optimization: skip unchanged files to reduce compute work.
        if scoped_files and finding["file"] not in scoped_files:
            continue
        findings.append(finding)
    return findings


def _download_report_artifact(project: Any, pipeline_id: int, report_name: str) -> Dict[str, Any]:
    """Download a single JSON artifact report from pipeline jobs."""
    # Return an empty report when pipeline context is missing.
    if not pipeline_id:
        return {}

    # Enumerate all jobs in the pipeline to locate the report artifact.
    pipeline = project.pipelines.get(pipeline_id)
    jobs = pipeline.jobs.list(get_all=True)

    # Attempt report extraction from each job until a valid JSON report is found.
    for job in jobs:
        if not getattr(job, "artifacts_file", None):
            continue
        full_job = project.jobs.get(job.id)
        try:
            payload = full_job.artifact(report_name)
        except Exception:
            continue
        if not payload:
            continue
        try:
            raw_text = payload.decode("utf-8") if isinstance(payload, bytes) else str(payload)
            return json.loads(raw_text)
        except (UnicodeDecodeError, ValueError, TypeError):
            continue
    return {}


def get_findings(project: Any, pipeline_id: int, changed_files: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    """Return combined SAST and Secret Detection findings sorted by severity."""
    # Return no findings if there is no pipeline to inspect.
    if not pipeline_id:
        return []

    # Download both native GitLab security reports from pipeline artifacts.
    sast_report = _download_report_artifact(project, pipeline_id, "gl-sast-report.json")
    secret_report = _download_report_artifact(project, pipeline_id, "gl-secret-detection-report.json")

    # Parse reports into one list and sort with critical findings first.
    findings = parse_report(sast_report, changed_files) + parse_report(secret_report, changed_files)
    findings.sort(key=lambda finding: _severity_rank(finding.get("severity", "")))
    return findings

