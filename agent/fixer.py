# ============================================================
# SecureMerge Guardian — Fixer
# This module builds a focused security prompt, sends it to
# Claude (Anthropic), and parses file-level fixes returned by
# the model into a commit-ready dictionary.
# ============================================================

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List

# This is the required Anthropic model for the hackathon track.
MODEL_NAME = "claude-sonnet-4-20250514"

# This keeps severity handling consistent with scanner and labeler.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# This resolves the text prompt template from the repository.
PROMPT_PATH = Path(__file__).resolve().parents[1] / "prompts" / "fix_prompt.txt"

# This parses FILE/---/content/--- blocks from Claude responses.
RESPONSE_PATTERN = re.compile(r"FILE:\s*(.+?)\n---\n(.*?)\n---", re.DOTALL)

# This parses unified diff hunk headers to track changed line numbers.
HUNK_PATTERN = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _severity_rank(severity: str) -> int:
    """Return severity rank used to filter out low-priority findings."""
    # Convert to lowercase so values like "High" and "high" are treated equally.
    return SEVERITY_ORDER.get((severity or "").lower(), 99)


def _filter_medium_or_above(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return only findings with medium, high, or critical severity."""
    threshold = _severity_rank("medium")
    # Keep only severities up to the threshold rank.
    return [finding for finding in findings if _severity_rank(finding.get("severity", "")) <= threshold]


def _load_prompt_template() -> str:
    """Read the static prompt template from disk."""
    # Read as UTF-8 because the prompt contains markdown and symbols.
    return PROMPT_PATH.read_text(encoding="utf-8")


def _extract_file_diff(diff_text: str, file_path: str) -> List[str]:
    """Extract the unified diff section for one file path."""
    lines = diff_text.splitlines()
    section: List[str] = []
    capture = False

    # Walk each diff line and capture only the selected file block.
    for line in lines:
        if line.startswith("diff --git "):
            capture = f" b/{file_path}" in line or f" a/{file_path}" in line
            if capture:
                section.append(line)
            continue
        if capture:
            section.append(line)
    return section


def _extract_context_from_diff(diff_text: str, file_path: str, line_number: int, radius: int = 20) -> str:
    """Extract a focused diff window around the finding line."""
    file_diff = _extract_file_diff(diff_text, file_path)
    if not file_diff:
        return ""

    # Track line numbers in the "new" version of the file using hunk headers.
    numbered_lines: List[tuple[int, str]] = []
    current_line = 0
    for line in file_diff:
        hunk = HUNK_PATTERN.search(line)
        if hunk:
            current_line = int(hunk.group(1))
            numbered_lines.append((current_line, line))
            continue
        if current_line <= 0:
            continue
        numbered_lines.append((current_line, line))
        if not line.startswith("-"):
            current_line += 1

    # Green optimization: send only nearby lines to reduce token and energy usage.
    nearby = [text for current, text in numbered_lines if abs(current - line_number) <= radius]
    if nearby:
        return "\n".join(nearby)
    return "\n".join(text for _, text in numbered_lines[: radius * 2])


def build_prompt(findings: List[Dict[str, Any]], diff: str, project: Any = None, mr_iid: Any = None) -> str:
    """Build the final user prompt sent to Claude."""
    template = _load_prompt_template()
    serialized_findings = json.dumps(findings, indent=2)

    # Build scoped diff snippets so only relevant context is sent to Claude.
    snippets: List[str] = []
    for finding in findings:
        file_path = str(finding.get("file", ""))
        line_number = int(finding.get("line", 1) or 1)
        snippet = _extract_context_from_diff(diff, file_path, line_number)
        snippet_body = snippet or "[No matching diff context found.]"
        snippets.append(f"FILE: {file_path}\nLINE: {line_number}\n{snippet_body}")

    # Replace placeholders and append explicit MR metadata for traceability.
    prompt = template.replace("{{findings}}", serialized_findings)
    prompt = prompt.replace("{{diff}}", "\n\n".join(snippets))
    project_name = getattr(project, "path_with_namespace", "unknown-project")
    return f"{prompt}\n\nMerge Request Context:\nproject={project_name}\nmr_iid={mr_iid}\n"


def _call_claude(prompt: str) -> str:
    """Call Claude through the Anthropic SDK and return plain text output."""
    api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        raise ValueError("ANTHROPIC_API_KEY is required to generate fixes.")

    # Import lazily so unit tests run even when anthropic is not installed.
    from anthropic import Anthropic

    # Use deterministic settings for predictable security patch output.
    client = Anthropic(api_key=api_key)
    response = client.messages.create(
        model=MODEL_NAME,
        max_tokens=4096,
        temperature=0,
        messages=[{"role": "user", "content": prompt}],
    )

    # Collect only text blocks from the structured response content.
    chunks: List[str] = []
    for block in getattr(response, "content", []):
        if getattr(block, "type", "") == "text":
            chunks.append(getattr(block, "text", ""))
    return "".join(chunks).strip()


def parse_claude_response(response_text: str) -> Dict[str, str]:
    """Parse Claude's FILE blocks into a {path: full_content} dictionary."""
    fixes: Dict[str, str] = {}
    # Extract each file block and normalize the content for commits.
    for match in RESPONSE_PATTERN.finditer(response_text or ""):
        file_path = match.group(1).strip()
        content = match.group(2).rstrip("\n")
        if file_path and content:
            fixes[file_path] = f"{content}\n"
    return fixes


def generate_fixes(findings: List[Dict[str, Any]], diff: str, project: Any, mr_iid: Any) -> Dict[str, str]:
    """Generate file fixes for medium+ findings using Claude."""
    # Ignore low findings to avoid unnecessary token usage.
    relevant_findings = _filter_medium_or_above(findings)
    if not relevant_findings:
        return {}

    # Build prompt, call Claude, and parse the returned FILE blocks.
    prompt = build_prompt(relevant_findings, diff, project=project, mr_iid=mr_iid)
    response_text = _call_claude(prompt)
    return parse_claude_response(response_text)

