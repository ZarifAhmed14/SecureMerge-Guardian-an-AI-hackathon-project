<!--
SecureMerge Guardian — Project README
This document explains what the agent does, how to set it up,
how to test it, and how it maps to hackathon prize tracks.
-->

# SecureMerge Guardian

SecureMerge Guardian is an automated GitLab Duo agent that reviews merge requests for security issues before human review starts. It reads GitLab SAST and Secret Detection results, generates targeted fixes, and commits safe updates back to the MR branch. Uses Claude (Anthropic) via GitLab for intelligent fix generation.

## How It Works

1. Scan pipeline artifacts for SAST and secret findings.
2. Generate medium+ severity fixes with Claude using focused diff context.
3. Commit all generated fixes in one MR branch commit.
4. Apply one `security::` severity label based on highest risk.
5. Post a plain-English markdown security report comment.
6. Re-trigger CI to validate the new commit immediately.

## Setup

1. Clone this repository.
   ```bash
   git clone <your-repo-url>
   cd securemerge-guardian
   ```
2. Copy the environment template and fill in real values.
   ```bash
   cp .env.example .env
   ```
3. Install dependencies.
   ```bash
   pip install -r requirements.txt
   ```
4. Request access to the GitLab AI Hackathon group:
   https://gitlab.devpost.com/
5. Push the agent configuration files to your GitLab project:
   - `.gitlab/agents/securemerge.yaml`
   - `flows/security_review_flow.yaml`

## How To Test Locally

Run the unit test suite:

```bash
python -m unittest discover tests/
```

## Trigger It Manually

1. Open a test MR that intentionally includes a security issue (for example, raw SQL query string concatenation).
2. Ensure the MR pipeline runs SAST and Secret Detection jobs.
3. Watch SecureMerge Guardian run through scan, fix, commit, label, comment, and pipeline re-trigger steps.
4. Review the generated commit and MR comment before merging.

## Sustainability

SecureMerge Guardian includes three efficiency choices to reduce compute and token usage:

1. `scanner.py` parses only findings for files present in the MR diff, not the whole repository.
2. `fixer.py` sends only targeted diff windows (about ±20 lines around findings) to Claude instead of full files.
3. `main.py` short-circuits when there are zero findings and skips fix/commit/label/retrigger API calls.

These choices reduce unnecessary API calls, model tokens, and CI churn.

## Prize Tracks

- **Anthropic Bonus Track:** Uses Claude (Anthropic) via GitLab for intelligent fix generation.
- **Green Agent Track:** Uses scoped scanning, minimal prompt context, and no-op short-circuit logic for lower compute impact.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

