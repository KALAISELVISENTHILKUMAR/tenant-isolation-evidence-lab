"""Check the inert tenant-evidence controls through the real file CLI."""
import json
import os
import subprocess
import sys


def call(path, status, extra=()):
    result = subprocess.run([sys.executable, "audit.py", path, *extra],
                            capture_output=True, check=False, text=True, timeout=10)
    if result.returncode != status:
        raise SystemExit(f"Fixture {path} expected exit {status}, got {result.returncode}")
    if status == 2:
        if result.stdout or not result.stderr:
            raise SystemExit("Invalid evidence must emit a diagnostic and no report")
        return None
    return json.loads(result.stdout)


def main():
    aligned = call("aligned.json", 0)
    review = call("needs-review.json", 1)
    call("aligned.json", 2, ("--expected-sha256", "0" * 64))
    if (aligned["historical_gate"] != "observations_match_model"
            or aligned["mismatch_count"] != 0 or aligned["counterfactual_count"] != 2):
        raise SystemExit("Aligned evidence must pass despite two advisory comparisons")
    if (review["historical_gate"] != "review_required"
            or review["mismatch_count"] != 2
            or review["mismatch_types"] != {"recorded_overgrant": 1, "recorded_undergrant": 1}):
        raise SystemExit("Recorded disagreements must be detected")

    summary = """# Tenant isolation evidence

- Aligned history: zero mismatches; two advisory policy-version changes.
- Review fixture: one recorded overgrant and one recorded undergrant flagged.
- Integrity control: incorrect byte pin rejected without a report.
- Fictional evidence only; no request, scan, account access, or permission change.
"""
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write(summary)


if __name__ == "__main__":
    main()
