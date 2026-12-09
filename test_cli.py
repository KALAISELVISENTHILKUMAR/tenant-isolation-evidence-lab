import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit import audit

HERE = Path(__file__).resolve().parent


def invoke(path, *options):
    return subprocess.run([sys.executable, str(HERE / "audit.py"), str(path), *options],
                          capture_output=True, text=True, check=False)


class EvidenceAudit(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads((HERE / "aligned.json").read_text())

    def test_aligned_history_passes_even_with_counterfactual_changes(self):
        proc = invoke(HERE / "aligned.json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual((report["mismatch_count"], report["counterfactual_count"]), (0, 2))
        self.assertEqual(report["historical_gate"], "observations_match_model")

    def test_both_mismatch_directions_get_explicit_reasons(self):
        proc = invoke(HERE / "needs-review.json")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["mismatch_types"], {"recorded_overgrant": 1, "recorded_undergrant": 1})
        rows = {r["id"]: r for r in report["records"]}
        self.assertEqual(rows["lab-boundary"]["expected_at_record"]["reason"], "tenant_context_mismatch")
        self.assertEqual(rows["lab-new-scope"]["expected_at_record"]["reason"], "scoped_role_permits")
        self.assertTrue(rows["lab-new-scope"]["suggested_review"])

    def test_historical_version_is_not_replaced_by_candidate(self):
        report = audit(self.fixture, "policy-v1", "policy-v2")
        row = next(r for r in report["records"] if r["id"] == "lab-change")
        self.assertEqual(row["expected_at_record"]["decision"], "allow")
        self.assertEqual(row["version_comparison"]["candidate"]["decision"], "deny")

    def test_role_in_other_tenant_does_not_transfer(self):
        self.fixture["records"][0]["action"] = "record_approve"
        report = audit(self.fixture, "policy-v1", "policy-v2")
        row = next(r for r in report["records"] if r["id"] == "lab-change")
        self.assertEqual(row["expected_at_record"]["reason"], "role_does_not_permit_action")
        self.assertEqual(row["expected_at_record"]["matching_roles"], [])

    def test_pin_verifies_bytes_and_rejects_modified_copy(self):
        source = HERE / "aligned.json"
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        self.assertEqual(invoke(source, "--expected-sha256", digest).returncode, 0)
        with tempfile.TemporaryDirectory() as tmp:
            altered = Path(tmp) / "changed.json"
            altered.write_bytes(source.read_bytes() + b" ")
            result = invoke(altered, "--expected-sha256", digest)
        self.assertEqual(result.returncode, 2)
        self.assertIn("checkpoint", result.stderr)
        self.assertFalse(result.stdout)

    def test_unknown_policy_rejects_batch(self):
        self.fixture["records"][0]["policy_version"] = "policy-v99"
        with self.assertRaisesRegex(ValueError, "unknown historical policy"):
            audit(self.fixture, "policy-v1", "policy-v2")

    def test_policy_diff_reports_narrowing_and_new_scoped_role(self):
        report = audit(self.fixture, "policy-v1", "policy-v2")
        changes = {r["role"]: r for r in report["role_diff"]}
        self.assertEqual(changes["lab-reviewer"]["removed"], ["record_review"])
        self.assertFalse(changes["lab-review-specialist"]["defined_before"])
        self.assertEqual(changes["lab-review-specialist"]["added"], ["record_review"])

    def test_duplicate_records_fail_closed(self):
        self.fixture["records"].append(self.fixture["records"][0])
        with self.assertRaisesRegex(ValueError, "duplicate evidence"):
            audit(self.fixture, "policy-v1", "policy-v2")


if __name__ == "__main__":
    unittest.main()
