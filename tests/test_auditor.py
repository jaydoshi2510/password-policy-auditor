import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from auditor import Policy, audit, entropy_bits, has_sequence, summarize

ROOT = Path(__file__).resolve().parents[1]

class AuditorTests(unittest.TestCase):
    def test_strong_password_passes(self):
        result = audit("T7!kQ9#mZ2$vL8p", "strong")
        self.assertTrue(result.passed, result.issues)
        self.assertEqual(result.score, 4)

    def test_common_password_fails_with_zero_score(self):
        result = audit("password", "common")
        self.assertFalse(result.passed)
        self.assertEqual(result.score, 0)
        self.assertIn("on the common password list", result.issues)

    def test_missing_classes_are_reported(self):
        result = audit("alllowercaseletters", "lower")
        self.assertIn("missing uppercase letter", result.issues)
        self.assertIn("missing digit", result.issues)
        self.assertIn("missing symbol", result.issues)

    def test_short_password_is_reported(self):
        result = audit("Ab1!x", "short")
        self.assertTrue(any("shorter than" in issue for issue in result.issues))

    def test_sequence_detection(self):
        self.assertTrue(has_sequence("xxabcdyy"))
        self.assertTrue(has_sequence("qwerty99"))
        self.assertTrue(has_sequence("9876abcd"))
        self.assertFalse(has_sequence("T7kQ9mZ2"))

    def test_repeat_run_is_reported(self):
        result = audit("AAAAbbbb1111!!!!", "repeat")
        self.assertTrue(any("repeated" in issue for issue in result.issues))

    def test_entropy_grows_with_length_and_classes(self):
        self.assertGreater(entropy_bits("T7!kQ9#mZ2$vL8p"), entropy_bits("abc123"))
        self.assertEqual(entropy_bits(""), 0.0)

    def test_custom_policy_can_relax_symbol(self):
        policy = Policy(min_length=8, require_symbol=False, min_entropy_bits=30)
        result = audit("Abcdef123", "custom", policy)
        self.assertNotIn("missing symbol", result.issues)

    def test_summary_counts(self):
        results = [audit("T7!kQ9#mZ2$vL8p"), audit("password")]
        summary = summarize(results)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["passed"], 1)
        self.assertEqual(summary["pass_rate_percent"], 50.0)

    def test_empty_summary(self):
        self.assertEqual(summarize([])["total"], 0)

    def test_cli_sample_never_prints_passwords(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "auditor.py"), str(ROOT / "data" / "sample_passwords.csv")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Checked : 8", proc.stdout)
        self.assertNotIn("T7!kQ9#mZ2$vL8p", proc.stdout)
        self.assertNotIn("Correct-Horse-Battery-42!", proc.stdout)

    def test_cli_json_output(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "auditor.py"), str(ROOT / "data" / "sample_passwords.csv"), "--json"],
            capture_output=True, text=True)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["total"], 8)
        self.assertEqual(len(payload["results"]), 8)

    def test_cli_missing_file_exit_code(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "auditor.py"), "nope.csv"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)

if __name__ == "__main__":
    unittest.main()
