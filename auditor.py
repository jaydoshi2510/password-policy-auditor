"""Audit passwords against a policy without storing or printing them.

Portfolio project. It checks length, character classes, common-password
membership, repeated or sequential runs, and an entropy estimate. Sample
passwords in this repo are made up for testing. Never commit real passwords.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import string
import sys
from dataclasses import dataclass, field

COMMON = {
    "password", "password1", "123456", "12345678", "qwerty", "letmein",
    "admin", "welcome", "monkey", "dragon", "football", "iloveyou",
    "sunshine", "princess", "baseball", "superman", "trustno1",
}

@dataclass
class Policy:
    min_length: int = 12
    require_upper: bool = True
    require_lower: bool = True
    require_digit: bool = True
    require_symbol: bool = True
    max_repeat_run: int = 3
    min_entropy_bits: float = 50.0

@dataclass
class Result:
    label: str
    length: int
    entropy_bits: float
    score: int
    passed: bool
    issues: list = field(default_factory=list)

    def to_dict(self):
        return {
            "label": self.label,
            "length": self.length,
            "entropy_bits": round(self.entropy_bits, 1),
            "score": self.score,
            "passed": self.passed,
            "issues": self.issues,
        }

def entropy_bits(password: str) -> float:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(c.isspace() for c in password):
        pool += 1
    if pool == 0:
        return 0.0
    bits = len(password) * math.log2(pool)
    # Penalise obvious patterns so the estimate is not flattering.
    if password.lower() in COMMON:
        bits = min(bits, 12.0)
    if re.search(r"(.)\1{2,}", password):
        bits *= 0.85
    if has_sequence(password):
        bits *= 0.9
    return bits

def has_sequence(password: str, run: int = 4) -> bool:
    lowered = password.lower()
    for seq in (string.ascii_lowercase, string.digits, "qwertyuiop", "asdfghjkl", "zxcvbnm"):
        for i in range(len(seq) - run + 1):
            chunk = seq[i:i + run]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False

def audit(password: str, label: str = "entry", policy: Policy | None = None) -> Result:
    policy = policy or Policy()
    issues = []
    if len(password) < policy.min_length:
        issues.append(f"shorter than {policy.min_length} characters")
    if policy.require_upper and not any(c.isupper() for c in password):
        issues.append("missing uppercase letter")
    if policy.require_lower and not any(c.islower() for c in password):
        issues.append("missing lowercase letter")
    if policy.require_digit and not any(c.isdigit() for c in password):
        issues.append("missing digit")
    if policy.require_symbol and not any(c in string.punctuation for c in password):
        issues.append("missing symbol")
    if password.lower() in COMMON:
        issues.append("on the common password list")
    if re.search(r"(.)\1{" + str(policy.max_repeat_run) + r",}", password):
        issues.append("has a long repeated character run")
    if has_sequence(password):
        issues.append("has a keyboard or alphabet sequence")
    bits = entropy_bits(password)
    if bits < policy.min_entropy_bits:
        issues.append(f"entropy below {policy.min_entropy_bits:.0f} bits")
    # Score is a simple 0 to 4 guide, not a security guarantee.
    if bits < 28:
        score = 0
    elif bits < 40:
        score = 1
    elif bits < 55:
        score = 2
    elif bits < 75:
        score = 3
    else:
        score = 4
    if password.lower() in COMMON:
        score = 0
    return Result(label=label, length=len(password), entropy_bits=bits,
                  score=score, passed=not issues, issues=issues)

def audit_rows(rows, policy=None):
    return [audit(row["password"], row.get("label", "entry"), policy) for row in rows]

def summarize(results):
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "pass_rate_percent": round(100 * passed / total, 1) if total else 0.0,
        "average_entropy_bits": round(sum(r.entropy_bits for r in results) / total, 1) if total else 0.0,
    }

def format_report(results):
    summary = summarize(results)
    lines = ["Password policy audit", "=====================",
             f"Checked : {summary['total']}",
             f"Passed  : {summary['passed']} ({summary['pass_rate_percent']}%)",
             f"Failed  : {summary['failed']}",
             f"Average entropy: {summary['average_entropy_bits']} bits",
             "", "Results (passwords are never printed):"]
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        lines.append(f"  [{status}] {r.label}: length {r.length}, entropy {r.entropy_bits:.1f} bits, score {r.score}/4")
        for issue in r.issues:
            lines.append(f"         - {issue}")
    return "\n".join(lines)

def load_csv(path):
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "password" not in reader.fieldnames:
            raise ValueError("CSV must have a password column")
        return [{"label": row.get("label") or f"row {i}", "password": row["password"] or ""}
                for i, row in enumerate(reader, start=1)]

def main(argv=None):
    parser = argparse.ArgumentParser(prog="password-policy-auditor",
        description="Audit sample passwords against a policy. Passwords are never printed.")
    parser.add_argument("path", nargs="?", help="CSV file with label,password columns")
    parser.add_argument("--min-length", type=int, default=12)
    parser.add_argument("--min-entropy", type=float, default=50.0)
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    args = parser.parse_args(argv)
    if not args.path:
        parser.print_help()
        return 2
    try:
        rows = load_csv(args.path)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    policy = Policy(min_length=args.min_length, min_entropy_bits=args.min_entropy)
    results = audit_rows(rows, policy)
    if args.json:
        print(json.dumps({"summary": summarize(results),
                          "results": [r.to_dict() for r in results]}, indent=2))
    else:
        print(format_report(results))
    return 1 if any(not r.passed for r in results) else 0

if __name__ == "__main__":
    raise SystemExit(main())
