# Password Policy Auditor

A small Python CLI that checks sample passwords against a password policy and reports why each one passes or fails, without ever printing the password itself.

## Why I built it

In IT support, weak passwords still show up as shared Wi-Fi keys, seasonal passwords like Winter2026, and keyboard walks. This tool gives a quick, repeatable way to review a set of sample or test passwords against a policy and explain the problems in plain language, which is useful when helping a team tighten its rules.

## What it checks

- Minimum length, 12 characters by default
- Uppercase, lowercase, digit, and symbol requirements
- A built-in list of very common passwords
- Long repeated character runs, for example AAAA
- Keyboard and alphabet sequences, for example qwerty or abcd
- An entropy estimate in bits, with penalties for common passwords, repeats, and sequences
- A simple score from 0 to 4 for quick sorting

The entropy number is an estimate for comparison, not a security guarantee. Real accounts should also use a password manager and multi-factor authentication.

## Tech

Python 3.10+ standard library only. No external dependencies.

## Usage

```bash
git clone https://github.com/jaydoshi2510/password-policy-auditor.git
cd password-policy-auditor
python3 auditor.py data/sample_passwords.csv
```

The sample file uses made up passwords only. Never put real passwords in a CSV or commit them to git.

Real output from the sample file:

```text
Password policy audit
=====================
Checked : 8
Passed  : 3 (37.5%)
Failed  : 5
Average entropy: 75.0 bits

Results (passwords are never printed):
  [FAIL] old-wifi: length 9, entropy 12.0 bits, score 0/4
         - shorter than 12 characters
         - missing symbol
         - on the common password list
         - entropy below 50 bits
  [FAIL] short-pin: length 6, entropy 31.0 bits, score 1/4
         - shorter than 12 characters
         - missing uppercase letter
         - missing symbol
         - entropy below 50 bits
  [FAIL] keyboard-walk: length 12, entropy 55.8 bits, score 3/4
         - missing uppercase letter
         - missing symbol
         - has a keyboard or alphabet sequence
  [FAIL] repeated: length 16, entropy 89.1 bits, score 4/4
         - has a long repeated character run
  [PASS] team-passphrase: length 25, entropy 163.9 bits, score 4/4
  [PASS] strong-random: length 15, entropy 98.3 bits, score 4/4
  [PASS] seasonal: length 12, entropy 78.7 bits, score 4/4
  [FAIL] sequence: length 12, entropy 70.8 bits, score 3/4
         - has a keyboard or alphabet sequence
```

More options:

```bash
python3 auditor.py data/sample_passwords.csv --json
python3 auditor.py data/sample_passwords.csv --min-length 14 --min-entropy 60
```

Exit codes: 0 when everything passes, 1 when any entry fails, 2 for a missing or invalid file. That makes it easy to use in a script.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

13 tests cover strong and common passwords, missing character classes, sequences, repeat runs, entropy ordering, custom policy settings, summary counts, JSON output, exit codes, and a check that the CLI never prints the sample passwords.

## Project structure

```text
auditor.py                  # policy checks, entropy estimate, CLI
data/sample_passwords.csv   # made up sample passwords with labels
tests/test_auditor.py       # unit and CLI tests
```

## What this demonstrates

Cybersecurity basics applied to a support problem: password policy design, why length and passphrases matter, spotting predictable patterns, and handling sensitive values carefully by reporting labels and findings instead of the secrets. Built as a portfolio project with simulated data.

## Future improvements

- Load a larger common-password list from a file
- Check for personal words such as a company name or username
- Add a policy file in JSON so teams can share one standard

## License

MIT, see [LICENSE](LICENSE).
