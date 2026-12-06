"""Turn a list of Findings into a numeric score and a letter grade."""

from scanner.checks import Finding

STARTING_SCORE = 100

# Points deducted per finding, keyed by (status, severity).
# A "pass" is not in the table because passing costs nothing.
# Change the numbers here to tune how strict the scanner is.
POINTS = {
    ("fail", "high"): 20,
    ("fail", "medium"): 10,
    ("fail", "low"): 5,
    ("warn", "high"): 10,
    ("warn", "medium"): 5,
    ("warn", "low"): 2,
}

# (minimum score, grade), checked from the top down. Below the last row is "F".
GRADE_THRESHOLDS = [(90, "A"), (80, "B"), (70, "C"), (60, "D")]


def deduction(finding: Finding) -> int:
    """Return how many points one finding costs."""
    if finding.status == "pass":
        return 0
    # A bad status/severity pair raises KeyError on purpose: a typo in a
    # check should crash loudly in tests, not silently cost zero points.
    return POINTS[(finding.status, finding.severity)]


def calculate_score(findings: list[Finding]) -> int:
    """Start at 100, subtract each finding's cost, never go below 0."""
    total = STARTING_SCORE - sum(deduction(f) for f in findings)
    return max(0, total)


def calculate_grade(score: int) -> str:
    """Convert a score to a letter: A 90+, B 80+, C 70+, D 60+, otherwise F."""
    for minimum, letter in GRADE_THRESHOLDS:
        if score >= minimum:
            return letter
    return "F"
