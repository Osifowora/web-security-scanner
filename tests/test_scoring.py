"""Tests for scoring and grading. Pure arithmetic: no network."""

import pytest

from scanner.checks import Finding
from scanner.scoring import POINTS, calculate_grade, calculate_score, deduction


def make(status: str, severity: str) -> Finding:
    """Build a Finding with filler text, so tests focus on status and severity."""
    return Finding("test", status, severity, "detail", "advice")


# --- grade boundaries ----------------------------------------------------

@pytest.mark.parametrize("score, expected", [
    (100, "A"), (90, "A"),
    (89, "B"), (80, "B"),
    (79, "C"), (70, "C"),
    (69, "D"), (60, "D"),
    (59, "F"), (0, "F"),
])
def test_grade_boundaries(score, expected):
    assert calculate_grade(score) == expected


# --- deductions ----------------------------------------------------------

@pytest.mark.parametrize("status, severity, points", [
    ("fail", "high", 20), ("fail", "medium", 10), ("fail", "low", 5),
    ("warn", "high", 10), ("warn", "medium", 5), ("warn", "low", 2),
])
def test_deduction_matches_spec(status, severity, points):
    assert deduction(make(status, severity)) == points


@pytest.mark.parametrize("severity", ["high", "medium", "low"])
def test_pass_costs_nothing(severity):
    assert deduction(make("pass", severity)) == 0


def test_points_table_has_six_entries():
    assert len(POINTS) == 6


def test_unknown_combination_raises():
    with pytest.raises(KeyError):
        deduction(make("fail", "critical"))


# --- score ---------------------------------------------------------------

def test_no_findings_scores_100():
    assert calculate_score([]) == 100


def test_all_passes_score_100():
    assert calculate_score([make("pass", "high"), make("pass", "low")]) == 100


def test_score_subtracts_each_finding():
    findings = [make("fail", "high"), make("warn", "medium"), make("fail", "low")]
    assert calculate_score(findings) == 100 - 20 - 5 - 5


def test_score_floors_at_zero():
    findings = [make("fail", "high")] * 6  # 120 points of deductions
    assert calculate_score(findings) == 0


def test_score_and_grade_together_at_boundary():
    # One medium fail = 90 -> A. Adding a low warn = 88 -> B.
    one = [make("fail", "medium")]
    two = one + [make("warn", "low")]
    assert (calculate_score(one), calculate_grade(calculate_score(one))) == (90, "A")
    assert (calculate_score(two), calculate_grade(calculate_score(two))) == (88, "B")
