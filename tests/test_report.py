"""Tests for report building and rendering. No network."""

import json
from datetime import datetime, timezone

from scanner.checks import Finding
from scanner.report import build_report, render_json, render_text, top_fixes

FIXED_TIME = datetime(2026, 12, 7, 9, 30, 0, tzinfo=timezone.utc)


def make(name: str, status: str, severity: str) -> Finding:
    return Finding(name, status, severity, f"{name} detail", f"fix {name}")


def sample_findings() -> list[Finding]:
    return [
        make("A-check", "pass", "high"),
        make("B-check", "fail", "low"),
        make("C-check", "fail", "high"),
        make("D-check", "warn", "high"),
        make("E-check", "fail", "medium"),
    ]


def test_top_fixes_only_failures_ordered_by_severity():
    names = [f.name for f in top_fixes(sample_findings())]
    assert names == ["C-check", "E-check", "B-check"]


def test_build_report_scores_and_stamps_time():
    report = build_report("https://x.test", sample_findings(), now=FIXED_TIME)
    # 100 - 5 (fail low) - 20 (fail high) - 10 (warn high) - 10 (fail medium) = 55
    assert report.score == 55
    assert report.grade == "F"
    assert report.scanned_at == "2026-12-07 09:30:00 UTC"


def test_text_report_contents():
    text = render_text(build_report("https://x.test", sample_findings(), now=FIXED_TIME))
    assert "URL:  https://x.test" in text
    assert "Time: 2026-12-07 09:30:00 UTC" in text
    assert "[PASS] A-check" in text
    assert "[WARN] D-check" in text
    assert "[FAIL] C-check" in text
    assert "Score: 55/100   Grade: F" in text
    # Top fixes are numbered, most severe first
    assert text.index("1. [HIGH] C-check") < text.index("2. [MEDIUM] E-check")
    assert "D-check: fix" not in text  # warnings are not "top fixes"


def test_text_report_with_no_failures():
    findings = [make("A-check", "pass", "high")]
    text = render_text(build_report("https://x.test", findings, now=FIXED_TIME))
    assert "Top fixes: none" in text
    assert "Grade: A" in text


def test_json_report_is_valid_and_complete():
    report = build_report("https://x.test", sample_findings(), now=FIXED_TIME)
    data = json.loads(render_json(report))
    assert data["url"] == "https://x.test"
    assert data["score"] == 55
    assert data["grade"] == "F"
    assert len(data["findings"]) == 5
    assert data["findings"][0]["name"] == "A-check"
    assert data["top_fixes"] == ["C-check", "E-check", "B-check"]
