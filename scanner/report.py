"""Turn findings into a text or JSON report. No network, no printing."""

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from scanner.checks import Finding
from scanner.scoring import calculate_grade, calculate_score

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
STATUS_LABELS = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}


@dataclass
class Report:
    """Everything a report needs, so text and JSON are built from one source."""

    url: str
    scanned_at: str  # ISO 8601 UTC timestamp
    findings: list[Finding]
    score: int
    grade: str


def build_report(url: str, findings: list[Finding],
                 now: datetime | None = None) -> Report:
    """Score the findings and stamp the report with the time."""
    # "now" can be passed in so tests get a fixed, predictable timestamp.
    moment = now or datetime.now(timezone.utc)
    score = calculate_score(findings)
    return Report(
        url=url,
        scanned_at=moment.strftime("%Y-%m-%d %H:%M:%S UTC"),
        findings=findings,
        score=score,
        grade=calculate_grade(score),
    )


def top_fixes(findings: list[Finding]) -> list[Finding]:
    """Failed checks only, most severe first (sort is stable, so ties keep report order)."""
    failed = [f for f in findings if f.status == "fail"]
    return sorted(failed, key=lambda f: SEVERITY_ORDER[f.severity])


def render_text(report: Report) -> str:
    """Build the human-readable report as one string."""
    lines = [
        "web-security-scanner report",
        f"URL:  {report.url}",
        f"Time: {report.scanned_at}",
        "",
    ]
    for finding in report.findings:
        label = STATUS_LABELS[finding.status]
        lines.append(f"[{label}] {finding.name}: {finding.detail}")
    lines += ["", f"Score: {report.score}/100   Grade: {report.grade}", ""]

    fixes = top_fixes(report.findings)
    if fixes:
        lines.append("Top fixes:")
        for number, finding in enumerate(fixes, start=1):
            lines.append(f"  {number}. [{finding.severity.upper()}] "
                         f"{finding.name}: {finding.recommendation}")
    else:
        lines.append("Top fixes: none. No failed checks.")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    """Build the machine-readable report as a JSON string."""
    data = {
        "url": report.url,
        "scanned_at": report.scanned_at,
        "score": report.score,
        "grade": report.grade,
        "findings": [asdict(f) for f in report.findings],
        "top_fixes": [f.name for f in top_fixes(report.findings)],
    }
    return json.dumps(data, indent=2)
