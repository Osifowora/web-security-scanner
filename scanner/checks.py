"""Security checks. Each check takes plain data and returns a Finding."""

from dataclasses import dataclass


@dataclass
class Finding:
    """The result of one check: what we looked at and how it went."""

    name: str            # e.g. "Strict-Transport-Security"
    status: str          # "pass" | "warn" | "fail"
    severity: str        # "high" | "medium" | "low"
    detail: str          # what we observed
    recommendation: str  # plain-English fix advice ("" when passing)
