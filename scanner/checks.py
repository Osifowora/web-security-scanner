"""Security checks. Each check takes plain data and returns a Finding."""

import re
from dataclasses import dataclass
from urllib.parse import urlparse

HSTS_MIN_MAX_AGE = 15552000  # 180 days, in seconds


@dataclass
class Finding:
    """The result of one check: what we looked at and how it went."""

    name: str            # e.g. "Strict-Transport-Security"
    status: str          # "pass" | "warn" | "fail"
    severity: str        # "high" | "medium" | "low"
    detail: str          # what we observed
    recommendation: str  # plain-English fix advice ("" when passing)


def get_header(headers: dict[str, str], name: str) -> str | None:
    """Look up a header by name, ignoring upper/lower case."""
    # Done here (not only in the fetcher) so checks also work on
    # hand-written test dictionaries with mixed-case names.
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def is_https(url: str) -> bool:
    """Return True if the URL uses the https scheme."""
    return urlparse(url).scheme == "https"


def check_https(requested_url: str, final_url: str) -> Finding:
    """Check 1: the page we end up on must be served over HTTPS."""
    name = "HTTPS"
    if is_https(final_url):
        if is_https(requested_url):
            detail = "The site is served over HTTPS."
        else:
            detail = "http:// redirects to HTTPS."
        return Finding(name, "pass", "high", detail, "")
    if is_https(requested_url):
        # Rare but dangerous: the site sent users from HTTPS back to HTTP.
        detail = "The HTTPS URL redirected down to plain HTTP."
    else:
        detail = "The site is served over plain HTTP and does not redirect to HTTPS."
    advice = ("Install a TLS certificate and redirect all http:// traffic "
              "to https://.")
    return Finding(name, "fail", "high", detail, advice)


def parse_max_age(hsts_value: str) -> int | None:
    """Pull the max-age number out of an HSTS header, or None if absent."""
    match = re.search(r'max-age\s*=\s*"?(\d+)', hsts_value, re.IGNORECASE)
    return int(match.group(1)) if match else None


def check_hsts(headers: dict[str, str], final_url: str) -> Finding:
    """Check 2: Strict-Transport-Security present with a long enough max-age."""
    name = "Strict-Transport-Security"
    if not is_https(final_url):
        # Browsers ignore HSTS sent over HTTP, so it cannot protect anyone here.
        return Finding(name, "fail", "medium",
                       "Not applicable: HSTS only works on HTTPS pages, and this one is HTTP.",
                       "Serve the site over HTTPS first, then add the HSTS header.")
    value = get_header(headers, "Strict-Transport-Security")
    if value is None:
        return Finding(name, "fail", "medium",
                       "The Strict-Transport-Security header is missing.",
                       "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains")
    max_age = parse_max_age(value)
    if max_age is None:
        return Finding(name, "fail", "medium",
                       "The header has no valid max-age value.",
                       "Add a max-age, for example: max-age=31536000")
    if max_age < HSTS_MIN_MAX_AGE:
        return Finding(name, "warn", "medium",
                       f"max-age is {max_age} seconds, below the recommended "
                       f"{HSTS_MIN_MAX_AGE}.",
                       "Raise max-age to at least 15552000 (180 days).")
    return Finding(name, "pass", "medium", f"max-age is {max_age} seconds.", "")


def check_csp(headers: dict[str, str]) -> Finding:
    """Check 3: Content-Security-Policy present and not obviously weak."""
    name = "Content-Security-Policy"
    value = get_header(headers, "Content-Security-Policy")
    if value is None:
        return Finding(name, "fail", "high",
                       "The Content-Security-Policy header is missing.",
                       "Add a CSP that limits where scripts can load from, "
                       "for example: default-src 'self'")
    policy = value.lower()
    problems = []
    for keyword in ("'unsafe-inline'", "'unsafe-eval'"):
        if keyword in policy:
            problems.append(keyword)
    # A bare * is its own word; splitting avoids matching things like "*.example.com".
    if "*" in policy.replace(";", " ").split():
        problems.append("a bare * wildcard")
    if problems:
        return Finding(name, "warn", "high",
                       "The policy is present but weakened by: " + ", ".join(problems) + ".",
                       "Remove unsafe-inline, unsafe-eval and * from the policy; "
                       "use nonces or hashes for inline scripts.")
    return Finding(name, "pass", "high", "A Content-Security-Policy is set.", "")


def get_csp_directive(policy: str, directive: str) -> list[str] | None:
    """Return the sources listed for one CSP directive, or None if it is absent."""
    # A CSP is "directive source source; directive source". Matching the
    # directive name as a whole word avoids false hits on substrings.
    for part in policy.lower().split(";"):
        words = part.split()
        if words and words[0] == directive:
            return words[1:]
    return None


def check_clickjacking(headers: dict[str, str]) -> Finding:
    """Check 4: X-Frame-Options or CSP frame-ancestors blocks framing."""
    name = "Clickjacking protection"
    csp = get_header(headers, "Content-Security-Policy") or ""
    # frame-ancestors is the modern replacement for X-Frame-Options.
    sources = get_csp_directive(csp, "frame-ancestors")
    if sources is not None:
        if "*" in sources:
            # "*" lets every site frame this page, so it protects nothing.
            return Finding(name, "warn", "medium",
                           "CSP frame-ancestors is set to *, so any site can frame this page.",
                           "Use frame-ancestors 'none' or 'self' (or list trusted sites).")
        return Finding(name, "pass", "medium", "CSP frame-ancestors is set.", "")
    xfo = get_header(headers, "X-Frame-Options")
    if xfo is None:
        return Finding(name, "fail", "medium",
                       "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                       "Add: X-Frame-Options: DENY (or SAMEORIGIN), "
                       "or CSP: frame-ancestors 'self'")
    if xfo.strip().lower() in ("deny", "sameorigin"):
        return Finding(name, "pass", "medium", f"X-Frame-Options is {xfo.strip()}.", "")
    return Finding(name, "warn", "medium",
                   f"X-Frame-Options has an unrecognised value: {xfo.strip()}.",
                   "Use DENY or SAMEORIGIN.")


def check_nosniff(headers: dict[str, str]) -> Finding:
    """Check 5: X-Content-Type-Options must be exactly nosniff."""
    name = "X-Content-Type-Options"
    value = get_header(headers, "X-Content-Type-Options")
    if value is None:
        return Finding(name, "fail", "medium",
                       "The X-Content-Type-Options header is missing.",
                       "Add: X-Content-Type-Options: nosniff")
    if value.strip().lower() != "nosniff":
        return Finding(name, "fail", "medium",
                       f"The value is '{value.strip()}', not 'nosniff'.",
                       "Set the value to exactly: nosniff")
    return Finding(name, "pass", "medium", "Set to nosniff.", "")
