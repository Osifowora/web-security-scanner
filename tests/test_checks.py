"""Tests for the checks. Fake header dicts only: no network access."""

from scanner.checks import (
    check_clickjacking,
    check_csp,
    check_hsts,
    check_https,
    check_nosniff,
    get_csp_directive,
    get_header,
    parse_max_age,
)

HTTPS_URL = "https://example.com/"
HTTP_URL = "http://example.com/"


# --- helpers -------------------------------------------------------------

def test_get_header_ignores_case():
    assert get_header({"X-FRAME-options": "DENY"}, "x-frame-OPTIONS") == "DENY"


def test_get_header_missing_returns_none():
    assert get_header({}, "Server") is None


def test_parse_max_age():
    assert parse_max_age("max-age=31536000; includeSubDomains") == 31536000
    assert parse_max_age('max-age="600"') == 600
    assert parse_max_age("includeSubDomains") is None


# --- check 1: HTTPS ------------------------------------------------------

def test_https_pass_when_https_all_the_way():
    assert check_https(HTTPS_URL, HTTPS_URL).status == "pass"


def test_https_pass_when_http_redirects_to_https():
    assert check_https(HTTP_URL, HTTPS_URL).status == "pass"


def test_https_fail_when_http_stays_http():
    assert check_https(HTTP_URL, HTTP_URL).status == "fail"


def test_https_fail_when_https_downgrades_to_http():
    finding = check_https(HTTPS_URL, HTTP_URL)
    assert finding.status == "fail"
    assert "down to plain HTTP" in finding.detail


# --- check 2: HSTS -------------------------------------------------------

def test_hsts_pass():
    headers = {"Strict-Transport-Security": "max-age=31536000"}
    assert check_hsts(headers, HTTPS_URL).status == "pass"


def test_hsts_pass_at_exact_minimum():
    headers = {"strict-transport-security": "max-age=15552000"}
    assert check_hsts(headers, HTTPS_URL).status == "pass"


def test_hsts_warn_when_max_age_too_low():
    headers = {"Strict-Transport-Security": "max-age=15551999"}
    assert check_hsts(headers, HTTPS_URL).status == "warn"


def test_hsts_fail_when_missing():
    assert check_hsts({}, HTTPS_URL).status == "fail"


def test_hsts_fail_when_no_max_age():
    headers = {"Strict-Transport-Security": "includeSubDomains"}
    assert check_hsts(headers, HTTPS_URL).status == "fail"


def test_hsts_fail_with_note_on_http_page():
    headers = {"Strict-Transport-Security": "max-age=31536000"}
    finding = check_hsts(headers, HTTP_URL)
    assert finding.status == "fail"
    assert "Not applicable" in finding.detail


# --- check 3: CSP --------------------------------------------------------

def test_csp_pass():
    headers = {"Content-Security-Policy": "default-src 'self'; img-src 'self' *.cdn.com"}
    assert check_csp(headers).status == "pass"


def test_csp_fail_when_missing():
    assert check_csp({}).status == "fail"


def test_csp_warn_unsafe_inline():
    headers = {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
    assert check_csp(headers).status == "warn"


def test_csp_warn_unsafe_eval():
    headers = {"Content-Security-Policy": "script-src 'unsafe-eval'"}
    assert check_csp(headers).status == "warn"


def test_csp_warn_bare_wildcard():
    headers = {"Content-Security-Policy": "default-src *"}
    assert check_csp(headers).status == "warn"


# --- check 4: clickjacking ----------------------------------------------

def test_clickjacking_pass_with_x_frame_options():
    assert check_clickjacking({"X-Frame-Options": "DENY"}).status == "pass"
    assert check_clickjacking({"x-frame-options": "sameorigin"}).status == "pass"


def test_clickjacking_pass_with_frame_ancestors():
    headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
    assert check_clickjacking(headers).status == "pass"


def test_clickjacking_warn_when_frame_ancestors_is_wildcard():
    headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors *"}
    finding = check_clickjacking(headers)
    assert finding.status == "warn"
    assert "any site" in finding.detail


def test_clickjacking_pass_when_frame_ancestors_lists_a_site():
    headers = {"Content-Security-Policy": "frame-ancestors https://partner.example"}
    assert check_clickjacking(headers).status == "pass"


def test_get_csp_directive():
    policy = "default-src 'self'; Frame-Ancestors 'none'"
    assert get_csp_directive(policy, "frame-ancestors") == ["'none'"]
    assert get_csp_directive(policy, "script-src") is None


def test_clickjacking_fail_when_neither_present():
    headers = {"Content-Security-Policy": "default-src 'self'"}
    assert check_clickjacking(headers).status == "fail"


def test_clickjacking_warn_on_odd_value():
    assert check_clickjacking({"X-Frame-Options": "ALLOW-FROM https://a.com"}).status == "warn"


# --- check 5: nosniff ----------------------------------------------------

def test_nosniff_pass():
    assert check_nosniff({"X-Content-Type-Options": "nosniff"}).status == "pass"


def test_nosniff_pass_ignores_case_of_name_and_value():
    assert check_nosniff({"x-content-type-options": "NoSniff"}).status == "pass"


def test_nosniff_fail_when_missing():
    assert check_nosniff({}).status == "fail"


def test_nosniff_fail_when_wrong_value():
    assert check_nosniff({"X-Content-Type-Options": "sniff"}).status == "fail"
