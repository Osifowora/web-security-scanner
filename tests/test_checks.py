"""Tests for the checks. Fake header dicts only: no network access."""

from scanner.fetcher import FetchResult
from scanner.checks import (
    check_clickjacking,
    check_cookies,
    check_cors,
    check_csp,
    check_hsts,
    check_https,
    check_info_leak,
    check_nosniff,
    check_permissions_policy,
    check_referrer_policy,
    get_csp_directive,
    get_header,
    parse_cookie,
    parse_max_age,
    run_all_checks,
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


# --- check 6: Referrer-Policy -------------------------------------------

def test_referrer_policy_pass():
    assert check_referrer_policy({"Referrer-Policy": "no-referrer"}).status == "pass"


def test_referrer_policy_fail_when_missing():
    assert check_referrer_policy({}).status == "fail"


def test_referrer_policy_fail_when_empty():
    assert check_referrer_policy({"referrer-policy": "  "}).status == "fail"


# --- check 7: Permissions-Policy ----------------------------------------

def test_permissions_policy_pass():
    assert check_permissions_policy({"Permissions-Policy": "camera=()"}).status == "pass"


def test_permissions_policy_fail_when_missing():
    finding = check_permissions_policy({})
    assert finding.status == "fail"
    assert finding.severity == "low"


# --- check 8: cookies ----------------------------------------------------

def test_parse_cookie_keeps_name_only():
    raw = "session=SECRET123; Secure; HttpOnly; SameSite=Lax"
    name, attributes, has_samesite = parse_cookie(raw)
    assert name == "session"
    assert attributes == {"secure", "httponly", "samesite"}
    assert has_samesite is True


def test_cookies_pass_when_none_set():
    assert check_cookies([]).status == "pass"


def test_cookies_pass_with_all_flags():
    cookies = ["id=1; Path=/; Secure; HttpOnly; SameSite=Strict"]
    assert check_cookies(cookies).status == "pass"


def test_cookies_flags_are_case_insensitive():
    assert check_cookies(["id=1; secure; httponly; samesite=lax"]).status == "pass"


def test_cookies_fail_when_secure_missing():
    finding = check_cookies(["id=1; HttpOnly; SameSite=Lax"])
    assert finding.status == "fail"
    assert "missing Secure" in finding.detail


def test_cookies_warn_when_only_samesite_missing():
    assert check_cookies(["id=1; Secure; HttpOnly"]).status == "warn"


def test_cookies_two_cookies_each_reported_by_name():
    cookies = [
        "session=abc123; Secure; HttpOnly; SameSite=Lax",
        "tracker=zzz999; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
    ]
    finding = check_cookies(cookies)
    assert finding.status == "fail"
    assert "tracker" in finding.detail
    assert "session" not in finding.detail  # the good cookie is not blamed


def test_cookie_values_never_appear_in_findings():
    cookies = ["session=TOPSECRETVALUE; Path=/"]
    finding = check_cookies(cookies)
    assert "TOPSECRETVALUE" not in finding.detail
    assert "TOPSECRETVALUE" not in finding.recommendation


# --- check 9: information leaks -----------------------------------------

def test_info_leak_warn_on_server_version():
    finding = check_info_leak({"Server": "nginx/1.18.0 (Ubuntu)"})
    assert finding.status == "warn"
    assert "nginx/1.18.0" in finding.detail


def test_info_leak_warn_on_x_powered_by():
    assert check_info_leak({"x-powered-by": "PHP/7.4"}).status == "warn"


def test_info_leak_pass_when_no_version():
    assert check_info_leak({"Server": "nginx", "X-Powered-By": "Express"}).status == "pass"


def test_info_leak_pass_when_headers_absent():
    assert check_info_leak({}).status == "pass"


# --- check 10: CORS ------------------------------------------------------

def test_cors_warn_wildcard_with_credentials():
    headers = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
    assert check_cors(headers).status == "warn"


def test_cors_pass_wildcard_without_credentials():
    assert check_cors({"Access-Control-Allow-Origin": "*"}).status == "pass"


def test_cors_pass_specific_origin_with_credentials():
    headers = {"access-control-allow-origin": "https://app.example",
               "access-control-allow-credentials": "true"}
    assert check_cors(headers).status == "pass"


def test_cors_pass_when_headers_absent():
    assert check_cors({}).status == "pass"


# --- run_all_checks ------------------------------------------------------

def test_run_all_checks_returns_ten_findings_in_order():
    result = FetchResult("https://x.test/", "https://x.test/", 200, {}, [], [])
    findings = run_all_checks(result)
    assert len(findings) == 10
    assert findings[0].name == "HTTPS"
    assert findings[-1].name == "CORS"
