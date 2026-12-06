"""Tests for fetcher helpers. No real network requests are made."""

import pytest
import requests
from urllib3._collections import HTTPHeaderDict

from scanner.fetcher import (
    describe_error,
    extract_set_cookies,
    lowercase_headers,
    validate_url,
)


def test_validate_url_accepts_http_and_https():
    assert validate_url("https://example.com") == "https://example.com"
    assert validate_url("  http://example.com/a  ") == "http://example.com/a"


@pytest.mark.parametrize("bad", [
    "ftp://example.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "example.com",
    "https://",
    "",
])
def test_validate_url_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        validate_url(bad)


def test_lowercase_headers():
    result = lowercase_headers({"Content-Type": "text/html", "X-FRAME-OPTIONS": "DENY"})
    assert result == {"content-type": "text/html", "x-frame-options": "DENY"}


def test_extract_set_cookies_keeps_two_cookies_separate():
    raw = HTTPHeaderDict()
    raw.add("Set-Cookie", "session=abc123; Secure; HttpOnly")
    raw.add("Set-Cookie", "theme=dark; Expires=Wed, 21 Oct 2026 07:28:00 GMT")
    cookies = extract_set_cookies(raw)
    assert cookies == [
        "session=abc123; Secure; HttpOnly",
        "theme=dark; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
    ]


def test_describe_error_timeout_before_connection_error():
    # ConnectTimeout is a Timeout AND a ConnectionError: it must read as a timeout.
    message = describe_error(requests.ConnectTimeout(), 10)
    assert "did not respond within 10 seconds" in message


def test_describe_error_other_cases():
    assert "redirected more than 5" in describe_error(requests.TooManyRedirects(), 10)
    assert "could not connect" in describe_error(requests.ConnectionError(), 10)
    assert describe_error(requests.RequestException(), 10) == "the request failed."
