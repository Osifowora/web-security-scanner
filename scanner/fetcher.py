"""HTTP requests only. This is the one file that touches the network."""

from dataclasses import dataclass, field
from urllib.parse import urlparse

import requests

from scanner import __version__

USER_AGENT = f"web-security-scanner/{__version__}"
DEFAULT_TIMEOUT = 10  # seconds
MAX_REDIRECTS = 5


class FetchError(Exception):
    """Raised when the scan cannot complete (network failure, too many redirects...)."""


@dataclass
class FetchResult:
    """Plain data about a response, so checks never need the requests library."""

    requested_url: str
    final_url: str
    status_code: int
    headers: dict[str, str]  # header names are lowercase
    set_cookies: list[str] = field(default_factory=list)  # raw Set-Cookie strings
    redirect_chain: list[str] = field(default_factory=list)


def validate_url(url: str) -> str:
    """Return the URL stripped of spaces, or raise ValueError if it is not usable."""
    url = url.strip()
    parsed = urlparse(url)
    # Only http(s): refusing file://, ftp://, javascript: etc. keeps the tool passive.
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    if not parsed.hostname:
        raise ValueError("URL must include a host name, e.g. https://example.com")
    return url


def lowercase_headers(headers) -> dict[str, str]:
    """Copy headers into a plain dict with lowercase names."""
    # HTTP header names are case-insensitive; lowercasing once means
    # every check can look them up the same way.
    return {name.lower(): value for name, value in headers.items()}


def extract_set_cookies(raw_headers) -> list[str]:
    """Return every Set-Cookie header as its own string."""
    # requests joins repeated Set-Cookie headers with commas, which breaks
    # cookies whose Expires date contains a comma. The raw urllib3 headers
    # keep them separate, so we read those instead.
    return list(raw_headers.getlist("Set-Cookie"))


def describe_error(error: requests.RequestException, timeout: float) -> str:
    """Turn a requests exception into one short, friendly sentence."""
    # Order matters: ConnectTimeout is both a Timeout and a ConnectionError,
    # so the timeout case must be checked first.
    if isinstance(error, requests.Timeout):
        return f"the site did not respond within {timeout:g} seconds."
    if isinstance(error, requests.TooManyRedirects):
        return f"the site redirected more than {MAX_REDIRECTS} times."
    if isinstance(error, requests.ConnectionError):
        return "could not connect (check the address and your internet connection)."
    return "the request failed."


def fetch(url: str, timeout: float = DEFAULT_TIMEOUT) -> FetchResult:
    """Make one GET request (following up to 5 redirects) and return plain data."""
    url = validate_url(url)
    session = requests.Session()
    session.max_redirects = MAX_REDIRECTS
    session.headers["User-Agent"] = USER_AGENT
    try:
        response = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as error:
        # One error type for the CLI to catch (it turns this into exit code 2).
        raise FetchError(f"Could not scan {url}: {describe_error(error, timeout)}") from error
    finally:
        session.close()

    return FetchResult(
        requested_url=url,
        final_url=response.url,
        status_code=response.status_code,
        headers=lowercase_headers(response.headers),
        set_cookies=extract_set_cookies(response.raw.headers),
        redirect_chain=[r.url for r in response.history],
    )
