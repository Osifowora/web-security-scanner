# web-security-scanner

A small, passive command-line tool that checks a website's HTTPS setup, security headers, cookie flags and information leaks, then prints a graded report with plain-English fix advice.

It makes one ordinary HTTP GET request per scan (plus any redirects it follows), and nothing else.

## Ethical use

> **Only scan websites you own or have permission to test.**

This tool is deliberately passive. It does **not** port scan, brute force, fuzz, crawl, send payloads or attempt exploits. Safeguards built into the code:

- One GET request per scan, following at most **5 redirects**.
- A **10-second timeout** (adjustable with `--timeout`).
- A clear User-Agent: `web-security-scanner/1.0`.
- Anything that is not `http://` or `https://` is refused.
- Cookie **values are never read into reports**; only cookie names appear.

Even passive scanning can be unwelcome on systems you do not control. Get permission first.

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Osifowora/web-security-scanner.git
cd web-security-scanner
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python -m scanner.cli https://example.com
```

| Option | Meaning |
|---|---|
| `--json` | Print machine-readable JSON instead of text |
| `--output FILE` | Also save the report to `FILE` |
| `--timeout SECONDS` | How long to wait for the site (default 10) |
| `--version` | Show the version and exit |

The ethics notice is printed to **stderr**, so `--json > result.json` produces a clean JSON file.

### Exit codes (for CI)

| Code | Meaning |
|---|---|
| 0 | Grade A or B |
| 1 | Grade C or lower |
| 2 | Scan error (invalid URL, network failure, cannot write the output file) |

Example CI step that fails the build on a weak grade:

```bash
python -m scanner.cli https://staging.example.com --json --output report.json
```

## Example output

Real output from scanning `https://example.com`, a domain reserved for documentation:

```text
Only scan websites you own or have permission to test.
web-security-scanner report
URL:  https://example.com
Time: 2026-12-06 23:01:32 UTC

[PASS] HTTPS: The site is served over HTTPS.
[FAIL] Strict-Transport-Security: The Strict-Transport-Security header is missing.
[FAIL] Content-Security-Policy: The Content-Security-Policy header is missing.
[FAIL] Clickjacking protection: Neither X-Frame-Options nor CSP frame-ancestors is set.
[FAIL] X-Content-Type-Options: The X-Content-Type-Options header is missing.
[FAIL] Referrer-Policy: The Referrer-Policy header is missing.
[FAIL] Permissions-Policy: The Permissions-Policy header is missing.
[PASS] Cookie flags: No cookies were set by this page.
[PASS] Information leak: No software versions exposed in headers.
[PASS] CORS: No risky CORS combination found.

Score: 35/100   Grade: F

Top fixes:
  1. [HIGH] Content-Security-Policy: Add a CSP that limits where scripts can load from, for example: default-src 'self'
  2. [MEDIUM] Strict-Transport-Security: Add: Strict-Transport-Security: max-age=31536000; includeSubDomains
  3. [MEDIUM] Clickjacking protection: Add: X-Frame-Options: DENY (or SAMEORIGIN), or CSP: frame-ancestors 'self'
  4. [MEDIUM] X-Content-Type-Options: Add: X-Content-Type-Options: nosniff
  5. [MEDIUM] Referrer-Policy: Add: Referrer-Policy: strict-origin-when-cross-origin
  6. [LOW] Permissions-Policy: Add a policy that turns off features you do not use, for example: Permissions-Policy: camera=(), microphone=(), geolocation=()
```

The scanner is working as designed here: `example.com` is a bare demo page that sends almost no security headers.

## What is checked

Header names are matched case-insensitively.

| # | Check | Passes when | Severity | Why it matters |
|---|---|---|---|---|
| 1 | HTTPS | The final URL is HTTPS (an `http://` input must redirect to HTTPS) | high | Without HTTPS, everything, including logins, travels readable on the network. |
| 2 | Strict-Transport-Security | Present with `max-age` of at least 15552000 (warn if lower) | medium | Tells browsers to always use HTTPS, blocking downgrade attacks. |
| 3 | Content-Security-Policy | Present, with no `'unsafe-inline'`, `'unsafe-eval'` or bare `*` (warn if present) | high | The main browser-side defence against cross-site scripting (XSS). |
| 4 | Clickjacking protection | `X-Frame-Options: DENY/SAMEORIGIN`, or CSP `frame-ancestors` that is not `*` | medium | Stops other sites framing the page to trick users into clicking. |
| 5 | X-Content-Type-Options | Exactly `nosniff` | medium | Stops browsers guessing file types, which can turn uploads into scripts. |
| 6 | Referrer-Policy | Present | medium | Limits how much of a URL is leaked to other sites. |
| 7 | Permissions-Policy | Present | low | Switches off browser features (camera, microphone...) the site does not use. |
| 8 | Cookie flags | Every cookie has `Secure`, `HttpOnly` and `SameSite` | medium | `Secure` keeps cookies off plain HTTP; `HttpOnly` hides them from page scripts; `SameSite` limits cross-site sending (CSRF). Missing `Secure` or `HttpOnly` is a fail; missing only `SameSite` is a warn. |
| 9 | Information leaks | `Server` / `X-Powered-By` do not show `name/version` (warn if they do) | low | Version numbers help attackers look up known flaws. |
| 10 | CORS | Not `Access-Control-Allow-Origin: *` combined with `Allow-Credentials: true` (warn if so) | medium | That combination is a dangerous misconfiguration. |

**Checks that cannot apply:** if the final page is plain HTTP, the HSTS check is reported as a **fail with a "not applicable" note**, because browsers ignore HSTS over HTTP and it protects no one there. This keeps scoring simple and nudges you to fix HTTPS first.

## Scoring

The score starts at **100**. Each finding deducts points, and the score never goes below 0.

| Status | high | medium | low |
|---|---|---|---|
| fail | 20 | 10 | 5 |
| warn | 10 | 5 | 2 |
| pass | 0 | 0 | 0 |

| Score | Grade |
|---|---|
| 90 and above | A |
| 80 to 89 | B |
| 70 to 79 | C |
| 60 to 69 | D |
| below 60 | F |

The numbers live in constants at the top of `scanner/scoring.py`, so they are easy to change. "Top fixes" lists only the **failed** checks, most severe first.

## Project layout

```text
scanner/
  cli.py        argument parsing, printing, exit codes
  fetcher.py    HTTP requests only (the only file that uses the network)
  checks.py     one function per check, each returns a Finding
  scoring.py    score and grade
  report.py     text and JSON output
tests/          pytest tests; never touch the real internet
```

## Running the tests

```bash
pip install pytest flake8
pytest
flake8
```

The tests use fake header dictionaries and a fake fetcher, so they run offline. GitHub Actions runs `pytest` and `flake8` on every push and pull request.

## Limitations

- **Passive only.** It reads response headers from one request. It cannot find vulnerabilities in the application itself.
- **Headers are a partial picture.** A perfect grade does not mean a site is secure, and a low grade does not mean it has been hacked. This is not a full security audit.
- **Simple scoring.** The score is a sum of deductions, not a measure of real risk.
- **Keyword-level parsing.** The CSP check looks for known weak keywords; it is not a full CSP parser.
- **Final response only.** Headers and cookies are read from the last page after redirects. Cookies set on intermediate redirects are not seen.
- **CORS is hard to see passively.** CORS headers usually appear only when a request carries an `Origin` header, which this tool does not send. A CORS pass means "nothing risky was visible".
- **One URL, one page.** It checks the single page you give it, not the whole site.
- **No certificate checks yet.** It confirms HTTPS is used but does not inspect the TLS certificate.

## Roadmap

- SSL/TLS certificate checks (expiry, issuer, protocol versions)
- Batch scanning from a file of URLs
- HTML report output

## License

MIT. See [LICENSE](LICENSE).
