"""Command-line interface: parse arguments, run the scan, print the report."""

import argparse
import sys

from scanner import __version__
from scanner.checks import run_all_checks
from scanner.fetcher import DEFAULT_TIMEOUT, FetchError, fetch, validate_url
from scanner.report import build_report, render_json, render_text

NOTICE = "Only scan websites you own or have permission to test."

EXIT_OK = 0         # grade A or B
EXIT_WEAK = 1       # grade C or lower
EXIT_ERROR = 2      # the scan could not be completed


def positive_float(text: str) -> float:
    """argparse type: a number greater than zero (used for --timeout)."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a number")
    if value <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than 0")
    return value


def build_parser() -> argparse.ArgumentParser:
    """Define the command-line options."""
    parser = argparse.ArgumentParser(
        prog="web-security-scanner",
        description="Passive web security header and configuration checker. " + NOTICE,
    )
    parser.add_argument("url", help="address to scan, e.g. https://example.com")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--output", metavar="FILE", help="also save the report to FILE")
    parser.add_argument("--timeout", type=positive_float, default=DEFAULT_TIMEOUT,
                        metavar="SECONDS",
                        help=f"seconds to wait for the site (default {DEFAULT_TIMEOUT})")
    parser.add_argument("--version", action="version",
                        version=f"web-security-scanner {__version__}")
    return parser


def exit_code_for(grade: str) -> int:
    """0 for A or B, 1 for anything lower, so CI can fail a build on a weak grade."""
    return EXIT_OK if grade in ("A", "B") else EXIT_WEAK


def save_report(path: str, text: str) -> None:
    """Write the report to a file as UTF-8."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text + "\n")


def main(argv: list[str] | None = None) -> int:
    """Run one scan and return the process exit code."""
    args = build_parser().parse_args(argv)

    # Notice goes to stderr so that --json output on stdout stays valid JSON.
    print(NOTICE, file=sys.stderr)

    try:
        url = validate_url(args.url)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_ERROR

    try:
        result = fetch(url, timeout=args.timeout)
    except FetchError as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_ERROR

    report = build_report(result.requested_url, run_all_checks(result))
    output = render_json(report) if args.json else render_text(report)
    print(output)

    if args.output:
        try:
            save_report(args.output, output)
        except OSError as error:
            print(f"Error: could not save report: {error}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Report saved to {args.output}", file=sys.stderr)

    return exit_code_for(report.grade)


if __name__ == "__main__":
    sys.exit(main())
