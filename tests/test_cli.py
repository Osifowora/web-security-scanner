"""Tests for the command line. fetch() is replaced by a fake: no network."""

import json

import pytest

from scanner import cli
from scanner.fetcher import FetchError, FetchResult

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}


def fake_result(headers: dict, url: str = "https://site.test/") -> FetchResult:
    return FetchResult(requested_url=url, final_url=url, status_code=200,
                       headers=headers, set_cookies=[], redirect_chain=[])


def use_fake_fetch(monkeypatch, headers: dict) -> None:
    monkeypatch.setattr(cli, "fetch", lambda url, timeout: fake_result(headers, url))


def test_exit_0_for_grade_a(monkeypatch, capsys):
    use_fake_fetch(monkeypatch, GOOD_HEADERS)
    assert cli.main(["https://site.test/"]) == 0
    assert "Grade: A" in capsys.readouterr().out


def test_exit_1_for_low_grade(monkeypatch):
    use_fake_fetch(monkeypatch, {})
    assert cli.main(["https://site.test/"]) == 1


def test_exit_2_on_network_error(monkeypatch, capsys):
    def boom(url, timeout):
        raise FetchError("could not connect")
    monkeypatch.setattr(cli, "fetch", boom)
    assert cli.main(["https://site.test/"]) == 2
    assert "could not connect" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["ftp://site.test", "site.test", "file:///etc/passwd"])
def test_exit_2_and_polite_message_for_bad_url(bad, capsys):
    assert cli.main([bad]) == 2
    assert "Error:" in capsys.readouterr().err


def test_notice_goes_to_stderr_and_json_stays_clean(monkeypatch, capsys):
    use_fake_fetch(monkeypatch, GOOD_HEADERS)
    cli.main(["https://site.test/", "--json"])
    captured = capsys.readouterr()
    assert "Only scan websites you own or have permission to test." in captured.err
    assert json.loads(captured.out)["grade"] == "A"


def test_output_option_saves_report(monkeypatch, tmp_path):
    use_fake_fetch(monkeypatch, GOOD_HEADERS)
    target = tmp_path / "report.txt"
    assert cli.main(["https://site.test/", "--output", str(target)]) == 0
    assert "Grade: A" in target.read_text(encoding="utf-8")


def test_output_to_unwritable_path_exits_2(monkeypatch, tmp_path):
    use_fake_fetch(monkeypatch, GOOD_HEADERS)
    missing_folder = tmp_path / "nope" / "report.txt"
    assert cli.main(["https://site.test/", "--output", str(missing_folder)]) == 2


def test_timeout_is_passed_to_fetch(monkeypatch):
    seen = {}

    def spy(url, timeout):
        seen["timeout"] = timeout
        return fake_result(GOOD_HEADERS, url)
    monkeypatch.setattr(cli, "fetch", spy)
    cli.main(["https://site.test/", "--timeout", "3.5"])
    assert seen["timeout"] == 3.5


@pytest.mark.parametrize("bad", ["0", "-2", "abc"])
def test_bad_timeout_is_rejected(bad):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["https://site.test/", "--timeout", bad])
    assert exit_info.value.code == 2


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0
    assert "web-security-scanner 1.0" in capsys.readouterr().out
