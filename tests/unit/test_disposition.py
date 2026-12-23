import pytest

from apisec_api.disposition import attachment


def _params(header: str) -> dict[str, str]:
    kind, *parts = [p.strip() for p in header.split(";")]
    assert kind == "attachment"
    return dict(p.split("=", 1) for p in parts)


def test_plain_report_name_is_unchanged():
    p = _params(attachment("apisec-1234.html"))
    assert p["filename"] == '"apisec-1234.html"'
    assert p["filename*"] == "UTF-8''apisec-1234.html"


@pytest.mark.parametrize(
    "name",
    [
        'evil".html',
        "report.html\r\nSet-Cookie: session=x",
        "report.html\nX-Injected: 1",
        "a\x00b.pdf",
        "../../etc/passwd",
        "..\\..\\windows\\win.ini",
    ],
)
def test_hostile_names_cannot_break_out_of_the_header(name):
    h = attachment(name)
    assert "\r" not in h and "\n" not in h and "\x00" not in h
    p = _params(h)
    # The quoted ASCII value holds exactly one pair of quotes and no path separators.
    assert p["filename"].count('"') == 2
    assert "/" not in p["filename"] and "\\" not in p["filename"]
    assert "/" not in p["filename*"] and "%2F" not in p["filename*"].upper()


def test_non_ascii_name_gets_rfc8187_encoding_and_ascii_fallback():
    p = _params(attachment("ripoti-ya-ukaguzi-é.pdf"))
    assert p["filename"] == '"ripoti-ya-ukaguzi-e.pdf"'
    assert p["filename*"] == "UTF-8''ripoti-ya-ukaguzi-%C3%A9.pdf"


@pytest.mark.parametrize("name", ["", "   ", "\r\n", "...", "/"])
def test_empty_or_meaningless_names_fall_back(name):
    assert _params(attachment(name))["filename"] == '"download"'


def test_very_long_names_are_truncated():
    assert len(attachment("a" * 5000)) < 600
