"""External detectors: one triggering and one clean case each (sender and infrastructure clues)."""

import socket

import pytest

from app.detectors import DetectorContext, run_detectors
from app.detectors.external import (
    authentication,
    display_name,
    dns_records,
    idn_homograph,
    lookalike,
    sender_domain,
    sender_mismatch,
    url_tricks,
)
from app.parsing import parse_email
from tests.helpers import FIXTURES, load_fixture, parse_built

CTX = DetectorContext()
CLEAN = parse_built()


def by_check(findings: list) -> dict[str, tuple[str, str]]:
    return {f.check: (f.result, f.severity) for f in findings}


# --- SPF / DKIM / DMARC ---------------------------------------------------------

def test_auth_failures() -> None:
    email = parse_built(auth=["mx.example; spf=fail; dkim=fail; dmarc=fail"])
    assert by_check(authentication.detect(email, CTX)) == {
        "spf": ("fail", "medium"), "dkim": ("fail", "medium"), "dmarc": ("fail", "high")}


def test_auth_passes() -> None:
    email = parse_built(auth=["mx.example; spf=pass; dkim=pass; dmarc=pass"])
    assert {r for r, _ in by_check(authentication.detect(email, CTX)).values()} == {"pass"}


def test_only_top_most_auth_header_is_trusted() -> None:
    # The lower header could have been written by the sender to fake a pass.
    email = parse_built(auth=["mx.receiver.example; spf=fail; dkim=fail; dmarc=fail",
                              "forged.example; spf=pass; dkim=pass; dmarc=pass"])
    assert by_check(authentication.detect(email, CTX))["dmarc"][0] == "fail"


def test_missing_auth_header_is_unavailable() -> None:
    assert {r for r, _ in by_check(authentication.detect(CLEAN, CTX)).values()} == {"unavailable"}


def test_received_spf_fallback() -> None:
    raw = b"Received-SPF: Fail (mx.example: domain does not designate sender)\r\nFrom: a@b.example\r\n\r\nhi"
    assert by_check(authentication.detect(parse_email(raw), CTX))["spf"] == ("fail", "medium")


# --- DNS records ------------------------------------------------------------------

def test_dns_offline_returns_unavailable_without_lookups() -> None:
    def must_not_be_called(name: str) -> list[str]:
        raise AssertionError("DNS was queried in offline mode")

    findings = dns_records.detect(CLEAN, DetectorContext(offline_mode=True, resolve_txt=must_not_be_called))
    assert by_check(findings) == {"dns_records": ("unavailable", "low")}


def test_dns_online_with_records() -> None:
    records = {"example.com": ["v=spf1 include:_spf.example.com -all"],
               "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"]}
    ctx = DetectorContext(offline_mode=False, resolve_txt=lambda name: records.get(name, []))
    assert by_check(dns_records.detect(CLEAN, ctx)) == {"spf_record": ("pass", "low"), "dmarc_record": ("pass", "low")}


def test_dns_online_without_records_warns() -> None:
    ctx = DetectorContext(offline_mode=False, resolve_txt=lambda name: [])
    assert {r for r, _ in by_check(dns_records.detect(CLEAN, ctx)).values()} == {"warn"}


def test_dns_lookup_failure_is_unavailable() -> None:
    def broken(name: str) -> list[str]:
        raise TimeoutError()

    ctx = DetectorContext(offline_mode=False, resolve_txt=broken)
    assert {r for r, _ in by_check(dns_records.detect(CLEAN, ctx)).values()} == {"unavailable"}


# --- sender domain type -------------------------------------------------------------

def test_shared_tenant_sender_warns() -> None:
    email = parse_built(from_="Rewards <x@promo2026.onmicrosoft.com>")
    assert by_check(sender_domain.detect(email, CTX))["sender_domain_type"] == ("warn", "medium")


def test_missing_from_address_fails() -> None:
    raw = b"From: Undisclosed sender\r\nSubject: hi\r\n\r\nbody"
    assert by_check(sender_domain.detect(parse_email(raw), CTX))["sender_domain_type"][0] == "fail"


def test_sender_domain_clean() -> None:
    assert by_check(sender_domain.detect(CLEAN, CTX))["sender_domain_type"][0] == "pass"


# --- From / Reply-To / Return-Path -----------------------------------------------------

def test_reply_to_freemail_fails() -> None:
    email = parse_built(from_="CEO <ceo@corp.example>", reply_to="ceo.private@gmail.com")
    assert by_check(sender_mismatch.detect(email, CTX))["reply_to_mismatch"] == ("fail", "high")


def test_reply_to_other_domain_is_low_warning() -> None:
    email = parse_built(from_="News <news@mailer.example>", reply_to="editor@author.example")
    assert by_check(sender_mismatch.detect(email, CTX))["reply_to_mismatch"] == ("warn", "low")


def test_sender_domains_clean() -> None:
    email = parse_built(reply_to="alice@example.com", return_path="<bounce@mail.example.com>")
    assert by_check(sender_mismatch.detect(email, CTX)) == {
        "reply_to_mismatch": ("pass", "low"), "return_path_mismatch": ("pass", "low")}


# --- display name ----------------------------------------------------------------------

def test_brand_department_in_display_name_fails() -> None:
    email = parse_built(from_="PayPal Security <alerts@mailer.example>")
    assert by_check(display_name.detect(email, CTX))["display_name_brand"] == ("fail", "high")


def test_obfuscated_brand_in_display_name_fails() -> None:
    # Cyrillic/Armenian look-alikes plus invisible variation selectors: "Coinbase Team".
    email = parse_built(from_="Со\U000e0139\u0456\u0578b\u0430\u0455\u0435 Team <dm@other.example>")
    assert by_check(display_name.detect(email, CTX))["display_name_brand"] == ("fail", "high")


def test_brand_word_alone_is_a_warning() -> None:
    email = parse_built(from_="Lockergnome Apple Core <subscriptions@lockergnome.example>")
    assert by_check(display_name.detect(email, CTX))["display_name_brand"] == ("warn", "medium")


def test_address_inside_display_name_fails() -> None:
    email = parse_built(from_='"service@paypal.com" <x@evil.example>')
    assert by_check(display_name.detect(email, CTX))["display_name_address"][0] == "fail"


def test_display_name_clean() -> None:
    assert by_check(display_name.detect(parse_built(from_="PayPal <service@paypal.com>"), CTX)) == {
        "display_name_brand": ("pass", "low")}


# --- IDN homographs -------------------------------------------------------------------

def test_homograph_fixture_is_critical() -> None:
    findings = idn_homograph.detect(parse_email(load_fixture("phish_homograph.eml")), CTX)
    assert (findings[0].result, findings[0].severity) == ("fail", "critical")


def test_link_to_homograph_domain_is_critical() -> None:
    email = parse_built(html='<a href="https://xn--pypal-4ve.example/login">Log in</a>')
    assert ("fail", "critical") in [(f.result, f.severity) for f in idn_homograph.detect(email, CTX)]


def test_genuine_international_domain_is_info() -> None:
    email = parse_built(from_="Bäckerei <info@xn--mller-kva.example>")  # müller.example
    assert idn_homograph.detect(email, CTX)[0].result == "info"


def test_idn_clean() -> None:
    assert by_check(idn_homograph.detect(CLEAN, CTX)) == {"idn_homograph": ("pass", "low")}


# --- look-alike domains ---------------------------------------------------------------------

@pytest.mark.parametrize(("domain", "expected"), [
    ("paypa1.com", ("fail", "critical")),
    ("rnicrosoft.com", ("fail", "critical")),
    ("paypal-security.example", ("warn", "medium")),
    ("paypal.com", ("pass", "low")),
    ("tenant.onmicrosoft.com", ("pass", "low")),
    ("example.com", ("pass", "low")),
])
def test_lookalike_sender_domains(domain: str, expected: tuple[str, str]) -> None:
    email = parse_built(from_=f"Someone <a@{domain}>")
    assert by_check(lookalike.detect(email, CTX))["lookalike_domain"] == expected


def test_lookalike_link_fails() -> None:
    email = parse_built(html='<a href="https://amaz0n.com/orders">Your orders</a>')
    assert ("fail", "high") in [(f.result, f.severity) for f in lookalike.detect(email, CTX)]


# --- URL tricks ------------------------------------------------------------------------------

@pytest.mark.parametrize(("href", "expected"), [
    ("http://192.0.2.44/login", ("fail", "high")),
    ("http://www.paypal.com@evil.example/", ("fail", "high")),
    ("javascript:alert(1)", ("fail", "high")),
    ("https://bit.ly/3abcd", ("warn", "medium")),
    ("https://storage.googleapis.com/bucket/page.html", ("warn", "medium")),
    ("https://www.example.com/news", ("pass", "low")),
])
def test_url_tricks(href: str, expected: tuple[str, str]) -> None:
    findings = url_tricks.detect(parse_built(html=f'<a href="{href}">link</a>'), CTX)
    assert [(f.result, f.severity) for f in findings] == [expected]


# --- network policy -------------------------------------------------------------------------

def test_detectors_never_touch_the_network_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("a detector tried to use the network")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    for path in FIXTURES.glob("*.eml"):
        run_detectors(parse_email(path.read_bytes()), DetectorContext(offline_mode=True))
