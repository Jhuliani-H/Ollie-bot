"""Parser tests: what it extracts, and its safety limits (malformed MIME, oversized files, deep nesting)."""

import pytest

from app.parsing import ParseError, ParseLimits, parse_email
from app.parsing.html_scanner import scan_html
from tests.helpers import FIXTURES, build_eml, findings_for, nested_multipart, parse_built

# --- what the parser extracts ----------------------------------------------


def test_addresses_and_subject() -> None:
    email = parse_built(from_='"Ann Example" <ann@Mail.Example.COM>', reply_to="help@other.example",
                        return_path="<bounce@mail.example.com>", subject="Grüße aus Berlin")
    assert email.sender is not None and email.sender.domain == "mail.example.com"
    assert email.sender.display_name == "Ann Example"
    assert email.reply_to is not None and email.reply_to.domain == "other.example"
    assert email.return_path is not None and email.return_path.domain == "mail.example.com"
    assert email.subject == "Grüße aus Berlin"  # RFC 2047 encoded-words are decoded


def test_authentication_results_keep_file_order() -> None:
    email = parse_built(auth=["top.example; spf=pass", "lower.example; spf=fail"])
    assert email.authentication_results[0].startswith("top.example")


def test_plain_and_html_bodies() -> None:
    email = parse_built(text="plain body", html="<p>html body</p>")
    assert "plain body" in email.text
    assert "html body" in email.html_visible_text
    assert email.has_html


@pytest.mark.parametrize(("markup", "reason"), [
    ('<div style="display:none">secret</div>', "display:none"),
    ('<span style="font-size:0px">secret</span>', "zero or tiny font size"),
    ('<span style="visibility: hidden">secret</span>', "visibility:hidden"),
    ('<p style="color:#FFF">secret</p>', "text color same as background"),
    ('<td bgcolor="#000000"><font color="black">secret</font></td>', "text color same as background"),
    ('<div style="position:absolute; left:-9999px">secret</div>', "moved off-screen"),
    ("<div hidden>secret</div>", "hidden attribute"),
    ('<div style="opacity:0">secret</div>', "opacity:0"),
])
def test_hidden_text_is_separated_from_visible_text(markup: str, reason: str) -> None:
    scan = scan_html(f"<p>Visible words</p>{markup}")
    assert "Visible words" in scan.visible_text
    assert "secret" not in scan.visible_text
    assert (reason, "secret") in scan.hidden_text


def test_hidden_style_is_inherited_by_children() -> None:
    scan = scan_html('<div style="display:none"><p><b>deep secret</b></p></div><p>shown</p>')
    assert [text for _, text in scan.hidden_text] == ["deep secret"]
    assert "shown" in scan.visible_text


def test_script_style_and_conditional_comments_are_ignored() -> None:
    scan = scan_html("<style>p{color:red}</style><script>var x=1</script><!--[if mso]>x<![endif]--><p>ok</p>")
    assert scan.visible_text.strip() == "ok" and scan.hidden_text == [] and scan.comments == []


def test_links_from_html_and_plain_text() -> None:
    email = parse_built(text="See https://docs.example.com/guide.", html='<a href="https://x.example/a">Click</a>')
    assert ("https://x.example/a", "Click") in [(link.href, link.text) for link in email.links]
    assert "https://docs.example.com/guide" in [link.href for link in email.links]  # trailing "." trimmed


def test_attachment_metadata_and_real_type() -> None:
    email = parse_built(attachments=[("invoice.pdf", b"MZ\x90\x00 program bytes", "application/pdf")])
    attachment = email.attachments[0]
    assert attachment.filename == "invoice.pdf"
    assert attachment.content_type == "application/pdf"
    assert attachment.sniffed_type == "exe"  # the first bytes say it is a Windows program
    assert not hasattr(attachment, "content")  # content is never kept


def test_all_fixtures_parse() -> None:
    for path in FIXTURES.glob("*.eml"):
        assert parse_email(path.read_bytes()).sender is not None, path.name


# --- safety: hard limits ---------------------------------------------------


def test_empty_file_is_rejected() -> None:
    with pytest.raises(ParseError) as err:
        parse_email(b"  \r\n ")
    assert err.value.code == "empty_file"


def test_oversized_file_is_rejected() -> None:
    raw = build_eml(text="x" * 500)
    with pytest.raises(ParseError) as err:
        parse_email(raw, ParseLimits(max_bytes=200))
    assert err.value.code == "file_too_large"


def test_too_many_nested_parts_rejected_before_parsing() -> None:
    with pytest.raises(ParseError) as err:
        parse_email(nested_multipart(250))
    assert err.value.code == "too_complex"


def test_parser_recursion_crash_becomes_parse_error() -> None:
    # Python's own email parser recurses per nesting level; ~1000 levels crash it.
    # With the pre-check disabled, the crash must still become a clean ParseError.
    with pytest.raises(ParseError) as err:
        parse_email(nested_multipart(1200), ParseLimits(max_multipart_declarations=10_000))
    assert err.value.code == "too_complex"


@pytest.mark.parametrize("raw", [
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR binary image data",
    b"just some text without any email headers",
    b"Hello: world\r\n\r\nNot an email header we know.",
])
def test_non_email_files_are_rejected(raw: bytes) -> None:
    with pytest.raises(ParseError) as err:
        parse_email(raw)
    assert err.value.code == "not_an_email"


# --- safety: soft limits and malformed input -------------------------------


def test_deep_nesting_is_cut_off_and_reported() -> None:
    email = parse_email(nested_multipart(15, "deep secret text"))
    assert "mime_depth" in email.limits_hit
    assert "deep secret text" not in email.text  # parts beyond the depth limit are not read
    assert findings_for(email, "mime_structure")[0].result == "warn"


def test_too_many_parts_is_capped() -> None:
    attachments = [(f"file{i}.txt", b"data", "text/plain") for i in range(10)]
    email = parse_email(build_eml(attachments=attachments), ParseLimits(max_parts=5))
    assert "too_many_parts" in email.limits_hit
    assert len(email.attachments) < 10


def test_long_text_is_truncated() -> None:
    email = parse_email(build_eml(text="word " * 1000), ParseLimits(max_text_chars=500))
    assert "text_truncated" in email.limits_hit
    assert len(email.text) <= 500


def test_deep_html_nesting_is_capped() -> None:
    html = "<div>" * 50 + "inner" + "</div>" * 50
    email = parse_email(build_eml(html=html), ParseLimits(max_html_stack=10))
    assert "html_nesting" in email.limits_hit
    assert "inner" in email.html_visible_text


def test_malformed_mime_still_parses() -> None:
    raw = (
        b"From: a@example.com\r\nSubject: broken\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="xyz"\r\n\r\n'
        b"--xyz\r\n"
        b'Content-Type: text/plain; charset="x-made-up-charset"\r\n\r\n'
        b"Hello from a made-up charset\r\n"
        b"--xyz\r\n"
        b'Content-Type: application/pdf; name="doc.pdf"\r\n'
        b'Content-Disposition: attachment; filename="doc.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"!!!not base64 at all###\r\n"
        # no closing boundary
    )
    email = parse_email(raw)
    assert "Hello from a made-up charset" in email.text
    assert [a.filename for a in email.attachments] == ["doc.pdf"]
    assert email.defects >= 1


def test_broken_headers_do_not_crash() -> None:
    raw = (b"From: <<<@@@>>> ,,, \r\nReply-To: =?x-unknown?q?abc?=\r\n"
           b"Subject: =?utf-8?b?!!!notbase64?=\r\nTo: \r\n\r\nbody")
    email = parse_email(raw)
    assert email.text.strip() == "body"
