"""The extension's Scan flow (ollie-chrome-extensio/src/scan.js) in real Chromium.

Chrome's extension APIs, Gmail and the local API are faked; the real scan.js and
visual-client.js run unchanged. Checks that Scan sends the visual capture with the
email when it works, and still scans the email alone when the capture fails or is
too large. The last test loads the built side panel in dist/ (what Chrome actually
runs), which also catches a src/ change that was never rebuilt.
No signed-in Gmail session is involved.
"""
import base64
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api")

SRC = Path(__file__).resolve().parents[1] / "ollie-chrome-extensio" / "src"
DIST = Path(__file__).resolve().parents[1] / "ollie-chrome-extensio" / "dist"
ORIGIN = "http://127.0.0.1:8000"  # the real API address, so scan.js's requests are same-origin here
CRLF = bytes([13, 10])
EMAIL = CRLF.join([b"From: sender@example.com", b"Subject: Test", b"", b"Hello there"])
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC")
REPORT = {"verdict": "legitimate", "confidence": "high", "summary": "Looks fine.", "reasons": [],
          "recommended_action": "Nothing to do.", "provider": "mock", "model": "mock-v1", "rule_score": 0}

# A page that stands in for the side panel: fake Chrome APIs and Gmail, then the real module.
PAGE = """<!doctype html>
<script>
  window.sentMessages = [];
  window.captureAnswer = () => ({ error: 'no answer set' });
  window.chrome = {
    identity: { getAuthToken: async () => ({ token: 'test-token' }), removeCachedAuthToken: async () => {} },
    runtime: { sendMessage: async message => { sentMessages.push(message); return captureAnswer(message); } },
  };
  const realFetch = window.fetch.bind(window);
  window.fetch = (url, options) => String(url).startsWith('https://gmail.googleapis.com/')
    ? Promise.resolve(new Response(JSON.stringify({ raw: window.gmailRaw }), { status: 200 }))
    : realFetch(url, options);
</script>
<script type="module">
  import { scanMessage } from './scan.js';
  import { checkEmailView } from './visual-client.js';
  Object.assign(window, { scanMessage, checkEmailView, ready: true });
</script>
"""


def form_parts(content_type: str, body: bytes) -> dict[str, bytes]:
    """The parts of a multipart/form-data body, by field name, as exact bytes.

    Split by hand: Python's email parser would treat the message/rfc822 part as a
    nested email instead of returning its bytes.
    """
    boundary = b"--" + content_type.split("boundary=", 1)[1].strip('"').encode()
    parts = {}
    for chunk in body.split(boundary)[1:-1]:  # skip the preamble and the closing "--"
        head, _, data = chunk.partition(CRLF + CRLF)
        name = re.search(rb'; name="([^"]*)"', head).group(1).decode()
        parts[name] = data.removesuffix(CRLF)  # each part ends with CRLF before the next boundary
    return parts


def launch(p):
    """Playwright's Chromium, or a system one; skips the test when there is none."""
    executable = p.chromium.executable_path
    if not Path(executable).is_file():
        executable = shutil.which("chromium") or shutil.which("google-chrome")
    if not executable:
        pytest.skip("Chromium is not installed")
    return p.chromium.launch(executable_path=executable, headless=True)


def fake_api(route, uploads) -> bool:
    """Answer the local API's routes like a finished analysis. Returns False for other paths."""
    request = route.request
    path = request.url.removeprefix(ORIGIN)
    if path == "/v1/health":
        route.fulfill(json={"status": "ok"})
    elif path in ("/v1/analyses", "/v1/visual-checks") and request.method == "POST":
        uploads.append((path, form_parts(request.headers["content-type"], request.post_data_buffer)))
        answer = {"id": "analysis-1", "status": "queued"} if path == "/v1/analyses" else \
            {"capture_id": "capture", "ocr_status": "ok", "evidence": []}
        route.fulfill(status=202 if path == "/v1/analyses" else 200, json=answer)
    elif path == "/v1/analyses/analysis-1":
        route.fulfill(json={"id": "analysis-1", "status": "done", "report": REPORT})
    else:
        return False
    return True


@pytest.fixture
def panel():
    """A page running the real scan.js; returns (page, uploads) where uploads are (route, parts)."""
    with playwright.sync_playwright() as p:
        browser = launch(p)
        page = browser.new_page()
        uploads = []

        def handle(route):
            path = route.request.url.removeprefix(ORIGIN)
            if path == "/test.html":
                route.fulfill(content_type="text/html", body=PAGE)
            elif path in ("/scan.js", "/visual-client.js"):
                route.fulfill(content_type="text/javascript", body=(SRC / path[1:]).read_text(encoding="utf-8"))
            elif not fake_api(route, uploads):
                route.fulfill(status=404, body="")

        page.route(ORIGIN + "/**", handle)
        page.goto(ORIGIN + "/test.html")
        page.wait_for_function("window.ready === true")
        page.evaluate("raw => { window.gmailRaw = raw; }", base64.urlsafe_b64encode(EMAIL).decode())
        yield page, uploads
        browser.close()


def answer_capture(page, snapshot_extra: str = "{}", screenshot_size: int | None = None) -> None:
    """Make the fake background answer with a capture bound to the message it was asked about."""
    screenshot = ("'data:image/png;base64,' + btoa('x'.repeat(" + str(screenshot_size) + "))"
                  if screenshot_size else repr("data:image/png;base64," + base64.b64encode(PNG).decode()))
    page.evaluate("""() => { window.captureAnswer = message => ({
        snapshot: Object.assign({ raw_sha256: message.rawSha256, source_message_id: message.sourceMessageId },
                                """ + snapshot_extra + """),
        screenshot: """ + screenshot + """ }); }""")


def test_scan_sends_the_capture_with_the_email(panel):
    page, uploads = panel
    answer_capture(page)
    assert page.evaluate("async () => await scanMessage('18c2f0a1b2', 7)") == REPORT
    sent = page.evaluate("window.sentMessages")
    assert sent == [{"type": "OLLIE_CAPTURE_VISUAL", "tabId": 7, "rawSha256": hashlib.sha256(EMAIL).hexdigest(),
                     "sourceMessageId": "18c2f0a1b2"}]
    [(route, parts)] = uploads
    assert route == "/v1/analyses"
    assert parts["file"] == EMAIL
    snapshot = json.loads(parts["snapshot"])
    assert snapshot["raw_sha256"] == hashlib.sha256(EMAIL).hexdigest()  # bound to exactly these bytes
    assert snapshot["source_message_id"] == "18c2f0a1b2"
    assert parts["screenshot"] == PNG


def test_scan_continues_without_capture_when_it_fails(panel):
    page, uploads = panel
    page.evaluate("() => { window.captureAnswer = () => ({ error: 'Activate the Gmail tab first.' }); }")
    assert page.evaluate("async () => await scanMessage('18c2f0a1b2', 7)") == REPORT
    assert set(uploads[0][1]) == {"file"}


def test_scan_without_tab_does_not_try_to_capture(panel):
    page, uploads = panel
    assert page.evaluate("async () => await scanMessage('18c2f0a1b2')") == REPORT
    assert page.evaluate("window.sentMessages") == []
    assert set(uploads[0][1]) == {"file"}


def test_oversized_screenshot_is_left_out_but_snapshot_is_sent(panel):
    page, uploads = panel
    answer_capture(page, screenshot_size=6 * 1024 * 1024 + 1)
    assert page.evaluate("async () => await scanMessage('18c2f0a1b2', 7)") == REPORT
    assert set(uploads[0][1]) == {"file", "snapshot"}


def test_oversized_snapshot_skips_the_capture(panel):
    page, uploads = panel
    answer_capture(page, snapshot_extra="{ regions: ['x'.repeat(1000001)] }")
    assert page.evaluate("async () => await scanMessage('18c2f0a1b2', 7)") == REPORT
    assert set(uploads[0][1]) == {"file"}


def test_standalone_visual_check_still_works(panel):
    page, uploads = panel
    answer_capture(page)
    result = page.evaluate("""async raw => await checkEmailView({ tabId: 7, sourceMessageId: '18c2f0a1b2',
        rawEmail: new Blob([Uint8Array.from(atob(raw), c => c.charCodeAt(0))]) })""",
                           base64.b64encode(EMAIL).decode())
    assert result["ocr_status"] == "ok"
    [(route, parts)] = uploads
    assert route == "/v1/visual-checks"
    assert set(parts) == {"file", "snapshot", "screenshot"} and parts["file"] == EMAIL


# Fake Chrome APIs for the built side panel: one Gmail tab (id 7) with one open message.
SIDE_PANEL_CHROME = """
window.sentMessages = [];
const events = () => ({ addListener() {}, removeListener() {} });
window.chrome = {
  identity: { getAuthToken: async () => ({ token: 'test-token' }), removeCachedAuthToken: async () => {} },
  runtime: { onMessage: events(), sendMessage: async message => {
    sentMessages.push(message);
    return { snapshot: { raw_sha256: message.rawSha256, source_message_id: message.sourceMessageId },
             screenshot: 'data:image/png;base64,PNG_BASE64' };
  } },
  tabs: { onActivated: events(), onUpdated: events(), query: async () => [{ id: 7 }],
          sendMessage: async (tabId, message) => message.type === 'OLLIE_GET_MESSAGE_ID'
            ? { messageId: '18c2f0a1b2' } : { emailOpen: true } },
};
const realFetch = window.fetch.bind(window);
window.fetch = (url, options) => String(url).startsWith('https://gmail.googleapis.com/')
  ? Promise.resolve(new Response(JSON.stringify({ raw: 'GMAIL_RAW' }))) : realFetch(url, options);
"""


def test_built_side_panel_sends_the_capture():
    with playwright.sync_playwright() as p:
        browser = launch(p)
        try:
            page = browser.new_page()
            uploads = []
            page.add_init_script(SIDE_PANEL_CHROME.replace("PNG_BASE64", base64.b64encode(PNG).decode())
                                 .replace("GMAIL_RAW", base64.urlsafe_b64encode(EMAIL).decode()))

            def handle(route):
                path = route.request.url.removeprefix(ORIGIN)
                if path.startswith("/panel/"):
                    file = DIST / path.removeprefix("/panel/")
                    route.fulfill(path=file) if file.is_file() else route.fulfill(status=404, body="")
                elif not fake_api(route, uploads):
                    route.fulfill(status=404, body="")

            page.route("**/*", lambda route: route.abort())  # no web fonts or other network
            page.route(ORIGIN + "/**", handle)
            page.goto(ORIGIN + "/panel/sidepanel.html")
            page.get_by_role("button", name="Scan This Email").click()
            # The page also has a hidden sample card, so look for the verdict heading itself.
            page.get_by_role("heading", name="legitimate", exact=True).wait_for()
            assert [m["type"] for m in page.evaluate("window.sentMessages")] == ["OLLIE_CAPTURE_VISUAL"]
            [(route, parts)] = uploads
            assert route == "/v1/analyses" and set(parts) == {"file", "snapshot", "screenshot"}
        finally:
            browser.close()
