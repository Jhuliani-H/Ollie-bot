"""The extension's server settings and Scan flow, in real Chromium.

The real settings.js, options page, scan.js and visual-client.js run unchanged.
Chrome's extension APIs (storage, permissions, messaging, identity), Gmail and the
Ollie server are faked. Pages are served from the same address as the fake server
they talk to, as an extension page would reach it without CORS. The last test loads
the built side panel in dist/ (what Chrome actually runs), which also catches a src/
change that was never rebuilt. No signed-in Gmail session is involved.
"""
import base64
import hashlib
import json
import re
import shutil
from contextlib import contextmanager
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api")

EXTENSION = Path(__file__).resolve().parents[1] / "ollie-chrome-extensio"
SRC, DIST = EXTENSION / "src", EXTENSION / "dist"
LOCAL = "http://127.0.0.1:8000"
REMOTE = "https://ollie-server.example.ts.net"
OTHER_REMOTE = "https://old-server.example.ts.net"
TOKEN = "Ollie-test-token-" + "x" * 30
CRLF = bytes([13, 10])
EMAIL = CRLF.join([b"From: sender@example.com", b"Subject: Test", b"", b"Hello there"])
PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC"
PNG = base64.b64decode(PNG_B64)
REPORT = {"verdict": "legitimate", "confidence": "high", "summary": "Looks fine.", "reasons": [],
          "recommended_action": "Nothing to do.", "provider": "mock", "model": "mock-v1", "rule_score": 0}
STATIC = {  # published path -> file on disk
    "/scan.js": SRC / "scan.js", "/visual-client.js": SRC / "visual-client.js",
    "/settings.js": EXTENSION / "settings.js", "/options.html": EXTENSION / "options.html",
    "/options.js": EXTENSION / "options.js", "/options.css": EXTENSION / "options.css",
}
TYPES = {".js": "text/javascript", ".html": "text/html", ".css": "text/css"}

# Fake Chrome extension APIs, installed before any page script runs. __CONFIG__ is replaced with JSON.
CHROME_MOCK = """
(() => {
  const config = __CONFIG__;
  window.stored = config.stored;
  const granted = new Set(config.granted);
  window.permissionLog = [];
  window.sentMessages = [];
  window.captureAnswer = message => config.capture
    ? { snapshot: { raw_sha256: message.rawSha256, source_message_id: message.sourceMessageId },
        screenshot: 'data:image/png;base64,' + config.png }
    : { error: 'Activate the Gmail tab first.' };
  const events = () => ({ addListener() {}, removeListener() {} });
  window.chrome = {
    identity: { getAuthToken: async () => ({ token: 'gmail-token' }), removeCachedAuthToken: async () => {} },
    storage: { local: {
      get: async defaults => ({ ...defaults, ...window.stored }),
      set: async values => { Object.assign(window.stored, values); },
    } },
    permissions: {
      contains: async ({ origins }) => origins.every(origin => granted.has(origin)),
      request: async ({ origins }) => {
        window.permissionLog.push(['request', ...origins]);
        if (config.denyPermission) return false;
        origins.forEach(origin => granted.add(origin));
        return true;
      },
      remove: async ({ origins }) => {
        window.permissionLog.push(['remove', ...origins]);
        origins.forEach(origin => granted.delete(origin));
        return true;
      },
    },
    runtime: { onMessage: events(), sendMessage: async message => {
      window.sentMessages.push(message);
      return window.captureAnswer(message);
    } },
    tabs: { onActivated: events(), onUpdated: events(), query: async () => [{ id: 7 }],
            sendMessage: async (tabId, message) => message.type === 'OLLIE_GET_MESSAGE_ID'
              ? { messageId: '18c2f0a1b2' } : { emailOpen: true } },
  };
  const realFetch = window.fetch.bind(window);
  window.fetch = (url, options) => String(url).startsWith('https://gmail.googleapis.com/')
    ? Promise.resolve(new Response(JSON.stringify({ raw: config.gmailRaw }), { status: 200 }))
    : realFetch(url, options);
})();
"""

TEST_PAGE = """<!doctype html>
<script type="module">
  import { scanMessage } from './scan.js';
  import { checkEmailView } from './visual-client.js';
  import * as settings from './settings.js';
  Object.assign(window, { scanMessage, checkEmailView, settings, ready: true });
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


class FakeServer:
    """Answers like the Ollie API. ``token``: require this bearer token; ``down``: answer like
    Tailscale does when nothing listens behind it (502, plain text)."""

    def __init__(self, token: str | None = None, down: bool = False) -> None:
        self.token, self.down = token, down
        self.calls: list[tuple[str, str, str | None, dict[str, bytes] | None]] = []

    def handle(self, route, path: str) -> None:
        request = route.request
        parts = form_parts(request.headers["content-type"], request.post_data_buffer) if request.method == "POST" else None
        authorization = request.headers.get("authorization")
        self.calls.append((request.method, path, authorization, parts))
        if self.down:
            route.fulfill(status=502, content_type="text/plain", body="Bad Gateway")
        elif path == "/v1/health":
            route.fulfill(json={"status": "ok"})
        elif self.token is not None and authorization != f"Bearer {self.token}":
            route.fulfill(status=401, headers={"WWW-Authenticate": "Bearer"},
                          json={"error": {"code": "unauthorized", "message": "A valid API token is required."}})
        elif path in ("/v1/analyses", "/v1/visual-checks") and request.method == "POST":
            body = {"id": "analysis-1", "status": "queued"} if path == "/v1/analyses" else \
                {"capture_id": "capture", "ocr_status": "ok", "evidence": []}
            route.fulfill(status=202 if path == "/v1/analyses" else 200, json=body)
        elif path == "/v1/analyses/analysis-1":
            route.fulfill(json={"id": "analysis-1", "status": "done", "report": REPORT})
        else:
            route.fulfill(status=404, json={"error": {"code": "not_found", "message": "No analysis with this id exists."}})

    def uploads(self) -> list[dict[str, bytes]]:
        return [parts for method, path, _, parts in self.calls if method == "POST" and path == "/v1/analyses"]


def launch(p):
    """Playwright's Chromium, or a system one; skips the test when there is none."""
    executable = p.chromium.executable_path
    if not Path(executable).is_file():
        executable = shutil.which("chromium") or shutil.which("google-chrome")
    if not executable:
        pytest.skip("Chromium is not installed")
    return p.chromium.launch(executable_path=executable, headless=True)


@contextmanager
def opened(origin: str = LOCAL, path: str = "/test.html", stored: dict | None = None, granted=(),
           server: FakeServer | None = None, deny_permission: bool = False, capture: bool = False):
    """A page at ``origin + path`` with the fake Chrome APIs; yields (page, server)."""
    server = server or FakeServer()
    config = {"stored": stored or {}, "granted": list(granted), "denyPermission": deny_permission,
              "capture": capture, "png": PNG_B64, "gmailRaw": base64.urlsafe_b64encode(EMAIL).decode()}
    with playwright.sync_playwright() as p:
        browser = launch(p)
        try:
            page = browser.new_page()
            page.add_init_script(CHROME_MOCK.replace("__CONFIG__", json.dumps(config)))

            def handle(route):
                url_path = route.request.url.removeprefix(origin).split("?", 1)[0]
                if url_path == "/test.html":
                    route.fulfill(content_type="text/html", body=TEST_PAGE)
                elif url_path in STATIC:
                    route.fulfill(content_type=TYPES[STATIC[url_path].suffix], body=STATIC[url_path].read_bytes())
                elif url_path.startswith("/panel/"):
                    file = DIST / url_path.removeprefix("/panel/")
                    route.fulfill(path=file) if file.is_file() else route.fulfill(status=404, body="")
                elif url_path.startswith("/v1/"):
                    server.handle(route, url_path)
                else:
                    route.fulfill(status=404, body="")

            page.route("**/*", lambda route: route.abort())  # nothing else leaves the test
            page.route(origin + "/**", handle)
            page.goto(origin + path)
            if path == "/test.html":
                page.wait_for_function("window.ready === true")
            yield page, server
        finally:
            browser.close()


def scan(page, tab: int | None = 7):
    call = "scanMessage('18c2f0a1b2', 7)" if tab is not None else "scanMessage('18c2f0a1b2')"
    return page.evaluate(f"async () => {{ try {{ return {{ report: await {call} }}; }} catch (error) {{ return {{ error: error.message }}; }} }}")


# --------------------------------------------------------------------------- #
# settings.js                                                                 #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(("typed", "expected"), [
    ("http://127.0.0.1:8000", LOCAL), ("127.0.0.1:8000", LOCAL), ("http://localhost:8000/", LOCAL),
    ("ollie-server.tail1a2b.ts.net", "https://ollie-server.tail1a2b.ts.net"),
    ("https://ollie-server.tail1a2b.ts.net/v1/health", "https://ollie-server.tail1a2b.ts.net"),
    ("  HTTPS://Ollie-Server.Tail1A2B.TS.NET  ", "https://ollie-server.tail1a2b.ts.net"),
    ("http://127.0.0.1:9000", None), ("https://127.0.0.1:8000", None),
    ("http://ollie-server.tail1a2b.ts.net", None), ("https://example.com", None),
    ("https://ts.net.example.com", None), ("https://user:secret@ollie.tail1a2b.ts.net", None),
    ("", None), ("not a web address", None),
])
def test_server_address_rules(typed, expected):
    with opened() as (page, _):
        result = page.evaluate("typed => window.settings.normalizeServerUrl(typed)", typed)
    assert result.get("url") == expected, result
    if expected is None:
        assert result["error"]


def test_token_and_visual_check_rules():
    non_ascii = "t" + chr(246) + "ken"  # built here so the source file stays plain ASCII
    with opened() as (page, _):
        checks = page.evaluate("""nonAscii => {
          const s = window.settings;
          return [s.isValidToken('abc-_.~XYZ019'), s.isValidToken(''), s.isValidToken('with space'),
                  s.isValidToken(nonAscii),
                  s.includeVisualCheck({ serverUrl: s.LOCAL_SERVER, sendScreenshotsRemote: false }),
                  s.includeVisualCheck({ serverUrl: 'https://a.example.ts.net', sendScreenshotsRemote: false }),
                  s.includeVisualCheck({ serverUrl: 'https://a.example.ts.net', sendScreenshotsRemote: true })];
        }""", non_ascii)
    assert checks == [True, True, False, False, True, False, True]


def test_broken_saved_settings_fall_back_to_safe_defaults():
    stored = {"serverUrl": "http://evil.example", "token": "has a space", "sendScreenshotsRemote": "yes"}
    with opened(stored=stored) as (page, _):
        assert page.evaluate("() => window.settings.loadSettings()") == {
            "serverUrl": LOCAL, "token": "", "sendScreenshotsRemote": False}


# --------------------------------------------------------------------------- #
# Scanning with the server on this computer                                   #
# --------------------------------------------------------------------------- #


def test_local_scan_sends_the_capture_and_no_token_by_default():
    with opened(capture=True) as (page, server):
        assert scan(page) == {"report": REPORT}
        assert [m["type"] for m in page.evaluate("window.sentMessages")] == ["OLLIE_CAPTURE_VISUAL"]
        assert page.evaluate("window.sentMessages")[0]["rawSha256"] == hashlib.sha256(EMAIL).hexdigest()
        [parts] = server.uploads()
        assert parts["file"] == EMAIL and parts["screenshot"] == PNG
        assert json.loads(parts["snapshot"])["raw_sha256"] == hashlib.sha256(EMAIL).hexdigest()
        assert {authorization for _, _, authorization, _ in server.calls} == {None}


def test_local_scan_sends_the_saved_token_on_every_request():
    with opened(stored={"token": TOKEN}, server=FakeServer(token=TOKEN), capture=True) as (page, server):
        assert scan(page) == {"report": REPORT}
        assert {authorization for _, _, authorization, _ in server.calls} == {f"Bearer {TOKEN}"}


def test_failed_capture_or_missing_tab_still_scans_the_email():
    with opened() as (page, server):  # the fake background refuses the capture
        assert scan(page) == {"report": REPORT}
        assert scan(page, tab=None) == {"report": REPORT}
        assert [set(parts) for parts in server.uploads()] == [{"file"}, {"file"}]
        assert len(page.evaluate("window.sentMessages")) == 1  # no capture asked without a tab


def test_oversized_capture_parts_are_left_out():
    with opened(capture=True) as (page, server):
        page.evaluate("""() => { window.captureAnswer = message => ({
            snapshot: { raw_sha256: message.rawSha256 },
            screenshot: 'data:image/png;base64,' + btoa('x'.repeat(6 * 1024 * 1024 + 1)) }); }""")
        assert scan(page) == {"report": REPORT}
        page.evaluate("""() => { window.captureAnswer = message => ({
            snapshot: { regions: ['x'.repeat(1000001)] }, screenshot: 'data:image/png;base64,""" + PNG_B64 + """' }); }""")
        assert scan(page) == {"report": REPORT}
        assert [set(parts) for parts in server.uploads()] == [{"file", "snapshot"}, {"file"}]


def test_standalone_visual_check_sends_its_token():
    with opened(server=FakeServer(token=TOKEN), capture=True) as (page, server):
        result = page.evaluate("""async raw => await checkEmailView({ tabId: 7, sourceMessageId: '18c2f0a1b2', token: '""" + TOKEN + """',
            rawEmail: new Blob([Uint8Array.from(atob(raw), c => c.charCodeAt(0))]) })""", base64.b64encode(EMAIL).decode())
        assert result["ocr_status"] == "ok"
        method, path, authorization, parts = server.calls[-1]
        assert (method, path, authorization) == ("POST", "/v1/visual-checks", f"Bearer {TOKEN}")
        assert set(parts) == {"file", "snapshot", "screenshot"} and parts["file"] == EMAIL


# --------------------------------------------------------------------------- #
# Scanning with a shared server                                               #
# --------------------------------------------------------------------------- #


def remote_settings(**changes) -> dict:
    return {"serverUrl": REMOTE, "token": TOKEN, "sendScreenshotsRemote": False, **changes}


def test_shared_server_gets_the_email_only_and_the_token():
    with opened(REMOTE, stored=remote_settings(), granted=[REMOTE + "/*"], server=FakeServer(token=TOKEN),
                capture=True) as (page, server):
        assert scan(page) == {"report": REPORT}
        assert page.evaluate("window.sentMessages") == []  # no screenshot taken at all
        assert [set(parts) for parts in server.uploads()] == [{"file"}]
        assert {authorization for _, _, authorization, _ in server.calls} == {f"Bearer {TOKEN}"}


def test_shared_server_gets_the_capture_when_switched_on():
    with opened(REMOTE, stored=remote_settings(sendScreenshotsRemote=True), granted=[REMOTE + "/*"],
                server=FakeServer(token=TOKEN), capture=True) as (page, server):
        assert scan(page) == {"report": REPORT}
        assert [set(parts) for parts in server.uploads()] == [{"file", "snapshot", "screenshot"}]


def test_shared_server_without_permission_is_not_contacted():
    with opened(REMOTE, stored=remote_settings(), server=FakeServer(token=TOKEN)) as (page, server):
        result = scan(page)
        assert "isn't allowed to reach" in result["error"] and "Save and test" in result["error"]
        assert server.calls == []


def test_wrong_token_points_to_the_settings():
    with opened(REMOTE, stored=remote_settings(token="wrong-token"), granted=[REMOTE + "/*"],
                server=FakeServer(token=TOKEN)) as (page, _):
        error = scan(page)["error"]
        assert "A valid API token is required." in error and "Ollie's settings" in error


def test_shared_server_that_is_off_is_explained():
    with opened(REMOTE, stored=remote_settings(), granted=[REMOTE + "/*"], server=FakeServer(down=True)) as (page, _):
        assert "isn't running there right now" in scan(page)["error"]


# --------------------------------------------------------------------------- #
# The settings page                                                           #
# --------------------------------------------------------------------------- #


def save_and_wait(page, address: str | None = None, token: str | None = None, screenshots: bool | None = None,
                  expect: str = "") -> str:
    if address is not None:
        page.fill("#server-url", address)
    if token is not None:
        page.fill("#token", token)
    if screenshots is not None:
        page.set_checked("#send-screenshots", screenshots)
    page.click("#save")
    page.wait_for_function("text => document.getElementById('status').textContent.includes(text)", arg=expect)
    return page.text_content("#status")


def test_settings_page_shows_the_saved_values():
    with opened(REMOTE, "/options.html", stored=remote_settings(sendScreenshotsRemote=True),
                granted=[REMOTE + "/*"]) as (page, _):
        page.wait_for_function("document.getElementById('server-url').value !== ''")
        assert page.input_value("#server-url") == REMOTE
        assert page.input_value("#token") == TOKEN
        assert page.get_attribute("#token", "type") == "password"
        assert page.is_checked("#send-screenshots")
        page.click("#toggle-token")
        assert page.get_attribute("#token", "type") == "text"


def test_settings_page_warns_when_permission_is_missing():
    with opened(REMOTE, "/options.html", stored=remote_settings()) as (page, _):
        page.wait_for_function("document.getElementById('status').textContent.includes('allow Ollie')")


def test_saving_this_computers_server_needs_no_permission():
    with opened(LOCAL, "/options.html") as (page, _):
        status = save_and_wait(page, LOCAL, "", expect="doesn't need a token")
        assert status == "Saved. The server is reachable and doesn't need a token."
        assert page.evaluate("window.permissionLog") == []
        assert page.evaluate("window.stored") == {"serverUrl": LOCAL, "token": "", "sendScreenshotsRemote": False}


def test_saving_a_shared_server_asks_for_exactly_that_address():
    with opened(REMOTE, "/options.html", server=FakeServer(token=TOKEN)) as (page, _):
        status = save_and_wait(page, "ollie-server.example.ts.net/v1/health", TOKEN, expect="accepted the token")
        assert status == "Saved. The server is reachable and accepted the token."
        assert page.evaluate("window.permissionLog") == [["request", REMOTE + "/*"]]
        assert page.evaluate("window.stored") == remote_settings()
        assert page.input_value("#server-url") == REMOTE


def test_wrong_token_is_reported_after_saving():
    with opened(REMOTE, "/options.html", server=FakeServer(token=TOKEN)) as (page, _):
        status = save_and_wait(page, REMOTE, "not-the-token", expect="refused the token")
        assert status.startswith("Saved, but the server refused the token.")


def test_refused_permission_saves_nothing():
    with opened(REMOTE, "/options.html", deny_permission=True) as (page, _):
        save_and_wait(page, REMOTE, TOKEN, expect="Nothing was saved")
        assert page.evaluate("window.stored") == {}


@pytest.mark.parametrize(("address", "token", "message"), [
    ("https://example.com", TOKEN, "ending in .ts.net"),
    ("http://ollie-server.example.ts.net", TOKEN, "must use https://"),
    (REMOTE, "two words", "letters, digits and simple symbols"),
])
def test_invalid_input_is_refused_before_asking_chrome(address, token, message):
    with opened(REMOTE, "/options.html") as (page, _):
        save_and_wait(page, address, token, expect=message)
        assert page.evaluate("window.permissionLog") == [] and page.evaluate("window.stored") == {}


def test_changing_shared_server_drops_the_old_permission():
    with opened(REMOTE, "/options.html", stored=remote_settings(serverUrl=OTHER_REMOTE),
                granted=[OTHER_REMOTE + "/*"], server=FakeServer(token=TOKEN)) as (page, _):
        save_and_wait(page, REMOTE, TOKEN, expect="accepted the token")
        assert page.evaluate("window.permissionLog") == [["request", REMOTE + "/*"], ["remove", OTHER_REMOTE + "/*"]]


def test_use_this_computer_button_fills_the_address():
    with opened(REMOTE, "/options.html", stored=remote_settings(), granted=[REMOTE + "/*"]) as (page, _):
        page.wait_for_function("document.getElementById('server-url').value !== ''")
        page.click("#use-local")
        assert page.input_value("#server-url") == LOCAL


def test_settings_code_never_inserts_html():
    # Messages may contain server text; they are always set with textContent.
    for name in ("settings.js", "options.js"):
        assert "innerHTML" not in (EXTENSION / name).read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# Manifest and the built side panel                                           #
# --------------------------------------------------------------------------- #


def test_manifest_permissions_stay_narrow():
    manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["host_permissions"] == ["http://127.0.0.1:8000/*", "https://gmail.googleapis.com/*"]
    assert manifest["optional_host_permissions"] == ["https://*.ts.net/*"]
    assert manifest["permissions"] == ["sidePanel", "activeTab", "identity", "storage"]
    assert (EXTENSION / manifest["options_ui"]["page"]).is_file()
    assert "<all_urls>" not in json.dumps(manifest)


def test_built_side_panel_uses_the_saved_settings():
    with opened(LOCAL, "/panel/sidepanel.html", stored={"token": TOKEN}, server=FakeServer(token=TOKEN),
                capture=True) as (page, server):
        page.get_by_role("button", name="Scan This Email").click()
        # The page also has a hidden sample card, so look for the verdict heading itself.
        page.get_by_role("heading", name="legitimate", exact=True).wait_for()
        assert [m["type"] for m in page.evaluate("window.sentMessages")] == ["OLLIE_CAPTURE_VISUAL"]
        assert [set(parts) for parts in server.uploads()] == [{"file", "snapshot", "screenshot"}]
        assert {authorization for _, _, authorization, _ in server.calls} == {f"Bearer {TOKEN}"}
