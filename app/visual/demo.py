"""Local test renderer for the /visual-test page. Sanitized, offline Chromium preview; never Gmail equivalence.

Where this sits: POST /v1/visual-demo (app/visual/api.py) calls run_local_preview().
It renders the uploaded email in a temporary headless Chromium, collects the same
snapshot the Chrome extension collects (ollie-chrome-extensio/visual-content.js),
screenshots the message body, reads the screenshot with local OCR (ocr.py) and
compares everything with the parsed email (checker.py).

The preview window is made as tall as the email (up to MAX_PREVIEW_HEIGHT), so the
whole message is captured and read, not only the first screenful.
"""
import base64
import hashlib
import html
import io
import shutil
import threading
import uuid
from email import policy
from email.parser import BytesParser
from pathlib import Path

from app.config import PROJECT_ROOT
from app.errors import ApiError
from app.evidence import build_evidence
from app.parsing import ParsedEmail
from app.visual.checker import compare_view
from app.visual.models import VisualSnapshot
from app.visual.ocr import MAX_IMAGE_BYTES, MAX_PIXELS, read_screenshot

_RENDER_SLOT = threading.BoundedSemaphore(1)
_SETUP_MESSAGE = ("Local preview needs additional dependencies. Run: python -m pip install -r "
                  "requirements-visual-demo.txt, then python -m playwright install chromium. Restart the server.")
PREVIEW_WIDTH = 1000
# The preview window grows to the email's full height, up to this limit. 15,000 px
# covers nearly every email and keeps the body screenshot (960 px wide) under the
# OCR's 16-megapixel decoding limit (960 x 15,000 = 14.4 million). Taller emails
# are captured up to the limit and marked partial.
MAX_PREVIEW_HEIGHT = 15_000
# This screenshot is made here, from a window of bounded size, so its pixel count is
# already limited. The larger byte allowance only stops a long, image-heavy preview
# from being refused by the 6 MiB limit meant for screenshots uploaded by clients.
MAX_PREVIEW_IMAGE_BYTES = 64 * 1024 * 1024


def prepare_preview(raw: bytes, parsed: ParsedEmail) -> tuple[str, int]:
    """Extract bounded display content and allow only safe markup and local raster images."""
    try:
        import nh3
        from PIL import Image
    except ImportError:
        raise ApiError(503, "preview_unavailable", _SETUP_MESSAGE) from None
    message = BytesParser(policy=policy.default).parsebytes(raw)
    stack, parts = [(message, 0)], []
    visited = 0
    while stack and visited < 500:
        part, depth = stack.pop()
        visited += 1
        if part.get_content_type() == 'message/rfc822' or part.get_content_disposition() == 'attachment':
            continue
        if part.is_multipart():
            if depth < 10:
                stack.extend((child, depth + 1) for child in reversed(part.get_payload()))
        else:
            parts.append(part)
    cid_images = {}
    image_budget = MAX_IMAGE_BYTES
    for part in parts:
        cid = str(part.get('Content-ID', '')).strip().strip('<>')
        if cid and part.get_content_type() in {'image/png', 'image/jpeg', 'image/gif'}:
            data = part.get_payload(decode=True) or b''
            if len(data) <= image_budget and len(cid_images) < 100:
                cid_images[cid] = data
                image_budget -= len(data)
    body = None
    for part in parts:
        if part.get_content_type() == 'text/html' and not part.get_filename():
            try:
                body = part.get_content()
            except (LookupError, UnicodeError):
                body = (part.get_payload(decode=True) or b'').decode('utf-8', errors='replace')
            break
    if not isinstance(body, str):
        body = '<pre style="white-space:pre-wrap">' + html.escape(parsed.text) + '</pre>'
    if len(body) > 1_000_000:
        raise ApiError(422, "too_complex", "The display body exceeds the local preview limit.")
    blocked_images = 0
    decoded_budget = MAX_PIXELS
    encoded_budget = MAX_IMAGE_BYTES

    def image_source(value):
        nonlocal blocked_images, decoded_budget, encoded_budget
        try:
            if value.lower().startswith('cid:'):
                data = cid_images.get(value[4:])
            elif value.lower().startswith(('data:image/png;base64,', 'data:image/jpeg;base64,', 'data:image/gif;base64,')):
                if len(value) > MAX_IMAGE_BYTES * 4 // 3 + 100:
                    raise ValueError
                data = base64.b64decode(value.split(',', 1)[1], validate=True)
            else:
                data = None
            if not data or len(data) > MAX_IMAGE_BYTES:
                raise ValueError
            with Image.open(io.BytesIO(data)) as image:
                pixels = image.width * image.height
                if image.format not in {'PNG', 'JPEG', 'GIF'} or pixels > decoded_budget:
                    raise ValueError
                output = io.BytesIO()
                image.convert('RGB').save(output, format='PNG')
                normalized = output.getvalue()
                if len(normalized) > encoded_budget:
                    raise ValueError
                decoded_budget -= pixels
                encoded_budget -= len(normalized)
                return 'data:image/png;base64,' + base64.b64encode(normalized).decode('ascii')
        except Exception:
            blocked_images += 1
            return None

    def attribute_filter(tag, attribute, value):
        if tag == 'img' and attribute == 'src':
            return image_source(value)
        return value

    cleaned = nh3.clean(body, tags={'p','div','span','br','hr','a','img','table','tbody','thead','tfoot',
        'tr','td','th','ul','ol','li','b','strong','i','em','u','s','blockquote','pre','code',
        'h1','h2','h3','h4','h5','h6','small','sup','sub'},
        attributes={'*': {'style'}, 'a': {'href'}, 'img': {'src','alt','width','height'},
                    'td': {'colspan','rowspan'}, 'th': {'colspan','rowspan'}},
        clean_content_tags={'script','style','iframe','object','svg','math','template'},
        attribute_filter=attribute_filter, url_schemes={'https','http','mailto','data','cid'},
        filter_style_properties={'display','visibility','opacity','color','background-color','font-size',
            'font-family','font-weight','text-align','text-decoration','white-space','line-height',
            'width','height','max-width','max-height','overflow','overflow-x','overflow-y',
            'padding','margin','border','border-collapse','letter-spacing'})
    return cleaned, blocked_images


def run_local_preview(raw: bytes, parsed: ParsedEmail) -> dict:
    if not _RENDER_SLOT.acquire(blocking=False):
        raise ApiError(503, "preview_busy", "Another preview is running. Please try again shortly.")
    try:
        cleaned, blocked_images = prepare_preview(raw, parsed)
        try:
            from playwright.sync_api import sync_playwright, Error as BrowserError
        except ImportError:
            raise ApiError(503, "preview_unavailable", _SETUP_MESSAGE) from None
        try:
            with sync_playwright() as p:
                executable = p.chromium.executable_path
                if not Path(executable).is_file():
                    executable = shutil.which('chromium') or shutil.which('google-chrome')
                if not executable:
                    raise ApiError(503, "preview_unavailable", _SETUP_MESSAGE)
                browser = p.chromium.launch(executable_path=executable, headless=True, timeout=15000)
                try:
                    context = browser.new_context(viewport={'width':PREVIEW_WIDTH, 'height':PREVIEW_WIDTH},
                                                  java_script_enabled=False, service_workers='block')
                    context.route('**/*', lambda route: route.abort())
                    page = context.new_page()
                    page.set_default_timeout(10000)
                    page.set_content('<!doctype html><html><head><meta charset="utf-8">'
                        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                        'img-src data:; style-src \'unsafe-inline\'; form-action \'none\'">'
                        '<style>body{margin:20px;background:white;color:black;font:16px Arial,sans-serif}'
                        '.a3s{width:960px;min-height:40px;display:flow-root;overflow:hidden}</style></head>'
                        '<body><main role="main"><section data-legacy-message-id="local-preview">'
                        '<div class="a3s">' + cleaned + '</div></section></main></body></html>',
                        wait_until='load')
                    # Grow the window to the email's full height (up to the limit) so the
                    # collector's visibility checks and the screenshot cover the whole message.
                    # With a fixed 1000 px window, everything below the first screenful was
                    # marked "offscreen" and never reached the OCR.
                    content_height = int(page.evaluate('document.documentElement.scrollHeight'))
                    viewport_height = min(max(content_height, PREVIEW_WIDTH), MAX_PREVIEW_HEIGHT)
                    page.set_viewport_size({'width': PREVIEW_WIDTH, 'height': viewport_height})
                    # Privileged evaluation runs only our collector; email scripts stay disabled.
                    page.evaluate("window.chrome={runtime:{onMessage:{addListener:fn=>{window.collectView=fn}}}}")
                    page.evaluate((PROJECT_ROOT / 'ollie-chrome-extensio' / 'visual-content.js').read_text())
                    capture_id = str(uuid.uuid4())
                    result = page.evaluate('''request => {let result;
                        window.collectView(request, {}, response => result=response); return result;}''',
                        {'type':'OLLIE_VISUAL_SNAPSHOT', 'captureId':capture_id,
                         'rawSha256':hashlib.sha256(raw).hexdigest(), 'sourceMessageId':'local-preview'})
                    if 'snapshot' not in result:
                        raise ApiError(422, "preview_failed", "The message body could not be captured.")
                    snapshot = VisualSnapshot.model_validate(result['snapshot'])
                    if blocked_images or parsed.limits_hit:
                        snapshot.complete = False
                    rect = snapshot.body_rect
                    width = min(rect.width, PREVIEW_WIDTH - rect.x)
                    height = min(rect.height, viewport_height - rect.y)
                    if width <= 0 or height <= 0:
                        raise ApiError(422, "preview_failed", "The message body is outside the preview area.")
                    screenshot = page.screenshot(type='png', clip={'x':rect.x,'y':rect.y,
                                                                  'width':width,'height':height})
                finally:
                    browser.close()
        except BrowserError:
            raise ApiError(503, "preview_unavailable", _SETUP_MESSAGE) from None
        ocr = read_screenshot(screenshot, max_bytes=MAX_PREVIEW_IMAGE_BYTES)
        rows = build_evidence(compare_view(parsed, snapshot, ocr))
        return {'preview': 'data:image/png;base64,' + base64.b64encode(screenshot).decode('ascii'),
                'capture_id': capture_id, 'complete': snapshot.complete, 'blocked_images': blocked_images,
                'subject':parsed.subject, 'parsed_text': (parsed.html_visible_text if parsed.has_html else parsed.text)[:20000],
                'hidden_text': '\n'.join(item.text for item in parsed.hidden_text)[:20000],
                'ocr_status':ocr.status, 'ocr_complete':ocr.complete, 'ocr_text':ocr.text[:20000],
                'evidence':[row.model_dump() for row in rows],
                'notes':'Local sanitized preview, not Gmail. Scripts, remote resources and stylesheet blocks are removed. '
                        'Only the first HTML body is rendered, up to 15,000 pixels tall. '
                        'Text panels are limited to 20,000 characters.'}
    finally:
        _RENDER_SLOT.release()
