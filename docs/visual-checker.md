# Image and rendered-email checker

This component compares a parsed `.eml` with a capture of the message as Gmail
renders it. It runs locally: no remote image fetch, external OCR API, or vision
LLM. It produces evidence, not a separate phishing verdict.

## Install and run

From `/workspace/Ollie-bot` (or your own repository root):

```bash
python -m venv .venv
.venv/bin/python -m pip install -r requirements-visual.txt
# Debian/Ubuntu, if missing; requires system package installation permission:
# sudo apt-get update && sudo apt-get install -y tesseract-ocr tesseract-ocr-eng
LLM_PROVIDER=mock OFFLINE_MODE=true .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Tesseract must be on PATH. English OCR is the initial supported language.
Without Pillow/Tesseract, DOM comparison still works and OCR reports unavailable.
No screenshot or raw email is persisted by the visual endpoint. Evidence excerpts
may contain email content; handle them like the existing evidence table.

## What belongs to this component

- `app/visual/models.py`: versioned snapshot contract, sizes and list bounds.
- `app/visual/checker.py`: source/DOM/OCR comparison returning standard `Finding`s.
- `app/visual/ocr.py`: local Tesseract, 15-second timeout, PNG/JPEG validation,
  6 MiB compressed and 16 million decoded pixel limits.
- `app/visual/api.py`: `POST /v1/visual-checks` multipart endpoint.
- `ollie-chrome-extensio/visual-content.js`: bounded DOM and computed-style capture.
- `ollie-chrome-extensio/visual-background.js`: active-tab capture, race detection,
  viewport-to-image scaling and message-body cropping.
- `ollie-chrome-extensio/src/visual-client.js`: capture/upload integration function.

Existing API uploads and UI scan behavior are preserved. The new endpoint uses
existing authentication dependency (currently a placeholder). Keep the API local.
The extension requests `activeTab` for a user-initiated capture and access only to
`http://127.0.0.1:8000/*` for backend requests. Reload the extension after changing
the manifest. No new broad Gmail host permission or automatic screenshot loop.

## Frontend teammate integration

Import `checkEmailView` into the side panel's Scan handler:

```js
import { checkEmailView } from './visual-client.js';

const visual = await checkEmailView({
  tabId: gmailTab.id,
  rawEmail: matchingEmlBlob, // File/Blob with exact RFC822 bytes
  sourceMessageId: gmailMessageId, // data-legacy-message-id on Gmail's message container
});
// visual.capture_id, visual.ocr_status, visual.evidence
```

**The Gmail retrieval integration must supply the raw email for this exact
message.** Gmail's message ID and the email's RFC `Message-ID` are different
identifiers. This component does not obtain Gmail OAuth credentials or download
raw messages. A SHA-256 binds the upload bytes to the submitted snapshot, and the
server rejects a different file; it cannot independently prove the browser view
belongs to those bytes. Do not pair an arbitrary uploaded email with an open tab.
For multiple expanded messages, supply the selected message's Gmail ID; otherwise
the capture fails rather than silently selecting another message.

Click the Ollie toolbar action on the Gmail tab before capturing, granting
`activeTab`. Capture must be requested by the extension panel. The message and
viewport must remain stable. The background helper captures a snapshot before and
after the screenshot and rejects changes. It crops the screenshot before upload,
including when screenshot pixels and CSS pixels differ. Screenshots only cover
the current viewport. Offscreen/clipped/occluded content and blocked images make
the capture partial; the helper does not scroll or fetch blocked images.

The existing UI has deliberately not been rewired to an incomplete raw-email
retrieval flow. The teammate implementing Gmail acquisition can call this hook
once the correct raw bytes and selected Gmail message ID are available.

## Backend teammate integration

Standalone multipart request:

```bash
curl --fail-with-body http://127.0.0.1:8000/v1/visual-checks \
  -F 'file=@message.eml;type=message/rfc822' \
  -F 'snapshot=<snapshot.json' \
  -F 'screenshot=@message.png;type=image/png'
```

`snapshot.json` follows `VisualSnapshot`; the extension creates it. Screenshot is
optional but must be cropped to the visible message body, not the entire mailbox.
The snapshot's `raw_sha256` is the lowercase SHA-256 of the uploaded raw bytes.
The total request is bounded separately from existing `/v1/analyses` uploads;
individual email, snapshot, image-byte and decoded-pixel limits also apply.
Bad snapshot/binding/image inputs return 422. Oversized uploads return 413.
Responses contain `capture_id`, `ocr_status` and normal sanitized `evidence` rows.
OCR status distinguishes `ok`, `not_provided`, `unavailable` and `timeout`.

To include these checks in a **single judged report**, use the existing pipeline's
new optional parameters instead of appending numbered evidence tables:

```python
from app.pipeline import analyze_email
from app.visual.models import VisualSnapshot
from app.visual.ocr import read_screenshot

result = analyze_email(
    raw_email_bytes,
    llm_client,
    visual_snapshot=VisualSnapshot.model_validate(snapshot_dict),
    visual_ocr=read_screenshot(cropped_png_bytes),
)
```

This merges findings before numbering, scoring and judging. Existing
`POST /v1/analyses` still takes its original email upload and does not automatically
fetch a browser capture. Connecting visual inputs to that background-job request
is an integration task for the team; the independent visual endpoint works now.
Do not append separately numbered E01 rows to an existing report.

## Findings and interpretation

| Check | Meaning |
|---|---|
| `visual_capture` | Complete or partial scope of the submitted body capture |
| `visual_text_match` | Extracted body text versus DOM-visible words |
| `visual_hidden_text` | Substantial DOM-hidden text also present in the source |
| `visual_link_target` | Same-label displayed link with a changed source destination |
| `visual_image_text` | OCR words missing from source/DOM text, including possible reading errors |

Comparison uses NFC normalization, case folding, word counts and an 80% overlap
threshold, with at least three words for text comparisons. For multipart messages
it compares the rendered HTML body, falling back to plain text when HTML is absent;
it excludes Subject and duplicate plain-text alternatives. Invisible-character
findings remain the responsibility of the existing Unicode detectors.

Mismatch results are low-severity warnings, never critical failures. Gmail
sanitization, quoted sections, legitimate image-based newsletters, rewritten links
and OCR errors can all explain differences. Known Google `/url` link wrappers are
unwrapped without fetching them. Unmatched links are not claimed verified.
Hidden text requires at least five words substantially present in parsed source.
Short email previews do not trigger this additional check. Summaries are fixed
application text; untrusted OCR/email words appear only in sanitized excerpts.
Only evidence reaches the judge, never screenshots or the whole DOM capture.

This is a consistency check, not pixel-perfect equivalence or a guarantee that no
hidden content exists. It does not recognize logos, judge image intent, inspect
attachments, fetch remote image originals, stitch a whole scrolling message, or
prove arbitrary CSS visibility. White-on-white, near-transparent, clipped and
occluded text is conservatively marked uncertain where detectable. Word-count
comparison does not establish reading order or semantic agreement. OCR of the
body crop cannot reliably attribute every unmatched word to a particular image.
Client captures are untrusted observations, not an authentication boundary.

## Validation

```bash
.venv/bin/python -m pip install -r requirements-visual-dev.txt
# Install system Chromium if absent. Browser tests use chromium/google-chrome on PATH.
.venv/bin/python -m pytest tests/test_visual.py tests/test_visual_browser.py -q
.venv/bin/python -m pytest -q -ra
cd ollie-chrome-extensio
npm ci --cache /workspace/.cache/npm
npm run build -- --outDir /workspace/.cache/ollie-extension-build
```

Tests exercise actual parser/pipeline/API integration, generated image pixels
through real local OCR, mismatched files, malformed images, absent OCR, pixel
limits, real Chromium DOM styles and viewport coverage, hidden ancestors, link
metadata, multi-message selection, screenshot cropping and capture races.
Browser tests mock Chrome messaging/tab APIs against Gmail-shaped fixtures;
they do not validate a signed-in Gmail session or Chrome permission prompts.
Playwright, Chromium, Pillow and Tesseract tests skip explicitly when unavailable.

Manual Gmail acceptance check: load the extension, open one message, obtain its
matching raw email through the team's retrieval flow, call the integration hook,
and inspect the returned evidence. Repeat with a long scrolled email, blocked
images, two expanded messages, and switching messages during capture. Gmail's
private `.a3s`/`data-legacy-message-id` selectors can change and must be maintained.

## Local upload and visual testing page

Open `/visual-test` on your local backend to upload an `.eml` and generate the
preview, screenshot and snapshot automatically. No JSON copying, analysis ID,
manual screenshot, Gmail account, or Chrome extension is required for this page.

On Windows, in VS Code's terminal with your virtual environment activated:

```powershell
python -m pip install -r requirements-visual-demo.txt
python -m playwright install chromium
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/visual-test`, choose an email such as
`tests/fixtures/phish_prompt_injection.eml`, and click **Preview and compare**.
You will see the rendered picture, extracted body text, source-hidden text,
OCR words, and five visual findings. Tesseract must be on PATH for OCR; the
page shows an explicit unavailable status if it cannot run. On Linux, browser
system libraries may also be needed (`python -m playwright install --with-deps chromium`).

This optional page adds `playwright` and `nh3` dependencies. It uses the same
capture collector and comparison functions as the extension, but renders an
independent, sanitized view in a temporary local Chromium process. The first
HTML body is rendered, with plain-text fallback. Safe inline raster images using
CID or data URLs can appear; remote images are blocked. HTML is sanitized,
stylesheet blocks and active content are removed, page scripts are disabled,
and browser network requests are aborted. Email markup is never inserted into
the testing page: it displays only a generated PNG and text through textContent.

The preview viewport is 1000 × 1000 CSS pixels. Long messages, blocked images,
and ambiguous visibility are marked partial. Sanitization can itself cause
source/display differences; this is a local debugging tool, not an exact Gmail
simulation, a production rendering service, or a phishing verdict. Run the backend
on loopback. Raw uploads and screenshots are not saved by this endpoint. Displayed
text panels are limited to 20,000 characters, and only one renderer runs at a time.
The existing `/v1/visual-checks` API and Gmail capture integration remain available.

API: `POST /v1/visual-demo` accepts just multipart `file`. It returns the generated
picture, coverage, parsed/OCR text and evidence. Missing browser/dependency setup
and a busy renderer return actionable 503 errors. To validate the optional page:

```powershell
python -m pytest tests/test_visual_demo.py -q
```
