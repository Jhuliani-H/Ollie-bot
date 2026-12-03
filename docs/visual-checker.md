# Image and rendered-email checker

This component compares a parsed `.eml` with a capture of the message as Gmail
renders it. It runs locally: no remote image fetch, external OCR API, or vision
LLM. It produces evidence, not a separate phishing verdict.

## Install and run

From the repository root, with the virtual environment active (see the README):

```
pip install -r requirements-visual-demo.txt
python -m playwright install chromium
```

`requirements-visual-demo.txt` includes everything: Pillow for images, Playwright and
nh3 for the `/visual-test` page. Then install Tesseract OCR (version 5 recommended;
older versions ignore the local-thresholding setting and read text on dark
backgrounds less well):

| System | Command |
|---|---|
| Windows | `winget install -e --id UB-Mannheim.TesseractOCR` |
| macOS | `brew install tesseract` |
| Ubuntu / Debian | `sudo apt-get install -y tesseract-ocr tesseract-ocr-eng` |

Start the backend as usual (`uvicorn app.main:app --reload`; settings come from `.env`).

Tesseract is found on PATH or, on Windows, in its standard install folder
(`Program Files\Tesseract-OCR`), so Windows users don't need to edit PATH.
English OCR is the initial supported language.
Without Pillow/Tesseract, DOM comparison still works and OCR reports unavailable.
No screenshot or raw email is persisted by the visual endpoint. Evidence excerpts
may contain email content; handle them like the existing evidence table.

## What belongs to this component

- `app/visual/models.py`: versioned snapshot contract, sizes and list bounds.
- `app/visual/checker.py`: source/DOM/OCR comparison returning standard `Finding`s.
- `app/visual/ocr.py`: local Tesseract, read in strips, twice per strip (see
  [How OCR reads a screenshot](#how-ocr-reads-a-screenshot)); 15 seconds per Tesseract
  run and 60 seconds per picture; PNG/JPEG validation; 6 MiB compressed, 16 million
  decoded pixel and 20,000 px per side limits.
- `app/visual/api.py`: `POST /v1/visual-checks` multipart endpoint.
- `ollie-chrome-extensio/visual-content.js`: bounded DOM and computed-style capture.
- `ollie-chrome-extensio/visual-background.js`: active-tab capture, race detection,
  viewport-to-image scaling and message-body cropping.
- `ollie-chrome-extensio/src/visual-client.js`: capture (`captureEmailView`) and
  standalone check (`checkEmailView`).
- `ollie-chrome-extensio/src/scan.js`: Scan sends the capture with the email.

Uploads without a capture work exactly as before. The visual routes use the
existing authentication dependency (currently a placeholder). Keep the API local.
The extension requests `activeTab` for a user-initiated capture and access only to
`http://127.0.0.1:8000/*` for backend requests. Reload the extension after changing
the manifest. No new broad Gmail host permission or automatic screenshot loop.

## How Scan uses it (extension)

**Scan This Email** runs the visual check as part of every scan sent to the server
on the same computer, and of scans to a shared server only when the screenshot switch
in Ollie's settings is on (it is off by default, so a shared server receives the email
only). The server and token come from the settings page (`settings.js`, `options.html`).
The steps (`ollie-chrome-extensio/src/scan.js`):

1. The side panel gets the selected message's Gmail ID (`data-legacy-message-id`)
   and downloads its exact raw bytes through the Gmail API.
2. `captureEmailView` (`src/visual-client.js`) hashes those bytes and asks the
   background helper to capture the message: a page snapshot and a screenshot
   cropped to the message body.
3. The email, the snapshot and the screenshot go together to `POST /v1/analyses`.
   The background job reads the screenshot with OCR and the five visual findings
   join the same evidence table as the other checks, before scoring and judging.

The capture is optional. If it isn't possible (another tab is active, several
messages are expanded, the `activeTab` permission is missing, the page moved during
the capture), Scan sends the email alone and logs the reason to the side panel's
console. A screenshot over 6 MB is left out (the snapshot is still sent); a
snapshot over 1,000,000 bytes skips the capture. These match the server's limits,
so a capture never makes a scan fail.

To run the visual check on its own, without a verdict, use `checkEmailView`, which
sends the same capture to `POST /v1/visual-checks`:

```js
import { checkEmailView } from './visual-client.js';

const visual = await checkEmailView({
  tabId: gmailTab.id,
  rawEmail: matchingEmlBlob, // File/Blob with exact RFC822 bytes
  sourceMessageId: gmailMessageId, // data-legacy-message-id on Gmail's message container
});
// visual.capture_id, visual.ocr_status, visual.evidence
```

**The capture must belong to the raw email of this exact message.** Scan
guarantees this by capturing right after downloading the selected message. Gmail's message ID and the email's RFC `Message-ID` are different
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

## Backend teammate integration

**With a verdict** (what Scan does): `POST /v1/analyses` with the email in `file`
and the optional fields `snapshot` (JSON text) and `screenshot` (PNG/JPEG, only
together with a snapshot). The API checks them before queuing (422 for an invalid
snapshot, a snapshot of a different email, a screenshot without its snapshot or a
file that is not PNG/JPEG; 413 for a screenshot over 6 MB). The screenshot is kept
in memory, read with OCR during the job's "analyzing" step, and never stored. The
server log notes "includes a visual capture" for such analyses (ids only).

**Without a verdict**, a standalone multipart request:

```bash
curl --fail-with-body http://127.0.0.1:8000/v1/visual-checks \
  -F 'file=@message.eml;type=message/rfc822' \
  -F 'snapshot=<snapshot.json' \
  -F 'screenshot=@message.png;type=image/png'
```

`snapshot.json` follows `VisualSnapshot`; the extension creates it. Screenshot is
optional but must be cropped to the visible message body, not the entire mailbox.
The snapshot's `raw_sha256` is the lowercase SHA-256 of the uploaded raw bytes.
Requests that can carry a capture (`/v1/visual-checks` and `/v1/analyses`) get a
larger total size allowance (email limit + 6 MB + 1,000,000 bytes); individual
email, snapshot, image-byte and decoded-pixel limits also apply.
Bad snapshot/binding/image inputs return 422. Oversized uploads return 413.
Responses contain `capture_id`, `ocr_status` and normal sanitized `evidence` rows.
OCR status distinguishes `ok`, `not_provided`, `unavailable` and `timeout`. When OCR
runs out of time part-way, the words read so far are still compared and the
`visual_capture` row reports the check as partial.

In Python (scripts, tests), the pipeline takes the same inputs; OCR runs inside
the "analyzing" step:

```python
from app.pipeline import analyze_email
from app.visual.models import VisualSnapshot

result = analyze_email(
    raw_email_bytes,
    llm_client,
    visual_snapshot=VisualSnapshot.model_validate(snapshot_dict),
    visual_screenshot=cropped_png_bytes,  # or visual_ocr=an OCRResult you already have
)
```

This merges findings before numbering, scoring and judging. Do not append the
separately numbered rows from `/v1/visual-checks` to an existing report.

## Findings and interpretation

| Check | Meaning |
|---|---|
| `visual_capture` | Complete or partial scope of the submitted body capture and of its OCR |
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
unwrapped without fetching them. Link addresses are compared in the form browsers
store them (lowercase scheme and host, `/` added to a bare domain, default ports
dropped, percent-encoding undone on both sides); before this, harmless rewrites such
as `http://example.com` → `http://example.com/` were reported as changed links on 6
of the 55 example emails. Relative links such as `#top` are skipped, because the
browser resolves them against the page's own address (Gmail, or `about:blank` in the
local preview). Unmatched links are not claimed verified.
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

## How OCR reads a screenshot

Each choice below was measured on the 50 example emails plus the 5 test emails
(`examples/raw_datasets/`, `tests/fixtures/`) rendered by the `/visual-test` renderer:

- **Strips.** The picture is cut into horizontal strips of about 1,500 px, in the
  blank gaps between lines (rows with no horizontal contrast), so no line of text is
  sliced in half. Reading a long email in one Tesseract run took up to 10.6 s against
  the old 15 s limit: a slightly longer email would have lost every word.
- **2x enlargement, in colour.** Screenshot text is usually 12-16 px tall, small for
  Tesseract. Strips are enlarged 2x (Lanczos) when the picture is at most 1,200 px wide;
  captures from high-resolution screens are wider and are left as they are. Colour is
  kept because Tesseract judges each colour channel separately: red text on a dark
  background fades in a grayscale copy.
- **Two readings per strip, merged.** One with Tesseract's default brightness cut-off
  and one with local cut-offs (`thresholding_method=1`). The default misses
  medium-bright text on dark sections next to white areas (one example email: 31% of
  words read); local cut-offs fix that (72%) but miss some coloured text the default
  reads. Words found by only one reading are kept; where both found a word in the same
  place, the more confident version is kept, so nothing is counted twice.
- **Filters.** Words below 60% confidence are dropped, and so are tokens with fewer than
  two letters or digits: those are mostly misreadings of lines, bullets and picture
  texture.
- **Time limits.** Up to four Tesseract runs at a time, each with one thread, 15 s per
  run and 60 s per picture. Strips that run out of time are reported as incomplete;
  the words already read are kept.

A bug in the first version was also fixed: Tesseract's TSV output was parsed with
Python's default CSV quoting, so any word containing a double quote (for example a
quoted name in a reply) swallowed the rest of the output and turned its numbers into
fake words.

Results on the 55 emails, before and after these changes (together with the
full-height preview described below):

| | Before | After |
|---|---|---|
| Words of the email read by OCR | 35% | 91% (95% of the words with 2+ letters) |
| Emails whose last words were read | 28 of 55 | 54 of 55 |
| "Words in the picture" warnings | 8 (mostly from the quoting bug) | 1 (a real one: words split by invisible characters) |
| Slowest email | 3.5 s | about 10 s |

## Validation

```
pip install -r requirements-visual-demo.txt
python -m playwright install chromium
python -m pytest tests/test_visual.py tests/test_visual_ocr.py tests/test_visual_demo.py tests/test_visual_browser.py tests/test_visual_scan.py tests/test_extension_scan.py -q
python -m pytest -q -ra
cd ollie-chrome-extensio
npm ci
npm run build -- --outDir ../../ollie-build-check
```

The last command checks that the extension builds without touching the committed
`dist/` folder (it writes next to the repository folder; delete it afterwards).
Browser tests use Playwright's Chromium, or `chromium`/`google-chrome` on PATH.

Tests exercise actual parser/pipeline/API integration, generated image pixels
through real local OCR, mismatched files, malformed images, absent OCR, pixel
limits, real Chromium DOM styles and viewport coverage, hidden ancestors, link
metadata, multi-message selection, screenshot cropping and capture races.
Browser tests mock Chrome messaging/tab APIs against Gmail-shaped fixtures;
they do not validate a signed-in Gmail session or Chrome permission prompts.
Playwright, Chromium, Pillow and Tesseract tests skip explicitly when unavailable.

Manual Gmail acceptance check: load the extension, open one message, click Ollie's
toolbar button on the Gmail tab, and click **Scan This Email**. The server log shows
"includes a visual capture (screenshot: yes)"; at http://127.0.0.1:8000/docs,
`GET /v1/analyses/{id}` shows the five `visual_*` rows in the evidence. Repeat with a
long scrolled email (`visual_capture` partial), blocked images, two expanded
messages (scan refused until one is selected), and switching tabs during the scan
(scan completes without visual rows). Gmail's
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
OCR words, and five visual findings. Tesseract must be installed for OCR (see
[Install and run](#install-and-run)); the page shows an explicit unavailable status
if it cannot run. On Linux, browser
system libraries may also be needed (`python -m playwright install --with-deps chromium`).

This optional page adds `playwright` and `nh3` dependencies. It uses the same
capture collector and comparison functions as the extension, but renders an
independent, sanitized view in a temporary local Chromium process. The first
HTML body is rendered, with plain-text fallback. Safe inline raster images using
CID or data URLs can appear; remote images are blocked. HTML is sanitized,
stylesheet blocks and active content are removed, page scripts are disabled,
and browser network requests are aborted. Email markup is never inserted into
the testing page: it displays only a generated PNG and text through textContent.

The preview is 1000 CSS pixels wide and grows to the email's full height, up to
15,000 pixels (which keeps the screenshot under the 16-megapixel OCR limit). Earlier
versions used a fixed 1000 × 1000 window, so everything below the first screenful was
never captured or read. Messages taller than the limit, blocked images, and ambiguous
visibility are marked partial. Sanitization can itself cause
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
