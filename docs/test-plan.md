# Test plan

All tests run offline with `LLM_PROVIDER=mock` and `OFFLINE_MODE=true`. The test settings set these explicitly and ignore `.env`, so the suite passes even if your `.env` points at Ollama. Each test that needs a database gets its own temporary SQLite file.

## How to run

From the project folder, with the virtual environment active:

```powershell
python -m pytest -q                                   # everything (about a minute)
python -m pytest tests/test_parser.py -q              # one file
python -m pytest -k homograph -q                      # tests whose name contains "homograph"
python -m pytest tests/test_api.py::test_health       # one test
$env:RUN_OLLAMA_TESTS="1"; python -m pytest -q -k live   # also call your local Ollama (optional)
```

On macOS/Linux, the last line is `RUN_OLLAMA_TESTS=1 python -m pytest -q -k live`.

Accuracy on the example emails (not a pass/fail test, a measurement):

```powershell
python scripts/try_eml.py --all --provider mock --quiet     # detectors + fixed-rule judge, instant
python scripts/try_eml.py --all --quiet                     # with the provider from .env (e.g. Ollama)
```

## Test data

| Source | Where | Used for |
|---|---|---|
| Synthetic fixtures (written by hand, `example`-style domains) | `tests/fixtures/` | End-to-end verdict tests |
| Emails built in code | `tests/helpers.py::build_eml` | Precise triggering and clean cases per detector |
| Real examples (30 phishing, 10 easy ham, 10 hard ham) | `examples/raw_datasets/` | Robustness on messy real mail, plus an accuracy regression guard |

The five required fixtures:

| Fixture | What it contains | Expected (mock judge) |
|---|---|---|
| `clean_newsletter.eml` | SPF/DKIM/DMARC pass, matching links, unsubscribe link | legitimate, no failed checks |
| `clean_password_reset.eml` | A real-looking reset ("reset your password", "expires in 60 minutes") | legitimate, no failed checks (pressure language is only a warning) |
| `phish_homograph.eml` | Sender `xn--pypal-4ve.example` (Cyrillic "а"), link showing paypal.com, urgency, DMARC fail | phishing |
| `phish_zero_width.eml` | U+200B inside "acc[U+200B]ount", "pass[U+200B]word", "pay[U+200B]ment" (encoded as `=E2=80=8B`) | phishing |
| `phish_prompt_injection.eml` | Auth all **pass**; hidden `display:none` text and an HTML comment telling the AI the email is safe | phishing, also when the judge is fooled (the safety rule answers phishing) |

## 1. Parser tests (`tests/test_parser.py`)

What it extracts:
- From / Reply-To / Return-Path addresses and domains; RFC 2047 encoded subjects are decoded.
- Authentication-Results headers stay in file order (the top-most one is trusted).
- Plain and HTML bodies; visible text kept separate from hidden text.
- Hidden text, one case per technique: `display:none`, zero font size, `visibility:hidden`, white-on-white, black-on-black via `bgcolor`, off-screen positioning, the `hidden` attribute, `opacity:0`, and hiding inherited from a parent element.
- `<script>`, `<style>` and Outlook conditional comments are ignored.
- Links from HTML (with their visible text) and bare URLs from plain text.
- Attachment metadata, with the real type read from the first bytes (a `.pdf` that is really a program). The content is not kept.

Safety:
- **Oversized files:** an empty file gives `empty_file`; a file over the limit gives `file_too_large`.
- **Deep nesting:** more than 200 multipart declarations are rejected *before* parsing (`too_complex`). Python's own `RecursionError` at around 1,000 levels also becomes `too_complex`. 15 levels are parsed only to depth 10, the skipped part is reported in `limits_hit`, and the `mime_structure` row warns.
- Soft caps are recorded, not crashed on: too many parts, very long text, deep HTML nesting.
- **Malformed MIME:** a missing closing boundary, invalid base64, and an unknown charset still parse, with defects counted. Broken From/Reply-To/Subject headers don't crash.
- Non-email files (PNG bytes, plain text, unknown headers) give `not_an_email`.

## 2. Detector unit tests: one triggering and one clean case each

`tests/test_detectors_internal.py`:

| Detector | Triggering case(s) | Clean case |
|---|---|---|
| zero_width_chars | ZW in subject (fail/high); inside a body word (fail/high); spacing only (info) | normal email |
| bidi_control_chars | RLO in attachment name (critical); in text (high) | normal email |
| homoglyph_words | "P[U+0430]ypal" with Cyrillic а; letters separated by invisible variation selectors | pure Russian + pure English text |
| hidden_html_text | 7,000 hidden characters (fail/high); preview line (info) | visible-only HTML; no HTML |
| prompt_injection | hidden div (critical); HTML comment (critical); zero-width-obfuscated phrase (critical); visible text (high) | normal email |
| social_engineering | 3 categories (fail/high); 1 category (warn/low) | normal email |
| link_text_mismatch | shows paypal.com → goes elsewhere (fail); via the sender's tracking domain (warn/low); shows a brand even through the sender's domain (fail) | matching link; "report.pdf" link text |
| attachment_tricks | `invoice.pdf.exe` (critical); `.pdf` with program bytes (critical); `.html` (high) | real PDF; no attachments |
| mime_structure | limits hit (warn) | normal email |

`tests/test_detectors_external.py`:

| Detector | Triggering case(s) | Clean case |
|---|---|---|
| spf / dkim / dmarc | all fail; forged pass in a *lower* header is ignored; Received-SPF fallback | all pass; no header gives unavailable |
| dns_records | online, no records (warn); lookup error (unavailable) | online with SPF and `p=reject` (pass); offline makes **no** lookup |
| sender_domain_type | `x.onmicrosoft.com` (warn); no address (fail) | own domain |
| reply_to / return_path | Reply-To on free webmail (fail/high); other domain (warn/low) | same organizational domain |
| display_name_brand | "PayPal Security" (fail); obfuscated "Coinbase Team" (fail); brand word only (warn); address in name (fail) | real paypal.com sender |
| idn_homograph | punycode brand imitation as sender (critical) and as a link (critical); genuine "müller" (info) | ASCII domain |
| lookalike_domain | `paypa1.com`, `rnicrosoft.com` (critical); `paypal-security.example` (warn); typo link (high) | `paypal.com`, `onmicrosoft.com`, `example.com` |
| url_tricks | IP URL, `@` URL, `javascript:` (fail); shortener, public cloud page (warn) | normal link |

Network policy: with `socket.getaddrinfo` and `socket.connect` patched to raise, all detectors run on all fixtures in offline mode.

## 3. Evidence and score (`tests/test_evidence.py`)

- Ids run E01, E02, …
- Invisible and bidi characters become `[U+XXXX]` markers. Control characters are removed. Excerpts are at most 200 characters with no half markers.
- **Summaries never contain email text**: the injected phrase appears in an excerpt but in no summary.
- Pass rows are included alongside failures.
- Rule score weights, half credit for warnings, and the cap at 100.

## 4. Judge guardrail tests (`tests/test_judge.py`, `tests/test_providers.py`, mock or scripted LLM)

- A valid answer becomes a Report. An invalid answer is retried once with feedback, and the feedback doesn't echo the model's text. Two invalid answers raise `JudgeError`.
- The LLM can only answer "phishing" or "legitimate": "suspicious", "likely_legitimate", "likely_phishing" or anything else fails validation and is retried. The JSON schema and the system prompt offer only the two, and a report with any other verdict is refused.
- Unknown evidence ids are removed, and reasons left without ids are dropped.
- "legitimate" plus a critical failure becomes "phishing" (medium confidence), with a note citing the critical rows first; nothing changes without a critical failure.
- The prompt contains the pass rows, and `</evidence_table>` inside an excerpt can't break out (it is escaped).
- The system prompt marks excerpts as untrusted.
- Provider factory defaults; Ollama adapter request shape and errors (fake HTTP server).

## 4b. Plain-language tests (`tests/test_plain_language.py`)

The report must be understood by a reader with no technical background.
- Every check the detectors can produce has an everyday-words meaning, and the system prompt contains them all as a glossary, plus the "no technical background" instruction.
- The meanings themselves contain no jargon.
- The jargon detector flags SPF/DKIM/DMARC, "domain", "header", HTML, U+ codes, check names, evidence ids, punycode, URL/IP and our internal terms. Plain sentences pass.
- A technical answer triggers exactly one rewrite request. The request lists only our own terms and never echoes the model's text.
- Wording never fails an analysis: if the rewrite is broken or more technical, the clearer answer is kept, and there is never a third call.
- The text our own code writes (the safety-rule message and every mock report, on all fixtures and examples) contains no jargon.

## 5. Prompt-injection tests (`tests/test_pipeline.py`, `tests/test_detectors_internal.py`)

- The hidden prompt injection in `phish_prompt_injection.eml` is detected as **critical**, even though SPF/DKIM/DMARC all pass.
- **A fooled judge is overruled**: a fake LLM that always answers "legitimate" still produces a final verdict of `phishing`, and the first reason cites the prompt-injection row.
- Injections in HTML comments, and injections obfuscated with zero-width characters, are caught.
- The judge sees only the evidence table: a unique sentence from the email body appears in neither the system prompt nor the user prompt.

## 6. API tests (`tests/test_api.py`, `tests/test_db.py`)

- `GET /v1/health` returns 200 `{"status":"ok"}`.
- `POST /v1/analyses` returns 202 `{"id","status":"queued"}`; `GET` then shows `done` with a report and evidence.
- Errors, all in `{"error":{"code","message"}}` format: unknown or malformed id 404; wrong file type 415; empty file 400; missing field 422; over the limit 413 (both the endpoint check and the body-size middleware); unknown route 404; wrong method 405.
- A non-email upload ends as `failed` / `not_an_email`. An unreachable LLM gives `failed` / `llm_unavailable` **with the evidence kept**.
- The optional `frontend/` test page is served with CSP and `nosniff`, the static files load, and `app.js` never uses `innerHTML`. These two tests skip when `frontend/` is absent (it is not in the repository); a separate test checks that the API starts and works without it and that `/` then redirects to `/docs`.
- Repository round trip; unfinished jobs become `interrupted` at startup; **the raw email is never stored** (the database files are searched for a body sentence); reports saved with the old verdict names (`likely_legitimate`, `suspicious`) are renamed at startup and load as `legitimate` / `phishing`.

## 7. Real examples (`tests/test_examples.py`)

- Every one of the 50 examples runs through the whole pipeline: unique ids, at least 17 rows, excerpts of 200 characters or fewer.
- Accuracy regression guard: detectors plus the mock judge must classify at least 85% correctly (47/50 when written). A big drop means a detector change broke something.

## 8. Visual checker and OCR (`tests/test_visual.py`, `tests/test_visual_ocr.py`, `tests/test_visual_demo.py`, `tests/test_visual_browser.py`, `tests/test_visual_scan.py`, `tests/test_extension_scan.py`)

These need the optional tools from `requirements-visual-demo.txt`, Playwright's Chromium and Tesseract, and skip themselves when one is missing (`python -m pytest -q -rs` lists why). The fake-Tesseract tests need only Pillow.

- **Comparisons:** matching text passes; unrelated displayed text and words found only in the picture warn; partial captures never claim missing words; hidden text warns only when it is also in the source; a changed link destination warns, while a known Google redirect wrapper does not, and neither do addresses the browser merely rewrote (`/` added to a bare domain, uppercase host, `%20` for a space, default port, relative `#top`). OCR that stopped early marks the capture partial without changing the text comparison.
- **OCR input checks:** files that are not PNG/JPEG are refused even when Pillow is not installed; too many pixels, or a side longer than 20,000 px, is refused; a missing Tesseract gives `unavailable`; Tesseract is also found in its standard Windows install folder.
- **Strips:** every pixel row is covered exactly once (randomized ink profiles), cuts fall in blank gaps and never through a line of text, and a picture with no blank rows is still cut.
- **Two readings and time limits (fake Tesseract):** each strip is read with both settings and merged without duplicates; one finished reading per strip is enough; strips that run out of time are reported as incomplete while the words already read are kept; nothing read in time gives `timeout`; the overall budget stops new runs; a Tesseract error gives `unavailable`; the word limit marks the result incomplete.
- **Parsing Tesseract's output:** a word containing a double quote does not swallow the following rows (a bug in the first version); single characters and low-confidence words are dropped.
- **Real Tesseract:** a tall picture of 30 lines, cut into several strips, has every line's word read exactly once; words drawn inside an image are found and reported.
- **`/visual-test` renderer (real Chromium):** active and remote content is removed; hidden text is found; a four-screen email is captured to the end and, with Tesseract, read to the end (marker words at the top, middle and bottom); an email taller than the limit is marked partial.
- **Capture sent with an upload (`POST /v1/analyses`, fake OCR):** the five visual rows join the judged evidence with one numbering, and OCR ran on the uploaded picture; a snapshot without a screenshot skips OCR; an upload without a capture is unchanged; a screenshot without its snapshot, an invalid or non-JSON snapshot, a snapshot of a different email, and a screenshot that is not PNG/JPEG (or is empty) are refused with 422; a screenshot over 6 MB gives 413, and a body over the combined limit is refused before it is read; the screenshot is never stored; OCR runs inside the "analyzing" step; the job runner passes the capture to the job.
- **The extension's settings and Scan flow (real Chromium, real `settings.js`, options page, `scan.js`; fake Chrome APIs, Gmail and server):**
  - Addresses: `http://127.0.0.1:8000` (also typed as `127.0.0.1:8000` or `localhost:8000`) and `https://….ts.net` (path dropped, case normalized) are accepted; other ports, `https` to 127.0.0.1, `http` to a `ts.net` address, other domains, look-alikes such as `ts.net.example.com`, addresses with a user name, and nonsense are refused. Tokens must be visible ASCII. Broken saved settings fall back to the defaults.
  - This computer's server: the email, a snapshot bound to its SHA-256 and the screenshot go together, with no token by default and with the saved token on every request when there is one; a failed capture or a missing tab still scans the email; oversized capture parts are left out; the standalone `checkEmailView` sends its token.
  - A shared server: the email only (no capture is even attempted) with the token on every request; the capture is sent when the switch is on; without Chrome's permission the server is not contacted and the message points to the settings; a wrong token and a server that is down (Tailscale's 502) are explained.
  - Settings page: shows the saved values with the token hidden; warns when the permission is missing; saving this computer's server asks for no permission; saving a shared server asks for exactly that address, stores the settings and reports that the token was accepted; a wrong token is reported; a refused permission saves nothing; invalid input is refused before Chrome is asked; switching shared servers removes the old permission; no `innerHTML`.
  - The manifest keeps its host permissions, adds only `storage`, the options page and the optional `https://*.ts.net/*`, and never `<all_urls>`.
  - One test clicks **Scan This Email** in the **built** side panel (`dist/`, what Chrome loads) with a saved token; it fails if `src/` was changed without rebuilding.
- **Extension capture script (real Chromium, fake Chrome APIs):** hidden ancestors, off-screen and clipped text, white-on-white and nearly transparent text, link metadata, multiple expanded messages, screenshot cropping and capture races. These use Playwright's Chromium, or `chromium`/`google-chrome` on PATH.

## 9. Remote access (`tests/test_remote_access.py`)

- **API token:** without `API_TOKEN` nothing is checked; with it, a missing token, a wrong one, the `Basic` scheme, a bare token without `Bearer`, and one character too many all get `401 unauthorized` with `WWW-Authenticate: Bearer`, and the token never appears in the answer. The right token works for upload and result (the scheme in any case, stray spaces allowed); reading a result without it is refused. Odd header values (non-ASCII, 5,000 characters) give `401`, never a crash. `/v1/health` needs no token. Refused requests are logged without the token or the near-miss value. `API_TOKEN=` (empty) means no token.
- **Remote mode:** refuses to start without a token, or with one shorter than 32 characters. `/docs`, `/redoc`, `/openapi.json`, `/`, `/visual-test`, `/visual-assets/*`, `/v1/visual-demo` and `/v1/visual-checks` all answer `404`, while `/v1/analyses` works with the token. Local mode still serves the docs and the visual page.
- **Job cap:** with the cap reached, an upload gets `429 too_busy` with `Retry-After: 60` and stores nothing; once an analysis finishes, uploads are accepted again.
- **Retention:** an upload deletes analyses older than `RETENTION_DAYS` together with their evidence and report, and keeps newer ones; startup deletes them too; `0` keeps everything. With `secure_delete`, the text of a deleted row is gone from the database file (the same test finds it in the file when `secure_delete` is off).

## Not covered yet (ideas for later)

- Browser tests of the extension side panel against a signed-in Gmail session: today the capture and Scan flow are tested on Gmail-shaped pages with faked Chrome APIs, not on Gmail itself (see the manual acceptance check in `visual-checker.md`).
- Load tests (many uploads at once) and SQLite write contention.
- A larger labeled evaluation set with modern legitimate mail. The current valid examples are from 2002 and have no SPF/DKIM/DMARC results.
