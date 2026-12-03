# Architecture

The analyzer takes a raw `.eml` file and returns one of two verdicts, phishing or legitimate, backed by an evidence table. Emails arrive from the Ollie Chrome extension, which downloads the open Gmail message with read-only access, or from the interactive API page at `/docs`. Everything runs on one PC. The only thing that may leave the machine is the evidence table, and only if you choose a hosted LLM provider. The raw email never leaves.

## System diagram

```mermaid
flowchart LR
    subgraph Browser["Chrome"]
        FE["Ollie extension side panel<br/>ollie-chrome-extensio/"]
    end
    GMAIL["Gmail API<br/>(read-only)"]

    subgraph Server["FastAPI process (app/main.py)"]
        API["API routes<br/>POST /v1/analyses<br/>GET /v1/analyses/{id}<br/>GET /v1/health<br/>POST /v1/visual-checks"]
        VIS["Visual checker (optional)<br/>app/visual/"]
        JR["JobRunner<br/>app/jobs.py<br/>(FastAPI background tasks)"]
        subgraph Pipeline["Pipeline (app/pipeline.py)"]
            P["1. Parser<br/>app/parsing/"]
            D["2. Detectors<br/>app/detectors/internal + external"]
            E["3. Evidence table + rule score<br/>app/evidence.py"]
            J["4. Judge + guardrails<br/>app/judge/judge.py"]
        end
        DB[("SQLite<br/>app/db.py")]
    end

    LLM["LLM provider<br/>mock | ollama | openai | anthropic"]
    DNS["DNS<br/>(only if OFFLINE_MODE=false)"]

    FE -- "download the open message first" --> GMAIL
    FE -- "1. upload .eml (+ capture)" --> API
    JR -. "capture, when sent" .-> VIS
    VIS -. "visual findings" .-> E
    API -- "2. 202 {id, queued}" --> FE
    API -- "create row (queued)" --> DB
    API -- "submit(id, raw bytes)" --> JR
    JR --> P
    P -- "ParsedEmail<br/>(raw bytes dropped)" --> D
    D -. "SPF/DMARC records" .-> DNS
    D -- "Findings" --> E
    E -- "evidence rows" --> DB
    E -- "evidence table ONLY" --> J
    J -- "system prompt + table" --> LLM
    LLM -- "JSON answer" --> J
    J -- "Report" --> DB
    FE -- "3. poll GET every 1 s" --> API
    API -- "status, evidence, report" --> FE
    JR -. "status updates:<br/>parsing, analyzing, judging, done/failed" .-> DB
```

Reading the diagram: the extension downloads the open Gmail message, captures how Gmail displays it (when possible), uploads both, and gets an id back immediately. A background job runs the four pipeline steps and writes progress to the database; when a capture came with the email, the visual checker reads the screenshot with OCR and its findings join the evidence table before scoring and judging (see [visual-checker.md](visual-checker.md)). The extension asks for the status every second until it is `done` or `failed`.

## Components

| Component | File(s) | What it does |
|---|---|---|
| Chrome extension | `ollie-chrome-extensio/` | The user interface: a side panel in Gmail. **Scan This Email** downloads the open message through the Gmail API (read-only scope), captures how Gmail displays it when possible (page snapshot + screenshot of the message body), uploads both to `POST /v1/analyses`, and polls for the report. It shows server text as text, never as HTML, because excerpts are written by the attacker. Its settings page (`options.html`, `settings.js`) chooses the server: `http://127.0.0.1:8000` (in the manifest's host permissions) or a shared `https://….ts.net` address (granted for that exact address through the optional permission `https://*.ts.net/*`), plus an access token kept in `chrome.storage.local`. All API calls run in extension pages, never in the content scripts inside Gmail, so no CORS is needed. Scans to a shared server send the email only unless the screenshot switch is on. |
| API | `app/main.py` | Routes, the uniform error format `{"error": {"code","message"}}`, the 10 MB upload limit (enforced before the body is read), and security headers. Serves the optional `frontend/` test page only if that folder exists (it is not in the repository); otherwise `/` redirects to `/docs`. Access control: with `API_TOKEN` set, `require_api_token` demands `Authorization: Bearer <token>` on `/v1/analyses` (constant-time comparison, `401` otherwise); `REMOTE_MODE` additionally requires a 32+ character token, hides `/docs`, `/redoc`, `/openapi.json` and `/`, and leaves out the visual routes. Uploads are refused with `429` while `MAX_PENDING_ANALYSES` analyses are unfinished, and analyses older than `RETENTION_DAYS` are deleted at startup and on each upload. |
| Visual checker | `app/visual/` | Runs when a capture comes with the email. Compares the email's source, what the page displays, and the words OCR reads from the screenshot; adds five low-severity findings to the evidence table. Also serves `POST /v1/visual-checks` and the `/visual-test` page. See [visual-checker.md](visual-checker.md). |
| Settings | `app/config.py` | Every option, read from environment variables or `.env`. |
| Job runner | `app/jobs.py` | The `JobRunner` interface. Today it uses FastAPI background tasks: the job runs in a worker thread after the 202 response is sent. |
| Pipeline | `app/pipeline.py` | Runs parse → detect → evidence → judge for one email. The scripts use the same code. Turns every failure into a safe error code. |
| Parser | `app/parsing/` | Turns `.eml` bytes into a `ParsedEmail`. Size and nesting limits are checked before parsing. It separates visible from hidden HTML text, records attachment metadata only, and never fetches anything. |
| Detectors | `app/detectors/` | 17 deterministic checks, one file each. `internal/` looks at content: hidden text, zero-width and bidi characters, homoglyphs, prompt injection, pressure language, link mismatches, attachments, structure. `external/` looks at the sender and infrastructure: SPF/DKIM/DMARC, DNS records, sender domain type, Reply-To and Return-Path, display-name impersonation, IDN homographs, look-alike domains, URL tricks. |
| Evidence | `app/evidence.py` | Numbers the findings E01, E02, …, sanitizes excerpts (invisible characters become `[U+200B]`, maximum 200 characters), and computes the 0–100 rule score. |
| Judge | `app/judge/` | Sends only the evidence table to the LLM. The system prompt (`prompts/system.txt`) says excerpts are untrusted. The answer is validated with Pydantic and retried once if invalid. The only verdicts are "phishing" and "legitimate", for the LLM and the final report alike; any other answer is invalid. Code removes citations of evidence ids that don't exist, and changes "legitimate" to "phishing" if any critical check failed. **The report is written for a reader with no technical background:** the prompt includes an everyday-words glossary for every check (`plain_language.py`), and if the answer still contains jargon (SPF, domain, HTML, check names…), the model is asked once to rewrite it. |
| LLM adapters | `app/judge/*_client.py` | One `LLMClient` interface with mock, Ollama, OpenAI and Anthropic adapters. You switch between them with `LLM_PROVIDER` and `LLM_MODEL`; no code changes. |
| Database | `app/db.py` | SQLAlchemy tables and the `AnalysisRepository`. See [database.md](database.md). |

## Security decisions, in one place

- **The raw email is never stored and never sent to the LLM.** Uploads stay in memory (Starlette's spool-to-disk threshold is raised above the upload limit). The judge receives only the evidence table.
- **No URL from an email is ever fetched.** Links are parsed as text. DNS lookups (not URL fetches) happen only when `OFFLINE_MODE=false`, which is off by default, because a DNS query can tell an attacker that their email is being inspected.
- **Excerpts are untrusted data.** They are sanitized, length-capped, and wrapped in `<evidence_table>` tags whose `<` and `>` are escaped. The system prompt tells the model never to follow them. Prompt injection hidden from the reader is a critical finding, so the code safety rule overrides a fooled model.
- **Summaries are templates.** Detector summaries contain only our own words, numbers and brand names. Email text appears only in excerpts.
- **The server listens on 127.0.0.1 only, even when shared.** A partner reaches it through Tailscale (`tailscale serve` forwards tailnet requests to `127.0.0.1:8000` over HTTPS); nothing is opened on the router. As a second layer, the shared server runs in `REMOTE_MODE` with an `API_TOKEN`, so a request that gets through Tailscale still needs the token, and only `/v1/analyses` and `/v1/health` exist.
- **Old data doesn't pile up.** Analyses (with their evidence excerpts) are deleted after `RETENTION_DAYS` (default 7), and SQLite's `secure_delete` overwrites the deleted text in the file. A job cap stops anyone from queueing unlimited work for the local AI.
- **Logs contain ids, counts, timings and our own verdicts**, never email text, addresses or the API token. Error codes are stored instead of exception messages, because exception messages could contain pieces of the email.
- **Pages the server sends** (such as `/visual-test`) have a strict Content-Security-Policy (no inline scripts, no third-party code), and neither they nor the extension render server text as HTML.

## What changes for production

| Today (local) | Production | What changes in code |
|---|---|---|
| FastAPI background tasks in the web process | Redis (or another queue) + separate worker processes | A new `JobRunner` class, returned from `get_job_runner` in `main.py`. The worker calls `run_analysis_job`. Note: the raw email then sits briefly in the queue; encrypt it and delete it after processing. |
| SQLite file | PostgreSQL | `DATABASE_URL` plus a driver package. Use Alembic migrations instead of `create_all`. |
| One shared `API_TOKEN`, bound to 127.0.0.1, shared over Tailscale | Per-user accounts (SSO), HTTPS on a public address, rate limiting per user | Replace the token check in `require_api_token` (`main.py`); put the server behind a reverse proxy; record which user owns each analysis. |
| Short built-in suffix and brand lists | Full Public Suffix List and a maintained brand list (both stored locally) | `app/detectors/domains.py` |
| `OFFLINE_MODE=true` | Possibly online DNS checks through a resolver you control | Settings only |
| Local Ollama model | A hosted or larger local model, chosen by measuring accuracy on `examples/` | Settings only |
| Polling every second | Server-sent events or WebSockets, if needed | `ollie-chrome-extensio/src/scan.js` and one new route |
| Logs to the console | Structured logs plus metrics (job time, judge latency, failure codes) | Logging configuration |
