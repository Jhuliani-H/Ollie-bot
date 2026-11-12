# Architecture

The analyzer takes a raw `.eml` file and returns a verdict (phishing, suspicious, or likely legitimate) backed by an evidence table. Everything runs on one PC. The only thing that may leave the machine is the evidence table, and only if you choose a hosted LLM provider. The raw email never leaves.

## System diagram

```mermaid
flowchart LR
    subgraph Browser
        FE["Frontend<br/>frontend/index.html + app.js"]
    end

    subgraph Server["FastAPI process (app/main.py)"]
        API["API routes<br/>POST /v1/analyses<br/>GET /v1/analyses/{id}<br/>GET /v1/health"]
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

    FE -- "1. upload .eml" --> API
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

Reading the diagram: the browser uploads the file and gets an id back immediately. A background job runs the four pipeline steps and writes progress to the database. The browser asks for the status every second until it is `done` or `failed`.

## Components

| Component | File(s) | What it does |
|---|---|---|
| Frontend | `frontend/` (local test page, not in the shared repository; the real frontend is a separate app) | One page with no build step. Uploads the file, polls, and shows the verdict, reasons and evidence. It inserts all server text with `textContent`, never as HTML, because excerpts are written by the attacker. |
| API | `app/main.py` | Routes, the uniform error format `{"error": {"code","message"}}`, the 10 MB upload limit (enforced before the body is read), security headers, and serving the frontend. Contains the marked authentication placeholder `require_api_token`. |
| Settings | `app/config.py` | Every option, read from environment variables or `.env`. |
| Job runner | `app/jobs.py` | The `JobRunner` interface. Today it uses FastAPI background tasks: the job runs in a worker thread after the 202 response is sent. |
| Pipeline | `app/pipeline.py` | Runs parse → detect → evidence → judge for one email. The scripts use the same code. Turns every failure into a safe error code. |
| Parser | `app/parsing/` | Turns `.eml` bytes into a `ParsedEmail`. Size and nesting limits are checked before parsing. It separates visible from hidden HTML text, records attachment metadata only, and never fetches anything. |
| Detectors | `app/detectors/` | 17 deterministic checks, one file each. `internal/` looks at content: hidden text, zero-width and bidi characters, homoglyphs, prompt injection, pressure language, link mismatches, attachments, structure. `external/` looks at the sender and infrastructure: SPF/DKIM/DMARC, DNS records, sender domain type, Reply-To and Return-Path, display-name impersonation, IDN homographs, look-alike domains, URL tricks. |
| Evidence | `app/evidence.py` | Numbers the findings E01, E02, …, sanitizes excerpts (invisible characters become `[U+200B]`, maximum 200 characters), and computes the 0–100 rule score. |
| Judge | `app/judge/` | Sends only the evidence table to the LLM. The system prompt (`prompts/system.txt`) says excerpts are untrusted. The answer is validated with Pydantic and retried once if invalid. Code removes citations of evidence ids that don't exist, and changes "likely_legitimate" to "suspicious" if any critical check failed. **The report is written for a reader with no technical background:** the prompt includes an everyday-words glossary for every check (`plain_language.py`), and if the answer still contains jargon (SPF, domain, HTML, check names…), the model is asked once to rewrite it. |
| LLM adapters | `app/judge/*_client.py` | One `LLMClient` interface with mock, Ollama, OpenAI and Anthropic adapters. You switch between them with `LLM_PROVIDER` and `LLM_MODEL`; no code changes. |
| Database | `app/db.py` | SQLAlchemy tables and the `AnalysisRepository`. See [database.md](database.md). |

## Security decisions, in one place

- **The raw email is never stored and never sent to the LLM.** Uploads stay in memory (Starlette's spool-to-disk threshold is raised above the upload limit). The judge receives only the evidence table.
- **No URL from an email is ever fetched.** Links are parsed as text. DNS lookups (not URL fetches) happen only when `OFFLINE_MODE=false`, which is off by default, because a DNS query can tell an attacker that their email is being inspected.
- **Excerpts are untrusted data.** They are sanitized, length-capped, and wrapped in `<evidence_table>` tags whose `<` and `>` are escaped. The system prompt tells the model never to follow them. Prompt injection hidden from the reader is a critical finding, so the code safety rule overrides a fooled model.
- **Summaries are templates.** Detector summaries contain only our own words, numbers and brand names. Email text appears only in excerpts.
- **Logs contain ids, counts, timings and our own verdicts**, never email text or addresses. Error codes are stored instead of exception messages, because exception messages could contain pieces of the email.
- **The browser page** sends a strict Content-Security-Policy (no inline scripts, no third-party code) and never renders server text as HTML.

## What changes for production

| Today (local) | Production | What changes in code |
|---|---|---|
| FastAPI background tasks in the web process | Redis (or another queue) + separate worker processes | A new `JobRunner` class, returned from `get_job_runner` in `main.py`. The worker calls `run_analysis_job`. Note: the raw email then sits briefly in the queue; encrypt it and delete it after processing. |
| SQLite file | PostgreSQL | `DATABASE_URL` plus a driver package. Use Alembic migrations instead of `create_all`. |
| No authentication, bound to 127.0.0.1 | Token or SSO login, HTTPS, rate limiting | Fill in `require_api_token` in `main.py`. Put the server behind a reverse proxy. |
| Short built-in suffix and brand lists | Full Public Suffix List and a maintained brand list (both stored locally) | `app/detectors/domains.py` |
| `OFFLINE_MODE=true` | Possibly online DNS checks through a resolver you control | Settings only |
| Local Ollama model | A hosted or larger local model, chosen by measuring accuracy on `examples/` | Settings only |
| Polling every second | Server-sent events or WebSockets, if needed | `frontend/app.js` and one new route |
| Logs to the console | Structured logs plus metrics (job time, judge latency, failure codes) | Logging configuration |
