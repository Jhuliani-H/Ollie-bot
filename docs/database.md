# Database design

SQLite through SQLAlchemy 2.0 (`app/db.py`). By default the database is the file `phish_analyzer.db` in the project folder (set `DATABASE_URL` to change it). The tables are created automatically at startup, and old verdict names in saved reports are updated (see the `reports` table).

**Privacy rule: the raw `.eml` is never stored.** The database holds only:

- status information
- our own template summaries
- sanitized excerpts of at most 200 characters each
- the judge's report

The test `tests/test_db.py::test_raw_email_is_never_stored` checks this directly: it searches the database files, including the SQLite write-ahead log, for a sentence from an uploaded email.

## ER diagram

```mermaid
erDiagram
    analyses ||--o{ evidence_rows : "has 0..n"
    analyses ||--o| reports : "has 0..1"

    analyses {
        VARCHAR(36) id PK "UUID"
        VARCHAR(16) status "queued|parsing|analyzing|judging|done|failed (indexed)"
        DATETIME created_at
        DATETIME finished_at "null until done/failed"
        VARCHAR(64) error "error CODE, null unless failed"
    }

    evidence_rows {
        INTEGER id PK "auto-increment"
        VARCHAR(36) analysis_id FK "-> analyses.id, ON DELETE CASCADE (indexed)"
        INTEGER position "0, 1, 2... keeps table order"
        VARCHAR(8) evidence_id "E01, E02... unique per analysis"
        VARCHAR(16) category "internal|external"
        VARCHAR(64) check_name "e.g. dmarc"
        VARCHAR(16) result "pass|fail|warn|info|unavailable"
        VARCHAR(16) severity "low|medium|high|critical"
        FLOAT confidence "0.0-1.0"
        TEXT summary "our template text"
        VARCHAR(100) location "e.g. header:From"
        TEXT excerpt "sanitized, max 200 chars, nullable"
    }

    reports {
        VARCHAR(36) analysis_id PK,FK "-> analyses.id, ON DELETE CASCADE"
        VARCHAR(32) verdict "phishing|legitimate"
        VARCHAR(16) confidence "high|medium|low"
        TEXT summary
        JSON reasons "[{text, evidence_ids}]"
        TEXT recommended_action
        VARCHAR(32) provider "mock|ollama|openai|anthropic"
        VARCHAR(100) model
        INTEGER rule_score "0-100"
        DATETIME created_at
    }
```

## Tables

### `analyses`: one row per upload

Why it exists: it is the job record. The API creates it with status `queued` before any work starts, so polling works from the first second. The background job moves it through `parsing → analyzing → judging → done` (or `failed`).

| Column | Type | Key / constraint | Notes |
|---|---|---|---|
| `id` | VARCHAR(36) | **PK** | A random UUID. It is hard to guess, which matters once authentication exists. |
| `status` | VARCHAR(16) | NOT NULL, indexed | One of the six statuses |
| `created_at` | DATETIME (tz) | NOT NULL | Upload time (UTC) |
| `finished_at` | DATETIME (tz) | nullable | Set when the status becomes `done` or `failed` |
| `error` | VARCHAR(64) | nullable | An error **code** from `app/errors.py` (e.g. `not_an_email`, `llm_unavailable`). It is never exception text, because that can contain pieces of the email. The API turns the code into a message. |

At startup, any analysis that is not `done` or `failed` is marked `failed` with error `interrupted`. Its raw email existed only in memory, so it can never finish.

**Retention:** analyses whose `created_at` is older than `RETENTION_DAYS` (default 7; `0` keeps them forever) are deleted at startup and whenever an email is uploaded (`AnalysisRepository.delete_older_than`). Their evidence rows and report go with them through `ON DELETE CASCADE`.

**Job cap:** while `MAX_PENDING_ANALYSES` analyses (default 3) are not yet `done` or `failed` (`AnalysisRepository.count_unfinished`), new uploads are refused with `429` and nothing is stored.

### `evidence_rows`: the evidence table, one row per finding

Why it exists: the evidence is the core output. The frontend shows it, and the report's reasons point into it by `evidence_id`. It is saved **before** the judge runs, so if the LLM is unreachable you still get the evidence (status `failed`, error `llm_unavailable`).

| Column | Type | Key / constraint | Notes |
|---|---|---|---|
| `id` | INTEGER | **PK**, auto-increment | Internal row id |
| `analysis_id` | VARCHAR(36) | **FK** → `analyses.id`, ON DELETE CASCADE, indexed | |
| `position` | INTEGER | NOT NULL | Keeps rows in their original order |
| `evidence_id` | VARCHAR(8) | NOT NULL, **UNIQUE (analysis_id, evidence_id)** | `E01`, `E02`, … |
| `category` | VARCHAR(16) | NOT NULL | `internal` / `external` |
| `check_name` | VARCHAR(64) | NOT NULL | Called `check` in the API. Renamed here because CHECK is a reserved word in SQL. |
| `result` | VARCHAR(16) | NOT NULL | `pass` / `fail` / `warn` / `info` / `unavailable` |
| `severity` | VARCHAR(16) | NOT NULL | `low` / `medium` / `high` / `critical` |
| `confidence` | FLOAT | NOT NULL | 0.0–1.0 |
| `summary` | TEXT | NOT NULL | Written by our code from a template |
| `location` | VARCHAR(100) | NOT NULL | e.g. `header:From`, `body:html` |
| `excerpt` | TEXT | nullable | Sanitized email text, at most 200 characters |

### `reports`: the judge's final report (one-to-one with `analyses`)

Why it exists: it holds the verdict shown to the user, after the guardrails have been applied.

| Column | Type | Key / constraint | Notes |
|---|---|---|---|
| `analysis_id` | VARCHAR(36) | **PK** and **FK** → `analyses.id`, ON DELETE CASCADE | Using the FK as the PK enforces "at most one report per analysis" |
| `verdict` | VARCHAR(32) | NOT NULL | `phishing` or `legitimate`, nothing else. Reports saved by earlier versions with `likely_legitimate` or `suspicious` are renamed to `legitimate` / `phishing` at startup (`init_db`), so they still load |
| `confidence` | VARCHAR(16) | NOT NULL | |
| `summary` | TEXT | NOT NULL | |
| `reasons` | JSON | NOT NULL | `[{"text", "evidence_ids"}]` |
| `recommended_action` | TEXT | NOT NULL | |
| `provider`, `model` | VARCHAR | NOT NULL | Which LLM produced it |
| `rule_score` | INTEGER | NOT NULL | 0–100 |
| `created_at` | DATETIME (tz) | NOT NULL | |

**Why `reasons` is JSON and not its own table:** reasons are always read and written together with their report and are never searched on their own. A separate `report_reasons` table (plus a join table for evidence ids) would add three tables' worth of code for no benefit today. If you later need "all reports that cite a DMARC failure", that is the moment to normalize it.

## Relationships

- `analyses` 1 — 0..n `evidence_rows`: no rows while queued or parsing, and none if parsing failed.
- `analyses` 1 — 0..1 `reports`: a report exists only when the status is `done`.
- Deleting an analysis deletes its evidence and report (`ON DELETE CASCADE`). SQLite enforces this only with `PRAGMA foreign_keys=ON`, which `app/db.py` sets on every connection.

## SQLite settings and moving to PostgreSQL

- `PRAGMA journal_mode=WAL`: the polling GET requests can read while a job is writing.
- `PRAGMA secure_delete=ON`: deleted rows (retention) are overwritten with zeros instead of only being marked as free space, so old email excerpts can't be read back from the file. With WAL, older copies of a page can stay in the `-wal` file until SQLite writes it back into the database (automatically every 1,000 pages, and when the server stops).
- `check_same_thread=False`: background jobs use worker threads.
- To move to PostgreSQL, set `DATABASE_URL=postgresql+psycopg://user:password@host/dbname` and install `psycopg`. Then replace `init_db`'s `create_all` with Alembic migrations. No repository code changes.
- Retention runs inside the server (at startup and on each upload), so nothing is deleted while the server is stopped. A production deployment would run it on a schedule instead.
