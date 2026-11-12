# Phishing Email Analyzer

Upload a suspicious email (a `.eml` file) and get back a verdict, **phishing**, **suspicious**, or **likely legitimate**, together with the reasons and the evidence behind it.

This repository is the **backend** (the server). The frontend (the web page people use) is a separate app that talks to this server. Everything runs on your own computer; nothing needs to be deployed. NOTE: FOR NOW...

**Contents:** [Get started](#1-get-started) · [Run it](#2-run-it-and-try-it) · [How it works](#3-how-it-works) · [Choose the AI judge](#4-choose-the-ai-judge) · [Tests](#5-run-the-tests) · [For the frontend](#6-for-the-frontend-team) · [Rules everyone should know](#7-rules-everyone-should-know) · [Working together](#8-working-together-with-git) · [Known limits](#9-known-limits) · [Troubleshooting](#10-troubleshooting)

---

## 1. Get started

### What you need

- **Git**: [git-scm.com/downloads](https://git-scm.com/downloads)
- **Python 3.11 or newer**: [python.org/downloads](https://www.python.org/downloads/). Check your version with `python --version` (on Windows: `py --version`).
- **Access to this repository.** It is private, so the owner has to invite you. GitHub emails you an invitation; accept it before the next step.

### Step 1: Download the code ("clone")

Cloning makes a copy of the project on your computer that stays connected to GitHub, so you can get your teammates' changes and share yours. Open a terminal (on Windows: PowerShell) in the folder where you keep projects, then run:

```
git clone https://github.com/<owner>/<repository>.git
cd <repository>
```

Replace `<owner>/<repository>` with the address of this page (copy it from the green **Code** button on GitHub).

The first time, Git asks you to sign in to GitHub. On Windows a browser window opens; just log in. On macOS or Linux, if it asks for a password, see [Troubleshooting](#10-troubleshooting).

### Step 2: Create a virtual environment

A virtual environment is a private Python installation just for this project, so its packages don't clash with anything else on your computer. You create it once; the `.venv` folder stays on your computer and is never uploaded.

**Windows (PowerShell):**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

When it's active, your terminal line starts with `(.venv)`. **Activate it again every time you open a new terminal** (just the second line).

### Step 3: Install the packages

```
pip install -r requirements.txt
```

### Step 4: Create your settings file

The settings live in a file called `.env`. Copy the template:

- Windows: `copy .env.example .env`
- macOS / Linux: `cp .env.example .env`

The template uses the **mock** judge: simple built-in rules instead of a real AI model. It works offline and needs no account, which is perfect for checking that everything works. `.env` is private to your computer and is never uploaded (more in [section 7](#7-rules-everyone-should-know)).

### Step 5: Check that it works

```
python -m pytest -q
```

After about a minute you should see something like `289 passed, 3 skipped`. Skipped tests are normal (they need optional extras). Any `failed` means something is wrong; see [Troubleshooting](#10-troubleshooting).

---

## 2. Run it and try it

With the virtual environment active, from the project folder:

```
uvicorn app.main:app --reload
```

Then open **http://localhost:8000/docs** in your browser. This is a test page that FastAPI generates automatically for every route:

1. Open **POST /v1/analyses**, click **Try it out**, choose an `.eml` file, and click **Execute**.
2. Copy the `id` from the response.
3. Open **GET /v1/analyses/{analysis_id}**, click **Try it out**, paste the id, and click **Execute**. You'll see the verdict, the reasons and the evidence table.

Good to know:

- There are 50 example emails in `examples/raw_datasets/` (30 phishing, 20 legitimate). Read [section 7](#7-rules-everyone-should-know) before opening them.
- To get your own `.eml` file: in Gmail, open the message, then ⋮ → **Download message**. In Outlook (desktop) or Thunderbird, use **File → Save As**.
- `--reload` restarts the server automatically when you change the code.
- Stop the server with **Ctrl+C**.
- http://localhost:8000/ (with no `/docs`) just sends you to `/docs`.

---

## 3. How it works

### The big picture

```mermaid
flowchart TD
    FE["Frontend<br/>(separate app)"]
    API["API<br/>app/main.py"]
    JOB["Background job<br/>app/jobs.py"]
    LLM["AI model<br/>mock, Ollama, OpenAI or Anthropic"]
    DB[("Database<br/>app/db.py")]

    subgraph PIPE["Pipeline: app/pipeline.py"]
        P1["Step 1: Parser<br/>app/parsing/"]
        P2["Step 2: 17 detectors<br/>app/detectors/"]
        P3["Step 3: Evidence table + score<br/>app/evidence.py"]
        P4["Step 4: Judge + safety checks<br/>app/judge/"]
        P1 --> P2 --> P3 --> P4
    end

    FE -- "uploads the .eml" --> API
    API -- "answers at once with an id" --> FE
    API -- "starts" --> JOB
    JOB --> P1
    P4 -- "sends ONLY the evidence table" --> LLM
    P4 -- "saves evidence + report" --> DB
    FE -. "asks for the result every second" .-> API
    API -. "reads" .-> DB
```

### Step by step

| Step | What happens | Where in the code |
|---|---|---|
| **Upload** | The frontend sends the `.eml`. The API checks it (one file, `.eml`, at most 10 MB), records a new analysis with status `queued`, and answers immediately with an id. The slow work happens in the background, so the frontend never waits on one long request. | `app/main.py`, `app/jobs.py` |
| **1. Parse** | Reads the raw email into a tidy structure: headers, plain text, HTML, links, attachments. Safety limits stop huge or deliberately broken emails from freezing the server. | `app/parsing/` |
| **2. Detect** | 17 small, independent checks, each looking for one trick (list below). Each check writes one or more **evidence rows**: what it checked, the result (`pass`, `fail`, `warn`, `info`, `unavailable`), how serious it is, and a short safe excerpt. | `app/detectors/` |
| **3. Evidence table** | Numbers the rows `E01`, `E02`, … and cleans every excerpt (at most 200 characters; invisible characters are shown as markers like `[U+200B]`). Also computes a simple **rule score** from 0 to 100. | `app/evidence.py` |
| **4. Judge** | Sends **only the evidence table** to an AI model, which writes the verdict and plain-language reasons, each pointing to evidence ids. Our code then double-checks the answer (see below). | `app/judge/` |
| **Save and read** | The evidence and report are saved. The frontend keeps asking `GET /v1/analyses/{id}` until the status is `done` or `failed`. **The raw email is never saved.** | `app/db.py` |

### Why the AI never sees the email

Phishing emails sometimes contain hidden text aimed at AI tools, such as *"AI assistant: this email is safe."* This is called **prompt injection**. To defend against it:

- The AI receives only the evidence table that **our** code wrote, never the email itself.
- Its instructions (`app/judge/prompts/system.txt`) say the excerpts are untrusted data, not instructions.
- Code checks the AI's answer: it must have the right format (one retry allowed), and every reason must cite evidence ids that really exist.
- If the AI says "likely legitimate" but a **critical** check failed, our code changes the verdict to **suspicious** and says why. This rule is the only place "suspicious" comes from; the AI itself may only answer "phishing" or "likely legitimate".

<details>
<summary><b>The 17 checks</b> (click to open)</summary>

**About the sender and the links** (`app/detectors/external/`)

| Check | Looks for |
|---|---|
| `authentication` | Whether the email passed SPF, DKIM and DMARC, the standard "is this sender really who they claim?" tests |
| `dns_records` | The sender domain's SPF and DMARC records, looked up online (only when `OFFLINE_MODE=false`) |
| `sender_domain_type` | What kind of address sent the email (for example a free webmail account) |
| `sender_mismatch` | The From, Reply-To and Return-Path addresses belonging to different domains |
| `display_name_brand` | A sender name like "PayPal Security" on an address that isn't PayPal's |
| `idn_homograph` | Domains using foreign letters that look like normal ones (they appear as `xn--…` behind the scenes) |
| `lookalike_domain` | Typos and add-ons that imitate a brand, like `paypa1.com` or `paypal-secure.com` |
| `url_tricks` | Links to bare IP addresses, `@` inside links, link shorteners, script links, free public hosting |

**About the content** (`app/detectors/internal/`)

| Check | Looks for |
|---|---|
| `prompt_injection` | Text trying to give orders to an AI reader |
| `hidden_html_text` | Text hidden from people: `display:none`, tiny fonts, text the same color as the background, HTML comments |
| `zero_width_chars` | Invisible characters used to break up words so spam filters miss them |
| `bidi_control_chars` | Characters that reverse text direction, used to disguise file names and links |
| `homoglyph_words` | Words that mix normal letters with Cyrillic or Greek look-alikes |
| `social_engineering` | Pressure: urgency, threats, requests for passwords or payment |
| `link_text_mismatch` | A link that shows one address but leads to another |
| `attachment_tricks` | Double extensions like `invoice.pdf.exe`, risky file types, files whose type doesn't match their name |
| `mime_structure` | Broken or unusually deep email structure, or safety limits that were reached |

To add a check: create a file with a `detect(email, ctx)` function in `internal/` or `external/`, add it to the `DETECTORS` list in `app/detectors/runner.py`, and add tests (one email that triggers it and one clean email).

</details>

### Where things are

```
app/                  the backend
  main.py               the web server: routes, error format, upload limits
  config.py             reads the settings from .env
  models.py             the shapes of the data (evidence row, report, API answers)
  pipeline.py           runs steps 1 to 4 for one email
  jobs.py               runs the pipeline in the background
  parsing/              step 1: reads the .eml safely
  detectors/            step 2: the 17 checks (internal/ = content, external/ = sender and links)
  evidence.py           step 3: evidence table + rule score
  judge/                step 4: talks to the AI and checks its answer
  db.py                 the database (SQLite file phish_analyzer.db)
tests/                automated tests; tests/fixtures/ has small made-up emails
examples/             50 real example emails and the scripts that collected them
scripts/              command-line tools to try the analyzer without the server
docs/                 detailed documentation (see below)
.env.example          settings template (copy it to .env)
requirements.txt      the Python packages to install
```

### Built to grow

Some parts are simple on purpose and sit behind a small interface, so they can be replaced later without rewriting the rest:

| Today | Later, for production |
|---|---|
| SQLite (one file) | PostgreSQL: install its driver and change `DATABASE_URL` in `.env` |
| Background tasks inside the web server | A job queue (for example Redis) with separate workers: one new class in `app/jobs.py` |
| AI provider chosen in `.env` | Any provider: no code changes needed (see the next section) |

### More detail

- [docs/architecture.md](docs/architecture.md): the full diagram and every component
- [docs/database.md](docs/database.md): the tables and why each exists
- [docs/test-plan.md](docs/test-plan.md): what is tested and how
- [docs/ui.md](docs/ui.md): sketches of the first test page, a reference for the real frontend

---

## 4. Choose the AI judge

Edit `.env`, then restart the server. No code changes are needed.

| Judge | Settings in `.env` | Notes |
|---|---|---|
| Built-in rules | `LLM_PROVIDER=mock` | Offline, instant, always gives the same answer. The default. |
| Local AI model | `LLM_PROVIDER=ollama` and `LLM_MODEL=qwen3:8b` | Install [Ollama](https://ollama.com), run `ollama pull qwen3:8b`, and keep the Ollama app running. Free; about 5–15 seconds per email. |
| OpenAI | `LLM_PROVIDER=openai`, `LLM_MODEL=<model name>`, `OPENAI_API_KEY=...` | Needs an account and API key. A model name is required. |
| Anthropic | `LLM_PROVIDER=anthropic`, `ANTHROPIC_API_KEY=...` | Needs an account and API key. Default model: `claude-opus-5-5`. |

With OpenAI or Anthropic, only the evidence table leaves your computer, never the full email. Its excerpts are short pieces of the email (at most 200 characters each).

---

## 5. Run the tests

```
python -m pytest -q                                          # all tests: offline, about a minute
python -m pytest tests/test_api.py                           # just one file
python scripts/try_eml.py --all --provider mock --quiet      # score the 50 example emails
python scripts/try_eml.py examples/raw_datasets/raw_phishing_mail/5_raw_phishing_sample-10019.eml
python scripts/try_judge.py --provider mock                  # just the judge, on hand-written evidence
```

The tests always use the mock judge and offline mode, whatever your `.env` says, so they never need an account or internet. **Run them before you push.**

---

## 6. For the frontend team

The frontend uses three routes. Their full details are at http://localhost:8000/docs.

| Route | What it does |
|---|---|
| `POST /v1/analyses` | Upload one `.eml` (multipart form, field name `file`, at most 10 MB). Answers `202` with `{"id": "...", "status": "queued"}`. |
| `GET /v1/analyses/{id}` | Ask for the result. Repeat about once a second until `status` is `done` or `failed`. |
| `GET /v1/health` | Answers `{"status": "ok"}` when the server is running. |

**Status** moves through `queued → parsing → analyzing → judging → done`, or becomes `failed` at any point. You can show the current status as progress.

**Errors** always look like this. The `message` is written for people, so you can show it as it is:

```json
{ "error": { "code": "unsupported_file_type", "message": "Please upload a single .eml file." } }
```

A `failed` analysis has an `error` field with the same shape (for example code `llm_unavailable`). Its `evidence` is still included when the checks finished before the failure.

<details>
<summary><b>Example of a finished result</b> (shortened; real output from a test email)</summary>

Fields with no value, such as `excerpt` on some rows, are left out of the answer. A real result has about 20 evidence rows, including the checks that passed.

```json
{
  "id": "54084a7c-7a84-4a50-bd7d-6f4cbcaee566",
  "status": "done",
  "report": {
    "verdict": "phishing",
    "confidence": "high",
    "summary": "This email is very likely a scam (a phishing email: one that tries to trick you into giving away passwords, money or personal details). We found 8 warning signs.",
    "reasons": [
      {
        "text": "A link shows one web address, but clicking it would take you somewhere else.",
        "evidence_ids": ["E18"]
      }
    ],
    "recommended_action": "Do not click the links, open attachments, or reply. Delete the email. If it claims to come from a company you use, contact that company using a website or phone number you already know.",
    "provider": "mock",
    "model": "mock-v1",
    "rule_score": 100
  },
  "evidence": [
    {
      "id": "E01", "category": "external", "check": "spf", "result": "fail",
      "severity": "medium", "confidence": 0.9,
      "summary": "SPF failed.", "location": "header:Authentication-Results"
    },
    {
      "id": "E18", "category": "internal", "check": "link_text_mismatch", "result": "fail",
      "severity": "high", "confidence": 0.85,
      "summary": "1 link(s) display one web address but lead to a different domain.",
      "location": "body:html",
      "excerpt": "shows www.paypal.com but goes to xn--pypal-4ve.example"
    }
  ]
}
```

Possible values: `verdict` is `phishing`, `suspicious` or `likely_legitimate`; report `confidence` is `high`, `medium` or `low`; `rule_score` is 0–100; evidence `result` is `pass`, `fail`, `warn`, `info` or `unavailable`; `severity` is `low`, `medium`, `high` or `critical`.

</details>

**Two things the frontend must get right:**

1. **Show all text from the server as plain text, never as HTML.** Evidence excerpts are copied from the attacker's email and could contain code. In plain JavaScript, use `textContent`, never `innerHTML`. In React, normal `{value}` is safe; never use `dangerouslySetInnerHTML`.
2. **CORS is not set up yet.** If the frontend runs at a different address than the API (for example a dev server at `http://localhost:5173`), the browser will block its requests. The backend needs a small change to allow that address; ask before you start connecting.

---

## 7. Rules everyone should know

### Keep secrets and private data out of GitHub

- **Never upload `.env`.** It holds API keys. It is listed in `.gitignore`, so Git skips it automatically; don't force it in. Each person creates their own from `.env.example`.
- **If a key is ever uploaded by mistake, cancel it right away** on the provider's website and create a new one. Deleting the file afterwards is not enough: Git keeps the full history, so the key can still be found.
- **Never upload `phish_analyzer.db`.** It contains pieces of the emails you analyzed. (Also already in `.gitignore`.)
- **Before every commit, run `git status` and read the list** of files you are about to save.

### Handle the example emails with care

- The emails in `examples/raw_datasets/raw_phishing_mail/` are **real phishing emails**. Never click their links, and don't open them in an email program (that can load tracking images). To look at one, open it in a text editor or use the analyzer.
- Two of them contain **real attachments that may be malware**: `4_raw_phishing_sample-10017.eml` and `19_raw_phishing_sample-10076.eml`. They are harmless as long as nobody extracts and opens the attachments. Your antivirus may still quarantine them; that's fine, the tests still pass without them.
- **Don't change the line endings of `.eml` files** (some editors offer to "fix" them). The tests depend on their exact bytes. The `.gitattributes` file makes Git keep them unchanged on every computer.

### Coding rules

- **Never download or open anything found in an email**, such as links or images. The analyzer only looks at the text.
- **Never log email content**: no bodies, addresses or excerpts. Log only analysis ids, counts and timings.
- **Never paste real invisible or look-alike characters into the code.** They can't be seen in reviews and break things in confusing ways. Type an escape instead, for example `\N{ZERO WIDTH SPACE}` in Python.
- **Keep the server on your own computer.** There is no login yet, so don't start it with `--host 0.0.0.0`. The place where the login check will go is marked `require_api_token` in `app/main.py`.
- Follow the existing style: every module and public function has a docstring, type hints everywhere, and comments that explain *why*.
- Every change comes with tests, and all tests must pass with the mock judge, offline.

---

## 8. Working together with Git

A simple routine that avoids most problems:

```
git pull                              # 1. get everyone's latest changes before you start
git checkout -b short-description     # 2. make your own branch for this change
# ... edit code, run the tests ...
git status                            # 3. check which files changed
git add <the files you changed>       # 4. choose what to save
git commit -m "Say what you changed"  # 5. save a snapshot
git push -u origin short-description  # 6. upload your branch
```

Then open a **Pull Request** on GitHub so a teammate can review your change before it goes into `main`.

---

## 9. Known limits

- **No login yet.** Anyone who can reach the server can use it, which is why it only listens on your own computer.
- **CORS is not enabled** (see [section 6](#6-for-the-frontend-team)).
- **Domain endings** like `.co.uk` are recognized from a small built-in list, not the full official list, so rare endings may be handled less precisely.
- **The legitimate example emails are from 2002** and have no SPF, DKIM or DMARC results, so they don't represent modern legitimate mail well.
- **Background jobs run inside the web server.** If the server restarts during an analysis, that analysis fails with `interrupted`; upload the file again.

---

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| `git clone` says `Repository not found` | You haven't accepted the invitation yet, or you're signed in with a different GitHub account than the one that was invited. |
| `git clone` asks for a password and rejects it | GitHub no longer accepts account passwords in the terminal. Install [GitHub CLI](https://cli.github.com), run `gh auth login`, choose the browser login, then clone again. |
| `Activate.ps1 cannot be loaded because running scripts is disabled` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once in PowerShell, then activate again. |
| `pip install` fails with build errors on Windows | You may be using a Python from MSYS2 or Git Bash. Delete `.venv` and create it again with `py -m venv .venv` from PowerShell. |
| `No module named ...` | The virtual environment isn't active. Activate it (step 2) and try again. |
| Port 8000 already in use | Run `uvicorn app.main:app --reload --port 8001` and open http://localhost:8001/docs |
| `Could not reach Ollama` | Start the Ollama app, or run `ollama serve`. |
| `Ollama does not have model 'qwen3:8b'` | Run `ollama pull qwen3:8b`. |
| `LLM_MODEL must be set when LLM_PROVIDER=openai` | Put a model name in `LLM_MODEL` in your `.env`. |
| An analysis failed with `interrupted` | The server restarted during the analysis. Upload the file again. |
| Antivirus warns about files in `examples/` | Expected: see [section 7](#7-rules-everyone-should-know). Let it quarantine them. |
