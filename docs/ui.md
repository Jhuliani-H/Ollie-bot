# UI wireframes

> **Note:** these screens describe the small test page that was built first, before the Chrome extension. That page is **not in the repository**; the real user interface is now the Ollie side panel in `ollie-chrome-extensio/`. The sketches are kept as a reference for the states any interface needs: one screen per analysis status, and excerpts and all other server text shown as plain text, never as HTML, because excerpts are written by the attacker.

One page (`frontend/index.html`) served at http://localhost:8000/. It is plain HTML, CSS and JavaScript with no build step. `frontend/app.js` shows one of four views at a time. Light and dark mode follow the operating system.

## 1. Empty upload screen

```
+--------------------------------------------------------------------------+
| Phishing Email Analyzer                                  [ runs locally ] |
+--------------------------------------------------------------------------+
|                                                                          |
|  Check a suspicious email                                                |
|  Save the email as an .eml file (in most mail apps: "Download message"   |
|  or "Save as"), then upload it here. The email is read on this computer; |
|  only a table of findings is sent to the AI judge.                       |
|                                                                          |
|  +- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +  |
|  |                     Drop an .eml file here                         |  |
|  |               or click to choose one (max 10 MB)                   |  |
|  |                  invoice-overdue.eml (24 KB)    <- once chosen     |  |
|  +- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +  |
|                                                                          |
|  [ Analyze ]   <- disabled until a file is chosen                        |
|                                                                          |
+--------------------------------------------------------------------------+
        Never click links in a suspicious email. This tool never opens them either.
```

## 2. Uploading / progress

The current step comes from the `status` field of `GET /v1/analyses/{id}`, polled every second.

```
+--------------------------------------------------------------------------+
| Phishing Email Analyzer                                  [ runs locally ] |
+--------------------------------------------------------------------------+
|  Analyzing invoice-overdue.eml                                           |
|                                                                          |
|   (*) Uploading                              <- done (green dot)         |
|   (*) Waiting in line                        <- status "queued"          |
|   (*) Reading the email                      <- status "parsing"         |
|   (o) Running the checks                     <- CURRENT: bold + spinner  |
|   ( ) AI judge reviewing the evidence        <- status "judging"         |
|                                                                          |
|  12 s elapsed. A local AI model can take a minute.                       |
+--------------------------------------------------------------------------+
```

## 3. Result view

```
+--------------------------------------------------------------------------+
| Phishing Email Analyzer                                  [ runs locally ] |
+--------------------------------------------------------------------------+
|  +--------------+                                                        |
|  |  PHISHING    |   <- badge: red = phishing, green = legitimate         |
|  +--------------+                                                        |
|  Confidence: high  ·  Rule score: 100/100                                |
|                                                                          |
|  The sender's domain imitates PayPal with look-alike letters, the        |
|  message pressures you to verify your account, and DMARC failed.         |
|                                                                          |
|  +--------------------------------------------------------------------+  |
|  | What to do: Do not click any links. Delete the email and report it. |  |
|  +--------------------------------------------------------------------+  |
+--------------------------------------------------------------------------+
|  Why                                                                     |
|   • The sender domain uses a Cyrillic letter to imitate PayPal  [E09]    |
|   • Urgent threat to close the account + credential request    [E17]     |
|   • DMARC failed for the From domain                       [E03] [E01]   |
|                     clicking a chip opens the table at that row ^        |
+--------------------------------------------------------------------------+
|  > Evidence table (20 checks)              <- collapsed <details> by     |
|                                               default; click to expand   |
|  +-----+-------------------+--------+--------+-----+-----------+--------+ |
|  | ID  | Check             | Result | Sever. |Conf.| Summary   |Excerpt | |
|  +-----+-------------------+--------+--------+-----+-----------+--------+ |
|  | E01 | spf (external)    | fail   | medium | 0.90| SPF failed|        | |
|  | E09 | idn_homograph     | fail   |critical| 0.95| The sen...|xn--p...| |
|  | E11 | url_tricks        | pass   | low    | 0.85| Checked...|        | |
|  | ... |  fail rows tinted red, warn rows tinted amber                  | |
|  +-----+-------------------+--------+--------+-----+-----------+--------+ |
|                                                                          |
|  Judged by ollama / qwen3:8b. Excerpts are text from the email itself;   |
|  treat them as untrusted.                                                |
|  [ Analyze another email ]                                               |
+--------------------------------------------------------------------------+
```

## 4. Error view

Shown for upload errors (wrong file type, too large, empty), analysis failures (`status: "failed"`), lost connection, or a 15-minute timeout. If the checks finished before the failure (for example, the LLM was unreachable), the evidence table is offered too.

```
+--------------------------------------------------------------------------+
| Phishing Email Analyzer                                  [ runs locally ] |
+--------------------------------------------------------------------------+
|  Something went wrong                     <- red heading                 |
|                                                                          |
|  The AI judge could not be reached. Check that the LLM provider is       |
|  running and configured.                                                 |
|  Error code: llm_unavailable                                             |
|                                                                          |
|  > The checks did finish: show the evidence table   <- only if evidence  |
|                                                                          |
|  [ Try again ]   <- back to the upload screen                            |
+--------------------------------------------------------------------------+
```

## Safety notes for the UI

- Every value from the server is inserted with `textContent`, never `innerHTML`. Excerpts are attacker-written, and HTML inside them must stay plain text. (`tests/test_api.py` checks that `app.js` never uses `innerHTML`.)
- The server's Content-Security-Policy allows only our own scripts and styles. There are no inline scripts and no third-party code.
- No link from an email is ever rendered as a clickable link.
