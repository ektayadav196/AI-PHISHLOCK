# PHISHLOCK – Full website prototype

## Features included
- Responsive website with scanner, scan history and admin-style dashboard.
- Paste sender, subject and email body.
- Upload `.txt` or `.eml` (up to 2 MB).
- Extract text/plain email body and attachment metadata from `.eml`.
- Heuristic phishing checks: urgency, credential requests, prize bait, payment pressure.
- Static URL inspection without opening links.
- Sender / Reply-To / Return-Path mismatch checks.
- Reads SPF/DKIM/DMARC failure indicators if present in the supplied Authentication-Results header.
- Attachment filename, MIME type, size and SHA-256 hash reporting; risky extension warnings.
- Explainable risk score and recommendation.
- SQLite scan history and feedback.
- PDF scan report download.
- Simple admin summary dashboard.

## Run on Windows
1. Install Python 3.10 or newer.
2. Extract this ZIP.
3. Open a terminal in the extracted `PHISHLOCK_full_website` folder.
4. Run:
   ```bash
   py -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   python app.py
   ```
5. Open `http://127.0.0.1:5000`.

## Run on macOS/Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Then open `http://127.0.0.1:5000`.

## Important scope and security notes
This is a local educational prototype, not a production mail security gateway and not a trained ML detector. It uses transparent heuristic rules. It does not connect to Gmail/Outlook, inspect your inbox, fetch threat-intelligence reputation, detonate files, or visit links. It cannot guarantee an email is safe. SPF/DKIM/DMARC results are only read from headers if included in an uploaded `.eml`; this app does not independently authenticate the sender.

Attachments are never executed or extracted to disk; only metadata and SHA-256 hashes are inspected. File extension checks are weak signals, not malware verdicts.

Before public deployment, add login/authentication, CSRF protection, rate limiting, secure secret configuration, HTTPS, privacy/retention controls, malware-scanning integration in an isolated environment, domain reputation API integration, trained and evaluated ML model, automated tests, and production WSGI hosting. Do not expose Flask debug mode to the internet.
