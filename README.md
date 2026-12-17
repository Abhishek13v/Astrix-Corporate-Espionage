# Person 1 - Ingestion, Integrity & Access/Email Forensics

## What this module does
- Accepts `.csv` authentication logs, `.eml` email files, and `.json` normalized events.
- Calculates a SHA-256 hash for each uploaded original artifact.
- Preserves a copy in `evidence/` and marks that copy read-only.
- Parses authentication and email evidence into events.
- Flags off-hours authentication, repeated failed logins, and risky email wording.
- Provides API endpoints to view events, alerts, artifact hashes, and verify evidence integrity.

> This is a checkpoint prototype. Keyword-based email alerts and simple login rules are indicators for review, not proof of malicious activity. The sample data is fictional. Use only evidence you are authorized to examine.

## Run in VS Code (Windows)
1. Open this `backend` folder in VS Code.
2. Open Terminal -> New Terminal.
3. Create a virtual environment:
   ```powershell
   python -m venv .venv
   ```
4. Activate it:
   ```powershell
   .venv\Scripts\activate
   ```
5. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
6. Start the API:
   ```powershell
   uvicorn app.main:app --reload
   ```
7. Open `http://127.0.0.1:8000/docs` in your browser.

## Test it
- In `/ingest`, choose `backend/samples/auth_logs.csv` and click Execute.
- Upload `backend/samples/suspicious_email.eml` too.
- Use `/events` to view parsed events.
- Use `/alerts` to view detection alerts.
- Use `/artifacts` to get the artifact ID and stored SHA-256.
- Send that ID to `/verify/{artifact_id}` to verify the stored copy.

## CSV format
The authentication CSV needs these headers:
`timestamp,user,ip,action,status`

Use ISO timestamps, e.g. `2026-12-17T09:15:00+05:30`.
The status should normally be `success` or `failed`.

## JSON format
A JSON upload must be a list of normalized events. Each event should use:
`event_id, timestamp, actor_user, actor_ip, source_type, target_resource, action, payload, risk_flags`

## Important notes
- Evidence copies are never edited by this application. For stronger forensic chain-of-custody controls in a production system, use access-controlled storage, audit logging, and a separately protected manifest.
- The prototype stores parsed events in memory, so they reset when the server restarts. The evidence files and hash manifest remain on disk.
- The current rules are intentionally simple and should be tuned to your team's agreed event schema and policy.
