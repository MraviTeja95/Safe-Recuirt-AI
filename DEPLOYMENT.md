# Deploy Safe Recruit AI

This Docker/Render configuration runs the existing Flask app with Tesseract OCR,
persistent PostgreSQL accounts and scan history, and the rule-based fallback.
It does not import or ship the old development database, uploads, or feedback.
Create new accounts after deployment. A migration of any real legacy records is
separate and should use a private export after reviewing what it contains.

## Render

- Deploy the reviewed deployment branch, not the original main branch. The
  Blueprint defines one Singapore web service on the Free plan, with automatic
  deploys off and a database-backed `/health` endpoint.
- Provision a dedicated PostgreSQL database. A separate Neon Free project in
  Singapore works without a Render persistent disk. Paste its TLS-enabled
  connection URI only into Render's `DATABASE_URL` secret field. The Blueprint
  generates a stable session signing secret.
- The rule-based engine works without credentials. For the AI pipeline, supply
  `NVIDIA_API_KEY` through Render's secrets interface, then verify the account's
  model access. Optionally set `GOOGLE_API_KEY` and `GOOGLE_CX` for company search.
  Domain reachability and WHOIS lookups are opt-in
  (`ENABLE_LIVE_VERIFICATION=1`, `ENABLE_WHOIS=1`).
- Leave `EXTENSION_API_TOKEN` unset until the extension is configured for a
  private deployment. Never package a shared service token into an extension
  distributed to other users.
- Verify signup, login, scan results, screenshot OCR, history, logout, and a
  repeat login after a restart. Review retention and data-handling requirements
  before announcing a production service. The app retains short posting
  excerpts and verdicts, not screenshots. If NVIDIA is enabled, the app tells
  users to redact personal data before external AI analysis.

## Local test

Install `requirements-production.txt` in a virtual environment and install
Tesseract with English language support. Run
`python -m unittest discover -s web_app -p test_production.py`. Tests use an
isolated SQLite database, fake accounts, and no live analysis APIs.
