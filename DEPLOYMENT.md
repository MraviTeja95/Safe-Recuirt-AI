# Deploy Safe Recruit AI

This Docker/Render configuration runs the existing Flask app with Tesseract OCR,
a login-free scanner, and rule-based analysis. Guest scans run without a database and are not saved.
It does not import or ship the old development database, uploads, or feedback.
The default guest mode hides legacy accounts and history without deleting records. Set `ACCESS_MODE=accounts` and a private `DATABASE_URL` only if restoring the private account-based experience. A legacy-data migration should use a reviewed private export.

## Render

- Deploy the reviewed deployment branch, not the original main branch. The
  Blueprint defines one Singapore web service on the Free plan, with automatic
  deploys off and a `/health` endpoint (checks PostgreSQL only in account mode).
- For optional account mode, provision a dedicated PostgreSQL database. A separate Neon Free project in
  Singapore works without a Render persistent disk. Paste its TLS-enabled
  connection URI only into Render's `DATABASE_URL` secret field. The Blueprint
  generates a stable session signing secret.
- The rule-based engine needs no credentials. To enable optional NVIDIA AI
  for guest scans, set `NVIDIA_API_KEY` using the host’s secret interface and
  set `ENABLE_GUEST_NVIDIA=1` and `NVIDIA_MODEL` to a model confirmed available to
  the key on the NVIDIA endpoint. There is no hardcoded default.
  `NVIDIA_FALLBACK_MODEL` is optional.
  The earlier Llama 3.1 endpoints are deprecated on NVIDIA’s free API.
  The Analyze form lets each visitor opt in before sending an excerpt to NVIDIA.
  Test with a synthetic post and check that the report names the NVIDIA model.
  Do not assume that free hosting includes NVIDIA usage; verify provider limits separately.
- Leave `EXTENSION_API_TOKEN` unset until the extension is configured for a
  private deployment. Never package a shared service token into an extension
  distributed to other users.
- Verify direct guest access, scan results, and screenshot OCR. If running
  account mode, also verify login, private history, and logout. Review retention and data-handling requirements
  before announcing a production service. The app retains short posting
  excerpts and verdicts, not screenshots. If NVIDIA is enabled, the app tells
  users to redact personal data before external AI analysis.

## Local test

Install `requirements-production.txt` in a virtual environment and install
Tesseract with English language support. Run
`python -m unittest discover -s web_app -p test_production.py`. Tests use an
isolated SQLite database, fake accounts, and no live analysis APIs. For guest
mode, separately run `python -m unittest discover -s web_app -p test_guest.py`.

## Alternative free web host

The root Dockerfile runs the Flask app with Tesseract and binds to `PORT`
(default `10000`). On Koyeb, use the repo’s deployment branch, Dockerfile
builder, port 10000, and the HTTP `/health` check. Choose the Free instance
explicitly and check the signup/billing terms before proceeding. Guest mode
does not require Neon; to keep optional account data, reuse the existing Neon
database through the new host’s secret interface. Set a new secure
`SECRET_KEY` and `APP_ENV=production`. Verify the new URL before switching
links or stopping the existing Render service.
