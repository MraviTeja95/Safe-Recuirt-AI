"""Offline production smoke tests. No external service calls or real user data."""
import io
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image, ImageDraw, ImageFont

_TEMP = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = os.environ.get("SAFE_RECRUIT_TEST_DATABASE_URL") or f"sqlite:///{Path(_TEMP.name) / 'test.sqlite3'}"
os.environ["APP_ENV"] = "production"
os.environ["ACCESS_MODE"] = "accounts"
os.environ["SECRET_KEY"] = "local-smoke-test-secret-unused-in-production"
for key in ("NVIDIA_API_KEY", "GOOGLE_API_KEY", "GOOGLE_CX", "EXTENSION_API_TOKEN", "ENABLE_WHOIS", "ENABLE_LIVE_VERIFICATION"):
    os.environ.pop(key, None)

from app import app, analyze_job_description
from ocr import read_screenshot
from scraping import _public_endpoint
from storage import configure_storage, load_history


def token(client, path):
    resp = client.get(path, base_url="https://localhost")
    return re.search(rb'name="csrf_token" value="([^"]+)"', resp.data).group(1).decode()


class ProductionSmoke(unittest.TestCase):
    def client(self):
        return app.test_client()

    def signup(self, client, username):
        return client.post("/signup", base_url="https://localhost", headers={"Referer": "https://localhost/"}, data={
            "username": username, "password": "test-password-long",
            "confirm_password": "test-password-long", "csrf_token": token(client, "/signup"),
        })

    def test_account_scan_history_restart_and_isolation(self):
        first = self.client()
        self.assertEqual(self.signup(first, "tester_first").status_code, 302)
        text = ("Example company is hiring for a remote data entry job. Apply on WhatsApp. "
                "An upfront registration fee is required. Act now to secure the position.")
        result = first.post("/", base_url="https://localhost", headers={"Referer": "https://localhost/"}, data={
            "job_input": text, "csrf_token": token(first, "/"),
        })
        self.assertEqual(result.status_code, 200)
        self.assertNotIn(b"Traceback", result.data)
        self.assertEqual(len(load_history("tester_first")), 1)
        self.assertEqual(load_history("tester_first")[0]["prediction"], "FAKE")
        other = self.client()
        self.assertEqual(self.signup(other, "tester_second").status_code, 302)
        self.assertEqual(other.get("/api/history", base_url="https://localhost").json, [])
        self.assertEqual(first.get("/dashboard", base_url="https://localhost").status_code, 200)
        configure_storage(Path(_TEMP.name), production=True)
        self.assertEqual(len(load_history("tester_first")), 1)
        self.assertEqual(other.get("/api/stats", base_url="https://localhost").json["total_scans"], 0)
        self.assertEqual(first.get("/api/stats", base_url="https://localhost").json["total_scans"], 1)

    def test_health_and_auth_boundary(self):
        client = self.client()
        self.assertEqual(client.get("/health").json, {"status": "ok"})
        self.assertEqual(client.post("/login", data={"username": "invalid"}).status_code, 400)
        self.assertEqual(client.get("/logout").status_code, 405)
        self.assertEqual(client.post("/api/analyze", json={"text": "Example job description"}).status_code, 404)
        self.assertEqual(client.get("/api/history").status_code, 302)

    def test_normal_job_runs_rule_fallback_without_provider(self):
        posting = ("Example company is hiring a Python developer. This full-time role requires "
                   "software development experience. The salary range is published and candidates "
                   "apply through the company hiring portal. Responsibilities include attending "
                   "reviews, writing tests, and improving Python data tools for other engineers.")
        with patch("app.requests.get", side_effect=AssertionError("unexpected external request")):
            result = analyze_job_description(posting)
        self.assertIn(result["prediction"], {"REAL", "SUSPICIOUS", "FAKE"})
        self.assertEqual(result["engine"], "Rule-based")

    def test_screenshot_ocr_returns_preview_without_writing_uploads(self):
        image = Image.new("RGB", (900, 180), "white")
        font = ImageFont.truetype("DejaVuSans.ttf", 46)
        ImageDraw.Draw(image).text((20, 35), "Hiring Python developer", fill="black", font=font)
        data = io.BytesIO()
        image.save(data, "PNG")
        data.seek(0)
        text, preview = read_screenshot(data, ["hiring"])
        self.assertIn("developer", text.lower())
        self.assertTrue(preview.startswith("data:image/jpeg;base64,"))

    def test_network_policy_pins_vetted_public_address(self):
        with patch("scraping.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 443))]):
            self.assertEqual(_public_endpoint("https://jobs.example.org/roles"), ("jobs.example.org", "8.8.8.8", "/roles"))
        with patch("scraping.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.1.2.3", 443))]):
            with self.assertRaises(ValueError):
                _public_endpoint("https://jobs.example.org/roles")


if __name__ == "__main__":
    unittest.main()
