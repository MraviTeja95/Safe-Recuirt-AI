"""Guest web flow; do not open a database or contact an AI provider."""
import io
import json
import os
import re
import unittest
from unittest.mock import patch

from PIL import Image, ImageDraw, ImageFont

os.environ.update(APP_ENV="production", ACCESS_MODE="guest",
                  SECRET_KEY="guest-tests-only-not-a-production-secret",
                  DATABASE_URL="unused://",
                  NVIDIA_API_KEY="not-a-real-provider-key")
for name in ("ENABLE_GUEST_NVIDIA", "ENABLE_GUEST_COMPANY_SEARCH", "ENABLE_LIVE_VERIFICATION", "ENABLE_WHOIS"):
    os.environ.pop(name, None)

from app import app, get_nvidia_client

BASE = "https://localhost"
TEXT = ("Example company is hiring for a remote job. Apply on WhatsApp. "
        "An upfront registration fee is required. Act now to secure the position.")


class GuestScanner(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.form = self.client.get("/", base_url=BASE)
        self.token = re.search(rb'name="csrf_token" value="([^"]+)"', self.form.data).group(1).decode()

    def scan(self, values):
        return self.client.post("/", base_url=BASE, headers={"Referer": BASE+"/"},
                                data={"csrf_token": self.token, **values})

    def assert_report_data(self, response, expected_verdict):
        """The clipboard payload and visible result must use the same values."""
        match = re.search(rb'<script id="jobData" type="application/json">([\s\S]*?)</script>', response.data)
        self.assertIsNotNone(match)
        data = json.loads(match.group(1))
        self.assertEqual(data["verdict"], expected_verdict)
        self.assertEqual(data["category"], expected_verdict)
        self.assertIn(data["verdict"].encode(), response.data)
        self.assertIn(f'{data["risk"]}/100'.encode(), response.data)
        self.assertEqual(data["analysis_engine"], "Rule-based")
        self.assertIn(b"Rule-based", response.data)
        self.assertTrue(data["reasons"])
        self.assertTrue(data["suggestions"])
        self.assertTrue(data["final_advice"])
        return data

    def test_open_scanner_and_hide_unavailable_account_and_extension_controls(self):
        self.assertEqual(self.form.status_code, 200)
        self.assertEqual(self.form.headers["Referrer-Policy"], "same-origin")
        self.assertIn(b'id="jobForm"', self.form.data)
        self.assertNotIn(b'id="floatingMenu"', self.form.data)
        self.assertNotIn(b"chrome_extension.zip", self.form.data)
        for path in ("/login", "/signup"):
            r = self.client.get(path, base_url=BASE)
            self.assertEqual((r.status_code, r.location), (302, "/"))
        for path in ("/history", "/dashboard", "/api/history", "/api/stats"):
            self.assertEqual(self.client.get(path, base_url=BASE).status_code, 404)
        self.assertIsNone(get_nvidia_client())
        self.assertEqual(self.client.get("/health", base_url=BASE).json, {"status":"ok"})

    def test_text_scan_returns_result_without_saving_anything(self):
        with patch("app.save_scan", side_effect=AssertionError("guest storage attempted")):
            r = self.scan({"job_input":TEXT + " </script> test marker."})
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Analysis results", r.data)
        self.assertIn(b'"prediction": "FAKE"', r.data)
        self.assertNotIn(b'id="feedbackCard"', r.data)
        data = self.assert_report_data(r, "High risk")
        self.assertIn("</script> test marker.", data["original_text"])

    def test_ai_opt_in_is_off_by_default_and_reports_the_actual_engine(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        fake_client = Mock()
        fake_client.chat.completions.create.return_value = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(
                content='{"risk": 19, "reasons": ["No stated fee."]}'
            ))]
        )
        ordinary = "Example library is hiring a library assistant. The job includes shelving and supporting readers. Apply on our official careers page."
        with patch.dict(os.environ, {"ENABLE_GUEST_NVIDIA": "1", "NVIDIA_MODEL": "test/model"}), patch("app.get_nvidia_client", return_value=fake_client) as provider:
            form = self.client.get("/", base_url=BASE)
            self.assertIn(b'name="use_nvidia" value="1"', form.data)
            self.assertNotIn(b'name="use_nvidia" value="1" checked', form.data)
            self.assertIn(b"Rule-based", self.scan({"job_input": ordinary}).data)
            provider.assert_not_called()
            self.assertIn(b"NVIDIA AI", self.scan({"job_input": ordinary, "use_nvidia": "1"}).data)
            provider.assert_called_once()

    def test_link_and_screenshot_still_work_without_an_account(self):
        with patch("app.scrape_url_text", return_value=TEXT) as scrape:
            r = self.scan({"job_input":"https://jobs.example.org/role"})
        scrape.assert_called_once_with("https://jobs.example.org/role")
        self.assertIn(b"Analysis results", r.data)
        img = Image.new("RGB", (1300, 300), "white")
        ImageDraw.Draw(img).multiline_text(
            (20, 25), "We are hiring for a remote job\nApply on WhatsApp now\nAn upfront registration fee is required",
            fill="black", font=ImageFont.truetype("DejaVuSans.ttf", 44),
        )
        buff = io.BytesIO()
        img.save(buff, "PNG")
        buff.seek(0)
        r = self.scan({"job_image": (buff, "example.png")})
        self.assertIn(b"Screenshot Analysis", r.data)
        self.assertIn(b"data:image/jpeg;base64,", r.data)
        self.assert_report_data(r, "High risk")

    def test_rule_based_result_omits_scores_it_cannot_compute(self):
        posting = ("Example company is hiring a software engineer. The role requires Python, testing, "
                   "and teamwork. Salary is published on the company hiring page, and applicants "
                   "should apply through that portal after reading the full responsibilities and qualifications.")
        result = self.scan({"job_input": posting})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Analysis results", result.data)
        self.assertIn(b"Rule-based", result.data)
        self.assertNotIn(b"Multi-Agent Consensus", result.data)
        self.assertNotIn(b"View History", result.data)
        self.assert_report_data(result, "Low risk")

    def test_csrf_token_still_required_for_visitor_submissions(self):
        r = self.client.post("/", base_url=BASE, headers={"Referer": BASE+"/"}, data={"job_input": TEXT})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.client.post("/feedback", base_url=BASE, data={}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
