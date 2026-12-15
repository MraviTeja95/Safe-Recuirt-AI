import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app import analyze_job_description

CLEAN = ("Example Public Library is hiring a full-time library assistant. Duties include helping "
         "patrons and maintaining circulation records. Apply on the official careers page. No payment is required.")
REVIEW = "Example company is hiring for a remote job. An upfront registration fee is required. Apply on our careers page."
HIGH = "Example company is hiring for a remote job. An upfront registration fee is required. Apply on WhatsApp to join."


def reply(risk, reason):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content=json.dumps({"risk": risk, "reasons": [reason]})
    ))])


@patch.dict("app.os.environ", {"NVIDIA_MODEL": "test/model"})
class ScannerEngines(unittest.TestCase):
    def test_local_rules_distinguish_cases(self):
        with patch("app.get_nvidia_client") as provider:
            results = [analyze_job_description(text) for text in (CLEAN, REVIEW, HIGH)]
        provider.assert_not_called()
        self.assertEqual([r["prediction"] for r in results], ["REAL", "SUSPICIOUS", "FAKE"])
        self.assertEqual(len(set(r["risk"] for r in results)), 3)

    def test_model_gets_this_posting_and_results_are_not_reused(self):
        client = Mock()
        call = client.chat.completions.create
        call.side_effect = [reply(18, "Official careers page listed."), reply(81, "Upfront fee and off-platform contact.")]
        with patch("app.get_nvidia_client", return_value=client):
            a = analyze_job_description(CLEAN, use_nvidia=True)
            b = analyze_job_description(HIGH, use_nvidia=True)
        self.assertEqual((a["prediction"], b["prediction"]), ("REAL", "FAKE"))
        self.assertTrue(a["engine"].startswith("NVIDIA AI"))
        self.assertEqual([json.loads(c.kwargs["messages"][1]["content"])["posting"]
                          for c in call.call_args_list], [CLEAN, HIGH])

    def test_model_failure_falls_back_and_does_not_claim_success(self):
        client = Mock()
        client.chat.completions.create.side_effect = TimeoutError()
        with patch("app.get_nvidia_client", return_value=client):
            r = analyze_job_description(HIGH, use_nvidia=True)
        self.assertEqual(r["prediction"], "FAKE")
        self.assertEqual(r["engine"], "Rule-based fallback")

    def test_invalid_response_uses_configured_backup(self):
        client = Mock()
        client.chat.completions.create.side_effect = [reply(1000, "Out of range."), reply(17, "No fee request.")]
        with patch.dict("app.os.environ", {"NVIDIA_MODEL": "test/primary", "NVIDIA_FALLBACK_MODEL": "test/backup"}), patch("app.get_nvidia_client", return_value=client):
            r = analyze_job_description(CLEAN, use_nvidia=True)
        self.assertEqual(r["engine"], "NVIDIA AI · test/backup")
        self.assertEqual(r["prediction"], "REAL")

    def test_non_post_does_not_use_model_even_with_consent(self):
        with patch("app.get_nvidia_client") as provider:
            r = analyze_job_description("Hello there", use_nvidia=True)
        provider.assert_not_called()
        self.assertEqual(r["prediction"], "INVALID")
