"""
Run with:  python -m unittest discover tests
Checks the analyzer against the 10 labelled samples in samples/ (answer_key.json).
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer import analyze  # noqa: E402

KEY = json.loads((ROOT / "tests" / "answer_key.json").read_text())

# Map each answer-key flag to a phrase that must appear in one of our finding titles.
FLAG_TO_TITLE = {
    "spf_fail": "SPF hard fail", "spf_softfail": "SPF soft fail", "spf_none": "No SPF record",
    "dkim_fail": "DKIM signature failed", "dkim_none": "DKIM result 'none'",
    "dmarc_fail": "DMARC failed", "dmarc_policy_none": "Weak DMARC policy",
    "no_rdns": "no reverse DNS", "helo_rdns_mismatch": "HELO does not match rDNS",
    "helo_not_fqdn": "vague HELO name", "no_tls": "plain SMTP",
    "message_id_domain_mismatch": "Message-ID domain differs",
    "suspicious_x_mailer": "Suspicious X-Mailer", "urgency_priority": "high priority",
    "unexpected_relay": "third-party relay", "reply_to_domain_mismatch": "Reply-To points",
    "lookalike_domain": "Lookalike sender domain",
    "display_name_contains_address": "Display name hides",
    "received_chain_broken": "broken Received chain",
    "date_in_future": "Date header is in the future",
    "received_time_out_of_order": "time goes backwards",
    "external_claims_own_domain": "pretending to be internal",
    "envelope_from_mismatch": "Return-Path differs",
    "undisclosed_recipients": "Hidden recipients",
    "encoded_subject": "needlessly encoded",
}


def load(name):
    return analyze((ROOT / "samples" / f"{name}.eml").read_text(encoding="utf-8"))


class AnswerKeyTests(unittest.TestCase):
    def test_every_expected_flag_fires(self):
        for name, entry in KEY.items():
            titles = " | ".join(f.title for f in load(name).findings)
            for flag in entry["flags"]:
                with self.subTest(sample=name, flag=flag):
                    self.assertIn(FLAG_TO_TITLE[flag], titles)

    def test_verdicts(self):
        for name, entry in KEY.items():
            with self.subTest(sample=name):
                level = load(name).level.lower()
                expected = entry["verdict"]
                if expected == "clean":
                    self.assertEqual(level, "low")
                else:
                    self.assertEqual(level, expected)

    def test_clean_samples_have_no_warnings(self):
        for name, entry in KEY.items():
            if entry["verdict"] != "clean":
                continue
            with self.subTest(sample=name):
                bad = [f.title for f in load(name).findings if f.severity != "info"]
                self.assertEqual(bad, [])


class UnitTests(unittest.TestCase):
    def test_same_org_reply_to_not_flagged(self):
        r = analyze("From: a@example.net\nReply-To: b@support.example.net\n")
        self.assertFalse(any("Reply-To" in f.title for f in r.findings))

    def test_empty_input_does_not_crash(self):
        r = analyze("")
        self.assertGreater(r.score, 0)  # missing From/Date/Message-ID

    def test_received_order_is_sender_first(self):
        r = load("01_newsletter_all_pass")
        self.assertTrue(r.hops[0].timestamp <= r.hops[-1].timestamp)


class WebTests(unittest.TestCase):
    def setUp(self):
        from app import app
        self.client = app.test_client()

    def test_paste_form(self):
        raw = (ROOT / "samples" / "04_spoofed_ceo_spf_fail.eml").read_text()
        res = self.client.post("/", data={"headers": raw})
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"High risk", res.data)

    def test_api(self):
        res = self.client.post("/api/analyze", data="From: x@y.com\n")
        self.assertEqual(res.status_code, 200)
        self.assertIn("score", res.get_json())

    def test_sample_path_traversal_blocked(self):
        self.assertEqual(self.client.get("/sample/..%2Fapp.py").status_code, 404)


if __name__ == "__main__":
    unittest.main()
