from pathlib import Path
import sys
import unittest


ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from linux_log_analyzer import core


AUTH_LOG = ROOT_DIR / "logs" / "samples" / "auth.log.sample"
SYSLOG_LOG = ROOT_DIR / "logs" / "samples" / "syslog.sample"


class LogAnalyzerTests(unittest.TestCase):
    def test_parse_log_returns_expected_event_groups(self):
        failed, success, sudo = core.parse_log(AUTH_LOG)

        self.assertGreater(len(failed), 0)
        self.assertGreater(len(success), 0)
        self.assertGreater(len(sudo), 0)

    def test_brute_force_severity_stays_realistic(self):
        failed, success, sudo = core.parse_log(AUTH_LOG)
        threats = core.detect_brute_force(failed)
        by_ip = {threat["source_ip"]: threat for threat in threats}

        self.assertEqual(by_ip["192.168.1.100"]["severity"], "CRITICAL")
        self.assertEqual(by_ip["203.0.113.45"]["severity"], "HIGH")
        self.assertEqual(by_ip["45.33.32.156"]["severity"], "MEDIUM")
        self.assertNotIn("198.51.100.7", by_ip)

    def test_run_analysis_supports_keywords_and_syslog(self):
        auth_results = core.run_analysis(AUTH_LOG, keywords="passwd,sudo")
        syslog_results = core.run_analysis(SYSLOG_LOG, log_type="syslog", keywords="error,segfault")

        self.assertGreater(auth_results["stats"]["keyword_hits"], 0)
        self.assertEqual(syslog_results["stats"]["detected_log_type"], "syslog")
        self.assertGreater(syslog_results["stats"]["keyword_hits"], 0)

    def test_reports_can_be_saved(self):
        results = core.run_analysis(AUTH_LOG, keywords="passwd")
        text_path = ROOT_DIR / "output" / "test-log-summary.txt"
        json_path = ROOT_DIR / "output" / "test-log-summary.json"

        core.save_report(results, text_path, report_format="text")
        core.save_report(results, json_path, report_format="json")

        self.assertTrue(text_path.exists())
        self.assertTrue(json_path.exists())


if __name__ == "__main__":
    unittest.main()
