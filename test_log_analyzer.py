import unittest

from log_analyzer import analyze_log, analyze_text


class LogAnalyzerTests(unittest.TestCase):
    def test_detects_brute_force(self) -> None:
        result = analyze_log("sample.log")

        self.assertEqual(result["brute_force"], {"45.33.12.10": 5})
        self.assertEqual(result["total_events"], 10)

    def test_detects_web_attacks(self) -> None:
        result = analyze_log("security_sample.log")

        self.assertEqual(result["threat_count"], 3)
        self.assertEqual(
            result["threat_counts"],
            {"SQL injection": 1, "XSS": 1, "Path traversal": 1},
        )
        self.assertEqual(result["threats"][0]["source_ip"], "203.0.113.20")

    def test_rejects_invalid_ip_candidates(self) -> None:
        result = analyze_text("INFO request from 999.999.999.999")

        self.assertEqual(result["unique_ips"], [])


if __name__ == "__main__":
    unittest.main()
