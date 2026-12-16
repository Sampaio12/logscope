
import unittest
from logscope.parsers import parse_lines
from logscope.analyze import analyze, Thresholds

def entries(lines): return parse_lines(lines)[0]
BRUTE = ['198.51.100.99 - - [16/Dec/2026:09:%02d:05 +0000] "POST /login HTTP/1.1" 401 512 "-" "curl/8.0"' % i for i in range(12)]
OK = ['203.0.113.10 - - [16/Dec/2026:08:01:11 +0000] "GET / HTTP/1.1" 200 100 "-" "-"']
class TestAnalyze(unittest.TestCase):
    def test_brute_force_alert(self):
        r = analyze(entries(BRUTE + OK))
        self.assertTrue(any(a.kind == "brute_force" for a in r.alerts))
    def test_no_alert_below_threshold(self):
        r = analyze(entries(BRUTE[:3] + OK * 5))
        self.assertFalse(any(a.kind == "brute_force" for a in r.alerts))
    def test_empty(self):
        r = analyze([]); self.assertEqual(r.total, 0); self.assertEqual(r.alerts, [])
    def test_invalid_thresholds(self):
        with self.assertRaises(ValueError): analyze(entries(OK), thresholds=Thresholds(brute_force_count=0))
        with self.assertRaises(ValueError): analyze(entries(OK), thresholds=Thresholds(error_rate_percent=0))
    def test_counts(self):
        r = analyze(entries(OK * 3)); self.assertEqual(r.total, 3); self.assertEqual(r.total_bytes, 300)
        self.assertEqual(r.status_counts, {"200": 3})
if __name__ == "__main__": unittest.main()
