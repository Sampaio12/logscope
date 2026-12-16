
import unittest
from logscope.parsers import parse_line, parse_lines

COMBINED = '203.0.113.10 - - [16/Dec/2026:08:01:11 +0000] "GET /products HTTP/1.1" 200 4321 "https://example.com/" "Mozilla/5.0"'
class TestParsers(unittest.TestCase):
    def test_combined(self):
        e = parse_line(COMBINED); self.assertIsNotNone(e)
        self.assertEqual(e.ip, "203.0.113.10"); self.assertEqual(e.status, 200)
        self.assertEqual(e.path, "/products"); self.assertEqual(e.size, 4321)
        self.assertEqual(e.source_format, "combined"); self.assertIsNotNone(e.timestamp)
    def test_json(self):
        e = parse_line('{"timestamp":"2026-12-16T11:00:00+00:00","ip":"192.0.2.9","method":"GET","path":"/health","status":200,"bytes":42,"latency_ms":12}')
        self.assertEqual(e.source_format, "json"); self.assertEqual(e.latency_ms, 12.0)
    def test_syslog(self):
        e = parse_line("Dec 16 08:00:01 web01 sshd[123]: Failed password for invalid user admin")
        self.assertIsNotNone(e); self.assertEqual(e.source_format, "syslog")
    def test_malformed_returns_none(self):
        self.assertIsNone(parse_line("not a log line"))
        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("{broken json"))
        self.assertIsNone(parse_line("[1,2,3]"))
    def test_parse_lines_counts_skipped(self):
        entries, skipped = parse_lines([COMBINED, "garbage", COMBINED])
        self.assertEqual(len(entries), 2); self.assertEqual(skipped, 1)
    def test_dash_size(self):
        e = parse_line('10.0.0.1 - - [16/Dec/2026:08:01:11 +0000] "GET / HTTP/1.1" 304 - "-" "-"')
        self.assertEqual(e.size, 0)
if __name__ == "__main__": unittest.main()
