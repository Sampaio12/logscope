
import json, subprocess, sys, tempfile, unittest
from pathlib import Path
from logscope.parsers import parse_lines
from logscope.analyze import analyze
from logscope.report import to_html, to_json, to_text

ROOT = Path(__file__).resolve().parent.parent
class TestReport(unittest.TestCase):
    def test_html_escapes_log_content(self):
        lines = ['203.0.113.10 - - [16/Dec/2026:08:01:11 +0000] "GET /<script>alert(1)</script> HTTP/1.1" 200 10 "-" "-"']
        # path with quotes/spaces may not parse as combined; use JSON line instead
        lines = ['{"timestamp":"2026-12-16T11:00:00+00:00","ip":"1.2.3.4","method":"GET","path":"/<script>alert(1)</script>","status":200,"bytes":10}']
        r = analyze(parse_lines(lines)[0]); out = to_html(r)
        self.assertNotIn("<script>alert(1)</script>", out); self.assertIn("&lt;script&gt;", out)
    def test_json_roundtrip(self):
        r = analyze(parse_lines(['203.0.113.10 - - [16/Dec/2026:08:01:11 +0000] "GET / HTTP/1.1" 200 10 "-" "-"'])[0])
        data = json.loads(to_json(r)); self.assertEqual(data["total"], 1)
    def test_text_contains_totals(self):
        r = analyze([], skipped=2); self.assertIn("Lines skipped   : 2", to_text(r))
class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "logscope", *args], cwd=ROOT, capture_output=True, text=True)
    def test_sample_log(self):
        res = self.run_cli("examples/sample_access.log")
        self.assertEqual(res.returncode, 0, res.stderr); self.assertIn("LogScope report", res.stdout)
        self.assertIn("brute-force", res.stdout)
    def test_fail_on_alert_exit_2(self):
        res = self.run_cli("--fail-on-alert", "examples/sample_access.log"); self.assertEqual(res.returncode, 2)
    def test_missing_file_exit_2(self):
        res = self.run_cli("does-not-exist.log"); self.assertEqual(res.returncode, 2)
    def test_json_format(self):
        res = self.run_cli("--format", "json", "examples/sample_access.log")
        self.assertEqual(json.loads(res.stdout)["total"], 89)
    def test_bad_config_exit_2(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"nope": 1}'); name = f.name
        res = self.run_cli("--config", name, "examples/sample_access.log"); self.assertEqual(res.returncode, 2)
    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.html"; res = self.run_cli("--format", "html", "--output", str(out), "examples/sample_access.log")
            self.assertEqual(res.returncode, 0); self.assertIn("<h1>LogScope report</h1>", out.read_text())
if __name__ == "__main__": unittest.main()
