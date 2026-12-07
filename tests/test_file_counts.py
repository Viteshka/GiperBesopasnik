import json
import tempfile
import unittest
from pathlib import Path
from report import ScanResult, build_report
from sast import run_sast
from semgrep_adapter import parse_semgrep_report


class FileCountTests(unittest.TestCase):
    def test_overlap_and_distinct_files(self):
        results = [ScanResult("sast", checked=2, checked_files=["a", "b"]),
                   ScanResult("semgrep", checked=2, checked_files=["b", "c"]),
                   ScanResult("dast", checked=1)]
        report = build_report({}, [], results)
        self.assertEqual(report["summary"]["files_checked"], 3)
        self.assertEqual(report["summary"]["urls_checked"], 1)
        self.assertEqual([s["checked"] for s in report["stages"]], [2, 2, 1])

    def test_failed_python_file_is_not_counted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ok.py").write_text("x = 1")
            (root / "bad.py").write_text("def broken(:")
            result = run_sast(root)
            self.assertEqual(result.checked, 1)
            self.assertEqual(len(result.checked_files), 1)
            self.assertTrue(result.checked_files[0].endswith("ok.py"))
            self.assertEqual(build_report({}, [], [result])["summary"]["status"], "partial")

    def test_semgrep_counts_reported_paths_not_input_candidates(self):
        result = parse_semgrep_report(json.dumps({"results": [], "errors": [],
                    "paths": {"scanned": ["a.py", "a.py"]}}), 99)
        self.assertEqual(result.checked, 1)
        self.assertEqual(len(result.checked_files), 1)

    def test_missing_or_invalid_paths_do_not_invent_success(self):
        for paths in (None, {}, {"scanned": "a.py"}, {"scanned": [None]}):
            with self.subTest(paths=paths):
                result = parse_semgrep_report(json.dumps({"results": [], "paths": paths}), 99)
                self.assertEqual(result.checked, 0)
                self.assertEqual(result.errors[0]["code"], "SEMGREP_PATHS_INVALID")

    def test_empty_scan_is_zero(self):
        result = parse_semgrep_report(json.dumps({"results": [], "paths": {"scanned": []}}), 99)
        self.assertEqual(result.checked, 0)
        self.assertFalse(result.errors)
