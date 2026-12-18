import unittest
from unittest.mock import patch
from report import ScanResult
from llm import LlmError
from web_app import analyze_repository

class WebAgentTests(unittest.TestCase):
    def test_selected_tools_and_implicit_explanation(self):
        proposed = {"status": "ok", "steps": [{"tool": "sast", "reason": "Check"}]}
        with patch("web_app.propose_plan", return_value=proposed), patch("web_app.run_github_scanners", return_value=[ScanResult("sast", checked=1, checked_files=["a"])]) as scan, patch("web_app.analyze_report", return_value={"status": "ok", "items": []}) as explain:
            report = analyze_repository("https://github.com/example/project", "both", False, True)
        self.assertEqual(len(scan.call_args.args[2]), 1)
        explain.assert_called_once()
        self.assertEqual(report["planning"], proposed)
        self.assertTrue(report["tool"]["llm_enabled"])

    def test_fallback_error_survives_explanation_failure(self):
        with patch("web_app.propose_plan", side_effect=LlmError("PLAN_FAILED", "Plan error")), patch("web_app.run_github_scanners", return_value=[ScanResult("sast", checked=1, checked_files=["a"])]) as scan, patch("web_app.analyze_report", side_effect=LlmError("EXPLAIN_FAILED", "Explain error")):
            report = analyze_repository("https://github.com/example/project", "both", False, True)
        self.assertEqual(len(scan.call_args.args[2]), 2)
        self.assertEqual(report["planning"]["status"], "fallback")
        self.assertEqual({e["code"] for e in report["errors"]}, {"PLAN_FAILED", "EXPLAIN_FAILED"})
        self.assertEqual(report["summary"]["status"], "partial")
        self.assertEqual([e["stage"] for e in report["errors"]], ["planning", "llm"])

    def test_invalid_repo_does_not_call_model(self):
        with patch("web_app.propose_plan") as model:
            report = analyze_repository("https://invalid.test/project", agent=True)
        model.assert_not_called()
        self.assertEqual(report["summary"]["status"], "error")
