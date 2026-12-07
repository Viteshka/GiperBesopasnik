import json
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
import io
from planner import available_tools, validate_plan, propose_plan
from llm import LlmError
from main import main

class PlannerTests(unittest.TestCase):
    def test_allowed_tools_follow_user_scope(self):
        self.assertEqual(available_tools(True, True, "both"), ["sast", "semgrep", "dast"])
        self.assertEqual(available_tools(False, True), ["dast"])

    def test_invalid_plans(self):
        bad = [None, [], {"steps": []}, {"steps": [{"tool": [], "reason": "x"}]},
               {"steps": [{"tool": "dast", "reason": "x"}]},
               {"steps": [{"tool": "sast", "reason": "x", "command": "bad"}]},
               {"steps": [{"tool": "sast", "reason": "x"}]*2}]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(LlmError):
                validate_plan(json.dumps(value), ["sast"])

    def test_proposal_and_dry_run_never_scan(self):
        plan = {"steps": [{"tool": "sast", "reason": "Check code"}]}
        proposed = propose_plan(["sast"], lambda messages: (json.dumps(plan), "fake-model"))
        with patch("main.propose_plan", return_value=proposed), patch("main.run_sast_engines") as scanner:
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["--path", "examples/demo_source.py", "--plan-only"]), 0)
            scanner.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["planning"]["status"], "ok")

    def test_planning_failure_is_json(self):
        with patch("main.propose_plan", side_effect=LlmError("LLM_PLAN_INVALID", "Invalid")):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["--path", "examples/demo_source.py", "--plan-only"]), 2)
            self.assertEqual(json.loads(output.getvalue())["planning"]["status"], "error")

    def test_agent_executes_selected_tool_and_explains(self):
        from report import ScanResult
        proposed = {"status": "ok", "model": "fake", "steps": [{"tool": "sast", "reason": "Check"}]}
        with patch("main.propose_plan", return_value=proposed), patch("main.run_sast", return_value=ScanResult("sast", checked=1, checked_files=["a.py"])) as scanner, patch("main.run_semgrep") as semgrep, patch("main.analyze_report", return_value={"status": "skipped", "items": []}):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["--path", "a.py", "--agent", "--sast-engine", "both"]), 0)
            scanner.assert_called_once_with("a.py")
            semgrep.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["planning"], proposed)

    def test_agent_fallback_keeps_scanner_results(self):
        from report import ScanResult
        with patch("main.propose_plan", side_effect=LlmError("LLM_PLAN_INVALID", "Invalid")), patch("main.run_sast", return_value=ScanResult("sast", checked=1, checked_files=["a.py"])), patch("main.analyze_report", return_value={"status": "skipped", "items": []}):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["--path", "a.py", "--agent"]), 1)
            report = json.loads(output.getvalue())
            self.assertEqual(report["planning"]["status"], "fallback")
            self.assertEqual(report["summary"]["files_checked"], 1)
