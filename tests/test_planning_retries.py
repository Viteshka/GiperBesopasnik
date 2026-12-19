import json
import unittest
from unittest.mock import Mock

from llm import LlmError, TEAM_STRATEGIES
from planner import propose_plan


class PlanningRetryTests(unittest.TestCase):
    def test_corrected_plan_preserves_strategy_and_tool_scope(self):
        steps = [{"tool": "sast", "reason": "Проверить исходники"}]
        for team, strategy in TEAM_STRATEGIES.items():
            with self.subTest(team=team):
                calls = []

                def complete(messages):
                    calls.append([dict(message) for message in messages])
                    content = "invalid" if len(calls) == 1 else json.dumps({"steps": steps})
                    return content, "test-model"

                result = propose_plan(["sast"], complete, strategy)
                self.assertEqual(result, {"status": "ok", "model": "test-model",
                                          "attempts": 2, "steps": steps})
                self.assertEqual(len(calls), 2)
                for system, user in calls:
                    self.assertIn(strategy, system["content"])
                    self.assertEqual(json.loads(user["content"]), {"available_tools": ["sast"]})
                self.assertNotEqual(calls[0][0]["content"], calls[1][0]["content"])

    def test_unavailable_tool_still_rejected_after_retry(self):
        invalid = {"steps": [{"tool": "dast", "reason": "Нет URL"}]}
        complete = Mock(return_value=(json.dumps(invalid), "test-model"))
        with self.assertRaises(LlmError) as error:
            propose_plan(["sast"], complete, TEAM_STRATEGIES["red"])
        self.assertEqual(error.exception.code, "LLM_PLAN_INVALID")
        self.assertEqual(complete.call_count, 2)

    def test_explicit_refusal_is_distinct_from_invalid_json(self):
        complete = Mock(side_effect=LlmError("LLM_REFUSED", "Отказ"))
        with self.assertRaises(LlmError) as error:
            propose_plan(["sast"], complete, TEAM_STRATEGIES["blue"])
        self.assertEqual(error.exception.code, "LLM_REFUSED")
        complete.assert_called_once()
