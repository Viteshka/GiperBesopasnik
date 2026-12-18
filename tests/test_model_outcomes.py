import json
import unittest
from unittest.mock import patch

from llm import LlmError, request_completion


class ModelOutcomeTests(unittest.TestCase):
    def test_explicit_refusal_and_incomplete_answer(self):
        config = {"OPENAI_BASE_URL": "https://example.test/v1",
                  "OPENAI_MODEL": "test", "OPENAI_API_KEY": "test"}
        cases = [
            ({"message": {"refusal": "declined"}}, "LLM_REFUSED"),
            ({"message": {}, "finish_reason": "content_filter"}, "LLM_REFUSED"),
            ({"message": {"content": "{"}, "finish_reason": "length"}, "LLM_RESPONSE_TRUNCATED"),
            ({"message": []}, "LLM_RESPONSE_INVALID"),
        ]
        for choice, code in cases:
            response = json.dumps({"choices": [choice]}).encode()
            with self.subTest(code=code), patch("llm.load_config", return_value=config), \
                    patch("llm.read_api_response", return_value=response), self.assertRaises(LlmError) as error:
                request_completion([])
            self.assertEqual(error.exception.code, code)
