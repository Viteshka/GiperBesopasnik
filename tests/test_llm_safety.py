import json
import unittest
from llm import LlmError, load_connection, build_messages
from report import build_report
from semgrep_adapter import parse_semgrep_report

class LlmSafetyTests(unittest.TestCase):
    def test_bad_configuration_has_safe_errors(self):
        base = {"OPENAI_BASE_URL": "https://example.test/api", "OPENAI_API_KEY": "test-key"}
        for url in ("=https://example.test", "https://user:secret@example.test", "https://example.test:bad", "https://example.test/?secret=x"):
            with self.subTest(url=url), self.assertRaises(LlmError) as caught:
                load_connection(dict(base, OPENAI_BASE_URL=url))
            self.assertEqual(caught.exception.code, "LLM_CONFIG_INVALID_URL")
            self.assertNotIn(url, str(caught.exception))
        for key in ("токен", "a\nb", "a b"):
            with self.subTest(key=key), self.assertRaises(LlmError) as caught:
                load_connection(dict(base, OPENAI_API_KEY=key))
            self.assertEqual(caught.exception.code, "LLM_CONFIG_INVALID_KEY")

    def test_local_endpoint_is_supported(self):
        config = {"OPENAI_BASE_URL": "http://127.0.0.1:11434/v1", "OPENAI_API_KEY": "local"}
        self.assertEqual(load_connection(config), config)

    def test_semgrep_message_and_rule_do_not_leave_local_report(self):
        raw = {"results": [{"check_id": "SECRET_RULE", "path": "private.py",
               "extra": {"message": "SECRET_VALUE", "severity": "ERROR"}}],
               "paths": {"scanned": ["private.py"]}}
        result = parse_semgrep_report(json.dumps(raw), 1)
        report = build_report({}, [], [result])
        prompt = json.dumps(build_messages(report))
        for secret in ("SECRET_RULE", "SECRET_VALUE", "private.py"):
            self.assertNotIn(secret, prompt)
        self.assertEqual(report["findings"][0]["description"], "SECRET_VALUE")
