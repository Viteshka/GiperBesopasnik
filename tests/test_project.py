"""Проверяем наблюдаемое поведение: JSON, находки, ошибки и локальный HTTP."""

import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dast import check_headers, run_dast, validate_url
from github_repo import GithubRepositoryError, parse_github_repository, run_github_sast
from llm import (LlmError, analyze_report, build_messages, chat_completions_url,
                 list_models, load_connection, models_url, request_completion)
from report import ScanResult, build_report, make_error, write_report
from sast import MAX_FILE_BYTES, run_sast, scan_tree
from semgrep_adapter import run_semgrep
from web_app import ReportStore, analyze_repository


def run_cli(*arguments, env=None):
    child_environment = dict(os.environ if env is None else env)
    child_environment["SECURITY_SCANNER_DISABLE_LOCAL_CONFIG"] = "1"
    process = subprocess.run(
        [sys.executable, "-B", "-X", "utf8", str(ROOT / "main.py"), *map(str, arguments)],
        cwd=ROOT, capture_output=True, encoding="utf-8", timeout=15, env=child_environment,
    )
    return process, json.loads(process.stdout)


class SastTests(unittest.TestCase):
    def scan(self, source):
        return scan_tree(ast.parse(source), "test.py")

    def test_demo_detects_all_five_rules_and_redacts_secret(self):
        result = run_sast(ROOT / "examples" / "demo_source.py")
        self.assertEqual(result.checked, 1)
        self.assertEqual(result.errors, [])
        self.assertEqual({item["rule_id"] for item in result.findings},
                         {"SAST001", "SAST002", "SAST003", "SAST004", "SAST005"})
        self.assertEqual(len(result.findings), 5)
        self.assertNotIn("DEMO_NOT_A_REAL_KEY", json.dumps(result.findings))
        self.assertTrue(all(item["line"] > 0 for item in result.findings))

    def test_comments_strings_and_environment_are_not_calls_or_secrets(self):
        self.assertEqual(self.scan(
            '# eval(user_input)\ntext = "pickle.loads(data)"\n'
            'import os\napi_key = os.environ.get("API_KEY")\n'), [])

    def test_import_aliases_and_multiline_call(self):
        findings = self.scan('from subprocess import run as execute\n'
                             'import pickle as p\n'
                             'execute(\n command,\n shell=True\n)\np.loads(data)\n')
        self.assertEqual({f["rule_id"] for f in findings}, {"SAST002", "SAST003"})

    def test_shell_false_is_not_flagged(self):
        self.assertEqual(self.scan('import subprocess\nsubprocess.run(["echo", "ok"], shell=False)'), [])

    def test_target_code_is_not_executed(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = Path(folder) / "should_not_exist.txt"
            source = Path(folder) / "target.py"
            source.write_text(f'from pathlib import Path\nPath({str(marker)!r}).touch()\n', encoding="utf-8")
            self.assertEqual(run_sast(source).checked, 1)
            self.assertFalse(marker.exists())

    def test_ignored_directories_and_other_extensions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".venv").mkdir()
            (root / ".venv" / "ignored.py").write_text("eval(x)", encoding="utf-8")
            (root / "ignored.txt").write_text("eval(x)", encoding="utf-8")
            (root / "good.py").write_text("value = 1", encoding="utf-8")
            result = run_sast(root)
            self.assertEqual(result.checked, 1)
            self.assertEqual(result.findings, [])

    def test_empty_directory_and_missing_path(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(run_sast(folder).errors[0]["code"], "NO_PYTHON_FILES")
            self.assertEqual(run_sast(Path(folder) / "missing").errors[0]["code"], "PATH_NOT_FOUND")

    def test_invalid_and_large_files_do_not_stop_other_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "good.py").write_text("eval(user_text)", encoding="utf-8")
            (root / "bad.py").write_text("def broken(:", encoding="utf-8")
            (root / "large.py").write_bytes(b" " * (MAX_FILE_BYTES + 1))
            (root / "encoding.py").write_bytes(b"\xff")
            result = run_sast(root)
            report = build_report({}, [], [result])
            self.assertEqual(result.checked, 1)
            self.assertEqual(len(result.errors), 3)
            self.assertEqual(report["summary"]["status"], "partial")
            self.assertEqual(len(result.findings), 1)

    def test_python_declared_encoding(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "encoded.py"
            source.write_bytes(b'# coding: latin-1\nmessage = "caf\xe9"\neval(x)\n')
            result = run_sast(source)
            self.assertEqual(result.errors, [])
            self.assertEqual(result.findings[0]["rule_id"], "SAST001")


class DemoHandler(BaseHTTPRequestHandler):
    visits = []

    def do_GET(self):
        type(self).visits.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/html")
        elif self.path == "/error":
            self.send_response(404)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "application/json" if self.path == "/json" else "text/html")
            if self.path == "/protected":
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format_string, *arguments):
        pass


class DastTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_real_http_html_headers(self):
        result = run_dast(self.url + "/html")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.checked, 1)
        self.assertEqual({f["rule_id"] for f in result.findings}, {"DAST001", "DAST003", "DAST004", "DAST007"})

    def test_json_response_does_not_require_csp(self):
        result = run_dast(self.url + "/json")
        self.assertNotIn("DAST004", {f["rule_id"] for f in result.findings})

    def test_protected_http_still_reports_unencrypted_transport(self):
        result = run_dast(self.url + "/protected")
        self.assertEqual([f["rule_id"] for f in result.findings], ["DAST001"])

    def test_redirect_is_not_followed(self):
        before = len(DemoHandler.visits)
        result = run_dast(self.url + "/redirect")
        self.assertEqual(result.errors[0]["code"], "HTTP_REDIRECT")
        self.assertEqual(result.checked, 0)
        self.assertEqual(DemoHandler.visits[before:], ["/redirect"])

    def test_http_error_becomes_json_error(self):
        process, report = run_cli("--url", self.url + "/error")
        self.assertEqual(process.returncode, 2)
        self.assertEqual(report["errors"][0]["code"], "HTTP_STATUS")

    def test_network_failure(self):
        with patch("dast.build_opener") as opener:
            opener.return_value.open.side_effect = URLError("unreachable")
            result = run_dast(self.url)
        self.assertEqual(result.errors[0]["code"], "NETWORK_ERROR")
        self.assertEqual(result.checked, 0)

    def test_closed_local_port(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
        url = f"http://127.0.0.1:{server.server_port}"
        server.server_close()
        process, report = run_cli("--url", url, "--timeout", "0.5")
        self.assertEqual(process.returncode, 2)
        self.assertEqual(report["errors"][0]["code"], "NETWORK_ERROR")

    def test_https_header_rules(self):
        headers = Message()
        headers["Content-Type"] = "text/html"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["Content-Security-Policy"] = "default-src 'self'"
        headers["X-Frame-Options"] = "DENY"
        self.assertEqual([f["rule_id"] for f in check_headers("https://example.test", headers)], ["DAST002"])
        headers["Strict-Transport-Security"] = "max-age=31536000"
        self.assertEqual(check_headers("https://example.test", headers), [])

    def test_cookie_values_stay_private_and_disabled_hsts_is_reported(self):
        headers = Message()
        headers["Set-Cookie"] = "first=private-value; Secure; HttpOnly; SameSite=Lax"
        headers["Set-Cookie"] = "second=private-value; Secure"
        headers["Strict-Transport-Security"] = "max-age=0"
        findings = check_headers("https://example.test", headers)
        cookies = [item["evidence"] for item in findings if item["rule_id"] == "DAST005"]
        self.assertEqual(cookies, ["Set-Cookie #2: HttpOnly, SameSite"])
        self.assertNotIn("private-value", str(findings))
        self.assertIn("DAST006", [item["rule_id"] for item in findings])

    def test_invalid_urls_are_rejected(self):
        for url in ["file:///a", "http://", "http://localhost:wrong", "https://user:secret@host/",
                    "https://host/#fragment", "https://host/\n", "http://host:0", "http://[broken", "http://host\\evil"]:
            with self.subTest(url=url):
                self.assertFalse(validate_url(url))
                self.assertEqual(run_dast(url).errors[0]["code"], "INVALID_URL")

    def test_combined_scan_keeps_successful_stage(self):
        process, report = run_cli("--path", ROOT / "missing.py", "--url", self.url + "/html")
        self.assertEqual(process.returncode, 1)
        self.assertEqual(report["summary"]["status"], "partial")
        self.assertEqual(report["summary"]["urls_checked"], 1)
        self.assertTrue(report["findings"])


class CliAndReportTests(unittest.TestCase):
    def test_invalid_arguments_always_produce_json(self):
        for arguments in [(), ("--unknown",), ("--path",), ("--github-repo", "https://example.test/a/b"), ("--path", ".", "--timeout", "nan"),
                          ("--path", ".", "--timeout", "-1"), ("--path", ".", "--timeout", "abc"),
                          ("--path", ".", "--output", "main.py")]:
            with self.subTest(arguments=arguments):
                process, report = run_cli(*arguments)
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stderr, "")
                self.assertEqual(report["errors"][0]["code"], "INVALID_ARGUMENTS")

    def test_clean_file_has_no_findings(self):
        process, report = run_cli("--path", ROOT / "examples" / "clean_source.py")
        self.assertEqual(process.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["files_checked"], 1)

    def test_save_equals_stdout_and_ranking_is_consistent(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.json"
            process, report = run_cli("--path", ROOT / "examples" / "demo_source.py", "--output", output)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), report)
            self.assertEqual([f["severity"] for f in report["findings"]], ["high"] * 4 + ["medium"])
            self.assertEqual(report["summary"]["total_findings"], 5)
            self.assertEqual(report["summary"]["by_severity"]["high"], 4)
            self.assertEqual(len({f["id"] for f in report["findings"]}), 5)

    def test_invalid_url_does_not_disclose_credentials(self):
        process, report = run_cli("--url", "https://user:private-password@example.test/")
        self.assertEqual(process.returncode, 2)
        self.assertNotIn("private-password", process.stdout)
        self.assertIsNone(report["input"]["url"])

    def test_save_error_retains_findings_in_stdout(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "missing" / "report.json"
            process, report = run_cli("--path", ROOT / "examples" / "demo_source.py", "--output", output)
            self.assertEqual(process.returncode, 1)
            self.assertEqual(len(report["findings"]), 5)
            self.assertEqual(report["errors"][0]["code"], "REPORT_WRITE_ERROR")
            self.assertFalse(output.exists())

    def test_failed_replace_preserves_existing_report(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report.json"
            output.write_text('{"previous": true}', encoding="utf-8")
            report = build_report({}, [], [])
            with patch("report.os.replace", side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    write_report(report, output)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {"previous": True})
            self.assertEqual(list(Path(folder).iterdir()), [output])

    def test_complete_failure_status(self):
        result = ScanResult("sast", errors=[make_error("TEST", "test", "sast")])
        self.assertEqual(build_report({}, [], [result])["summary"]["status"], "error")


class FakeLlmResponse:
    def __init__(self, body):
        self.body = body

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception, traceback):
        return False


class GithubTests(unittest.TestCase):
    def test_repository_url_accepts_repo_and_branch(self):
        repository = parse_github_repository("https://github.com/example/project/tree/release/v1")
        self.assertEqual(repository.source_url, "https://github.com/example/project/tree/release/v1")
        self.assertEqual(repository.archive_url, "https://api.github.com/repos/example/project/zipball/release/v1")
        self.assertEqual(
            parse_github_repository("https://github.com/example/project.git").source_url,
            "https://github.com/example/project",
        )

    def test_repository_url_rejects_non_github_and_credentials(self):
        for url in ["http://github.com/example/project", "https://example.test/a/b",
                    "https://user:secret@github.com/example/project", "https://github.com/example/project/issues"]:
            with self.subTest(url=url):
                with self.assertRaises(GithubRepositoryError):
                    parse_github_repository(url)

    def test_github_archive_is_scanned_without_executing_it(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("project-main/example.py", "eval(user_input)\n")

        repository = parse_github_repository("https://github.com/example/project")
        result = run_github_sast(
            repository,
            1,
            opener=lambda request, timeout: FakeLlmResponse(buffer.getvalue()),
        )
        self.assertEqual(result.checked, 1)
        self.assertEqual([item["rule_id"] for item in result.findings], ["SAST001"])
        self.assertEqual(result.findings[0]["target"], "https://github.com/example/project:example.py")

    def test_github_archive_rejects_path_outside_temp_folder(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../outside.py", "eval(user_input)\n")

        repository = parse_github_repository("https://github.com/example/project")
        result = run_github_sast(
            repository,
            1,
            opener=lambda request, timeout: FakeLlmResponse(buffer.getvalue()),
        )
        self.assertEqual(result.errors[0]["code"], "GITHUB_ARCHIVE_UNSAFE")


class SemgrepTests(unittest.TestCase):
    def test_semgrep_json_is_normalized_without_source_fragment(self):
        source = ROOT / "examples" / "demo_source.py"
        tool_report = {
            "paths": {"scanned": [str(source)]},
            "results": [{
                "check_id": "python.lang.security.audit.eval-detected",
                "path": str(source),
                "start": {"line": 11},
                "extra": {
                    "message": "Avoid dynamic evaluation.",
                    "severity": "ERROR",
                    "metadata": {"confidence": "HIGH"},
                },
            }],
            "errors": [],
        }
        called = {}

        def runner(arguments, **kwargs):
            called["arguments"] = arguments
            called["kwargs"] = kwargs
            return subprocess.CompletedProcess(arguments, 1, json.dumps(tool_report), "")

        result = run_semgrep(
            source,
            runner=runner,
            command_finder=lambda: ["semgrep"],
        )
        self.assertEqual(result.stage, "semgrep")
        self.assertEqual(result.checked, 1)
        self.assertEqual(result.findings[0]["rule_id"], "python.lang.security.audit.eval-detected")
        self.assertEqual(result.findings[0]["severity"], "high")
        self.assertEqual(result.findings[0]["confidence"], "high")
        self.assertEqual(result.findings[0]["evidence"], "python.lang.security.audit.eval-detected")
        self.assertNotIn("DEMO_NOT_A_REAL_KEY", json.dumps(result.findings))
        self.assertEqual(called["arguments"][:6], ["semgrep", "scan", "--config", "auto", "--json", "--quiet"])
        self.assertFalse(called["kwargs"]["shell"])

    def test_missing_semgrep_becomes_json_error(self):
        result = run_semgrep(
            ROOT / "examples" / "clean_source.py",
            command_finder=lambda: None,
        )
        self.assertEqual(result.errors[0]["code"], "SEMGREP_NOT_INSTALLED")

    def test_invalid_semgrep_json_becomes_json_error(self):
        def runner(arguments, **kwargs):
            return subprocess.CompletedProcess(arguments, 0, "not-json", "")

        result = run_semgrep(
            ROOT / "examples" / "clean_source.py",
            runner=runner,
            command_finder=lambda: ["semgrep"],
        )
        self.assertEqual(result.errors[0]["code"], "SEMGREP_OUTPUT_INVALID")


class WebAppTests(unittest.TestCase):
    def test_web_analysis_reuses_github_validation(self):
        report = analyze_repository("https://example.test/not-github")
        self.assertEqual(report["summary"]["status"], "error")
        self.assertEqual(report["errors"][0]["code"], "GITHUB_URL_INVALID")
        self.assertIsNone(report["input"]["github_repo"])

    def test_web_analysis_builds_report_from_scanner_result(self):
        result = ScanResult("sast", findings=[{
            "rule_id": "TEST001", "type": "sast", "title": "Test finding",
            "severity": "medium", "confidence": "high", "target": "app.py",
            "line": 3, "evidence": "test", "description": "Test description",
            "recommendation": "Test recommendation",
        }], checked=1, checked_files=["app.py"])
        with patch("web_app.run_github_engines", return_value=[result]):
            report = analyze_repository("https://github.com/example/project", "builtin")
        self.assertEqual(report["input"]["github_repo"], "https://github.com/example/project")
        self.assertEqual(report["summary"]["files_checked"], 1)
        self.assertEqual(report["findings"][0]["id"], "F0001")

    def test_report_store_limits_saved_reports(self):
        store = ReportStore()
        ids = [store.save({"number": index}) for index in range(22)]
        self.assertIsNone(store.get(ids[0]))
        self.assertIsNotNone(store.get(ids[-1]))


class LlmTests(unittest.TestCase):
    def setUp(self):
        self.environ = {
            "OPENAI_BASE_URL": "https://university.example.edu/v1",
            "OPENAI_API_KEY": "test-token",
            "OPENAI_MODEL": "university-model",
        }
        result = run_sast(ROOT / "examples" / "demo_source.py")
        self.report = build_report({"path": "private-path", "url": None}, [], [result])

    def test_endpoint_accepts_base_or_full_chat_completions_url(self):
        self.assertEqual(chat_completions_url("https://host/v1/"), "https://host/v1/chat/completions")
        self.assertEqual(chat_completions_url("https://host/v1/chat/completions"),
                         "https://host/v1/chat/completions")
        self.assertEqual(chat_completions_url("https://host/v1/chat/completions/"),
                         "https://host/v1/chat/completions/")
        self.assertEqual(models_url("https://host/v1/"), "https://host/v1/models")
        self.assertEqual(models_url("https://host/v1/chat/completions"), "https://host/v1/models")

    def test_list_models_does_not_require_model_name(self):
        environment = dict(self.environ)
        environment.pop("OPENAI_MODEL")
        sent = {}

        def opener(request, timeout):
            sent["request"] = request
            return FakeLlmResponse(b'{"data":[{"id":"university-model","owned_by":"university"}]}')

        models = list_models(environment, opener)
        self.assertEqual(models, [{"id": "university-model", "owned_by": "university"}])
        self.assertEqual(sent["request"].full_url, "https://university.example.edu/v1/models")
        self.assertEqual(sent["request"].get_header("Authorization"), "Bearer test-token")

    def test_local_config_file_is_loaded_without_powershell(self):
        with tempfile.TemporaryDirectory() as folder:
            config_path = Path(folder) / "config.local.env"
            config_path.write_text(
                "OPENAI_BASE_URL=https://university.example.edu\n"
                "OPENAI_API_KEY='test-token'\n",
                encoding="utf-8",
            )
            with patch("llm.LOCAL_CONFIG_PATH", config_path), patch.dict(os.environ, {}, clear=True):
                self.assertEqual(
                    load_connection(),
                    {"OPENAI_BASE_URL": "https://university.example.edu", "OPENAI_API_KEY": "test-token"},
                )

    def test_prompt_has_findings_but_not_target_path_or_secret_value(self):
        messages = build_messages(self.report)
        prompt = json.dumps(messages, ensure_ascii=False)
        self.assertIn("SAST001", prompt)
        self.assertNotIn("private-path", prompt)
        self.assertNotIn("DEMO_NOT_A_REAL_KEY", prompt)

    def test_request_uses_openai_compatible_headers_and_body(self):
        sent = {}

        def opener(request, timeout):
            sent["request"] = request
            sent["timeout"] = timeout
            return FakeLlmResponse(b'{"choices":[{"message":{"content":"{}"}}]}')

        content, model = request_completion([{ "role": "user", "content": "test"}], self.environ, opener)
        self.assertEqual(content, "{}")
        self.assertEqual(model, "university-model")
        self.assertEqual(sent["request"].full_url, "https://university.example.edu/v1/chat/completions")
        self.assertEqual(sent["request"].get_header("Authorization"), "Bearer test-token")
        self.assertEqual(sent["request"].get_header("Content-type"), "application/json")
        self.assertEqual(json.loads(sent["request"].data)["model"], "university-model")
        self.assertNotIn("test-token", sent["request"].data.decode("utf-8"))

    def test_same_host_http_308_is_retried_without_changing_method(self):
        calls = []

        def opener(request, timeout):
            calls.append(request)
            if len(calls) == 1:
                headers = Message()
                headers["Location"] = "/v1/chat/completions/"
                raise HTTPError(request.full_url, 308, "Permanent Redirect", headers, None)
            return FakeLlmResponse(b'{"choices":[{"message":{"content":"{}"}}]}')

        content, _ = request_completion([{ "role": "user", "content": "test"}], self.environ, opener)
        self.assertEqual(content, "{}")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1].full_url, "https://university.example.edu/v1/chat/completions/")
        self.assertEqual(calls[1].get_method(), "POST")

    def test_llm_analysis_is_checked_before_returning(self):
        response = {
            "choices": [{"message": {"content": json.dumps({"analysis": [
                {"finding_id": item["id"], "explanation": "Риск объяснен.",
                 "recommendation": "Исправьте код.", "manual_check": "Проверьте ввод."}
                for item in self.report["findings"]
            ]}, ensure_ascii=False)}}]
        }
        analysis = analyze_report(
            self.report,
            self.environ,
            lambda request, timeout: FakeLlmResponse(json.dumps(response).encode("utf-8")),
        )
        self.assertEqual(analysis["status"], "ok")
        self.assertEqual(analysis["model"], "university-model")
        self.assertEqual(len(analysis["items"]), 5)

    def test_invalid_model_analysis_is_rejected(self):
        response = {"choices": [{"message": {"content": "not json"}}]}
        with self.assertRaisesRegex(LlmError, "ожидаемый JSON-анализ"):
            analyze_report(
                self.report,
                self.environ,
                lambda request, timeout: FakeLlmResponse(json.dumps(response).encode("utf-8")),
            )

    def test_missing_llm_environment_keeps_scanner_report(self):
        environment = dict(os.environ)
        for name in ("OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL"):
            environment.pop(name, None)
        process, report = run_cli("--path", ROOT / "examples" / "demo_source.py", "--llm", env=environment)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(len(report["findings"]), 5)
        self.assertEqual(report["llm_analysis"]["status"], "error")
        self.assertEqual(report["errors"][0]["code"], "LLM_CONFIG_MISSING")


if __name__ == "__main__":
    unittest.main()
