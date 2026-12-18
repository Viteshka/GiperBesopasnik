"""Локальный веб-интерфейс для проверки публичных GitHub-репозиториев."""

import argparse
import json
import mimetypes
import os
import threading
import uuid
from collections import OrderedDict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from github_repo import GithubRepositoryError, parse_github_repository, run_github_scanners
from llm import LlmError, analyze_report, error_analysis, error_to_report
from report import build_report, make_error, serialize_report
from planner import available_tools, propose_plan
from llm import TEAM_STRATEGIES
from sast import run_sast
from semgrep_adapter import run_semgrep


HOST = "127.0.0.1"
PORT = 8000
MAX_REQUEST_BYTES = 2_048
MAX_SAVED_REPORTS = 20
STATIC_DIR = Path(__file__).resolve().parent / "web"


class ReportStore:
    """Хранит ограниченное число отчетов в памяти, чтобы скачивание не создавало лишних файлов."""

    def __init__(self):
        self._reports = OrderedDict()
        self._lock = threading.Lock()

    def save(self, report):
        report_id = uuid.uuid4().hex
        payload = serialize_report(report).encode("utf-8")
        with self._lock:
            self._reports[report_id] = payload
            while len(self._reports) > MAX_SAVED_REPORTS:
                self._reports.popitem(last=False)
        return report_id

    def get(self, report_id):
        with self._lock:
            return self._reports.get(report_id)


REPORTS = ReportStore()


def run_github_engines(repository, engine):
    """Run both engines against one temporary source tree."""
    scanners = [run_sast]
    if engine == "both":
        scanners.append(lambda path: run_semgrep(path, "auto"))
    return run_github_scanners(repository, 30, scanners)


def analyze_repository(repository_url, engine="builtin", llm_requested=False, agent=False, strategy="blue"):
    """Возвращает отчет для фронтенда; ошибки ввода остаются в стандартизированном JSON."""
    llm_requested = llm_requested or agent
    planning = None
    extra_errors = []
    inputs = {"path": None, "github_repo": None, "url": None, "sast_engine": engine}
    if llm_requested:
        inputs["strategy"] = strategy
    plan = [{"stage": "github", "action": "Скачать ZIP публичного GitHub-репозитория."}]
    if engine == "both":
        plan.append({"stage": "semgrep", "action": "Запустить Semgrep как внешний SAST-движок."})
    plan.extend([
        {"stage": "sast", "action": "Проверить Python-файлы без исполнения исходного кода."},
        {"stage": "report", "action": "Собрать результаты и ошибки в JSON-отчет."},
    ])
    if llm_requested:
        plan.insert(-1, {"stage": "llm", "action": "Запросить пояснения к найденным проблемам."})
    try:
        repository = parse_github_repository(repository_url)
    except GithubRepositoryError as error:
        return build_report(
            inputs,
            plan,
            [],
            [make_error(error.code, error.message, "github", hint=error.hint)],
            llm_requested=llm_requested,
        )

    inputs["github_repo"] = repository.source_url
    if agent:
        allowed = available_tools(True, False, engine)
        try:
            planning = propose_plan(allowed, strategy=TEAM_STRATEGIES[strategy])
        except LlmError as error:
            extra_errors.append(error_to_report(error, "planning"))
            planning = {"status": "fallback", "error_code": error.code,
                        "steps": [{"tool": tool, "reason": "Базовый план при ошибке LLM"} for tool in allowed]}
        plan = planning["steps"]
        registry = {"sast": run_sast, "semgrep": lambda path: run_semgrep(path, "auto")}
        results = run_github_scanners(repository, 30, [registry[step["tool"]] for step in plan])
    else:
        results = run_github_engines(repository, engine)
    report = build_report(inputs, plan, results, extra_errors, llm_requested=llm_requested)
    if llm_requested:
        try:
            report["llm_analysis"] = analyze_report(report)
        except Exception as exc:
            # В браузер передаём только ошибки проекта, без служебных данных API.
            error = exc if isinstance(exc, LlmError) else LlmError(
                "LLM_INTERNAL_ERROR", "Ошибка при обработке запроса к модели."
            )
            report = build_report(inputs, plan, results, [*extra_errors, error_to_report(error)], llm_requested=True)
            report["llm_analysis"] = error_analysis(error)
    if planning is not None:
        report["planning"] = planning
    return report


class SecurityWebHandler(BaseHTTPRequestHandler):
    server_version = "SecurityCheckWeb/1.0"

    def log_message(self, format_string, *arguments):
        # Не дублируем в консоли URL репозиториев и технические детали запросов.
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if path.startswith("/api/report/"):
            self.serve_report(path.removeprefix("/api/report/"))
            return
        if path == "/api/health":
            self.send_json(HTTPStatus.OK, {"status": "ok"})
            return
        self.serve_static(path)

    def do_POST(self):
        if urlsplit(self.path).path != "/api/analyze":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND"})
            return
        length = self.headers.get("Content-Length")
        try:
            length = int(length or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_REQUEST"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_JSON"})
            return

        repository_url = payload.get("repository_url") if isinstance(payload, dict) else None
        engine = payload.get("engine", "builtin") if isinstance(payload, dict) else "builtin"
        if not isinstance(repository_url, str) or len(repository_url) > 500:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_REPOSITORY_URL"})
            return
        if not isinstance(engine, str) or engine not in {"builtin", "both"}:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_ENGINE"})
            return

        llm_requested = payload.get("llm", False)
        if not isinstance(llm_requested, bool):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_LLM_OPTION"})
            return
        agent = payload.get("agent", False)
        if not isinstance(agent, bool):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_AGENT_OPTION"})
            return
        strategy = payload.get("strategy", "blue")
        if not isinstance(strategy, str) or strategy not in TEAM_STRATEGIES:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_STRATEGY"})
            return
        report = analyze_repository(repository_url, engine, llm_requested, agent, strategy)
        report_id = REPORTS.save(report)
        self.send_json(HTTPStatus.OK, {
            "report": report,
            "download_url": f"/api/report/{report_id}",
        })

    def serve_report(self, report_id):
        if len(report_id) != 32 or any(char not in "0123456789abcdef" for char in report_id):
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "REPORT_NOT_FOUND"})
            return
        report = REPORTS.get(report_id)
        if report is None:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "REPORT_NOT_FOUND"})
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="security-report.json"')
        self.send_header("Content-Length", str(len(report)))
        self.end_headers()
        self.wfile.write(report)

    def serve_static(self, request_path):
        relative = "index.html" if request_path in {"", "/"} else unquote(request_path).lstrip("/")
        candidate = (STATIC_DIR / relative).resolve()
        try:
            candidate.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "FORBIDDEN"})
            return
        if not candidate.is_file():
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND"})
            return
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        content = candidate.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status, payload):
        content = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Локальный веб-интерфейс security-check")
    parser.add_argument("--host", default=HOST, help="Адрес сервера, по умолчанию 127.0.0.1")
    parser.add_argument("--port", type=int, default=os.environ.get("PORT", PORT),
                        help="Порт сервера (переменная PORT или 8000)")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port должен быть от 1 до 65535")
    return args


def main(argv=None):
    args = parse_args(argv)
    server = ThreadingHTTPServer((args.host, args.port), SecurityWebHandler)
    print(f"Security Check Web: http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
