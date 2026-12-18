"""CLI: связывает анализаторы и гарантирует единый JSON для штатных ошибок."""

import argparse
import math
import sys
from pathlib import Path

from dast import run_dast, validate_url
from github_repo import GithubRepositoryError, parse_github_repository, run_github_scanners
from llm import LlmError, analyze_report, error_analysis, error_to_report
from report import build_report, make_error, serialize_report, write_report
from planner import available_tools, propose_plan
from llm import TEAM_STRATEGIES
from sast import run_sast
from semgrep_adapter import run_semgrep
from zap_report import read_zap_report


class ArgumentError(Exception):
    pass


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Обычный argparse печатает текст в stderr, что нарушило бы JSON-контракт.
        raise ArgumentError(message)


def parse_args(argv=None):
    parser = JsonArgumentParser(description="Базовая проверка кода и HTTP-заголовков.", allow_abbrev=False)
    parser.add_argument("--path", help="Python-файл или папка с исходным кодом")
    parser.add_argument("--github-repo", help="HTTPS-ссылка на публичный GitHub-репозиторий")
    parser.add_argument("--url", help="HTTP/HTTPS адрес тестового приложения")
    parser.add_argument("--zap-report", help="Стандартный JSON-отчёт OWASP ZAP")
    parser.add_argument(
        "--sast-engine",
        choices=("builtin", "semgrep", "both"),
        default="builtin",
        help="SAST-движок: builtin (по умолчанию), semgrep или both",
    )
    parser.add_argument(
        "--semgrep-config",
        default="auto",
        help="Набор правил Semgrep, используется только с semgrep/both (по умолчанию: auto)",
    )
    parser.add_argument("--output", help="Путь к JSON-отчету, например report.json")
    parser.add_argument("--timeout", type=float, default=5.0, help="Сетевой таймаут: 0 < значение <= 60")
    parser.add_argument("--llm", action="store_true", help="Объяснить найденные проблемы через LLM")
    parser.add_argument("--plan-only", action="store_true", help="Получить проверенный LLM-план без запуска сканеров")
    parser.add_argument("--agent", action="store_true", help="Составить и исполнить LLM-план, затем объяснить находки")
    parser.add_argument("--strategy", choices=tuple(TEAM_STRATEGIES), help="Стратегия планирования и пояснений")
    args = parser.parse_args(argv)
    if args.strategy and not (args.agent or args.plan_only or args.llm):
        raise ArgumentError("--strategy применяется вместе с --agent, --plan-only или --llm.")
    if args.zap_report and (args.agent or args.plan_only):
        raise ArgumentError("Импорт ZAP доступен в режиме фиксированных проверок.")
    if not any((args.path, args.url, args.github_repo, args.zap_report)):
        raise ArgumentError("Передайте --path, --github-repo, --url или --zap-report.")
    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 60:
        raise ArgumentError("--timeout должен быть больше 0 и не больше 60 секунд.")
    if args.output and Path(args.output).suffix.lower() != ".json":
        raise ArgumentError("Файл --output должен иметь расширение .json.")
    if not args.semgrep_config.strip():
        raise ArgumentError("--semgrep-config не может быть пустым.")
    if args.github_repo:
        try:
            args.github_repo = parse_github_repository(args.github_repo)
        except GithubRepositoryError as error:
            raise ArgumentError(error.message) from error
    return args


def build_plan(args):
    plan = []
    if args.zap_report:
        plan.append({"stage": "zap", "action": "Импортировать предупреждения из отчёта OWASP ZAP."})
    if args.path:
        if args.sast_engine in {"builtin", "both"}:
            plan.append({"stage": "sast", "action": "Проверить Python-файлы по пяти AST-правилам."})
        if args.sast_engine in {"semgrep", "both"}:
            plan.append({"stage": "semgrep", "action": "Запустить Semgrep и преобразовать его JSON в общий формат."})
    if args.github_repo:
        plan.append({"stage": "github", "action": "Скачать ZIP публичного GitHub-репозитория и проверить Python-файлы выбранным SAST-движком."})
    if args.url:
        plan.append({"stage": "dast", "action": "Получить заголовки одного HTTP-ответа и проверить настройки."})
    if args.llm:
        plan.append({"stage": "llm", "action": "Попросить LLM объяснить уже найденные проблемы."})
    plan.append({"stage": "report", "action": "Отсортировать находки по критичности и сформировать JSON."})
    return plan


def run_sast_engines(target, args):
    """Вызывает только явно выбранные движки; Semgrep остается необязательной зависимостью."""
    results = []
    if args.sast_engine in {"builtin", "both"}:
        results.append(run_sast(target))
    if args.sast_engine in {"semgrep", "both"}:
        results.append(run_semgrep(target, args.semgrep_config))
    return results


def run_github_sast_engines(repository, args):
    """Run selected engines against the same downloaded snapshot."""
    scanners = []
    if args.sast_engine in {"builtin", "both"}:
        scanners.append(run_sast)
    if args.sast_engine in {"semgrep", "both"}:
        scanners.append(lambda path: run_semgrep(path, args.semgrep_config))
    return run_github_scanners(repository, args.timeout, scanners)


def main(argv=None):
    inputs = {"path": None, "github_repo": None, "url": None}
    plan, results, errors = [], [], []
    output = None
    planning = None
    llm_requested = False
    llm_analysis = {"status": "not_requested", "model": None, "items": []}
    try:
        args = parse_args(argv)
        output = args.output
        llm_requested = args.llm or args.agent
        # Некорректный URL может содержать пароль, поэтому не копируем его в отчет.
        inputs = {
            "path": args.path,
            "sast_engine": args.sast_engine,
            "github_repo": args.github_repo.source_url if args.github_repo else None,
            "url": args.url if args.url and validate_url(args.url) else None,
        }
        if args.strategy:
            inputs["strategy"] = args.strategy
        if args.plan_only:
            allowed = available_tools(bool(args.path or args.github_repo), bool(args.url and validate_url(args.url)), args.sast_engine)
            if not allowed:
                raise ArgumentError("Нет доступных инструментов для указанных входных данных.")
            try:
                proposed = propose_plan(allowed, strategy=TEAM_STRATEGIES.get(args.strategy))
                report = build_report(inputs, proposed["steps"], [])
                report["planning"] = proposed
            except LlmError as error:
                report = build_report(inputs, [], [], [error_to_report(error, "planning")])
                report["planning"] = {"status": "error", "error_code": error.code}
            if output:
                write_report(report, output)
            sys.stdout.write(serialize_report(report))
            return 0 if report["planning"]["status"] == "ok" else 2
        if args.agent:
            allowed = available_tools(bool(args.path or args.github_repo), bool(args.url and validate_url(args.url)), args.sast_engine)
            if not allowed:
                raise ArgumentError("Нет доступных инструментов для плана.")
            try:
                planning = propose_plan(allowed, strategy=TEAM_STRATEGIES.get(args.strategy))
            except LlmError as error:
                errors.append(error_to_report(error, "planning"))
                planning = {"status": "fallback", "error_code": error.code,
                            "steps": [{"tool": tool, "reason": "Базовый план при ошибке LLM"} for tool in allowed]}
            plan = planning["steps"]
            scanners = []
            for step in plan:
                if step["tool"] == "sast":
                    scanners.append(run_sast)
                elif step["tool"] == "semgrep":
                    scanners.append(lambda path: run_semgrep(path, args.semgrep_config))
            if args.path:
                results.extend(scanner(args.path) for scanner in scanners)
            if args.github_repo and scanners:
                results.extend(run_github_scanners(args.github_repo, args.timeout, scanners))
            if any(step["tool"] == "dast" for step in plan):
                results.append(run_dast(args.url, args.timeout))
        else:
            plan = build_plan(args)
        if args.path and not args.agent:
            results.extend(run_sast_engines(args.path, args))
        if args.github_repo and not args.agent:
            results.extend(run_github_sast_engines(args.github_repo, args))
        if args.url and not args.agent:
            results.append(run_dast(args.url, args.timeout))
        if args.zap_report:
            results.append(read_zap_report(args.zap_report))
    except ArgumentError as error:
        errors.append(make_error("INVALID_ARGUMENTS", str(error), "cli", hint="Справка: python main.py --help"))
    except KeyboardInterrupt:
        errors.append(make_error("INTERRUPTED", "Проверка прервана пользователем.", "runtime"))
    except Exception:
        # Последний рубеж: детали исключения могут содержать исходный код или учетные данные.
        errors.append(make_error("INTERNAL_ERROR", "Непредвиденная ошибка выполнения.", "runtime",
                                 hint="Проверьте окружение и запустите автоматические тесты."))

    report = build_report(inputs, plan, results, errors, llm_requested=llm_requested)
    if llm_requested:
        try:
            llm_analysis = analyze_report(report)
        except LlmError as error:
            errors.append(error_to_report(error))
            llm_analysis = error_analysis(error)
        except Exception:
            error = LlmError("LLM_INTERNAL_ERROR", "Непредвиденная ошибка LLM-модуля.")
            errors.append(error_to_report(error))
            llm_analysis = error_analysis(error)
        report = build_report(inputs, plan, results, errors, llm_requested=True)
        report["llm_analysis"] = llm_analysis
    if planning is not None:
        report["planning"] = planning
    if output:
        try:
            write_report(report, output)
        except (OSError, ValueError):
            errors.append(make_error("REPORT_WRITE_ERROR", "Не удалось сохранить отчет.", "report", output,
                                     "Проверьте существование папки и права на запись; JSON доступен в stdout."))
            report = build_report(inputs, plan, results, errors, llm_requested=llm_requested)
            report["llm_analysis"] = llm_analysis

    # stdout содержит ровно один JSON. На Windows явно используем UTF-8.
    sys.stdout.write(serialize_report(report))
    status = report["summary"]["status"]
    return {"ok": 0, "partial": 1, "error": 2}[status]


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
