"""Адаптер Semgrep CLI: безопасно запускает инструмент и нормализует его JSON."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from report import ScanResult, make_error, make_finding
from sast import collect_files


SEMGREP_TIMEOUT_SECONDS = 60
MAX_OUTPUT_BYTES = 5 * 1024 * 1024
SEMGREP_SEVERITIES = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
    "ERROR": "high",
    "WARNING": "medium",
}


def find_semgrep_command():
    """Ищет CLI и учитывает типичную папку Scripts у Python в Windows."""
    executable = shutil.which("semgrep")
    if executable:
        return [executable]

    scripts_name = "semgrep.exe" if sys.platform == "win32" else "semgrep"
    candidate = Path(sys.executable).parent / ("Scripts" if sys.platform == "win32" else "bin") / scripts_name
    if candidate.is_file():
        return [str(candidate)]
    return None


def text_value(value, fallback, limit=500):
    """Не включаем в отчет объемный или неструктурированный вывод внешней утилиты."""
    if not isinstance(value, str):
        return fallback
    normalized = " ".join(value.split())
    return normalized[:limit] if normalized else fallback


def normalize_severity(extra):
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    for candidate in (metadata.get("severity"), metadata.get("impact"), extra.get("severity")):
        if isinstance(candidate, str):
            severity = SEMGREP_SEVERITIES.get(candidate.upper())
            if severity:
                return severity
    return "medium"


def normalize_confidence(extra):
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    value = metadata.get("confidence")
    if isinstance(value, str) and value.lower() in {"low", "medium", "high"}:
        return value.lower()
    return "medium"


def count_python_files(target):
    """До запуска инструмента проверяем, что ему передан доступный Python-исходник."""
    errors = []
    files = collect_files(target, errors)
    if errors:
        for error in errors:
            error["stage"] = "semgrep"
        return 0, errors
    if not files:
        return 0, [make_error(
            "NO_PYTHON_FILES",
            "Нет подходящих Python-файлов.",
            "semgrep",
            str(target),
            "Передайте файл .py или папку с такими файлами.",
        )]
    return len(files), []


def parse_semgrep_report(raw_output, checked):
    """Преобразует только документированный минимум Semgrep JSON в общий контракт findings."""
    try:
        report = json.loads(raw_output)
        findings = report["results"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_OUTPUT_INVALID",
            "Semgrep не вернул ожидаемый JSON-отчет.",
            "semgrep",
            hint="Проверьте установленную версию Semgrep и выбранный набор правил.",
        )])
    if not isinstance(findings, list):
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_OUTPUT_INVALID",
            "Поле results в отчете Semgrep имеет неверный формат.",
            "semgrep",
        )])

    result = ScanResult("semgrep")
    paths = report.get("paths")
    scanned = paths.get("scanned") if isinstance(paths, dict) else None
    if not isinstance(scanned, list) or any(not isinstance(p, str) or not p for p in scanned):
        result.errors.append(make_error(
            "SEMGREP_PATHS_INVALID", "Semgrep did not provide a valid paths.scanned list.", "semgrep"))
    else:
        result.checked_files = sorted({os.path.normcase(str(Path(p).resolve())) for p in scanned})
        result.checked = len(result.checked_files)
    for item in findings:
        if not isinstance(item, dict):
            result.errors.append(make_error(
                "SEMGREP_OUTPUT_INVALID", "Одна из находок Semgrep имеет неверный формат.", "semgrep"
            ))
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        rule_id = text_value(item.get("check_id"), "semgrep.unknown-rule", limit=200)
        message = text_value(extra.get("message"), "Срабатывание правила Semgrep.")
        target = text_value(item.get("path"), "<unknown>", limit=1000)
        line = start.get("line") if isinstance(start.get("line"), int) and start["line"] > 0 else None
        result.findings.append(make_finding(
            rule_id,
            "sast",
            message,
            normalize_severity(extra),
            target,
            rule_id,
            message,
            "Проверьте срабатывание по правилу Semgrep и устраните небезопасную конструкцию.",
            line,
            normalize_confidence(extra),
        ))
        result.findings[-1]["source"] = "semgrep"

    errors = report.get("errors", [])
    if not isinstance(errors, list):
        result.errors.append(make_error(
            "SEMGREP_OUTPUT_INVALID", "Поле errors в отчете Semgrep имеет неверный формат.", "semgrep"
        ))
    else:
        for item in errors:
            message = item.get("message") if isinstance(item, dict) else None
            result.errors.append(make_error(
                "SEMGREP_TOOL_ERROR",
                text_value(message, "Semgrep сообщил об ошибке при сканировании."),
                "semgrep",
            ))
    return result


def run_semgrep(target, config="auto", runner=subprocess.run, command_finder=find_semgrep_command):
    """Запускает Semgrep без shell=True; отсутствие внешнего инструмента становится JSON-ошибкой."""
    checked, input_errors = count_python_files(target)
    if input_errors:
        return ScanResult("semgrep", errors=input_errors)

    command = command_finder()
    if command is None:
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_NOT_INSTALLED",
            "Semgrep не установлен или недоступен из Python.",
            "semgrep",
            hint="Установите Semgrep: python -m pip install semgrep. Затем повторите запуск.",
        )])

    arguments = [*command, "scan", "--config", config, "--json", "--quiet", str(target)]
    try:
        process = runner(
            arguments,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SEMGREP_TIMEOUT_SECONDS,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_TIMEOUT",
            "Semgrep не завершился за отведенное время.",
            "semgrep",
            hint=f"Ограничение одного запуска: {SEMGREP_TIMEOUT_SECONDS} секунд.",
        )])
    except OSError:
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_EXECUTION_ERROR",
            "Не удалось запустить Semgrep.",
            "semgrep",
            hint="Проверьте установку Semgrep и доступ к исходному коду.",
        )])

    output = process.stdout or ""
    if len(output.encode("utf-8", errors="replace")) > MAX_OUTPUT_BYTES:
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_OUTPUT_TOO_LARGE",
            "JSON-отчет Semgrep превышает ограничение 5 МиБ.",
            "semgrep",
        )])
    if process.returncode not in {0, 1} and not output.strip():
        return ScanResult("semgrep", errors=[make_error(
            "SEMGREP_EXECUTION_FAILED",
            f"Semgrep завершился с кодом {process.returncode}.",
            "semgrep",
            hint="Проверьте конфигурацию правил и версию внешней утилиты.",
        )])
    result = parse_semgrep_report(output, checked)
    # Семgrep иногда завершает процесс с кодом 1 при наличии результатов.
    if process.returncode not in {0, 1} and not result.errors:
        result.errors.append(make_error(
            "SEMGREP_EXECUTION_FAILED",
            f"Semgrep завершился с кодом {process.returncode}.",
            "semgrep",
            hint="Проверьте конфигурацию правил и версию внешней утилиты.",
        ))
    return result
