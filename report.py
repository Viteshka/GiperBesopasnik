"""Общие структуры результатов и формирование JSON-отчета."""

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low", "info")


def make_error(code, message, stage, target=None, hint=None):
    """Ошибки выполнения храним отдельно от найденных рисков безопасности."""
    return {"code": code, "message": message, "stage": stage,
            "target": target, "hint": hint}


def make_finding(rule_id, kind, title, severity, target, evidence,
                 description, recommendation, line=None, confidence="medium"):
    """Один формат позволяет объединять результаты разных анализаторов."""
    return {
        "rule_id": rule_id, "type": kind, "title": title,
        "severity": severity, "confidence": confidence,
        "target": target, "line": line, "evidence": evidence,
        "description": description, "recommendation": recommendation,
    }


@dataclass
class ScanResult:
    """checked считает успешно проверенные файлы или HTTP-ответы."""

    stage: str
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    checked: int = 0
    checked_files: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


def result_status(errors, checked):
    if errors:
        return "partial" if checked else "error"
    return "ok"


TRAINING_FILES = {
    "benchmarks/training/source.py",
    "benchmarks/validation/source.py",
    "examples/demo_source.py",
}
PROJECT_ROOT = Path(__file__).resolve().parent


def is_training_file(location, repository):
    if repository:
        base = repository.rstrip("/")
        project = base.split("/tree/", 1)[0].removesuffix(".git")
        if project.lower() != "https://github.com/viteshka/giperbesopasnik":
            return False
        # Pages возвращает относительный путь, сервер добавляет URL репозитория.
        return location.removeprefix(base + ":") in TRAINING_FILES
    if location.partition("://")[1]:
        return False
    return Path(os.path.abspath(location)) in LOCAL_TRAINING_FILES


LOCAL_TRAINING_FILES = {PROJECT_ROOT / filename for filename in TRAINING_FILES}


def build_report(inputs, plan, results, extra_errors=None, llm_requested=False):
    findings = [finding for result in results for finding in result.findings]
    errors = [error for result in results for error in result.errors]
    errors.extend(extra_errors or [])
    # Вторичные ключи делают порядок одинаковым при повторной проверке кода.
    findings.sort(key=lambda item: (
        SEVERITIES.index(item["severity"]), item["target"],
        item["line"] or 0, item["rule_id"],
    ))
    numbered = []
    for index, item in enumerate(findings, start=1):
        location = str(item["target"]).replace("\\", "/")
        identity = [item["type"], item["rule_id"], location, item["line"], item["evidence"]]
        digest = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
        finding = dict(item, id=f"F{index:04d}", fingerprint=digest)
        if is_training_file(location, inputs.get("github_repo")):
            finding["training_example"] = True
        numbered.append(finding)
    findings = numbered
    checked = sum(result.checked for result in results)
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": {"name": "security-check", "version": "0.4.0", "llm_enabled": llm_requested},
        "input": inputs,
        "plan": plan,
        "stages": [
            {"name": result.stage, "checked": result.checked,
             "status": result_status(result.errors, result.checked), "metadata": result.metadata}
            for result in results
        ],
        "summary": {
            "status": result_status(errors, checked),
            "total_findings": len(findings),
            "training_findings": sum(bool(item.get("training_example")) for item in findings),
            "by_severity": {
                severity: sum(item["severity"] == severity for item in findings)
                for severity in SEVERITIES
            },
            "error_count": len(errors),
            "files_checked": len({path for r in results for path in r.checked_files}),
            "urls_checked": sum(r.checked for r in results if r.stage == "dast"),
        },
        "findings": findings,
        "llm_analysis": {"status": "not_requested", "model": None, "items": []},
        "errors": errors,
    }


def serialize_report(report):
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def write_report(report, output):
    """Заменяем отчет после полной записи, чтобы сбой не оставил обрезанный JSON."""
    output = Path(output)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=output.parent,
            prefix=".security-check-", suffix=".tmp", delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(serialize_report(report))
        os.replace(temporary_path, output)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
