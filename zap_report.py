"""Импорт стандартного JSON-отчёта OWASP ZAP с учебного стенда."""

import json
from pathlib import Path

from report import ScanResult, make_error, make_finding


def read_zap_report(filename):
    result = ScanResult("zap")
    try:
        sites = json.loads(Path(filename).read_text(encoding="utf-8-sig"))["site"]
        if not isinstance(sites, list) or not sites:
            raise ValueError()
        for site in sites:
            alerts = site["alerts"]
            if not isinstance(alerts, list):
                raise ValueError()
            for alert in alerts:
                # Сохраняем сводку по правилу. HTTP-запросы и cookie из отчёта не копируем.
                severity = {"0": "info", "1": "low", "2": "medium", "3": "high"}[str(alert["riskcode"])]
                target = site["@name"]
                title = alert["name"]
                if not isinstance(target, str) or not isinstance(title, str):
                    raise ValueError()
                result.findings.append(make_finding(
                    f"ZAP-{alert['pluginid']}", "dast", title, severity, target,
                    "OWASP ZAP", title, alert.get("solution") or "Проверьте предупреждение в ZAP.",
                ))
        result.metadata["sites_imported"] = len(sites)
        result.checked = len(sites)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        result = ScanResult("zap")
        result.errors.append(make_error("ZAP_REPORT_INVALID", "Не удалось прочитать JSON-отчёт ZAP.", "zap"))
    return result
