"""Выводит модели университета в JSON без раскрытия токена."""

import json
import sys

from llm import LlmError, list_models
from report import make_error


def main():
    try:
        report = {"status": "ok", "models": list_models(), "errors": []}
        exit_code = 0
    except LlmError as error:
        report = {
            "status": "error",
            "models": [],
            "errors": [make_error(error.code, error.message, "models", hint=error.hint)],
        }
        exit_code = 2
    except Exception:
        report = {
            "status": "error",
            "models": [],
            "errors": [make_error("MODELS_INTERNAL_ERROR", "Непредвиденная ошибка списка моделей.", "models")],
        }
        exit_code = 2
    sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return exit_code


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
