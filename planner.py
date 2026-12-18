"""Validated audit plans. Plans contain tool IDs, never shell commands or targets."""
import json
from llm import LlmError, request_completion

TOOLS = {"sast", "semgrep", "dast"}


def available_tools(has_code, has_url, engine="builtin"):
    tools = []
    if has_code and engine in {"builtin", "both"}:
        tools.append("sast")
    if has_code and engine in {"semgrep", "both"}:
        tools.append("semgrep")
    if has_url:
        tools.append("dast")
    return tools


def validate_plan(content, allowed):
    try:
        plan = json.loads(content)
    except (ValueError, TypeError):
        raise LlmError("LLM_PLAN_INVALID", "План должен быть JSON-объектом.")
    if not isinstance(plan, dict) or set(plan) != {"steps"}:
        raise LlmError("LLM_PLAN_INVALID", "Недопустимая структура плана.")
    steps = plan["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= 3:
        raise LlmError("LLM_PLAN_INVALID", "План должен содержать от 1 до 3 этапов.")
    seen = set()
    for step in steps:
        if not isinstance(step, dict) or set(step) != {"tool", "reason"}:
            raise LlmError("LLM_PLAN_INVALID", "Недопустимые поля этапа.")
        tool = step["tool"]
        reason = step["reason"]
        if not isinstance(tool, str) or tool not in TOOLS or tool not in allowed or tool in seen:
            raise LlmError("LLM_PLAN_INVALID", "Недопустимый или повторный инструмент.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise LlmError("LLM_PLAN_INVALID", "Недопустимое объяснение этапа.")
        seen.add(tool)
    return plan


def propose_plan(allowed, completion=request_completion, strategy=None):
    """Only tool availability is sent to the model, never source paths or URLs."""
    messages = [
        {"role": "system", "content":
         'Составь план первичного аудита. Верни только JSON {"steps":[{"tool":"sast","reason":"почему"}]}. '
         'Выбирай только доступные инструменты, каждый не более одного раза. '
         'sast — AST Python, semgrep — внешний SAST, dast — только HTTP-заголовки. '
         'Не добавляй команды, параметры или адреса.'},
        {"role": "user", "content": json.dumps({"available_tools": allowed})}]
    if strategy:
        messages[0]["content"] += " " + strategy
    content, model = completion(messages)
    try:
        plan = validate_plan(content, allowed)
    except LlmError:
        if not strategy:
            raise
        # Один повтор при неверной структуре. Отказ модели не используем как инструкцию.
        messages[0]["content"] += ' Проверь формат: верхний ключ только "steps", у каждого шага только "tool" и "reason".'
        content, model = completion(messages)
        plan = validate_plan(content, allowed)
        return {"status": "ok", "attempts": 2, "model": model, **plan}
    return {"status": "ok", "model": model, **plan}
