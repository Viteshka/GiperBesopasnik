"""Небольшой анализатор Python: читает AST, но никогда не исполняет код цели."""

import ast
import io
import os
import tokenize
from pathlib import Path

from report import ScanResult, make_error, make_finding


MAX_FILE_BYTES = 1024 * 1024
IGNORED_DIRECTORIES = {".git", ".venv", "venv", "env", "__pycache__", "node_modules"}
SECRET_NAMES = {"password", "passwd", "secret", "secret_key", "api_key",
                "token", "access_token", "private_key"}
SHELL_CALLS = {"subprocess.run", "subprocess.call", "subprocess.Popen",
               "subprocess.check_call", "subprocess.check_output"}


def is_link(path):
    # Junction в Windows тоже может вести за пределы выбранной папки.
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def collect_files(target, errors):
    """Пропускаем зависимости и ссылки, ошибки доступа добавляем в отчет."""
    root = Path(target)
    if is_link(root):
        errors.append(make_error("UNSUPPORTED_PATH", "Путь является ссылкой.",
                                 "sast", str(root), "Передайте путь к обычной папке или файлу."))
        return []
    if root.is_file():
        return [root] if root.suffix.lower() == ".py" else []
    if not root.is_dir():
        errors.append(make_error("PATH_NOT_FOUND", "Путь не найден или недоступен.",
                                 "sast", str(root), "Проверьте путь и права доступа."))
        return []

    def on_walk_error(error):
        errors.append(make_error("DIRECTORY_READ_ERROR", "Не удалось прочитать каталог.",
                                 "sast", error.filename))

    files = []
    for directory, subdirs, names in os.walk(root, onerror=on_walk_error, followlinks=False):
        subdirs[:] = sorted(name for name in subdirs
                           if name not in IGNORED_DIRECTORIES
                           and not is_link(Path(directory) / name))
        for name in sorted(names):
            path = Path(directory) / name
            if path.suffix.lower() == ".py" and not is_link(path):
                files.append(path)
    return files


def qualified_name(node, aliases):
    """Учитываем простые импорты: import pickle as p и from pickle import loads."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parent = qualified_name(node.value, aliases)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def has_true_keyword(node, name):
    return any(keyword.arg == name and isinstance(keyword.value, ast.Constant)
               and keyword.value.value is True for keyword in node.keywords)


def scan_tree(tree, target):
    aliases = {}
    # Это только таблица простых импортов, без полного анализа областей видимости.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    findings = []

    def add(node, rule, title, severity, evidence, description, recommendation):
        findings.append(make_finding(rule, "sast", title, severity, target,
                                     evidence, description, recommendation, node.lineno))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = qualified_name(node.func, aliases)
            # Вместо исходной строки показываем имя вызова: аргументы могут содержать секреты.
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                add(node, "SAST001", "Динамическое выполнение Python-кода", "high",
                    f"{name}(...)", "Внешние данные в таком вызове могут стать исполняемым кодом.",
                    "Замените выполнение строки явной логикой или подходящим парсером данных.")
            if name == "os.system" or (name in SHELL_CALLS and has_true_keyword(node, "shell")):
                add(node, "SAST002", "Запуск команды через оболочку", "high", f"{name}(...)",
                    "Подстановка внешних данных в команду может привести к выполнению других команд.",
                    "Передавайте список аргументов в subprocess.run с shell=False; проверяйте ввод.")
            if name in {"pickle.load", "pickle.loads"}:
                add(node, "SAST003", "Десериализация pickle", "high", f"{name}(...)",
                    "Обработка недоверенного pickle может выполнить произвольный код.",
                    "Для недоверенных данных используйте JSON и проверяйте структуру данных.")
            if isinstance(node.func, ast.Attribute) and node.func.attr == "run" and has_true_keyword(node, "debug"):
                add(node, "SAST005", "Возможный запуск приложения с debug=True", "medium",
                    f"{name or '…​.run'}(..., debug=True)", "Отладочный режим может раскрыть внутренние данные приложения.",
                    "Проверьте назначение вызова и отключите отладку на рабочем сервере.")

        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str) or not value.value:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for assignment in targets:
                if not isinstance(assignment, ast.Name):
                    continue
                name = assignment.id.lower()
                if name in SECRET_NAMES or any(name.endswith("_" + key) for key in SECRET_NAMES):
                    add(node, "SAST004", "Возможный секрет в исходном коде", "high",
                        f"{assignment.id} = <redacted>",
                        "Переменной с именем секрета присвоена непустая строковая константа.",
                        "Храните реальные секреты в переменных окружения; раскрытый секрет замените.")
    return findings


def run_sast(target):
    result = ScanResult("sast")
    files = collect_files(target, result.errors)
    if not files and not result.errors:
        result.errors.append(make_error("NO_PYTHON_FILES", "Нет подходящих Python-файлов.",
                                        "sast", str(target), "Передайте файл .py или папку с такими файлами."))
    for path in files:
        try:
            # Ограничиваем само чтение, а не только проверку размера до чтения.
            with path.open("rb") as stream:
                raw = stream.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                result.errors.append(make_error("FILE_TOO_LARGE", "Файл больше 1 МиБ и пропущен.",
                                                "sast", str(path)))
                continue
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            source = raw.decode(encoding)
            tree = ast.parse(source, filename=str(path))
            result.findings.extend(scan_tree(tree, str(path)))
            result.checked += 1
            result.checked_files.append(os.path.normcase(str(path.resolve())))
        except SyntaxError as error:
            # Текст исключения SyntaxError может включать исходную строку с паролем.
            result.errors.append(make_error("PYTHON_SYNTAX_ERROR", "Не удалось разобрать синтаксис Python.",
                                            "sast", str(path), f"Проверьте строку {error.lineno or 1}."))
        except (UnicodeError, LookupError):
            result.errors.append(make_error("SOURCE_ENCODING_ERROR", "Не удалось определить кодировку файла.",
                                            "sast", str(path), "Используйте UTF-8 или корректный coding-заголовок."))
        except OSError:
            result.errors.append(make_error("FILE_READ_ERROR", "Не удалось прочитать файл.", "sast", str(path)))
        except (RecursionError, ValueError):
            result.errors.append(make_error("SOURCE_PARSE_ERROR", "Структура файла не поддерживается парсером.",
                                            "sast", str(path)))
    return result
