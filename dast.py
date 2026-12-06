"""Одна HTTP-проверка указанного адреса, без обхода сайта и отправки payload."""

import http.client
import math
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from report import ScanResult, make_error, make_finding


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        # Автопереход мог бы отправить запрос на адрес, который пользователь не указывал.
        return None


def validate_url(url):
    try:
        parts = urlsplit(url)
        port = parts.port
        valid = (parts.scheme in {"http", "https"} and parts.hostname
                 and parts.username is None and parts.password is None
                 and not parts.fragment and (port is None or port > 0)
                 and not any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url)
                 and "\\" not in url)
        if valid:
            url.encode("ascii")
        return bool(valid)
    except (ValueError, UnicodeError):
        return False


def check_headers(url, headers):
    """Находка означает недостающую меру защиты, а не доказанную эксплуатацию."""
    findings = []

    def add(rule, title, severity, evidence, description, recommendation):
        findings.append(make_finding(rule, "dast", title, severity, url, evidence,
                                     description, recommendation, confidence="high"))

    if urlsplit(url).scheme == "http":
        add("DAST001", "Адрес использует HTTP", "medium", "scheme=http",
            "Соединение с указанным адресом не шифруется TLS.",
            "Настройте HTTPS для передачи чувствительных данных.")
    elif not headers.get("Strict-Transport-Security", "").strip():
        add("DAST002", "Отсутствует HSTS", "low", "Strict-Transport-Security: <missing>",
            "HTTPS-ответ не содержит политику обязательного HTTPS для браузера.",
            "После настройки HTTPS добавьте подходящий Strict-Transport-Security.")

    if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
        add("DAST003", "Не задан X-Content-Type-Options: nosniff", "low",
            "X-Content-Type-Options: nosniff <not set>",
            "Ответ не запрещает браузеру угадывать MIME-тип содержимого.",
            "Указывайте корректный Content-Type и X-Content-Type-Options: nosniff.")

    content_type = headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    # CSP проверяем только для HTML, чтобы не требовать политику страницы от JSON API.
    if content_type in {"text/html", "application/xhtml+xml"}:
        if not headers.get("Content-Security-Policy", "").strip():
            add("DAST004", "У HTML-страницы отсутствует CSP", "low",
                "Content-Security-Policy: <missing>",
                "Страница не задает HTTP-политику ограничения загружаемых ресурсов.",
                "Разработайте Content-Security-Policy с учетом ресурсов приложения.")
    return findings


def run_dast(url, timeout=5.0):
    result = ScanResult("dast")
    if not validate_url(url):
        result.errors.append(make_error("INVALID_URL", "Некорректный HTTP/HTTPS URL.", "dast",
                                        hint="Укажите ASCII URL без логина, пароля и фрагмента #; кодируйте Unicode в URL."))
        return result
    if not math.isfinite(timeout) or not 0 < timeout <= 60:
        result.errors.append(make_error("INVALID_TIMEOUT", "Таймаут должен быть больше 0 и не больше 60 секунд.",
                                        "dast", url))
        return result
    try:
        # Явное прямое подключение делает локальную демонстрацию независимой от proxy env.
        opener = build_opener(ProxyHandler({}), NoRedirects())
        request = Request(url, headers={"User-Agent": "security-check/0.1"}, method="GET")
        with opener.open(request, timeout=timeout) as response:
            if not 200 <= response.status < 300:
                result.errors.append(make_error("HTTP_STATUS", f"Сервер вернул HTTP {response.status}.", "dast", url))
                return result
            # Тело не читаем: для этих проверок достаточно заголовков ответа.
            result.findings = check_headers(url, response.headers)
            result.checked = 1
    except HTTPError as error:
        code = "HTTP_REDIRECT" if 300 <= error.code < 400 else "HTTP_STATUS"
        hint = "Передайте конечный URL явно." if code == "HTTP_REDIRECT" else "Проверьте доступность нужной страницы."
        result.errors.append(make_error(code, f"Сервер вернул HTTP {error.code}.", "dast", url, hint))
        error.close()
    except (URLError, OSError, http.client.HTTPException, ValueError):
        # Не отключаем проверку TLS-сертификата даже при ошибке соединения.
        result.errors.append(make_error("NETWORK_ERROR", "Не удалось получить HTTP-ответ.", "dast", url,
                                        "Проверьте адрес, доступность, TLS-сертификат и таймаут."))
    return result
