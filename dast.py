"""Одна HTTP-проверка указанного адреса, без обхода сайта и отправки payload."""

import http.client
import math
import re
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
    else:
        directives = headers["Strict-Transport-Security"].split(";")
        ages = [part.strip() for part in directives
                if part.partition("=")[0].strip().lower() == "max-age"]
        age = re.fullmatch(r'max-age\s*=\s*(?:"([0-9]+)"|([0-9]+))', ages[0], re.I) if len(ages) == 1 else None
        if not age or not (age.group(1) or age.group(2)).strip("0"):
            add("DAST006", "HSTS отключён или срок действия задан неверно", "low",
                "HSTS: max-age", "Для включения HSTS нужен один положительный срок действия.",
                "Укажите max-age в секундах и проверьте политику HTTPS.")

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
        policies = headers.get("Content-Security-Policy", "").lower().split(";")
        ancestors = next((p.split()[1:] for p in policies
                          if p.split()[:1] == ["frame-ancestors"]), None)
        protected = (bool(ancestors) and "*" not in ancestors if ancestors is not None
                     else headers.get("X-Frame-Options", "").strip().upper() in {"DENY", "SAMEORIGIN"})
        if not protected:
            add("DAST007", "Проверьте разрешение на встраивание страницы", "low",
                "frame-ancestors / X-Frame-Options", "HTML-ответ не задаёт явного ограничения на сайты, которые могут встроить страницу.",
                "Если встраивание не требуется, задайте frame-ancestors 'none' в CSP.")

    # Каждый Set-Cookie обрабатываем отдельно. В отчёт попадают только имена атрибутов.
    cookies = (headers.get_all("Set-Cookie", []) if hasattr(headers, "get_all")
               else [headers.get("Set-Cookie", "")])
    for index, cookie in enumerate(cookies, 1):
        pair, *attributes = cookie.split(";")
        if "=" not in pair:
            continue
        flags = {}
        for attribute in attributes:
            key, _, value = attribute.strip().partition("=")
            flags[key.lower()] = value.strip().lower()
        missing = [key for key in ("Secure", "HttpOnly") if key.lower() not in flags]
        if flags.get("samesite") not in {"strict", "lax", "none"}:
            missing.append("SameSite")
        if missing:
            add("DAST005", "Проверьте атрибуты cookie", "low",
                f"Set-Cookie #{index}: {', '.join(missing)}",
                "У cookie отсутствуют или некорректны перечисленные атрибуты.",
                "Для сеансовых cookie используйте Secure и HttpOnly. Выберите SameSite с учётом сценария входа.")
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
