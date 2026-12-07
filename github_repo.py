"""Загрузка публичного GitHub-репозитория во временную папку для SAST."""

import io
import hashlib
import time
import re
import socket
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from report import ScanResult, make_error
from sast import run_sast


MAX_ARCHIVE_BYTES = 15 * 1024 * 1024
MAX_ARCHIVE_FILES = 2_000
MAX_UNPACKED_BYTES = 50 * 1024 * 1024
GITHUB_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class GithubRepositoryError(Exception):
    """Безопасная ошибка загрузки репозитория, пригодная для JSON-отчета."""

    def __init__(self, code, message, hint=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


@dataclass(frozen=True)
class GithubRepository:
    """Проверенная ссылка без query-параметров, учетных данных и иных URL частей."""

    owner: str
    name: str
    ref: str | None

    @property
    def source_url(self):
        url = f"https://github.com/{self.owner}/{self.name}"
        return url if self.ref is None else f"{url}/tree/{self.ref}"

    @property
    def archive_url(self):
        base = f"https://api.github.com/repos/{self.owner}/{self.name}/zipball"
        return base if self.ref is None else f"{base}/{quote(self.ref, safe='/')}"


def parse_github_repository(value):
    """Поддерживает ссылку на репозиторий и ссылку на ветку вида /tree/<ref>."""
    if not isinstance(value, str):
        raise GithubRepositoryError("GITHUB_URL_INVALID", "Ссылка на GitHub должна быть строкой.")
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as error:
        raise GithubRepositoryError("GITHUB_URL_INVALID", "Ссылка на GitHub имеет неверный формат.") from error

    host = parsed.hostname.lower() if parsed.hostname else ""
    if (parsed.scheme != "https" or host not in {"github.com", "www.github.com"}
            or port is not None or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        raise GithubRepositoryError(
            "GITHUB_URL_INVALID",
            "Нужна HTTPS-ссылка на публичный репозиторий github.com.",
            "Пример: https://github.com/owner/repository или ссылка /tree/branch.",
        )

    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        raise GithubRepositoryError("GITHUB_URL_INVALID", "В ссылке не указан владелец или репозиторий GitHub.")
    owner, name = parts[:2]
    name = name.removesuffix(".git")
    if not GITHUB_NAME.fullmatch(owner) or not GITHUB_NAME.fullmatch(name):
        raise GithubRepositoryError("GITHUB_URL_INVALID", "Имя владельца или репозитория GitHub содержит недопустимые символы.")

    tail = parts[2:]
    if not tail:
        return GithubRepository(owner, name, None)
    if len(tail) < 2 or tail[0] != "tree":
        raise GithubRepositoryError(
            "GITHUB_URL_INVALID",
            "Поддерживается ссылка на репозиторий или конкретную ветку /tree/<ref>.",
        )
    reference = "/".join(tail[1:])
    if not reference or len(reference) > 200 or any(char.isspace() for char in reference):
        raise GithubRepositoryError("GITHUB_URL_INVALID", "Имя ветки GitHub имеет неверный формат.")
    return GithubRepository(owner, name, reference)


def download_archive(repository, timeout, opener=urlopen):
    """Получает ZIP GitHub API; сервер перенаправляет запрос на codeload.github.com."""
    request = Request(
        repository.archive_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "security-check/0.3"},
    )
    try:
        with opener(request, timeout=timeout) as response:
            content = response.read(MAX_ARCHIVE_BYTES + 1)
    except HTTPError as error:
        raise GithubRepositoryError(
            "GITHUB_HTTP_ERROR",
            f"GitHub вернул HTTP {error.code} при загрузке репозитория.",
            "Проверьте ссылку, видимость репозитория и существование ветки.",
        ) from error
    except (URLError, OSError, socket.timeout, TimeoutError) as error:
        raise GithubRepositoryError(
            "GITHUB_NETWORK_ERROR",
            "Не удалось загрузить архив GitHub-репозитория.",
            "Проверьте интернет-соединение и повторите запуск.",
        ) from error
    if len(content) > MAX_ARCHIVE_BYTES:
        raise GithubRepositoryError(
            "GITHUB_ARCHIVE_TOO_LARGE",
            "Архив GitHub-репозитория превышает ограничение 15 МБ.",
            "Выберите меньший репозиторий или добавьте фильтрацию в следующей версии.",
        )
    return content


def extract_archive(content, destination):
    """Проверяет ZIP до извлечения, чтобы архив не мог записать файлы вне временной папки."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as error:
        raise GithubRepositoryError("GITHUB_ARCHIVE_INVALID", "GitHub вернул невалидный ZIP-архив.") from error

    with archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_FILES:
            raise GithubRepositoryError("GITHUB_ARCHIVE_TOO_LARGE", "В архиве слишком много файлов.")
        total_size = sum(item.file_size for item in members)
        if total_size > MAX_UNPACKED_BYTES:
            raise GithubRepositoryError(
                "GITHUB_ARCHIVE_TOO_LARGE",
                "Распакованный архив превысил бы ограничение 50 МБ.",
            )
        for item in members:
            path = PurePosixPath(item.filename)
            unix_mode = item.external_attr >> 16
            if (path.is_absolute() or ".." in path.parts or "\\" in item.filename
                    or ":" in item.filename or stat.S_ISLNK(unix_mode)):
                raise GithubRepositoryError(
                    "GITHUB_ARCHIVE_UNSAFE",
                    "Архив GitHub содержит небезопасный путь или символическую ссылку.",
                )
        archive.extractall(destination)

    directories = [path for path in Path(destination).iterdir() if path.is_dir()]
    return directories[0] if len(directories) == 1 else Path(destination)


def replace_temp_targets(result, source_root, repository):
    """Не раскрывает случайный путь временной папки в JSON-отчете."""
    source_root = Path(source_root).resolve()
    file_items = [{"target": path} for path in result.checked_files]
    for item in [*result.findings, *result.errors, *file_items]:
        target = item.get("target")
        if not target:
            continue
        try:
            relative_path = Path(target).resolve().relative_to(source_root)
        except (OSError, ValueError):
            item["target"] = repository.source_url
            continue
        item["target"] = repository.source_url if relative_path == Path(".") else (
            f"{repository.source_url}:{relative_path.as_posix()}"
        )

    result.checked_files = [item["target"] for item in file_items]


def run_github_scanners(repository, timeout, scanners, opener=urlopen):
    """Скачивает публичный репозиторий, запускает переданный SAST и удаляет копию после проверки."""
    try:
        with tempfile.TemporaryDirectory(prefix="security-check-github-") as folder:
            archive = download_archive(repository, timeout, opener)
            source_root = extract_archive(archive, folder)
            with zipfile.ZipFile(io.BytesIO(archive)) as archive_info:
                comment = archive_info.comment.decode("ascii", errors="replace").strip()
            commit_sha = comment.lower() if re.fullmatch(r"[0-9a-fA-F]{40}", comment) else None
            results = []
            for scanner in scanners:
                started = time.monotonic()
                result = scanner(source_root)
                result.metadata["duration_seconds"] = round(time.monotonic() - started, 6)
                result.metadata["archive_sha256"] = hashlib.sha256(archive).hexdigest()
                result.metadata["repository_url"] = repository.source_url
                result.metadata["commit_sha"] = commit_sha
                result.metadata["commit_source"] = "zip_comment" if commit_sha else None
                replace_temp_targets(result, source_root, repository)
                results.append(result)
            return results
    except GithubRepositoryError as error:
        return [ScanResult(
            "sast",
            errors=[make_error(error.code, error.message, "github", repository.source_url, error.hint)],
        )]
    except OSError:
        return [ScanResult(
            "sast",
            errors=[make_error(
                "GITHUB_DOWNLOAD_ERROR",
                "Не удалось подготовить GitHub-репозиторий к проверке.",
                "github",
                repository.source_url,
                "Проверьте доступ к временной папке и повторите запуск.",
            )],
        )]


def run_github_sast(repository, timeout, scanner=run_sast, opener=urlopen):
    """Backward-compatible single-scanner entry point."""
    return run_github_scanners(repository, timeout, [scanner], opener)[0]
