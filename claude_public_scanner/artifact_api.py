"""Claude 공개 published_artifacts API 클라이언트와 JSON 본문 추출."""

from __future__ import annotations

import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Iterator
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup


API_TEMPLATE = "https://claude.ai/api/published_artifacts/{artifact_id}"
PUBLIC_TEMPLATE = "https://claude.ai/public/artifacts/{artifact_id}"
REQUEST_HEADERS = {
    "Accept": "application/json",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/126.0.0.0 Safari/537.36"
    ),
}
ALLOWED_PREFIXES = (("public", "artifacts"), ("api", "published_artifacts"))
PRIORITY_KEYS = {"title", "content", "text", "body", "html", "code"}
SAFE_PATH_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HTML_TAG = re.compile(
    r"<(?:!doctype|html|head|body|div|p|span|script|style|h[1-6]|pre|code|"
    r"table|section|article)\b",
    re.IGNORECASE,
)
WHITESPACE = re.compile(r"\s+")


class ArtifactAPIError(RuntimeError):
    """API 수집 실패와 UI 상태를 함께 전달한다."""

    # 오류 내용과 처리 상태를 함께 저장한다.
    def __init__(self, message: str, status: str = "failed") -> None:
        super().__init__(message)
        self.status = status


class InvalidArtifactUrl(ArtifactAPIError):
    """지원하지 않는 공개 아티팩트 URL."""


class ArtifactRequestCancelled(ArtifactAPIError):
    """사용자가 API 수집을 중지함."""


@dataclass(frozen=True)
class ArtifactPayload:
    """API 응답과 추출된 분석 자료."""

    artifact_id: str
    api_url: str
    data: Any
    title: str
    text: str
    cleaned_text: str
    text_paths: list[str]


# Claude 주소에서 글의 고유 번호를 꺼낸다.
def extract_artifact_id(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise InvalidArtifactUrl("http 또는 https Claude URL이 아닙니다.")
    if (parsed.hostname or "").lower() != "claude.ai":
        raise InvalidArtifactUrl("claude.ai URL이 아닙니다.")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 3 or tuple(parts[:2]) not in ALLOWED_PREFIXES:
        raise InvalidArtifactUrl(
            "공개 아티팩트 URL 형식이 아닙니다: /public/artifacts/{UUID}"
        )
    try:
        parsed_uuid = uuid.UUID(parts[2])
    except ValueError as exc:
        raise InvalidArtifactUrl(
            f"아티팩트 ID가 올바른 UUID가 아닙니다: {parts[2]}"
        ) from exc
    if parts[2].lower() != str(parsed_uuid):
        raise InvalidArtifactUrl("아티팩트 UUID의 하이픈 형식이 올바르지 않습니다.")
    return str(parsed_uuid)


# Claude 주소를 한 가지 형식으로 맞춘다.
def canonical_public_url(value: str) -> str:
    return PUBLIC_TEMPLATE.format(artifact_id=extract_artifact_id(value))


# 글의 고유 번호로 API 주소를 만든다.
def build_api_url(artifact_id: str) -> str:
    return API_TEMPLATE.format(artifact_id=artifact_id)


# 서버가 알려준 재시도 시간을 초로 바꾼다.
def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(
                0.0,
                (retry_at - datetime.now(timezone.utc)).total_seconds(),
            )
        except (TypeError, ValueError, OverflowError):
            return None


# JSON 안에서 글이 있는 위치를 보기 쉽게 표시한다.
def _append_key(path: str, key: str) -> str:
    if SAFE_PATH_KEY.fullmatch(key):
        return f"{path}.{key}"
    escaped = key.replace("\\", "\\\\").replace('"', '\\"')
    return f'{path}["{escaped}"]'


# JSON 안쪽까지 모두 살펴보며 글자를 찾는다.
def walk_strings(
    value: Any,
    path: str = "root",
    key: str | None = None,
) -> Iterator[tuple[str, str | None, str]]:
    if isinstance(value, str):
        yield path, key, value
    elif isinstance(value, dict):
        for child_key, child in value.items():
            name = str(child_key)
            yield from walk_strings(child, _append_key(path, name), name)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk_strings(child, f"{path}[{index}]", None)


# 찾은 글자가 HTML인지 확인한다.
def _looks_like_html(text: str, key: str | None) -> bool:
    return bool(
        (key and key.casefold() == "html")
        or HTML_TAG.search(text[:4000])
    )


# HTML 태그를 빼고 읽기 쉬운 글로 바꾼다.
def _html_to_text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    return WHITESPACE.sub(" ", soup.get_text(" ", strip=True)).strip()


# 공백만 다른 같은 글을 중복으로 보지 않게 정리한다.
def _dedup_key(text: str) -> str:
    return WHITESPACE.sub(" ", text).strip()


# JSON에서 긴 본문과 본문 위치를 꺼낸다.
def extract_text_material(
    data: Any,
    min_length: int = 100,
) -> tuple[str, str, list[str]]:
    candidates: list[tuple[bool, str, str, str | None]] = []
    seen: set[str] = set()
    for path, key, value in walk_strings(data):
        text = value.strip()
        fingerprint = _dedup_key(text)
        if len(text) < min_length or not fingerprint or fingerprint in seen:
            continue
        seen.add(fingerprint)
        cleaned = _html_to_text(text) if _looks_like_html(text, key) else None
        if cleaned == text:
            cleaned = None
        candidates.append(
            (
                bool(key and key.casefold() in PRIORITY_KEYS),
                path,
                text,
                cleaned,
            )
        )

    candidates.sort(key=lambda item: not item[0])
    raw_sections: list[str] = []
    clean_sections: list[str] = []
    paths: list[str] = []
    for _priority, path, text, cleaned in candidates:
        paths.append(path)
        raw_sections.append(f"[JSON_PATH: {path}]\n{text}")
        if cleaned:
            clean_sections.append(f"[JSON_PATH: {path}]\n{cleaned}")
    return (
        "\n\n".join(raw_sections),
        "\n\n".join(clean_sections),
        paths,
    )


# JSON에서 가장 알맞은 제목을 찾는다.
def find_title(data: Any) -> str:
    titles: list[tuple[int, int, str]] = []
    for path, key, value in walk_strings(data):
        if not key or key.casefold() != "title":
            continue
        title = _dedup_key(_html_to_text(value) if _looks_like_html(value, key) else value)
        if 1 <= len(title) <= 300:
            titles.append((path.count(".") + path.count("["), len(title), title))
    return min(titles, default=(0, 0, ""))[2]


class PublishedArtifactClient:
    """인증 정보 없이 공개 published_artifacts API만 호출한다."""

    # API 요청에 필요한 기본 설정을 준비한다.
    def __init__(
        self,
        timeout: float = 20.0,
        max_attempts: int = 3,
        session: requests.Session | None = None,
        stop_event: threading.Event | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.timeout = timeout
        self.max_attempts = max(1, max_attempts)
        self.session = session or requests.Session()
        self.session.headers.update(REQUEST_HEADERS)
        self.stop_event = stop_event or threading.Event()
        self._sleep_function = sleeper

    # 중지 버튼이 눌렸는지 확인한다.
    def _check_cancelled(self) -> None:
        if self.stop_event.is_set():
            raise ArtifactRequestCancelled("사용자가 수집을 중지했습니다.")

    # 중지 여부를 확인하면서 다시 요청할 때까지 기다린다.
    def _sleep(self, seconds: float) -> None:
        remaining = max(0.0, seconds)
        while remaining > 0:
            self._check_cancelled()
            duration = min(0.2, remaining)
            self._sleep_function(duration)
            remaining -= duration

    # 공개 API에서 JSON을 받아 제목과 본문을 꺼낸다.
    def fetch(self, source_url: str, min_length: int = 100) -> ArtifactPayload:
        artifact_id = extract_artifact_id(source_url)
        api_url = build_api_url(artifact_id)
        for attempt in range(1, self.max_attempts + 1):
            self._check_cancelled()
            try:
                response = self.session.get(api_url, timeout=self.timeout)
            except requests.Timeout as exc:
                if attempt < self.max_attempts:
                    self._sleep(2 ** (attempt - 1))
                    continue
                raise ArtifactAPIError(
                    f"API 요청 시간이 {self.timeout:g}초를 초과했습니다."
                ) from exc
            except requests.ConnectionError as exc:
                if attempt < self.max_attempts:
                    self._sleep(2 ** (attempt - 1))
                    continue
                raise ArtifactAPIError("Claude 공개 API 연결에 실패했습니다.") from exc
            except requests.RequestException as exc:
                raise ArtifactAPIError(f"API 요청 오류: {exc}") from exc

            if response.status_code == 200:
                try:
                    data = response.json()
                except (requests.exceptions.JSONDecodeError, ValueError) as exc:
                    raise ArtifactAPIError(
                        "공개 API 응답이 올바른 JSON이 아닙니다."
                    ) from exc
                text, cleaned_text, paths = extract_text_material(
                    data, min_length=min_length
                )
                if not text:
                    raise ArtifactAPIError(
                        f"{min_length}자 이상의 본문 문자열을 찾지 못했습니다."
                    )
                return ArtifactPayload(
                    artifact_id=artifact_id,
                    api_url=api_url,
                    data=data,
                    title=find_title(data),
                    text=text,
                    cleaned_text=cleaned_text,
                    text_paths=paths,
                )

            if response.status_code == 403:
                raise ArtifactAPIError(
                    "HTTP 403: 공개 API 접근이 거부되었습니다.",
                    status="blocked",
                )
            if response.status_code == 404:
                raise ArtifactAPIError(
                    "HTTP 404: 삭제되었거나 공개되지 않은 아티팩트입니다.",
                    status="not_found",
                )
            if response.status_code == 429:
                retry_after = response.headers.get("Retry-After")
                wait = _retry_after_seconds(retry_after)
                if attempt < self.max_attempts:
                    self._sleep(wait if wait is not None else 2 ** (attempt - 1))
                    continue
                suffix = f" Retry-After: {retry_after}" if retry_after else ""
                raise ArtifactAPIError(
                    f"HTTP 429: 요청 제한이 계속되고 있습니다.{suffix}",
                    status="blocked",
                )
            if 500 <= response.status_code < 600 and attempt < self.max_attempts:
                self._sleep(2 ** (attempt - 1))
                continue
            raise ArtifactAPIError(
                f"HTTP {response.status_code}: 공개 API 요청이 실패했습니다."
            )

        raise ArtifactAPIError("공개 API 요청에 실패했습니다.")
