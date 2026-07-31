"""Google 공개 링크 검색과 Claude 공개 API 수집 작업 흐름."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, quote_plus, unquote, urljoin, urlparse

from bs4 import BeautifulSoup
from selenium import webdriver
from selenium.common.exceptions import TimeoutException, WebDriverException
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from .artifact_api import (
    ArtifactAPIError,
    ArtifactRequestCancelled,
    InvalidArtifactUrl,
    PublishedArtifactClient,
    canonical_public_url,
)
from .cache import KeywordCache
from .detector import detect_sensitive_info
from .models import PageRecord
from .search_sites import DEFAULT_SEARCH_SITE, normalize_search_site


EventCallback = Callable[[str, dict], None]
GOOGLE_ORIGIN = "https://www.google.com"
BLOCK_MARKERS = (
    "unusual traffic",
    "our systems have detected",
    "not a robot",
    "/httpservice/retry/enablejs",
    "비정상적인 트래픽",
    "로봇이 아닙니다",
    "보안 확인 수행 중",
    "verify you are human",
    "select all squares containing",
)
NOT_FOUND_MARKERS = (
    "page not found",
    "페이지를 찾을 수 없습니다",
    "finding this page isn’t one of them",
    "finding this page isn't one of them",
)


class CrawlCancelled(Exception):
    pass


class SearchBlocked(RuntimeError):
    pass


# Google 검색 주소를 사용하기 쉬운 Claude 주소로 바꾼다.
def normalize_public_url(
    href: str,
    site_scope: str = DEFAULT_SEARCH_SITE,
) -> str | None:
    if not href:
        return None
    initial = urlparse(href)
    if href.startswith("/url?") or (
        initial.netloc.lower() in {"google.com", "www.google.com"} and initial.path == "/url"
    ):
        href = parse_qs(initial.query).get("q", [""])[0]
    href = unquote(href)
    scope = normalize_search_site(site_scope)
    if scope.casefold() == DEFAULT_SEARCH_SITE.casefold():
        try:
            return canonical_public_url(href)
        except InvalidArtifactUrl:
            return None

    parsed = urlparse(href)
    scope_parsed = urlparse(f"https://{scope}")
    hostname = (parsed.hostname or "").lower()
    scope_hostname = (scope_parsed.hostname or "").lower()
    scope_path = scope_parsed.path.rstrip("/")
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or not (hostname == scope_hostname or hostname.endswith(f".{scope_hostname}"))
        or (scope_path and not parsed.path.startswith(f"{scope_path}/") and parsed.path != scope_path)
    ):
        return None
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme.lower()}://{hostname}{port}{path}{query}"


# 화면에 로봇 확인이나 차단 문구가 있는지 확인한다.
def _is_block_page(text_or_html: str) -> bool:
    lowered = text_or_html.lower()
    return any(marker in lowered for marker in BLOCK_MARKERS)


# Google 검색 결과에서 다음 페이지 주소를 찾는다.
def _next_google_url(soup: BeautifulSoup, current_start: int) -> str | None:
    candidates = list(soup.select("a#pnnext, a[aria-label]"))
    candidates.extend(soup.find_all("a", href=True))
    for anchor in candidates:
        href = anchor.get("href", "")
        label = " ".join(
            (
                anchor.get_text(" ", strip=True),
                str(anchor.get("aria-label", "")),
                str(anchor.get("id", "")),
            )
        ).lower()
        parsed = urlparse(urljoin(GOOGLE_ORIGIN, href))
        query = parse_qs(parsed.query)
        try:
            target_start = int(query.get("start", ["0"])[0])
        except ValueError:
            continue
        is_next_label = any(word in label for word in ("next", "다음", "pnnext"))
        if parsed.path == "/search" and target_start > current_start and is_next_label:
            return urljoin(GOOGLE_ORIGIN, href)
    return None


# Google 검색 결과에서 Claude 주소와 다음 페이지를 찾는다.
def parse_google_results(
    html: str,
    current_start: int = 0,
    site_scope: str = DEFAULT_SEARCH_SITE,
) -> tuple[list[str], str | None]:
    if _is_block_page(html):
        raise SearchBlocked("사용자 확인이 필요한 검색 페이지입니다.")
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    seen: set[str] = set()
    for anchor in soup.select("a[href]"):
        normalized = normalize_public_url(anchor.get("href", ""), site_scope)
        if normalized and normalized not in seen:
            seen.add(normalized)
            links.append(normalized)
    return links, _next_google_url(soup, current_start)


# 예전 방식으로 받은 페이지가 정상인지 확인한다.
def classify_page(status_code: int, text: str, html: str) -> tuple[str, str]:
    lowered = text.lower()
    if status_code == 404 or any(marker in lowered for marker in NOT_FOUND_MARKERS):
        return "not_found", "삭제되었거나 만료된 Claude 공개 링크입니다."
    if status_code in {401, 403, 429} or _is_block_page(html) or _is_block_page(text):
        return "blocked", "접근 차단 또는 사용자 확인 응답입니다."
    if status_code >= 400:
        return "failed", f"HTTP {status_code}"
    if len(text.strip()) < 30:
        return "failed", "유효한 페이지 본문을 찾지 못했습니다."
    return "success", ""


class ClaudePublicCrawler:
    # 검색에 필요한 설정과 저장 정보를 준비한다.
    def __init__(
        self,
        keyword: str,
        delay_seconds: float = 2.5,
        max_pages: int = 100,
        page_timeout: int = 30,
        callback: EventCallback | None = None,
        stop_event: threading.Event | None = None,
        profile_dir: str | Path | None = None,
        cache_dir: str | Path | None = None,
        reset_cache: bool = False,
        retry_failures: bool = False,
        min_text_length: int = 100,
        site_scope: str = DEFAULT_SEARCH_SITE,
    ) -> None:
        self.keyword = keyword.strip()
        self.site_scope = normalize_search_site(site_scope)
        self.is_claude_site = self.site_scope.casefold() == DEFAULT_SEARCH_SITE.casefold()
        self.delay_seconds = max(1.0, delay_seconds)
        self.max_pages = max(1, min(max_pages, 100))
        self.page_timeout = max(10, page_timeout)
        self.callback = callback or (lambda _event, _payload: None)
        self.stop_event = stop_event or threading.Event()
        self.profile_dir = Path(profile_dir or Path(__file__).resolve().parents[1] / ".chrome-profile")
        self.cache = KeywordCache(f"site:{self.site_scope} {self.keyword}", cache_dir)
        self.reset_cache = reset_cache
        self.retry_failures = retry_failures
        self.min_text_length = max(1, min_text_length)

    # 작업 진행 내용을 화면으로 보낸다.
    def _emit(self, event: str, **payload: object) -> None:
        self.callback(event, payload)

    # 중지 버튼이 눌렸는지 확인한다.
    def _check_cancelled(self) -> None:
        if self.stop_event.is_set():
            raise CrawlCancelled

    # 중지 여부를 확인하면서 요청 간격만큼 기다린다.
    def _sleep(self, seconds: float | None = None) -> None:
        deadline = time.monotonic() + (self.delay_seconds if seconds is None else seconds)
        while time.monotonic() < deadline:
            self._check_cancelled()
            time.sleep(min(0.2, deadline - time.monotonic()))

    # Google 검색에 사용할 Chrome을 연다.
    def _new_driver(self) -> webdriver.Chrome:
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        options = Options()
        options.add_argument("--start-maximized")
        options.add_argument("--disable-notifications")
        options.add_argument("--lang=ko-KR")
        options.add_argument(f"--user-data-dir={self.profile_dir.resolve()}")
        options.add_experimental_option("excludeSwitches", ["enable-logging"])
        driver = webdriver.Chrome(options=options)
        driver.set_page_load_timeout(self.page_timeout)
        return driver

    # 현재 Chrome 화면의 글과 HTML을 가져온다.
    @staticmethod
    def _page_material(driver: webdriver.Chrome) -> tuple[str, str]:
        try:
            text = driver.find_element(By.TAG_NAME, "body").text.strip()
        except WebDriverException:
            text = ""
        try:
            html = driver.page_source
        except WebDriverException:
            html = ""
        return text, html

    # 화면에 로봇 확인 상자가 보이는지 확인한다.
    @staticmethod
    def _displayed_verification_widget(driver: webdriver.Chrome) -> bool:
        selectors = (
            'iframe[src*="recaptcha"]',
            'iframe[src*="challenges.cloudflare.com"]',
            ".g-recaptcha",
            "#recaptcha",
            ".cf-turnstile",
            "#challenge-stage",
        )
        for selector in selectors:
            try:
                if any(element.is_displayed() for element in driver.find_elements(By.CSS_SELECTOR, selector)):
                    return True
            except WebDriverException:
                continue
        return False

    # 사용자 확인이 필요한 화면인지 판단한다.
    def _verification_reason(self, driver: webdriver.Chrome, site_name: str) -> str:
        text, _html = self._page_material(driver)
        lowered_text = text.lower()
        try:
            current_url = driver.current_url.lower()
        except WebDriverException:
            current_url = ""

        if site_name == "Google":
            if any(marker in current_url for marker in ("/sorry/", "/recaptcha/", "/challenge/")):
                return f"차단 URL 감지: {urlparse(current_url).path}"
            for marker in (
                "unusual traffic",
                "our systems have detected",
                "비정상적인 트래픽",
                "로봇이 아닙니다",
                "select all squares containing",
            ):
                if marker in lowered_text:
                    return f"화면 문구 감지: {marker}"
            return ""

        for marker in (
            "보안 확인 수행 중",
            "verify you are human",
            "checking if the site connection is secure",
            "사용자가 봇이 아님을 확인",
        ):
            if marker in lowered_text:
                return f"화면 문구 감지: {marker}"
        if self._displayed_verification_widget(driver):
            return "화면에 표시된 확인 위젯 감지"
        return ""

    # 사용자 확인 화면이 아직 남아 있는지 확인한다.
    def _verification_present(self, driver: webdriver.Chrome, site_name: str) -> bool:
        return bool(self._verification_reason(driver, site_name))

    # 사용자가 Google 확인을 끝낼 때까지 기다린다.
    def _wait_for_human_verification(self, driver: webdriver.Chrome, site_name: str) -> None:
        reason = self._verification_reason(driver, site_name)
        if not reason:
            return
        self._emit(
            "status",
            message=(
                f"{site_name} 사용자 확인 화면입니다. 열린 Chrome에서 직접 완료해 주세요. "
                f"완료를 감지하면 자동으로 계속합니다 (최대 5분). [{reason}]"
            ),
        )
        self._emit("verification_required", site=site_name)
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            self._check_cancelled()
            time.sleep(1)
            if not self._verification_present(driver, site_name):
                self._emit("status", message=f"{site_name} 사용자 확인 완료. 자동 수집을 재개합니다.")
                return
        raise TimeoutException(f"{site_name} 사용자 확인 대기 시간이 초과되었습니다.")

    # 검색 주소를 열고 화면이 준비될 때까지 기다린다.
    def _open(self, driver: webdriver.Chrome, url: str) -> None:
        try:
            driver.get(url)
        except TimeoutException:
            driver.execute_script("window.stop();")
        WebDriverWait(driver, 10).until(
            lambda item: item.execute_script("return document.readyState") in {"interactive", "complete"}
        )

    # 열린 Google 화면에서 다음 페이지 주소를 찾는다.
    @staticmethod
    def _find_next_search_url(driver: webdriver.Chrome, current_start: int) -> str | None:
        for anchor in driver.find_elements(By.CSS_SELECTOR, "a[href]"):
            href = anchor.get_attribute("href") or ""
            label = " ".join(
                (
                    anchor.text,
                    anchor.get_attribute("aria-label") or "",
                    anchor.get_attribute("id") or "",
                )
            ).lower()
            parsed = urlparse(href)
            try:
                target_start = int(parse_qs(parsed.query).get("start", ["0"])[0])
            except ValueError:
                continue
            if (
                parsed.netloc.lower() in {"google.com", "www.google.com"}
                and parsed.path == "/search"
                and target_start > current_start
                and any(word in label for word in ("next", "다음", "pnnext"))
            ):
                return href
        return None

    # Google 검색 페이지를 돌며 새 Claude 주소를 저장한다.
    def discover_links(self, driver: webdriver.Chrome) -> list[str]:
        expected_source = (
            "published_artifacts_api" if self.is_claude_site else "rendered_web_page"
        )
        if self.cache.search_completed:
            self._emit("status", message="이 키워드는 검색 마지막 페이지까지 캐시되어 있습니다.")
            self._emit("search_complete", count=len(self.cache.links), new_count=0)
            return self.cache.targets(self.retry_failures, expected_source)

        seen = set(self.cache.links)
        initial_count = len(seen)
        encoded_query = quote_plus(
            f'site:{self.site_scope} "{self.keyword}"'
        )
        start = self.cache.next_start
        next_url: str | None = (
            f"{GOOGLE_ORIGIN}/search?q={encoded_query}&num=10&filter=0&hl=ko&pws=0&start={start}"
        )

        self._emit("phase", name="search")
        for batch_index in range(self.max_pages):
            self._check_cancelled()
            if not next_url:
                break
            raw_start = parse_qs(urlparse(next_url).query).get("start", [str(start)])[0]
            try:
                current_start = int(raw_start)
            except ValueError:
                current_start = start
            page_number = current_start // 10 + 1
            self._emit(
                "status",
                message=(
                    f"Google 검색 결과 {page_number}페이지 확인 중 "
                    f"(이번 실행 {batch_index + 1}/{self.max_pages})…"
                ),
            )
            self._open(driver, next_url)
            self._wait_for_human_verification(driver, "Google")

            page_urls: list[str] = []
            for anchor in driver.find_elements(By.CSS_SELECTOR, "a[href]"):
                normalized = normalize_public_url(
                    anchor.get_attribute("href") or "",
                    self.site_scope,
                )
                if normalized and normalized not in page_urls:
                    page_urls.append(normalized)
            new_count = self.cache.add_links(page_urls)
            for normalized in page_urls:
                if normalized not in seen:
                    seen.add(normalized)
                    self._emit("discovered", count=len(seen), url=normalized)

            following_url = self._find_next_search_url(driver, current_start)
            following_start: int | None = None
            if following_url:
                try:
                    following_start = int(
                        parse_qs(urlparse(following_url).query).get("start", [""])[0]
                    )
                except ValueError:
                    following_start = None

            completed = not following_url or following_start is None or new_count == 0
            self.cache.update_search(
                next_start=None if completed else following_start,
                completed=completed,
            )
            self.cache.save()
            self._emit(
                "status",
                message=f"검색 {page_number}페이지: 새 링크 {new_count}개 · 누적 {len(seen)}개",
            )
            if not following_url:
                self._emit("status", message="검색 결과의 마지막 페이지에 도달했습니다.")
                break
            if following_start is None:
                self._emit("status", message="유효한 다음 검색 위치가 없어 순회를 종료합니다.")
                break
            if new_count == 0:
                self._emit("status", message="새 검색 결과가 없어 순회를 종료합니다.")
                break
            next_url = following_url
            if batch_index + 1 < self.max_pages:
                self._sleep(max(2.0, self.delay_seconds))

        self._emit(
            "search_complete",
            count=len(self.cache.links),
            new_count=len(self.cache.links) - initial_count,
        )
        return self.cache.targets(self.retry_failures, expected_source)

    # Claude 글 하나를 받아 민감정보를 검사한다.
    def _collect_one(
        self,
        client: PublishedArtifactClient,
        url: str,
    ) -> PageRecord:
        record = PageRecord(url=url, source="published_artifacts_api")
        record.collected_at = datetime.now().astimezone().isoformat(timespec="seconds")
        try:
            payload = client.fetch(url, min_length=self.min_text_length)
            record.artifact_id = payload.artifact_id
            record.api_url = payload.api_url
            record.title = payload.title
            record.text = payload.text
            record.cleaned_text = payload.cleaned_text
            record.text_paths = payload.text_paths
            record.raw_json = payload.data
            record.status = "success"
            record.findings = detect_sensitive_info(record.text)
        except ArtifactRequestCancelled as exc:
            raise CrawlCancelled from exc
        except ArtifactAPIError as exc:
            record.status = exc.status
            record.error = str(exc)
        return record

    # 일반 사이트는 Chrome에 렌더링된 화면의 제목과 본문을 수집한다.
    def _collect_web_page(self, driver: webdriver.Chrome, url: str) -> PageRecord:
        record = PageRecord(url=url, source="rendered_web_page")
        record.collected_at = datetime.now().astimezone().isoformat(timespec="seconds")
        try:
            self._open(driver, url)
            self._wait_for_human_verification(
                driver,
                urlparse(url).hostname or "웹사이트",
            )
            text, _html = self._page_material(driver)
            record.title = driver.title.strip()
            record.text = text
            record.cleaned_text = text
            if len(text) < self.min_text_length:
                record.status = "failed"
                record.error = (
                    f"{self.min_text_length}자 이상의 렌더링된 본문을 찾지 못했습니다."
                )
            else:
                record.status = "success"
                record.findings = detect_sensitive_info(text)
        except TimeoutException:
            record.status = "failed"
            record.error = "페이지 로딩 시간이 초과되었습니다."
        except WebDriverException as exc:
            record.status = "failed"
            record.error = f"페이지 수집 오류: {exc}"
        return record

    # 검색부터 수집과 저장까지 전체 작업을 실행한다.
    def run(self) -> list[PageRecord]:
        if not self.keyword:
            raise ValueError("검색 키워드가 비어 있습니다.")
        records: list[PageRecord] = []
        driver: webdriver.Chrome | None = None
        expected_source = (
            "published_artifacts_api" if self.is_claude_site else "rendered_web_page"
        )
        try:
            if self.reset_cache:
                self.cache.reset()
            self._emit(
                "cache_loaded",
                link_count=len(self.cache.links),
                record_count=len(self.cache.ordered_records()),
                next_start=self.cache.next_start,
                completed=self.cache.search_completed,
            )
            if self.cache.search_completed:
                self._emit(
                    "status",
                    message=(
                        "검색 링크 캐시가 완료되어 "
                        + (
                            "공개 JSON API 수집을 시작합니다."
                            if self.is_claude_site
                            else "저장된 링크의 웹페이지를 Chrome으로 수집합니다."
                        )
                    ),
                )
                self._emit(
                    "search_complete",
                    count=len(self.cache.links),
                    new_count=0,
                )
                links = self.cache.targets(self.retry_failures, expected_source)
            else:
                self._emit("status", message="Google 검색용 Chrome을 시작하는 중…")
                driver = self._new_driver()
                links = self.discover_links(driver)
                if self.is_claude_site:
                    try:
                        driver.quit()
                    except WebDriverException:
                        pass
                    driver = None
            if not links:
                records = self.cache.ordered_records()
                self._emit("complete", records=records, cancelled=False)
                return records

            self._emit(
                "phase",
                name="collect",
                total=len(links),
                source=expected_source,
            )
            client = (
                PublishedArtifactClient(
                    timeout=20.0,
                    max_attempts=3,
                    stop_event=self.stop_event,
                )
                if self.is_claude_site
                else None
            )
            if not self.is_claude_site and driver is None:
                self._emit("status", message="웹페이지 수집용 Chrome을 시작하는 중…")
                driver = self._new_driver()
            if not self.is_claude_site:
                assert driver is not None
            for index, url in enumerate(links, start=1):
                self._check_cancelled()
                self._emit(
                    "status",
                    message=(
                        (
                            "Claude 공개 JSON API 수집·분석 중 "
                            if self.is_claude_site
                            else f"{self.site_scope} 웹페이지 수집·분석 중 "
                        )
                        + f"({index}/{len(links)})"
                    ),
                )
                record = (
                    self._collect_one(client, url)
                    if client is not None
                    else self._collect_web_page(driver, url)
                )
                records.append(record)
                self.cache.save_record(record)
                self._emit(
                    "collected",
                    current=index,
                    total=len(links),
                    record=record,
                    finding_count=sum(
                        len(item.findings) for item in self.cache.ordered_records()
                    ),
                )
                if index < len(links):
                    self._sleep()
            records = self.cache.ordered_records()
            self._emit("complete", records=records, cancelled=False)
            return records
        except CrawlCancelled:
            records = self.cache.ordered_records()
            self._emit("complete", records=records, cancelled=True)
            return records
        except Exception as exc:
            records = self.cache.ordered_records()
            self._emit("error", message=f"{type(exc).__name__}: {exc}", records=records)
            return records
        finally:
            if driver is not None:
                try:
                    driver.quit()
                except WebDriverException:
                    pass
