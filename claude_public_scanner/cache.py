"""키워드별 검색 위치, 링크와 수집 레코드의 로컬 JSON 캐시."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import PageRecord


# 현재 시간을 저장하기 좋은 글자로 만든다.
def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class KeywordCache:
    # 검색어에 맞는 저장 파일을 준비한다.
    def __init__(self, keyword: str, root: str | Path | None = None) -> None:
        self.keyword = keyword.strip()
        self.root = Path(root or Path(__file__).resolve().parents[1] / ".scanner-cache")
        digest = hashlib.sha256(self.keyword.casefold().encode("utf-8")).hexdigest()[:16]
        self.path = self.root / f"{digest}.json"
        self.data = self._load()

    # 새 검색어에 사용할 빈 저장 공간을 만든다.
    def _empty(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0",
            "keyword": self.keyword,
            "search": {
                "next_start": 0,
                "completed": False,
                "pages_scanned": 0,
                "updated_at": "",
            },
            "links": [],
            "records": {},
        }

    # 전에 저장한 검색 결과를 불러온다.
    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return self._empty()
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
            if value.get("keyword", "").casefold() != self.keyword.casefold():
                return self._empty()
            if value.get("schema_version") != "2.0":
                # 예전 결과는 남기고 검색 위치만 처음으로 돌린다.
                value["schema_version"] = "2.0"
                value["search"] = {
                    "next_start": 0,
                    "completed": False,
                    "pages_scanned": 0,
                    "updated_at": "",
                }
            return value
        except (OSError, json.JSONDecodeError, TypeError):
            return self._empty()

    # 현재 검색 결과를 파일에 안전하게 저장한다.
    def save(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.data["updated_at"] = _now()
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(self.path)

    # 현재 검색어의 저장 결과를 모두 지운다.
    def reset(self) -> None:
        self.data = self._empty()
        if self.path.exists():
            self.path.unlink()

    # 지금까지 찾은 Claude 주소를 가져온다.
    @property
    def links(self) -> list[str]:
        return list(self.data.get("links", []))

    # 저장된 글 수집 결과를 가져온다.
    @property
    def records(self) -> dict[str, PageRecord]:
        return {
            url: PageRecord.from_dict(value)
            for url, value in self.data.get("records", {}).items()
        }

    # 다음에 검색을 시작할 위치를 가져온다.
    @property
    def next_start(self) -> int:
        return int(self.data.get("search", {}).get("next_start") or 0)

    # 검색을 끝까지 했는지 확인한다.
    @property
    def search_completed(self) -> bool:
        return bool(self.data.get("search", {}).get("completed"))

    # 지금까지 확인한 검색 페이지 수를 가져온다.
    @property
    def pages_scanned(self) -> int:
        return int(self.data.get("search", {}).get("pages_scanned") or 0)

    # 처음 발견한 주소만 저장한다.
    def add_links(self, urls: list[str]) -> int:
        known = set(self.links)
        added = 0
        for url in urls:
            if url not in known:
                self.data["links"].append(url)
                known.add(url)
                added += 1
        return added

    # 다음 검색 위치와 진행 상태를 저장한다.
    def update_search(self, next_start: int | None, completed: bool, pages_added: int = 1) -> None:
        search = self.data.setdefault("search", {})
        search["next_start"] = next_start
        search["completed"] = completed
        search["pages_scanned"] = int(search.get("pages_scanned") or 0) + pages_added
        search["updated_at"] = _now()

    # 글 하나의 수집 결과를 바로 저장한다.
    def save_record(self, record: PageRecord) -> None:
        self.data.setdefault("records", {})[record.url] = record.to_dict()
        self.save()

    # 새로 수집하거나 다시 시도할 주소만 고른다.
    def targets(
        self,
        retry_failures: bool = False,
        expected_source: str = "published_artifacts_api",
    ) -> list[str]:
        records = self.records
        targets: list[str] = []
        for url in self.links:
            record = records.get(url)
            if record is None:
                targets.append(url)
            elif record.source != expected_source:
                # 수집 방식이 달라진 예전 결과는 현재 방식으로 다시 받는다.
                targets.append(url)
            elif retry_failures and record.status in {"blocked", "failed"}:
                targets.append(url)
        return targets

    # 찾은 순서대로 글 수집 결과를 가져온다.
    def ordered_records(self) -> list[PageRecord]:
        records = self.records
        return [records[url] for url in self.links if url in records]
