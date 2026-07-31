"""Google site 검색 대상의 검증과 로컬 저장."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse


DEFAULT_SEARCH_SITE = "claude.ai/public"


def normalize_search_site(value: str) -> str:
    """사용자가 입력한 site 검색 대상을 host/path 형식으로 맞춘다."""
    cleaned = value.strip()
    if cleaned.casefold().startswith("site:"):
        cleaned = cleaned[5:].strip()
    if not cleaned:
        raise ValueError("검색 대상을 입력해 주세요.")

    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or "." not in hostname or any(char.isspace() for char in hostname):
        raise ValueError("lovable.app처럼 올바른 도메인을 입력해 주세요.")
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("http 또는 https 주소만 사용할 수 있습니다.")

    port = f":{parsed.port}" if parsed.port else ""
    path = "/" + "/".join(part for part in parsed.path.split("/") if part)
    if path == "/":
        path = ""
    return f"{hostname}{port}{path}"


class SearchSiteStore:
    """사용자가 추가한 site 검색 대상을 JSON 파일에 보관한다."""

    def __init__(self, path: str | Path | None = None) -> None:
        root = Path(__file__).resolve().parents[1] / ".scanner-cache"
        self.path = Path(path) if path else root / "search_sites.json"

    def load(self) -> list[str]:
        sites = [DEFAULT_SEARCH_SITE]
        if not self.path.exists():
            return sites
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            values = payload.get("sites", []) if isinstance(payload, dict) else []
            for value in values:
                normalized = normalize_search_site(str(value))
                if normalized.casefold() not in {item.casefold() for item in sites}:
                    sites.append(normalized)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return sites
        return sites

    def save(self, sites: list[str]) -> None:
        unique: list[str] = []
        for value in sites:
            normalized = normalize_search_site(value)
            if normalized.casefold() not in {item.casefold() for item in unique}:
                unique.append(normalized)
        if DEFAULT_SEARCH_SITE.casefold() not in {item.casefold() for item in unique}:
            unique.insert(0, DEFAULT_SEARCH_SITE)

        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps({"sites": unique}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)
