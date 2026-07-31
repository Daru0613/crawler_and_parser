"""크롤러가 내보낸 JSON 파일을 다시 분석하는 오프라인 파서."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .artifact_api import extract_text_material, find_title
from .detector import detect_sensitive_info
from .models import PageRecord


class ParserInputError(ValueError):
    """지원하지 않거나 손상된 JSON 입력 파일."""


@dataclass(frozen=True)
class ParserResult:
    """JSON 파서의 페이지 및 민감정보 분석 결과."""

    records: list[PageRecord]
    page_count: int
    success_count: int
    finding_count: int


# JSON 파일을 열고 기본 형식이 맞는지 확인한다.
def _load_payload(path: Path) -> dict[str, Any]:
    if path.suffix.casefold() != ".json":
        raise ParserInputError("JSON(.json) 파일만 업로드할 수 있습니다.")
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise ParserInputError(f"파일을 읽을 수 없습니다: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ParserInputError(
            f"올바른 JSON 형식이 아닙니다(줄 {exc.lineno}, 열 {exc.colno})."
        ) from exc
    if not isinstance(payload, dict):
        raise ParserInputError("JSON 최상위 값은 객체여야 합니다.")
    return payload


# JSON 안에 수집한 글 목록이 있는지 확인한다.
def _page_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    pages = payload.get("pages")
    if not isinstance(pages, list):
        raise ParserInputError(
            "크롤러가 저장한 JSON이 아닙니다. 'pages' 배열을 찾을 수 없습니다."
        )
    if not all(isinstance(item, dict) for item in pages):
        raise ParserInputError("'pages' 배열에 올바르지 않은 항목이 있습니다.")
    return pages


# 본문이 없으면 원본 JSON에서 다시 꺼낸다.
def _refresh_text_from_raw_json(record: PageRecord) -> None:
    if record.text or record.raw_json is None:
        return
    raw_text, cleaned_text, paths = extract_text_material(
        record.raw_json,
        min_length=100,
    )
    record.text = raw_text
    record.cleaned_text = cleaned_text
    record.text_paths = paths
    if not record.title:
        record.title = find_title(record.raw_json)


# 크롤러 JSON의 모든 글을 다시 분석한다.
def analyze_json_file(path: str | Path) -> ParserResult:
    input_path = Path(path)
    payload = _load_payload(input_path)
    records: list[PageRecord] = []
    for index, item in enumerate(_page_items(payload), start=1):
        try:
            record = PageRecord.from_dict(item)
        except (KeyError, TypeError, ValueError) as exc:
            raise ParserInputError(
                f"pages[{index - 1}] 레코드를 읽을 수 없습니다: {exc}"
            ) from exc
        _refresh_text_from_raw_json(record)
        if record.status == "success" and record.text:
            record.findings = detect_sensitive_info(record.text)
        else:
            record.findings = []
        records.append(record)

    # 같은 유형과 값이 여러 문서에서 반복되면 수동 검토용 중복 상태로 표시한다.
    seen_values: set[tuple[str, str]] = set()
    for record in records:
        for finding in record.findings:
            if finding.verification_status == "False Positive":
                continue
            raw_value = record.text[finding.start : finding.end]
            fingerprint = (
                finding.category,
                re.sub(r"[\s-]+", "", raw_value).casefold(),
            )
            if fingerprint in seen_values:
                finding.verification_status = "Duplicate"
            else:
                seen_values.add(fingerprint)

    return ParserResult(
        records=records,
        page_count=len(records),
        success_count=sum(record.status == "success" for record in records),
        finding_count=sum(len(record.findings) for record in records),
    )
