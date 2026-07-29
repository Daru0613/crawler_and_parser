"""크롤러 JSON과 파서 검토용 CSV 내보내기."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path

from .models import PageRecord


PARSER_CSV_FIELDS = (
    "title",
    "url",
    "artifact_id",
    "api_url",
    "collected_at",
    "finding_category",
    "finding_label",
    "detected_value",
    "masked_value",
    "confidence",
    "line",
    "start",
    "end",
    "original_context",
    "context",
)


# 수집 결과를 한글이 깨지지 않는 JSON으로 저장한다.
def export_json(path: str | Path, keyword: str, records: list[PageRecord]) -> None:
    payload = {
        "schema_version": "2.0",
        "keyword": keyword,
        "exported_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": {
            "page_count": len(records),
            "success_count": sum(record.status == "success" for record in records),
            "not_found_count": sum(record.status == "not_found" for record in records),
            "blocked_count": sum(record.status == "blocked" for record in records),
            "failed_count": sum(record.status == "failed" for record in records),
            "finding_count": sum(len(record.findings) for record in records),
        },
        "pages": [record.to_dict() for record in records],
    }
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


# 분석 결과를 사람이 보기 쉬운 CSV로 저장한다.
def export_findings_csv(path: str | Path, records: list[PageRecord]) -> None:
    with Path(path).open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=PARSER_CSV_FIELDS)
        writer.writeheader()
        for record in records:
            for finding in record.findings:
                detected_value = record.text[finding.start : finding.end]
                context_start = max(0, finding.start - 80)
                context_end = min(len(record.text), finding.end + 80)
                original_context = (
                    record.text[context_start:context_end]
                    .replace("\r", " ")
                    .replace("\n", " ⏎ ")
                    .strip()
                )
                writer.writerow(
                    {
                        "title": record.title,
                        "url": record.url,
                        "artifact_id": record.artifact_id,
                        "api_url": record.api_url,
                        "collected_at": record.collected_at,
                        "finding_category": finding.category,
                        "finding_label": finding.label,
                        "detected_value": detected_value,
                        "masked_value": finding.masked_value,
                        "confidence": finding.confidence,
                        "line": finding.line,
                        "start": finding.start,
                        "end": finding.end,
                        "original_context": original_context,
                        "context": finding.context,
                    }
                )
