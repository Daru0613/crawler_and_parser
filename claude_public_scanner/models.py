"""페이지 수집 결과와 민감정보 탐지 결과 데이터 모델."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Finding:
    category: str
    label: str
    masked_value: str
    start: int
    end: int
    line: int
    context: str
    confidence: str
    severity: str = "low"
    verification_status: str = "Unconfirmed"
    legal_classification: str = "personal_information"
    severity_reason: str = ""
    detection_confidence: str = "medium"
    risk_factors: list[str] = field(default_factory=list)

    # 탐지 결과를 파일에 저장할 수 있는 형태로 바꾼다.
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    # 파일에서 읽은 내용으로 탐지 결과를 다시 만든다.
    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Finding":
        return cls(
            **{
                key: value[key]
                for key in cls.__dataclass_fields__
                if key in value
            }
        )


@dataclass(slots=True)
class PageRecord:
    url: str
    artifact_id: str = ""
    api_url: str = ""
    title: str = ""
    collected_at: str = ""
    text: str = ""
    cleaned_text: str = ""
    text_paths: list[str] = field(default_factory=list)
    raw_json: Any = None
    source: str = ""
    status: str = "pending"
    error: str = ""
    findings: list[Finding] = field(default_factory=list)

    # 글 수집 결과를 파일에 저장할 수 있는 형태로 바꾼다.
    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["text_length"] = len(self.text)
        return result

    # 파일에서 읽은 내용으로 글 수집 결과를 다시 만든다.
    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "PageRecord":
        allowed = {
            key: value[key]
            for key in cls.__dataclass_fields__
            if key != "findings" and key in value
        }
        allowed["findings"] = [Finding.from_dict(item) for item in value.get("findings", [])]
        return cls(**allowed)
