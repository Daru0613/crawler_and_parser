"""민감정보 정규식, 체크섬, 문맥 검증과 오탐 필터."""

from __future__ import annotations

import re
import ipaddress
from dataclasses import dataclass
from typing import Callable

from .models import Finding


@dataclass(frozen=True, slots=True)
class DetectionRule:
    category: str
    label: str
    pattern: re.Pattern[str]
    confidence: str
    validator: Callable[[str], bool] | None = None
    context_pattern: re.Pattern[str] | None = None


EXAMPLE_CONTEXT = re.compile(
    r"(예시|샘플|더미|테스트|가짜|example|sample|dummy|placeholder|"
    r"your[_ -]?(?:api[_ -]?)?key|redacted|xxxx+|문서용)",
    re.IGNORECASE,
)


# 값에서 숫자만 꺼낸다.
def _compact_digits(value: str) -> str:
    return re.sub(r"\D", "", value)


# 주민등록번호 형식과 마지막 확인 숫자를 검사한다.
def _valid_korean_rrn(value: str) -> bool:
    digits = _compact_digits(value)
    if len(digits) != 13 or digits[6] not in "12345678":
        return False
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    checksum = (11 - sum(int(n) * w for n, w in zip(digits[:12], weights)) % 11) % 10
    return checksum == int(digits[-1])


# 반복되거나 예시로 자주 쓰는 값을 걸러낸다.
def _not_repeated_or_sequential(value: str) -> bool:
    compact = re.sub(r"[^A-Za-z0-9]", "", value).lower()
    if len(set(compact)) <= 3:
        return False
    bad = ("123456789", "987654321", "abcdefgh", "qwerty", "000000")
    return not any(token in compact for token in bad)


# 카드번호가 실제 번호 규칙에 맞는지 확인한다.
def _valid_payment_card(value: str) -> bool:
    digits = _compact_digits(value)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for index, character in enumerate(digits):
        number = int(character)
        if index % 2 == parity:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


# 계좌번호처럼 보이는 숫자 형식인지 확인한다.
def _valid_bank_account(value: str) -> bool:
    digits = _compact_digits(value)
    return 8 <= len(digits) <= 20 and _not_repeated_or_sequential(digits)


# IBAN 계좌번호가 올바른 규칙인지 확인한다.
def _valid_iban(value: str) -> bool:
    compact = re.sub(r"\s", "", value).upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    converted = "".join(
        str(ord(character) - 55) if character.isalpha() else character
        for character in rearranged
    )
    try:
        return int(converted) % 97 == 1
    except ValueError:
        return False


# IP 주소가 올바른지 확인한다.
def _valid_ip_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not address.is_unspecified and not address.is_loopback


BANK_CONTEXT = re.compile(
    r"(계좌|통장|입금|송금|예금주|은행|bank|account|routing)",
    re.IGNORECASE,
)
CRYPTO_CONTEXT = re.compile(
    r"(암호화폐|코인|지갑|wallet|crypto|bitcoin|btc|ethereum|eth)",
    re.IGNORECASE,
)


RULES = (
    DetectionRule(
        "email",
        "이메일",
        re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![\w.-])"),
        "high",
    ),
    DetectionRule(
        "phone",
        "전화번호",
        re.compile(r"(?<!\d)(?:\+?82[- .]?)?(?:0?1[016789])[- .]?\d{3,4}[- .]?\d{4}(?!\d)"),
        "medium",
    ),
    DetectionRule(
        "phone",
        "일반/지역 전화번호",
        re.compile(r"(?<!\d)(?:\+?82[- .]?)?0(?:2|[3-6][1-5])[- .]?\d{3,4}[- .]?\d{4}(?!\d)"),
        "medium",
    ),
    DetectionRule(
        "resident_id",
        "주민/외국인등록번호",
        re.compile(r"(?<!\d)\d{6}[- ]?[1-8]\d{6}(?!\d)"),
        "high",
        _valid_korean_rrn,
    ),
    DetectionRule(
        "payment_card",
        "결제/신용카드 번호",
        re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        "high",
        _valid_payment_card,
    ),
    DetectionRule(
        "bank_account",
        "은행 계좌번호",
        re.compile(r"(?<!\d)(\d{2,6}(?:[- ]\d{2,6}){1,4}|\d{8,20})(?!\d)"),
        "medium",
        _valid_bank_account,
        BANK_CONTEXT,
    ),
    DetectionRule(
        "bank_account",
        "IBAN",
        re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}(?![A-Z0-9])"),
        "high",
        _valid_iban,
    ),
    DetectionRule(
        "api_key",
        "Anthropic API 키",
        re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "OpenAI API 키",
        re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "AWS Access Key",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "Google API 키",
        re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "Slack 토큰",
        re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "Stripe 비밀 키",
        re.compile(r"(?<![A-Za-z0-9])sk_(?:live|test)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "SendGrid API 키",
        re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "api_key",
        "GitHub 토큰",
        re.compile(r"(?<![A-Za-z0-9])gh(?:p|o|u|s|r)_[A-Za-z0-9]{36,255}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "credential",
        "데이터베이스 연결 비밀번호",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^:\s/@]+:([^@\s/]{4,})@[^\s]+"
        ),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "private_key",
        "개인키(PEM) 헤더",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "high",
    ),
    DetectionRule(
        "crypto_wallet",
        "Ethereum 지갑 주소",
        re.compile(r"(?<![A-Fa-f0-9])0x[A-Fa-f0-9]{40}(?![A-Fa-f0-9])"),
        "medium",
        _not_repeated_or_sequential,
        CRYPTO_CONTEXT,
    ),
    DetectionRule(
        "crypto_wallet",
        "Bitcoin 지갑 주소",
        re.compile(
            r"(?<![A-Za-z0-9])(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|"
            r"[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])"
        ),
        "medium",
        _not_repeated_or_sequential,
        CRYPTO_CONTEXT,
    ),
    DetectionRule(
        "network",
        "IP 주소",
        re.compile(
            r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)"
            r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
        ),
        "medium",
        _valid_ip_address,
    ),
    DetectionRule(
        "token",
        "JWT",
        re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "token",
        "Bearer 토큰",
        re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}={0,2})"),
        "medium",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "secret",
        "키/토큰 할당값",
        re.compile(
            r"""(?ix)
            \b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|
            private[_-]?key|secret[_-]?key|password|passwd)\b
            \s*(?:=|:)\s*["']?([A-Za-z0-9._~+/-]{12,}={0,2})
            """
        ),
        "medium",
        _not_repeated_or_sequential,
    ),
)


# 민감한 값의 일부를 가려서 보여준다.
def _mask(value: str, category: str) -> str:
    if category == "email" and "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:2]}***@{domain}"
    digits = _compact_digits(value)
    if category == "phone" and len(digits) >= 7:
        return f"{digits[:3]}-****-{digits[-4:]}"
    if category == "resident_id" and len(digits) == 13:
        return f"{digits[:6]}-*******"
    stripped = value.strip()
    if stripped.lower().startswith("bearer "):
        stripped = stripped.split(None, 1)[1]
    if len(stripped) <= 8:
        return "*" * len(stripped)
    return f"{stripped[:4]}…{stripped[-4:]}"


# 주변 글에서 민감한 값을 가린다.
def _redact_context(context: str, value: str, masked: str) -> str:
    return context.replace(value, masked).replace("\r", " ").replace("\n", " ⏎ ").strip()


# 본문 전체에서 민감정보로 의심되는 값을 찾는다.
def detect_sensitive_info(text: str) -> list[Finding]:
    findings: list[Finding] = []
    occupied: list[tuple[int, int]] = []

    for rule in RULES:
        for match in rule.pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            value_start = match.start(1) if match.lastindex else match.start()
            value_end = match.end(1) if match.lastindex else match.end()
            if any(value_start < end and value_end > start for start, end in occupied):
                continue
            nearby = text[max(0, value_start - 80) : min(len(text), value_end + 80)]
            if EXAMPLE_CONTEXT.search(nearby):
                continue
            if rule.context_pattern and not rule.context_pattern.search(nearby):
                continue
            if rule.validator and not rule.validator(value):
                continue
            masked = _mask(value, rule.category)
            findings.append(
                Finding(
                    category=rule.category,
                    label=rule.label,
                    masked_value=masked,
                    start=value_start,
                    end=value_end,
                    line=text.count("\n", 0, value_start) + 1,
                    context=_redact_context(nearby, value, masked),
                    confidence=rule.confidence,
                )
            )
            occupied.append((value_start, value_end))

    return sorted(findings, key=lambda item: item.start)
