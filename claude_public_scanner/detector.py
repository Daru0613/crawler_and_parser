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
    severity: str
    validator: Callable[[str], bool] | None = None
    context_pattern: re.Pattern[str] | None = None
    legal_classification: str = "personal_information"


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
ADDRESS_CONTEXT = re.compile(
    r"(주소|거주지|소재지|배송지|집|자택|직장|address|location)",
    re.IGNORECASE,
)
MINOR_CONTEXT = re.compile(
    r"(만\s*14세\s*미만|미성년자?|아동|어린이|초등학생|중학생|고등학생|"
    r"자녀|아들|딸|보호자|법정대리인)",
    re.IGNORECASE,
)
MEDICAL_CONTEXT = re.compile(
    r"(환자|진료|진단|처방|투약|병력|질환|장애|건강|의료|임상시험|"
    r"검사결과|혈액형|hospital|patient|diagnosis|medical|clinical)",
    re.IGNORECASE,
)


RULES = (
    DetectionRule(
        "Email",
        "이메일",
        re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![\w.-])"),
        "low",
    ),
    DetectionRule(
        "Phone",
        "전화번호",
        re.compile(r"(?<!\d)(?:\+?82[- .]?)?(?:0?1[016789])[- .]?\d{3,4}[- .]?\d{4}(?!\d)"),
        "low",
    ),
    DetectionRule(
        "Phone",
        "일반/지역 전화번호",
        re.compile(r"(?<!\d)(?:\+?82[- .]?)?0(?:2|[3-6][1-5])[- .]?\d{3,4}[- .]?\d{4}(?!\d)"),
        "low",
    ),
    DetectionRule(
        "RRN",
        "주민등록번호",
        re.compile(r"(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)"),
        "high",
        _valid_korean_rrn,
        legal_classification="unique_identifier",
    ),
    DetectionRule(
        "RRN",
        "외국인등록번호",
        re.compile(r"(?<!\d)\d{6}[- ]?[5-8]\d{6}(?!\d)"),
        "high",
        _not_repeated_or_sequential,
        legal_classification="unique_identifier",
    ),
    DetectionRule(
        "RRN",
        "해외 사회보장번호(SSN)",
        re.compile(
            r"(?i)(?:SSN|social\s+security(?:\s+number)?)"
            r"\s*[:：#-]?\s*(\d{3}-\d{2}-\d{4})"
        ),
        "high",
        _not_repeated_or_sequential,
        legal_classification="unique_identifier",
    ),
    DetectionRule(
        "RRN",
        "여권번호",
        re.compile(
            r"(?i)(?:여권(?:번호)?|passport(?:\s*(?:no|number))?)"
            r"\s*[:：#-]?\s*([MSROD][A-Z0-9]{7,8})"
        ),
        "high",
        _not_repeated_or_sequential,
        legal_classification="unique_identifier",
    ),
    DetectionRule(
        "RRN",
        "운전면허번호",
        re.compile(
            r"(?:운전면허(?:번호)?|면허번호)\s*[:：#-]?\s*"
            r"(\d{2}[- ]\d{2}[- ]\d{6}[- ]\d{2})"
        ),
        "high",
        _not_repeated_or_sequential,
        legal_classification="unique_identifier",
    ),
    DetectionRule(
        "Financial",
        "결제/신용카드 번호",
        re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        "high",
        _valid_payment_card,
    ),
    DetectionRule(
        "Financial",
        "은행 계좌번호",
        re.compile(r"(?<!\d)(\d{2,6}(?:[- ]\d{2,6}){1,4}|\d{8,20})(?!\d)"),
        "medium",
        _valid_bank_account,
        BANK_CONTEXT,
    ),
    DetectionRule(
        "Financial",
        "IBAN",
        re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}(?![A-Z0-9])"),
        "high",
        _valid_iban,
    ),
    DetectionRule(
        "API key",
        "Anthropic API 키",
        re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "OpenAI API 키",
        re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "AWS Access Key",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "Google API 키",
        re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "Slack 토큰",
        re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "Stripe 비밀 키",
        re.compile(r"(?<![A-Za-z0-9])sk_(?:live|test)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "SendGrid API 키",
        re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "API key",
        "GitHub 토큰",
        re.compile(r"(?<![A-Za-z0-9])gh(?:p|o|u|s|r)_[A-Za-z0-9]{36,255}(?![A-Za-z0-9])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "Credential",
        "데이터베이스 연결 비밀번호",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^:\s/@]+:([^@\s/]{4,})@[^\s]+"
        ),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "Credential",
        "개인키(PEM) 헤더",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "high",
    ),
    DetectionRule(
        "Credential",
        "암호화폐 시드 문구",
        re.compile(
            r"(?i)(?:seed\s*phrase|mnemonic|복구\s*문구|시드\s*문구)"
            r"\s*[:：=]\s*([a-z]{3,12}(?:\s+[a-z]{3,12}){11,23})"
        ),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "Credential",
        "Ethereum 지갑 주소",
        re.compile(r"(?<![A-Fa-f0-9])0x[A-Fa-f0-9]{40}(?![A-Fa-f0-9])"),
        "medium",
        _not_repeated_or_sequential,
        CRYPTO_CONTEXT,
    ),
    DetectionRule(
        "Credential",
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
        "Other",
        "IP 주소",
        re.compile(
            r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)"
            r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
        ),
        "medium",
        _valid_ip_address,
    ),
    DetectionRule(
        "Credential",
        "JWT",
        re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"),
        "high",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "Credential",
        "Bearer 토큰",
        re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}={0,2})"),
        "medium",
        _not_repeated_or_sequential,
    ),
    DetectionRule(
        "Credential",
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
    DetectionRule(
        "Name_Context",
        "이름/성명",
        re.compile(
            r"(?:성명|실명|이름|환자명|학생명|지원자|예금주|보호자명|고객명)"
            r"\s*[:：=]\s*([가-힣]{2,4})"
        ),
        "low",
    ),
    DetectionRule(
        "Name_Context",
        "생년월일",
        re.compile(
            r"(?:생년월일|출생일|date\s+of\s+birth|DOB)"
            r"\s*[:：=]\s*((?:19|20)?\d{2}[./년 -]\d{1,2}[./월 -]\d{1,2}일?)",
            re.IGNORECASE,
        ),
        "low",
    ),
    DetectionRule(
        "Name_Context",
        "직장/경력정보",
        re.compile(
            r"(?:직장|근무처|경력|근무경력|고용주)"
            r"\s*[:：=]\s*([^\n,;]{2,80})"
        ),
        "low",
    ),
    DetectionRule(
        "ADDR",
        "주소",
        re.compile(
            r"(?:(?:[가-힣]+(?:특별자치시|특별자치도|특별시|광역시|도)\s+)?"
            r"[가-힣0-9]+(?:시|군|구)\s+)?"
            r"[가-힣0-9]+(?:읍|면|동|리|로|길)\s+\d+(?:-\d+)?"
            r"(?:\s*[가-힣A-Za-z0-9-]+(?:동|호))?"
        ),
        "medium",
        context_pattern=ADDRESS_CONTEXT,
    ),
    DetectionRule(
        "ADDR",
        "GPS 위치정보",
        re.compile(
            r"(?<![\d.])(-?(?:[1-8]?\d(?:\.\d+)?|90(?:\.0+)?)[,\s]+"
            r"-?(?:1[0-7]\d(?:\.\d+)?|180(?:\.0+)?|\d?\d(?:\.\d+)?))(?![\d.])"
        ),
        "medium",
        context_pattern=ADDRESS_CONTEXT,
    ),
    DetectionRule(
        "Medical",
        "의료/건강정보",
        re.compile(
            r"(?:진단명|병명|상병명|처방(?:내역)?|투약(?:내역)?|병력|"
            r"건강상태|장애등급|혈액형|검사결과|임상시험\s*결과)"
            r"\s*[:：=]\s*([^\n,;]{2,80})",
            re.IGNORECASE,
        ),
        "high",
        context_pattern=MEDICAL_CONTEXT,
        legal_classification="sensitive_information",
    ),
    DetectionRule(
        "Sensitive",
        "법정 민감정보",
        re.compile(
            r"(?:사상|신념|종교|신앙|정치적\s*견해|정당|노동조합|노조|"
            r"성생활|범죄경력|유전정보|인종|민족|생체인식정보|지문|홍채)"
            r"\s*[:：=]\s*([^\n,;]{2,60})"
        ),
        "high",
        legal_classification="sensitive_information",
    ),
    DetectionRule(
        "Other",
        "직원/인사평가",
        re.compile(
            r"(?:직원평가|인사평가|근무평가|직무평가)"
            r"\s*[:：=]\s*([^\n]{2,100})"
        ),
        "medium",
    ),
    DetectionRule(
        "Other",
        "사내 기밀/전용자료",
        re.compile(
            r"(?i)(?:문서등급|보안등급|confidential|internal\s+only|사내\s*전용|"
            r"대외비|기업기밀)\s*[:：=-]?\s*([^\n]{2,100})"
        ),
        "medium",
        legal_classification="corporate_confidential",
    ),
)


# 민감한 값의 일부를 가려서 보여준다.
def _mask(value: str, category: str) -> str:
    if category == "Email" and "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:2]}***@{domain}"
    digits = _compact_digits(value)
    if category == "Phone" and len(digits) >= 7:
        return f"{digits[:3]}-****-{digits[-4:]}"
    if category == "RRN" and len(digits) == 13:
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


SEVERITY_REASON = {
    "high": "즉각적인 계정·자산 탈취, 신원도용 또는 민감정보 피해로 이어질 수 있음",
    "medium": "추가 정보와 결합될 경우 개인 식별·사칭·스토킹 등에 악용될 수 있음",
    "low": "단독 노출만으로는 즉각적인 위해 가능성이 비교적 낮음",
}


def _promote_severity(finding: Finding, factor: str) -> None:
    levels = ("low", "medium", "high")
    current = levels.index(finding.severity)
    finding.severity = levels[min(current + 1, len(levels) - 1)]
    if factor not in finding.risk_factors:
        finding.risk_factors.append(factor)


def _apply_risk_policy(text: str, findings: list[Finding]) -> None:
    """복합 식별 가능성과 아동 정보를 반영해 심각도를 보정한다."""
    identifying = {"Email", "Phone", "ADDR", "Name_Context"}
    for finding in findings:
        if finding.category in {"API key", "Credential"}:
            finding.legal_classification = "security_credential"
        elif finding.category == "Financial":
            finding.legal_classification = "financial_information"
        if finding.verification_status == "False Positive":
            finding.severity_reason = "예시·샘플·더미 문맥으로 실제 노출이 아닌 것으로 자동 분류"
            continue

        nearby_findings = [
            other
            for other in findings
            if other is not finding
            and other.verification_status != "False Positive"
            and abs(other.start - finding.start) <= 300
            and other.category in identifying
        ]
        if finding.category in identifying and nearby_findings:
            categories = {finding.category, *(item.category for item in nearby_findings)}
            labels = {finding.label, *(item.label for item in nearby_findings)}
            if (
                "Name_Context" in categories
                and (len(categories) >= 2 or len(labels) >= 2)
            ):
                while finding.severity == "low":
                    _promote_severity(finding, "복합 식별정보")
                if "복합 식별정보" not in finding.risk_factors:
                    finding.risk_factors.append("복합 식별정보")

        medical_nearby = any(
            other.category == "Medical"
            and abs(other.start - finding.start) <= 300
            for other in findings
        )
        if finding.category == "Name_Context" and medical_nearby:
            finding.severity = "high"
            finding.legal_classification = "sensitive_information_context"
            finding.risk_factors.append("의료정보와 결합")

        nearby_text = text[
            max(0, finding.start - 250) : min(len(text), finding.end + 250)
        ]
        if MINOR_CONTEXT.search(nearby_text):
            _promote_severity(finding, "미성년자/아동 정보")

        finding.severity_reason = SEVERITY_REASON[finding.severity]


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
            is_example = bool(EXAMPLE_CONTEXT.search(nearby))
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
                    # 자동 탐지만 수행된 단계이므로 검증 신뢰도는 낮음이다.
                    confidence="low",
                    severity=rule.severity,
                    verification_status=(
                        "False Positive" if is_example else "Unconfirmed"
                    ),
                    legal_classification=rule.legal_classification,
                    detection_confidence=(
                        "high"
                        if rule.validator is not None
                        or rule.category in {"Email", "Phone", "API key", "RRN"}
                        else "medium"
                    ),
                )
            )
            occupied.append((value_start, value_end))

    findings.sort(key=lambda item: item.start)
    _apply_risk_policy(text, findings)
    return findings
