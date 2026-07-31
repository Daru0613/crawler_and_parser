# Claude 공개 아티팩트 민감정보 스캐너

Google에서 Claude 공개 아티팩트를 찾고, 공개 JSON API로 본문을 수집해 민감정보
후보를 분석하는 Windows 프로그램입니다.

## 핵심 기능

- **크롤러 탭**: 키워드 검색 → 공개 API 수집 → JSON 저장
- **파서 탭**: 저장한 JSON 업로드 → 민감정보 재분석 → CSV 저장
- Chrome은 Google 검색에만 사용
- Claude 본문은 `published_artifacts` 공개 JSON API로 수집
- 검색 위치와 수집 결과를 키워드별로 자동 캐시

## 빠른 실행

필요 환경:

- Python 3.10 이상
- Google Chrome
- Windows 10/11

프로젝트 폴더에서 `run.bat`을 더블클릭하면 됩니다. 첫 실행에서는 `.venv`
가상환경과 필요한 라이브러리를 자동 설치합니다.

터미널에서 실행하려면:

```powershell
cd "C:\Users\PC\OneDrive\바탕 화면\crawler_and_parser"
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

## 크롤러 사용법

1. `크롤러` 탭에서 키워드를 입력합니다.
2. 요청 간격과 이번 실행의 검색 페이지 수를 설정합니다.
3. **수집 시작**을 누릅니다.
4. Google 사용자 확인이 나오면 열린 Chrome에서 직접 완료합니다.
5. 검색이 끝나면 Chrome이 닫히고 공개 API 수집이 시작됩니다.
6. 완료 후 **JSON으로 저장**을 누릅니다.

옵션:

- **처음부터 새로 검색**: 현재 키워드 캐시를 삭제하고 1페이지부터 검색
- **실패·차단 링크 다시 수집**: 이전 실패 항목을 다시 API로 요청

한 번에 최대 10페이지를 검색합니다. 결과가 더 있으면 다음 검색 위치를 저장하므로
같은 키워드로 다시 실행해 이어서 수집할 수 있습니다.

## 파서 사용법

1. `파서` 탭으로 이동합니다.
2. **JSON 업로드 및 분석**을 누릅니다.
3. 크롤러에서 저장한 JSON 파일을 선택합니다.
4. 표에서 제목, 원문 링크, 유형, 마스킹 값과 신뢰도를 검토합니다.
5. 행을 더블클릭하면 Claude 원문 링크가 열립니다.
6. **분석 CSV 저장**을 눌러 결과를 저장합니다.

파서는 크롤러 JSON의 `pages` 배열을 사용하므로 일반 JSON 파일은 받을 수 없습니다.

## 처리 흐름

```text
키워드 입력
  → Google 검색으로 공개 URL 수집
  → Chrome 종료
  → Claude 공개 JSON API 호출
  → 본문·HTML·JSON 경로 추출
  → 민감정보 분석
  → JSON 저장
  → 파서에서 재분석
  → CSV 저장
```

## 탐지 항목

| 구분 | 주요 기준 |
|---|---|
| 개인정보 | 이메일, 한국 전화번호, 이름 문맥, 주소·GPS 위치 |
| 고유식별정보 | 주민·외국인등록번호, 여권번호, 운전면허번호 |
| 민감정보 | 의료·건강, 사상·신념, 노조·정당, 유전·범죄·생체·인종정보 |
| 금융정보 | 계좌번호, 신용카드, IBAN |
| 인증정보 | API 키, JWT, Bearer 토큰, 비밀번호, 암호화폐 시드 문구 |
| 개발 비밀정보 | DB 접속 비밀번호, PEM 개인키 |
| 기타 | 사내 기밀·전용자료, Bitcoin·Ethereum 지갑, IPv4 주소 |

지원 API 키:

```text
Anthropic, OpenAI, AWS, GitHub, Google, Slack, Stripe, SendGrid
```

오탐 감소 기준:

- 주민번호·카드·IBAN 체크섬 검증
- 계좌번호는 `계좌`, `입금`, `은행`, `예금주` 같은 문맥 요구
- 암호화폐 주소는 `지갑`, `wallet`, `bitcoin`, `ethereum` 같은 문맥 요구
- 예시·샘플·더미·테스트 문맥은 `False Positive(오탐)` 상태로 분리
- 반복 문자와 대표적인 순차 문자열 제외

이름은 일반 단어에서 추측하지 않고 `성명:`, `환자명:`, `예금주:`처럼 명시된
문맥에서만 탐지합니다.

심각도는 `high(상)`, `medium(중)`, `low(하)`로 저장됩니다.

- 주민번호·고유식별정보·카드번호·인증정보·의료정보: 상
- 주소, 계좌번호, 이름과 연락처의 결합: 중
- 이메일·전화·이름 단독: 하
- 미성년자·아동 문맥: 기존 심각도에서 한 단계 상향

자동 파서 결과의 판정 상태는 직접 확인 전이므로 `Unconfirmed(미확인)`,
검증 신뢰도는 `low(낮음)`로 시작합니다. 같은 유형과 값이 다른 문서에서
반복되면 `Duplicate(중복)`로 표시합니다. 정규식 자체의 확실성은
`detection_confidence`에 별도로 저장합니다.

## 저장 파일

### 크롤러 JSON

주요 내용:

- 제목과 Claude 원문 링크
- 아티팩트 UUID와 API URL
- API 원본 JSON
- 추출 본문과 HTML 정제 텍스트
- JSON 경로
- 수집 상태와 탐지 결과

### 파서 CSV

민감정보 후보 1건당 한 행으로 저장합니다.

| 컬럼 | 내용 |
|---|---|
| `title`, `url` | 글 제목과 Claude 원문 링크 |
| `finding_label` | 탐지 유형 |
| `legal_classification` | 개인정보·민감정보·고유식별정보 등 법적 분류 |
| `severity`, `severity_reason` | 심각도와 선정 근거 |
| `verification_status` | 미확인·오탐·중복 등 판정 상태 |
| `detected_value` | 탐지된 원문 값 |
| `original_context` | 원문 주변 문맥 |
| `confidence` | 직접 확인·독립 검증 기준의 신뢰도 |
| `detection_confidence` | 정규식·체크섬 탐지 자체의 확실성 |
| `risk_factors` | 복합 식별, 미성년자 등 가중 요인 |
| `line`, `start`, `end` | 본문 내 위치 |

`detected_value`와 `original_context`에는 계좌번호, 이메일, 토큰, 예금주 이름 등
원문 정보가 그대로 들어가므로 CSV를 외부에 공유할 때 주의해야 합니다.

## 캐시 폴더

- `.scanner-cache`: 키워드별 링크, 검색 위치, API JSON과 분석 결과
- `.chrome-profile`: Google 검색 사용자 확인을 위한 전용 Chrome 프로필
- `.venv`: Python 가상환경

캐시 덕분에 중지하거나 창을 닫아도 완료된 페이지는 유지됩니다.

## 오류 안내

| 오류 | 의미 |
|---|---|
| Google 사용자 확인 | Chrome에서 사용자가 직접 완료해야 함 |
| HTTP 403 | 공개 API 접근 거부 |
| HTTP 404 | 삭제되었거나 비공개로 전환된 아티팩트 |
| HTTP 429 | 요청 제한, 최대 3회 재시도 |
| JSON 파서 오류 | 크롤러 JSON이 아니거나 파일이 손상됨 |

## 주의사항

- 공개 아티팩트만 수집합니다.
- CAPTCHA 자동 클릭이나 인증 우회 기능은 없습니다.
- `published_artifacts`는 비공식 공개 엔드포인트라 변경될 수 있습니다.
- JSON, CSV와 `.scanner-cache`에는 원문 개인정보가 포함될 수 있습니다.
- OneDrive 동기화, 외부 공유와 보관 기간을 주의하세요.
- 자동 탐지는 오탐·미탐이 가능하므로 원문 링크로 최종 확인해야 합니다.
