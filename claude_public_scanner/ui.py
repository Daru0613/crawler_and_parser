"""Tkinter 기반 크롤러·파서 탭과 백그라운드 작업 이벤트 처리."""

from __future__ import annotations

import queue
import re
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from .crawler import ClaudePublicCrawler
from .exporter import export_findings_csv, export_json
from .models import PageRecord
from .parser import ParserInputError, ParserResult, analyze_json_file
from .search_sites import (
    DEFAULT_SEARCH_SITE,
    SearchSiteStore,
    normalize_search_site,
)


class ScannerApp(tk.Tk):
    # 프로그램 창에서 사용할 값들을 준비한다.
    def __init__(self) -> None:
        super().__init__()
        self.title("공개 링크 민감정보 스캐너")
        self.geometry("1100x760")
        self.minsize(900, 650)

        self.events: queue.Queue[tuple[str, dict]] = queue.Queue()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.parser_worker: threading.Thread | None = None
        self.records: list[PageRecord] = []
        self.parser_records: list[PageRecord] = []
        self.last_keyword = ""
        self.last_site_scope = DEFAULT_SEARCH_SITE
        self.last_parser_path: Path | None = None

        self.site_store = SearchSiteStore()
        self.search_sites = self.site_store.load()
        self.site_scope_var = tk.StringVar(value=DEFAULT_SEARCH_SITE)
        self.keyword_var = tk.StringVar()
        self.delay_var = tk.DoubleVar(value=2.5)
        self.max_pages_var = tk.IntVar(value=2)
        self.fresh_search_var = tk.BooleanVar(value=False)
        self.retry_failures_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(
            value="키워드를 입력하고 수집 시작을 눌러 주세요."
        )
        self.count_var = tk.StringVar(value="발견 0개 · 수집 0개 · 탐지 0건")
        self.parser_file_var = tk.StringVar()
        self.parser_status_var = tk.StringVar(
            value="크롤러 탭에서 저장한 JSON 파일을 불러와 주세요."
        )
        self.parser_count_var = tk.StringVar(
            value="분석 페이지 0개 · 민감정보 후보 0건"
        )

        self._build()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._process_events)

    # 크롤러 탭과 파서 탭을 만든다.
    def _build(self) -> None:
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        crawler_tab = ttk.Frame(notebook)
        parser_tab = ttk.Frame(notebook)
        notebook.add(crawler_tab, text="크롤러")
        notebook.add(parser_tab, text="파서")
        self._build_crawler_tab(crawler_tab)
        self._build_parser_tab(parser_tab)

    # 검색과 JSON 저장에 필요한 크롤러 화면을 만든다.
    def _build_crawler_tab(self, parent: ttk.Frame) -> None:
        root = ttk.Frame(parent, padding=18)
        root.pack(fill="both", expand=True)
        root.columnconfigure(1, weight=1)

        ttk.Label(
            root,
            text="공개 웹페이지 크롤러",
            font=("", 17, "bold"),
        ).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 16))
        search_row = ttk.Frame(root)
        search_row.grid(row=1, column=0, columnspan=4, sticky="ew")
        search_row.columnconfigure(3, weight=1)
        ttk.Label(search_row, text="Google 검색: site:").grid(
            row=0, column=0, sticky="w"
        )
        self.site_menu_button = ttk.Menubutton(
            search_row,
            textvariable=self.site_scope_var,
            width=24,
        )
        self.site_menu_button.grid(row=0, column=1, sticky="w", padx=(0, 6))
        self.site_menu = tk.Menu(self.site_menu_button, tearoff=False)
        self.site_menu_button.configure(menu=self.site_menu)
        self._rebuild_site_menu()
        ttk.Label(search_row, text='"').grid(row=0, column=2, sticky="w")
        keyword_entry = ttk.Entry(search_row, textvariable=self.keyword_var)
        keyword_entry.grid(row=0, column=3, sticky="ew", padx=6)
        ttk.Label(search_row, text='"').grid(row=0, column=4, sticky="w")
        keyword_entry.focus_set()
        keyword_entry.bind("<Return>", lambda _event: self._start())

        settings = ttk.Frame(root)
        settings.grid(row=2, column=0, columnspan=4, sticky="ew", pady=12)
        ttk.Label(settings, text="요청 간격(초)").pack(side="left")
        ttk.Spinbox(
            settings,
            from_=1.0,
            to=60.0,
            increment=0.5,
            width=7,
            textvariable=self.delay_var,
        ).pack(side="left", padx=(6, 18))
        ttk.Label(settings, text="이번 실행 검색 페이지").pack(side="left")
        ttk.Spinbox(
            settings,
            from_=1,
            to=10,
            width=6,
            textvariable=self.max_pages_var,
        ).pack(side="left", padx=6)

        cache_options = ttk.Frame(root)
        cache_options.grid(
            row=3,
            column=0,
            columnspan=4,
            sticky="ew",
            pady=(0, 12),
        )
        ttk.Checkbutton(
            cache_options,
            text="처음부터 새로 검색(현재 키워드 캐시 삭제)",
            variable=self.fresh_search_var,
        ).pack(side="left")
        ttk.Checkbutton(
            cache_options,
            text="실패·차단 링크 다시 수집",
            variable=self.retry_failures_var,
        ).pack(side="left", padx=18)

        actions = ttk.Frame(root)
        actions.grid(
            row=4,
            column=0,
            columnspan=4,
            sticky="ew",
            pady=(0, 12),
        )
        self.start_button = ttk.Button(
            actions,
            text="수집 시작",
            command=self._start,
        )
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(
            actions,
            text="중지",
            command=self._stop,
            state="disabled",
        )
        self.stop_button.pack(side="left", padx=8)
        self.json_button = ttk.Button(
            actions,
            text="JSON으로 저장",
            command=self._save_json,
            state="disabled",
        )
        self.json_button.pack(side="right")

        self.progress = ttk.Progressbar(root, mode="indeterminate")
        self.progress.grid(row=5, column=0, columnspan=4, sticky="ew")
        ttk.Label(
            root,
            textvariable=self.count_var,
            font=("", 11, "bold"),
        ).grid(row=6, column=0, columnspan=4, sticky="nw", pady=(10, 0))

        log_frame = ttk.LabelFrame(root, text="진행 로그", padding=8)
        log_frame.grid(
            row=7,
            column=0,
            columnspan=4,
            sticky="nsew",
            pady=(8, 0),
        )
        root.rowconfigure(7, weight=1)
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        self.log = tk.Text(
            log_frame,
            height=16,
            wrap="word",
            state="disabled",
        )
        self.log.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(
            log_frame,
            orient="vertical",
            command=self.log.yview,
        )
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.log.configure(yscrollcommand=scrollbar.set)

        ttk.Label(
            root,
            textvariable=self.status_var,
            foreground="#444",
        ).grid(row=8, column=0, columnspan=4, sticky="ew", pady=(10, 0))

    # 저장된 검색 대상과 검색어 추가 명령을 드롭다운에 표시한다.
    def _rebuild_site_menu(self) -> None:
        self.site_menu.delete(0, "end")
        for site in self.search_sites:
            self.site_menu.add_radiobutton(
                label=site,
                value=site,
                variable=self.site_scope_var,
            )
        self.site_menu.add_separator()
        self.site_menu.add_command(
            label="＋ 검색어 추가…",
            command=self._add_search_site,
        )

    # 팝업에서 새 site 검색 대상을 받아 다음 실행에도 보이도록 저장한다.
    def _add_search_site(self) -> None:
        value = simpledialog.askstring(
            "검색어 추가",
            "추가할 검색 대상을 입력해 주세요.\n예: site:lovable.app",
            parent=self,
        )
        if value is None:
            return
        try:
            site = normalize_search_site(value)
        except ValueError as exc:
            messagebox.showwarning("검색 대상 확인", str(exc), parent=self)
            return
        existing = next(
            (
                item
                for item in self.search_sites
                if item.casefold() == site.casefold()
            ),
            None,
        )
        if existing is None:
            self.search_sites.append(site)
            try:
                self.site_store.save(self.search_sites)
            except OSError as exc:
                self.search_sites.pop()
                messagebox.showerror(
                    "저장 실패",
                    f"검색 대상을 저장하지 못했습니다.\n{exc}",
                    parent=self,
                )
                return
            self._rebuild_site_menu()
        self.site_scope_var.set(existing or site)

    # JSON 분석과 CSV 저장에 필요한 파서 화면을 만든다.
    def _build_parser_tab(self, parent: ttk.Frame) -> None:
        root = ttk.Frame(parent, padding=18)
        root.pack(fill="both", expand=True)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(5, weight=1)

        ttk.Label(
            root,
            text="JSON 민감정보 파서",
            font=("", 17, "bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 12))
        ttk.Label(
            root,
            text=(
                "크롤러가 저장한 JSON을 다시 분석합니다. 검출값은 화면과 CSV에서 "
                "마스킹되며 제목과 원문 링크가 함께 표시됩니다."
            ),
            foreground="#444",
        ).grid(row=1, column=0, sticky="w", pady=(0, 12))

        file_row = ttk.Frame(root)
        file_row.grid(row=2, column=0, sticky="ew")
        file_row.columnconfigure(0, weight=1)
        ttk.Entry(
            file_row,
            textvariable=self.parser_file_var,
            state="readonly",
        ).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.parser_open_button = ttk.Button(
            file_row,
            text="JSON 업로드 및 분석",
            command=self._select_parser_json,
        )
        self.parser_open_button.grid(row=0, column=1)
        self.parser_save_button = ttk.Button(
            file_row,
            text="분석 CSV 저장",
            command=self._save_parser_csv,
            state="disabled",
        )
        self.parser_save_button.grid(row=0, column=2, padx=(8, 0))

        self.parser_progress = ttk.Progressbar(root, mode="indeterminate")
        self.parser_progress.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        ttk.Label(
            root,
            textvariable=self.parser_count_var,
            font=("", 11, "bold"),
        ).grid(row=4, column=0, sticky="w", pady=(10, 0))

        table_frame = ttk.LabelFrame(
            root,
            text="의심 민감정보 후보 (링크를 더블클릭하면 원문 열기)",
            padding=8,
        )
        table_frame.grid(row=5, column=0, sticky="nsew", pady=(8, 0))
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        columns = (
            "title",
            "url",
            "category",
            "label",
            "legal",
            "masked",
            "severity",
            "status",
            "confidence",
            "line",
        )
        self.parser_tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
        )
        headings = {
            "title": "제목",
            "url": "원문 링크",
            "category": "노출 카테고리",
            "label": "탐지 유형",
            "legal": "법적 분류",
            "masked": "마스킹 값",
            "severity": "심각도",
            "status": "판정 상태",
            "confidence": "신뢰도",
            "line": "줄",
        }
        widths = {
            "title": 220,
            "url": 330,
            "category": 110,
            "label": 145,
            "legal": 155,
            "masked": 155,
            "severity": 65,
            "status": 95,
            "confidence": 70,
            "line": 55,
        }
        for column in columns:
            self.parser_tree.heading(column, text=headings[column])
            self.parser_tree.column(
                column,
                width=widths[column],
                minwidth=50,
                stretch=column in {"title", "url"},
            )
        self.parser_tree.grid(row=0, column=0, sticky="nsew")
        self.parser_tree.bind(
            "<Double-1>",
            self._open_selected_parser_link,
        )
        vertical = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.parser_tree.yview,
        )
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(
            table_frame,
            orient="horizontal",
            command=self.parser_tree.xview,
        )
        horizontal.grid(row=1, column=0, sticky="ew")
        self.parser_tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )

        ttk.Label(
            root,
            textvariable=self.parser_status_var,
            foreground="#444",
        ).grid(row=6, column=0, sticky="ew", pady=(10, 0))

    # 진행 내용을 로그 창에 한 줄 추가한다.
    def _append_log(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    # 입력값을 확인하고 수집을 시작한다.
    def _start(self) -> None:
        keyword = self.keyword_var.get().strip()
        site_scope = self.site_scope_var.get().strip()
        if not keyword:
            messagebox.showwarning("입력 필요", "검색 키워드를 입력해 주세요.")
            return
        if self.worker and self.worker.is_alive():
            return
        try:
            delay = float(self.delay_var.get())
            max_pages = int(self.max_pages_var.get())
            if delay < 1 or not 1 <= max_pages <= 10:
                raise ValueError
        except (ValueError, tk.TclError):
            messagebox.showwarning(
                "설정 확인",
                "요청 간격은 1초 이상, 이번 실행 검색 페이지는 1~10으로 입력해 주세요.",
            )
            return
        reset_cache = bool(self.fresh_search_var.get())
        if reset_cache and not messagebox.askyesno(
            "캐시 초기화 확인",
            f'site:{site_scope} "{keyword}"의 저장된 링크와 수집 본문을 삭제하고 처음부터 검색할까요?',
        ):
            return

        self.records = []
        self.last_keyword = keyword
        self.last_site_scope = site_scope
        self.stop_event.clear()
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.json_button.configure(state="disabled")
        self.progress.configure(mode="indeterminate", value=0)
        self.progress.start(12)
        self.count_var.set("발견 0개 · 수집 0개 · 탐지 0건")
        mode = "처음부터" if reset_cache else "캐시에서 이어서"
        self._append_log(
            f'수집 시작: site:{site_scope} "{keyword}" · '
            f"{mode} · 최대 {max_pages}페이지"
        )

        crawler = ClaudePublicCrawler(
            keyword=keyword,
            delay_seconds=delay,
            max_pages=max_pages,
            callback=lambda name, payload: self.events.put((name, payload)),
            stop_event=self.stop_event,
            reset_cache=reset_cache,
            retry_failures=bool(self.retry_failures_var.get()),
            site_scope=site_scope,
        )
        self.fresh_search_var.set(False)
        self.worker = threading.Thread(target=crawler.run, daemon=True)
        self.worker.start()

    # 실행 중인 수집을 중지한다.
    def _stop(self) -> None:
        if self.worker and self.worker.is_alive():
            self.stop_event.set()
            self.status_var.set("중지 요청을 처리하는 중…")
            self.stop_button.configure(state="disabled")

    # 수집이 끝난 뒤 화면 상태를 바꾼다.
    def _finish_ui(self, message: str) -> None:
        self.progress.stop()
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.json_button.configure(
            state="normal" if self.records else "disabled"
        )
        self.status_var.set(message)

    # 분석할 JSON 파일을 선택한다.
    def _select_parser_json(self) -> None:
        if self.parser_worker and self.parser_worker.is_alive():
            return
        path = filedialog.askopenfilename(
            title="크롤러 JSON 불러오기",
            filetypes=[("JSON 파일", "*.json")],
        )
        if not path:
            return
        selected = Path(path)
        self.last_parser_path = selected
        self.parser_file_var.set(str(selected))
        self.parser_records = []
        self.parser_save_button.configure(state="disabled")
        self.parser_open_button.configure(state="disabled")
        self.parser_progress.start(12)
        self.parser_status_var.set("JSON을 읽고 민감정보 후보를 분석하는 중…")
        self.parser_count_var.set("분석 중…")
        self.parser_tree.delete(*self.parser_tree.get_children())
        self.parser_worker = threading.Thread(
            target=self._parse_json_worker,
            args=(selected,),
            daemon=True,
        )
        self.parser_worker.start()

    # 화면이 멈추지 않게 JSON 분석을 따로 실행한다.
    def _parse_json_worker(self, path: Path) -> None:
        try:
            result = analyze_json_file(path)
            self.events.put(("parser_complete", {"result": result}))
        except (ParserInputError, OSError, ValueError, TypeError) as exc:
            self.events.put(("parser_error", {"message": str(exc)}))

    # 분석 결과를 표와 숫자로 보여준다.
    def _show_parser_result(self, result: ParserResult) -> None:
        self.parser_records = result.records
        self.parser_tree.delete(*self.parser_tree.get_children())
        severity_labels = {"high": "상", "medium": "중", "low": "하"}
        status_labels = {
            "Confirmed": "확인됨",
            "Previously Confirmed": "현재 비노출",
            "Unconfirmed": "미확인",
            "False Positive": "오탐",
            "Duplicate": "중복",
        }
        for record in result.records:
            for finding in record.findings:
                self.parser_tree.insert(
                    "",
                    "end",
                    values=(
                        record.title,
                        record.url,
                        finding.category,
                        finding.label,
                        finding.legal_classification,
                        finding.masked_value,
                        severity_labels.get(finding.severity, finding.severity),
                        status_labels.get(
                            finding.verification_status,
                            finding.verification_status,
                        ),
                        severity_labels.get(
                            finding.confidence,
                            finding.confidence,
                        ),
                        finding.line,
                    ),
                )
        self.parser_progress.stop()
        self.parser_open_button.configure(state="normal")
        self.parser_save_button.configure(
            state="normal" if result.finding_count else "disabled"
        )
        self.parser_count_var.set(
            f"분석 페이지 {result.page_count}개 · 정상 본문 "
            f"{result.success_count}개 · 민감정보 후보 {result.finding_count}건"
        )
        if result.finding_count:
            message = (
                "분석이 완료되었습니다. 후보를 검토한 뒤 CSV로 저장할 수 있습니다."
            )
        else:
            message = "분석이 완료되었으며 탐지된 민감정보 후보가 없습니다."
        self.parser_status_var.set(message)

    # 작업 진행 내용을 받아 화면에 표시한다.
    def _process_events(self) -> None:
        try:
            while True:
                event, payload = self.events.get_nowait()
                if event == "status":
                    message = str(payload["message"])
                    self.status_var.set(message)
                    self._append_log(message)
                elif event == "cache_loaded":
                    links = int(payload["link_count"])
                    records = int(payload["record_count"])
                    next_start = int(payload["next_start"])
                    completed = bool(payload["completed"])
                    search_state = (
                        "검색 완료"
                        if completed
                        else f"다음 검색 {next_start // 10 + 1}페이지"
                    )
                    self.count_var.set(
                        f"캐시 링크 {links}개 · 수집 완료 {records}개 · "
                        f"{search_state}"
                    )
                    self._append_log(
                        f"캐시 불러오기: 링크 {links}개 · 본문 {records}개 · "
                        f"{search_state}"
                    )
                elif event == "discovered":
                    count = int(payload["count"])
                    self.count_var.set(
                        f"발견 {count}개 · 수집 0개 · 탐지 0건"
                    )
                elif event == "search_complete":
                    count = int(payload["count"])
                    new_count = int(payload.get("new_count", count))
                    self._append_log(
                        f"이번 검색 종료: 신규 {new_count}개 · "
                        f"캐시 누적 {count}개 링크"
                    )
                elif event == "phase" and payload.get("name") == "collect":
                    total = int(payload["total"])
                    source = str(payload.get("source", "published_artifacts_api"))
                    self.progress.stop()
                    self.progress.configure(
                        mode="determinate",
                        maximum=max(total, 1),
                        value=0,
                    )
                    if source == "published_artifacts_api":
                        self._append_log(
                            f"Chrome 검색 종료 · 공개 JSON API로 "
                            f"{total}개 아티팩트 수집 시작"
                        )
                    else:
                        self._append_log(
                            f"Chrome 검색 종료 · {total}개 웹페이지 수집 시작"
                        )
                elif event == "collected":
                    record = payload["record"]
                    self.records.append(record)
                    current = int(payload["current"])
                    total = int(payload["total"])
                    finding_count = int(payload["finding_count"])
                    self.progress.configure(value=current)
                    self.count_var.set(
                        f"발견 {total}개 · 수집 {current}개 · "
                        f"민감정보 탐지 {finding_count}건"
                    )
                    status_labels = {
                        "success": "성공",
                        "not_found": "만료/삭제",
                        "blocked": "접근 차단",
                        "failed": "실패",
                    }
                    result = status_labels.get(record.status, record.status)
                    if record.error:
                        result = f"{result}: {record.error}"
                    self._append_log(
                        f"[{current}/{total}] {result} · "
                        f"탐지 {len(record.findings)}건 · {record.url}"
                    )
                elif event == "complete":
                    self.records = list(payload["records"])
                    cancelled = bool(payload["cancelled"])
                    if cancelled:
                        message = (
                            "수집이 중지되었습니다. 현재까지의 결과를 "
                            "JSON으로 저장할 수 있습니다."
                        )
                    else:
                        valid = sum(
                            record.status == "success"
                            for record in self.records
                        )
                        invalid = len(self.records) - valid
                        message = (
                            f"모든 작업이 완료되었습니다. 정상 본문 "
                            f"{valid}개 · 제외 {invalid}개"
                        )
                    self._append_log(message)
                    self._finish_ui(message)
                elif event == "error":
                    self.records = list(payload.get("records", []))
                    message = (
                        f"오류로 작업이 종료되었습니다: {payload['message']}"
                    )
                    self._append_log(message)
                    self._finish_ui(message)
                    messagebox.showerror("수집 오류", message)
                elif event == "parser_complete":
                    self._show_parser_result(payload["result"])
                elif event == "parser_error":
                    self.parser_progress.stop()
                    self.parser_open_button.configure(state="normal")
                    self.parser_save_button.configure(state="disabled")
                    self.parser_count_var.set(
                        "분석 페이지 0개 · 민감정보 후보 0건"
                    )
                    message = f"JSON 분석 실패: {payload['message']}"
                    self.parser_status_var.set(message)
                    messagebox.showerror("파서 오류", message)
        except queue.Empty:
            pass
        finally:
            self.after(100, self._process_events)

    # 검색어로 안전한 저장 파일 이름을 만든다.
    def _suggested_name(self, extension: str) -> str:
        safe_keyword = re.sub(
            r'[<>:"/\\|?*]+',
            "_",
            self.last_keyword,
        )[:40] or "result"
        safe_site = re.sub(
            r'[<>:"/\\|?*]+',
            "_",
            self.last_site_scope,
        )[:30] or "site"
        return f"{safe_site}_{safe_keyword}.{extension}"

    # 수집 결과를 JSON 파일로 저장한다.
    def _save_json(self) -> None:
        path = filedialog.asksaveasfilename(
            title="JSON 결과 저장",
            defaultextension=".json",
            initialfile=self._suggested_name("json"),
            filetypes=[("JSON 파일", "*.json")],
        )
        if path:
            export_json(
                path,
                self.last_keyword,
                self.records,
                site_scope=self.last_site_scope,
            )
            self.status_var.set(f"JSON 저장 완료: {Path(path).name}")

    # 분석 결과를 CSV 파일로 저장한다.
    def _save_parser_csv(self) -> None:
        if not self.parser_records:
            return
        source_name = (
            self.last_parser_path.stem
            if self.last_parser_path is not None
            else "claude_public"
        )
        safe_name = re.sub(r'[<>:"/\\|?*]+', "_", source_name)[:50]
        path = filedialog.asksaveasfilename(
            title="민감정보 분석 CSV 저장",
            defaultextension=".csv",
            initialfile=f"{safe_name}_민감정보_분석.csv",
            filetypes=[("CSV 파일", "*.csv")],
        )
        if path:
            export_findings_csv(path, self.parser_records)
            self.parser_status_var.set(
                f"분석 CSV 저장 완료: {Path(path).name}"
            )

    # 선택한 글의 원문 주소를 브라우저로 연다.
    def _open_selected_parser_link(self, _event: tk.Event) -> None:
        selected = self.parser_tree.selection()
        if not selected:
            return
        values = self.parser_tree.item(selected[0], "values")
        if len(values) >= 2 and str(values[1]).startswith(("http://", "https://")):
            webbrowser.open(str(values[1]))

    # 진행 중인 작업을 확인하고 프로그램을 닫는다.
    def _on_close(self) -> None:
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno(
                "종료 확인",
                "수집이 진행 중입니다. 중지하고 종료할까요?",
            ):
                return
            self.stop_event.set()
        self.destroy()


# 프로그램 화면을 실행한다.
def main() -> None:
    ScannerApp().mainloop()
