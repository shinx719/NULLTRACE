"""PDF-рендеринг отчёта (T-019, D-023) — fpdf2 и локальный шрифт DejaVu.

Структура разделов и формулировки совпадают с HTML (`html.py`, `texts.py`): оба формата строятся
из одной модели. Безопасность:
- шрифты — только файлы пакета `reports/fonts` (DejaVu, лицензия Bitstream Vera, см.
  `fonts/LICENSE`); изображения, ссылки и внешние ресурсы не используются, поэтому fpdf2 не
  обращается ни к файловой системе вне пакета, ни к сети;
- пользовательские строки выводятся только как текст (`markdown=False`), без разметки;
- документ формируется в памяти и не записывается на диск.

Формат A4, колонтитулы и номера страниц («Стр. N»). Общее число страниц не выводится: подстановка
псевдонима числа страниц действует на весь текст документа, включая пользовательские строки.

Многостраничность (ревью PR #12, I1): строка таблицы fpdf2 не переносится между страницами, а
слишком высокая строка вызывает ошибку. Поэтому варианты наблюдений выводятся отдельной таблицей
(строка на вариант, части по `CHUNK_ROWS`, заголовок повторяется на новой странице), а значение
ячейки длиннее `MAX_CELL_LINES` строк делится на строки-продолжения. Данные не сокращаются.
"""

from __future__ import annotations

from collections.abc import Sequence
from importlib import resources
from typing import Any, cast

from fpdf import FPDF
from fpdf.enums import MethodReturnValue, WrapMode, XPos, YPos
from fpdf.fonts import FontFace
from fpdf.util import Padding

from nulltrace.analysis.comparison_schemas import DiffGroup
from nulltrace.db.models import Severity
from nulltrace.reports import texts
from nulltrace.reports.report_schemas import (
    AuditInfo,
    AuditReportCore,
    ComparisonReportCore,
    EndpointDiffItem,
    FindingDiffItem,
    FindingItem,
    FindingSideItem,
    Notice,
    Recommendation,
    SetMetricsItem,
    VariantItem,
    Versions,
    WebAuditReport,
    WebComparisonReport,
)

ACCENT = (14, 116, 144)
INK = (15, 23, 42)
MUTED = (71, 85, 105)
LINE = (203, 213, 225)
SOFT = (241, 245, 249)
WARN_FILL = (255, 251, 235)
WARN_INK = (146, 64, 14)
SEVERITY_RGB: dict[Severity, tuple[int, int, int]] = {
    Severity.HIGH: (185, 28, 28),
    Severity.MEDIUM: (234, 88, 12),
    Severity.LOW: (202, 138, 4),
    Severity.INFO: (14, 116, 144),
    Severity.UNKNOWN: (100, 116, 139),
}
SANS, MONO = "DejaVu", "DejaVuMono"
MONO_SIZE = 7.5
MONO_FACE = FontFace(family=MONO, size_pt=MONO_SIZE)
CHUNK_ROWS = 100
LINE_H = 4.2
CELL_PADDING = 1.2
# Наибольшее число строк текста в одной ячейке: 40 × 4,2 мм ≈ 170 мм — заведомо меньше рабочей
# высоты страницы A4 (≈ 255 мм), поэтому строка таблицы всегда помещается на страницу.
MAX_CELL_LINES = 40
# Значения не длиннее этого и без переводов строк заведомо укладываются в MAX_CELL_LINES строк
# самой узкой колонки отчёта (≥ 10 мм, ≥ 5 знаков в строке) — их высота не измеряется.
SHORT_CELL_CHARS = 120
VARIANT_HEAD = ["HTTP-статус", "Severity", "Confidence", "CWE"]


class _Pdf(FPDF):
    def __init__(self, title: str) -> None:
        super().__init__(orientation="portrait", unit="mm", format="A4")
        self.doc_title = title
        fonts = resources.files("nulltrace.reports").joinpath("fonts")
        with resources.as_file(fonts) as path:
            self.add_font(SANS, "", path / "DejaVuSans.ttf")
            self.add_font(SANS, "B", path / "DejaVuSans-Bold.ttf")
            self.add_font(MONO, "", path / "DejaVuSansMono.ttf")
        self.set_margins(14, 16, 14)
        self.set_auto_page_break(auto=True, margin=18)
        self.set_title(title)
        self.set_author(texts.BRAND)
        self.set_creator(texts.BRAND)
        self.set_lang("ru")

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font(SANS, "", 7.5)
        self.set_text_color(*MUTED)
        self.cell(0, 5, f"{texts.BRAND} · {self.doc_title}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*LINE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(3)
        self.set_text_color(*INK)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(SANS, "", 7.5)
        self.set_text_color(*MUTED)
        self.cell(0, 5, f"{texts.BRAND} — {texts.TAGLINE}")
        self.set_x(self.l_margin)
        self.cell(0, 5, f"Стр. {self.page_no()}", align="R")
        self.set_text_color(*INK)

    # --- блоки ---------------------------------------------------------------------------------

    @property
    def width(self) -> float:
        return float(self.epw)

    def h1(self, text: str) -> None:
        self.set_font(SANS, "B", 16)
        self.set_text_color(*INK)
        self.multi_cell(0, 8, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(2)

    def h2(self, text: str) -> None:
        if self.get_y() > self.h - 50:
            self.add_page()
        self.ln(4)
        self.set_font(SANS, "B", 13)
        self.set_text_color(*ACCENT)
        self.multi_cell(0, 7, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*LINE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(2)
        self.set_text_color(*INK)

    def h3(self, text: str) -> None:
        if self.get_y() > self.h - 40:
            self.add_page()
        self.ln(2)
        self.set_font(SANS, "B", 10.5)
        self.multi_cell(0, 5.5, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1)

    def para(self, text: str, size: float = 9) -> None:
        self.set_font(SANS, "", size)
        self.multi_cell(0, 4.6, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        self.ln(1.5)

    def notice(self, n: Notice) -> None:
        self.ln(1)
        self.set_fill_color(*WARN_FILL)
        self.set_draw_color(245, 158, 11)
        self.set_text_color(*WARN_INK)
        self.set_font(MONO, "", 7.5)
        self.multi_cell(
            0,
            4.5,
            n.code,
            border="LTR",
            fill=True,
            padding=Padding(1.5, 2, 0, 2),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_font(SANS, "", 8.5)
        self.multi_cell(
            0,
            4.4,
            n.message,
            border="LBR",
            fill=True,
            padding=Padding(0, 2, 1.5, 2),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            align="L",
        )
        self.set_text_color(*INK)
        self.ln(2)

    def grid(
        self,
        head: Sequence[str] | None,
        rows: Sequence[Sequence[str]],
        widths: Sequence[float],
        *,
        mono: Sequence[int] = (),
        size: float = 8,
    ) -> None:
        self.set_font(SANS, "", size)
        self.set_draw_color(*LINE)
        total = sum(widths)
        cols = [w * self.width / total for w in widths]
        data = list(rows) or [["нет данных", *[""] * (len(cols) - 1)]]
        # Большая таблица fpdf2 обрабатывается сверхлинейно: строки выводятся частями по
        # CHUNK_ROWS (каждая часть — своя таблица с заголовком, визуально таблица непрерывна).
        fonts = [(MONO, MONO_SIZE) if i in mono else (SANS, size) for i in range(len(cols))]
        data = [part for values in data for part in self._fit(values, cols, fonts)]
        for start in range(0, len(data), CHUNK_ROWS):
            self.set_font(SANS, "", size)
            with self.table_ctx(cols, head is not None) as table:
                if head is not None:
                    row = table.row()
                    for h in head:
                        row.cell(h)
                for values in data[start : start + CHUNK_ROWS]:
                    row = table.row()
                    for i, v in enumerate(values):
                        row.cell(v, style=MONO_FACE if i in mono else None)
        self.ln(2)

    def table_ctx(self, cols: Sequence[float], headings: bool) -> Any:
        # Ячейки таблицы fpdf2 заливаются текущим цветом заливки; без сброса они наследуют цвет
        # последнего столбца графика или предупреждения (найдено визуальной проверкой, ревью I1).
        self.set_fill_color(255, 255, 255)
        return super().table(
            col_widths=cols,
            width=self.width,
            text_align="LEFT",
            v_align="TOP",
            first_row_as_headings=headings,
            headings_style=FontFace(emphasis="BOLD", fill_color=SOFT),
            line_height=LINE_H,
            padding=CELL_PADDING,
            wrapmode=WrapMode.WORD,
            markdown=False,
        )

    def meta(self, rows: Sequence[tuple[str, str]], mono: Sequence[int] = ()) -> None:
        """Таблица «поле — значение»; `mono` — индексы строк с моноширинным значением."""
        self.set_font(SANS, "", 8)
        self.set_draw_color(*LINE)
        cols = [self.width * 0.32, self.width * 0.68]
        parts: list[tuple[list[str], bool]] = []
        for i, (k, v) in enumerate(rows):
            fonts = [(SANS, 8.0), (MONO, MONO_SIZE) if i in mono else (SANS, 8.0)]
            for j, values in enumerate(self._fit([k, v], cols, fonts)):
                if j:  # строка-продолжение длинного значения
                    values[0] = f"{k} (продолжение)"
                parts.append((values, i in mono))
        self.set_font(SANS, "", 8)
        with self.table_ctx(cols, False) as table:
            for (k, v), is_mono in parts:
                row = table.row()
                row.cell(k, style=FontFace(emphasis="BOLD", fill_color=SOFT))
                row.cell(v, style=MONO_FACE if is_mono else None)
        self.ln(2)

    def _lines(self, text: str, width: float, font: tuple[str, float]) -> list[str]:
        """Строки, на которые fpdf2 разобьёт текст ячейки (тот же шрифт, ширина и перенос)."""
        if len(text) <= SHORT_CELL_CHARS and "\n" not in text:
            return [text]
        self.set_font(font[0], "", font[1])
        lines = cast(
            list[str],
            self.multi_cell(
                width - 2 * CELL_PADDING,
                LINE_H,
                text,
                dry_run=True,
                output=MethodReturnValue.LINES,
                wrapmode=WrapMode.WORD,
                markdown=False,
                padding=0,
            ),
        )
        return lines or [""]

    def _fit(
        self, values: Sequence[str], cols: Sequence[float], fonts: Sequence[tuple[str, float]]
    ) -> list[list[str]]:
        """Строка таблицы → одна или несколько строк не выше `MAX_CELL_LINES` строк текста.

        Длинное значение делится по границам строк переноса; i-я часть каждой ячейки попадает в
        i-ю строку-продолжение. Весь текст сохраняется (ни одна строка не отбрасывается)."""
        split = [self._lines(v, w, f) for v, w, f in zip(values, cols, fonts, strict=True)]
        if all(len(lines) <= MAX_CELL_LINES for lines in split):
            return [list(values)]
        count = max(-(-len(lines) // MAX_CELL_LINES) for lines in split)
        return [
            ["\n".join(lines[k * MAX_CELL_LINES : (k + 1) * MAX_CELL_LINES]) for lines in split]
            for k in range(count)
        ]

    def tiles(self, items: Sequence[tuple[str, object]]) -> None:
        self.grid(None, [[k, str(v)] for k, v in items], [3, 1])

    def bars(self, rows: Sequence[tuple[str, Severity, Sequence[int]]], legend: str) -> None:
        series = max((len(v) for _, _, v in rows), default=1)
        top = max((x for _, _, v in rows for x in v), default=0) or 1
        bar_h, label_w = 3.6, 30.0
        needed = len(rows) * (series * (bar_h + 0.8) + 2.5) + 8
        if self.get_y() + needed > self.h - 20:
            self.add_page()
        x0, y = self.l_margin, self.get_y() + 1
        span = self.width - label_w - 14
        self.set_font(SANS, "", 7.5)
        for label, sev, values in rows:
            self.set_xy(x0, y)
            self.cell(label_w, bar_h, label)
            for j, v in enumerate(values):
                by = y + j * (bar_h + 0.8)
                w = max(span * v / top, 0.4)
                r, g, b = SEVERITY_RGB[sev]
                if j < series - 1:  # первый ряд (baseline) — светлее
                    r, g, b = (255 - (255 - r) // 2, 255 - (255 - g) // 2, 255 - (255 - b) // 2)
                self.set_fill_color(r, g, b)
                self.rect(x0 + label_w, by, w, bar_h, style="F")
                self.set_xy(x0 + label_w + w + 1.5, by)
                self.cell(12, bar_h, str(v))
            y += series * (bar_h + 0.8) + 2.5
        self.set_xy(x0, y)
        self.set_text_color(*MUTED)
        self.cell(0, 4, legend, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_text_color(*INK)
        self.ln(2)

    def label(self, text: str) -> None:
        self.set_font(SANS, "B", 8.5)
        self.multi_cell(0, 4.6, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(0.5)

    def finding_block(
        self,
        title: str,
        rows: Sequence[tuple[str, str]],
        mono: Sequence[int],
        variants: Sequence[tuple[str, Sequence[VariantItem]]] = (),
    ) -> None:
        self.h3(title)
        self.meta(rows, mono)
        for caption, items in variants:
            if items:
                self.label(f"{caption}: {len(items)}")
                self.grid(VARIANT_HEAD, [_variant_row(v) for v in items], [1, 1.2, 1.2, 1])


def _versions(v: Versions, web: bool) -> list[tuple[str, str]]:
    rows = [
        ("Версия платформы", v.platform),
        ("Версия движка", texts.fmt_version(v.engine)),
        ("Версия нормализации", texts.fmt_version(v.normalization)),
    ]
    if not web:
        rows.insert(2, ("Версия сценария", texts.fmt_version(v.scenario)))
    if v.comparison_algorithm is not None:
        rows.append(("Версия алгоритма сравнения", v.comparison_algorithm))
    return rows


def _audit_rows(a: AuditInfo) -> list[tuple[str, str]]:
    return [
        ("Идентификатор аудита", str(a.id)),
        ("Режим", f"{a.mode.value} ({texts.MODE[a.mode]})"),
        ("Статус", texts.STATUS[a.status]),
        ("Создан", texts.fmt_dt(a.created_at)),
        ("Начало", texts.fmt_dt(a.started_at)),
        ("Завершение", texts.fmt_dt(a.finished_at)),
        *texts.session_rows(a),
    ]


def _variants(items: Sequence[VariantItem]) -> str:
    """Значение поля в карточке находки; сами варианты — отдельной таблицей (`finding_block`)."""
    if not items:
        return "не сохранены (аудит до T-016)"
    return f"{len(items)} — см. таблицу ниже"


def _variant_row(v: VariantItem) -> list[str]:
    return [
        str(v.status_code),
        texts.SEVERITY[v.severity],
        texts.CONFIDENCE[v.confidence],
        texts.fmt_cwe(v.cwe_id),
    ]


def _cover(pdf: _Pdf, kind: str, rows: list[tuple[str, str]], mono: Sequence[int]) -> None:
    pdf.add_page()
    pdf.set_font(SANS, "B", 22)
    pdf.set_text_color(*ACCENT)
    pdf.cell(0, 10, texts.BRAND, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(SANS, "", 10)
    pdf.set_text_color(*MUTED)
    pdf.cell(0, 6, texts.TAGLINE, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(*ACCENT)
    pdf.set_line_width(0.8)
    pdf.line(pdf.l_margin, pdf.get_y() + 2, pdf.w - pdf.r_margin, pdf.get_y() + 2)
    pdf.set_line_width(0.2)
    pdf.ln(6)
    pdf.h1(kind)
    pdf.meta(rows, mono)


def _recommendations(pdf: _Pdf, items: Sequence[Recommendation], number: str) -> None:
    if not items:
        pdf.para("Рекомендаций нет: находки отсутствуют.")
        return
    for i, r in enumerate(items, 1):
        pdf.finding_block(
            f"{number}.{i}. {r.title}",
            [
                ("Правило", f"{r.engine}:{r.rule_id}"),
                ("Наивысший severity", texts.SEVERITY[r.max_severity]),
                ("Число находок", str(r.findings)),
                ("Рекомендация", r.remediation),
            ],
            (0,),
        )


# --- отчёт по аудиту -----------------------------------------------------------------------------


def _finding(pdf: _Pdf, f: FindingItem, number: str) -> None:
    pdf.finding_block(
        f"{number}. {f.title}",
        [
            ("rule_id", f"{f.engine}:{f.rule_id}"),
            ("Severity", texts.SEVERITY[f.severity]),
            ("Confidence", texts.CONFIDENCE[f.confidence]),
            ("CWE", texts.fmt_cwe(f.cwe_id)),
            ("Метод и путь", f"{f.method.value} {f.path}"),
            ("Наблюдаемые HTTP-статусы", texts.fmt_statuses(f.observed_statuses)),
            ("Число вариантов (occurrences)", str(f.occurrences)),
            (
                "Атрибуты согласованы (attributes_consistent)",
                texts.fmt_bool(f.attributes_consistent),
            ),
            ("Варианты наблюдений", _variants(f.variants)),
            ("Fingerprint", f.fingerprint),
            ("Рекомендация", f.remediation),
        ],
        (0, 4, 9),
        [("Варианты наблюдений", f.variants)],
    )


def _coverage(pdf: _Pdf, r: WebAuditReport) -> None:
    pdf.h3("4.1. Покрытие плана")
    pdf.grid(
        ["Шаг", "Действие", "Метод", "Путь", "Ожидался", "Получен"],
        [
            [
                str(x.ordinal),
                texts.ROLE[x.role],
                x.method.value,
                x.path,
                "—" if x.expected_status is None else str(x.expected_status),
                str(x.status),
            ]
            for x in r.coverage
        ],
        [0.7, 2, 1.1, 4.4, 1.3, 1.1],
        mono=(2, 3),
    )
    if r.audit.session_state is None:
        return
    pdf.h3("4.2. Находки служебных действий аутентификации")
    pdf.para(texts.SERVICE_INTRO)
    if not r.service_findings:
        pdf.para("Таких находок нет.")
    for i, f in enumerate(r.service_findings, 1):
        _finding(pdf, f, f"4.2.{i}")


def render_audit_pdf(r: AuditReportCore) -> bytes:
    a, s, w = r.audit, r.summary, texts.wording(r.target)
    web = isinstance(r, WebAuditReport)
    pdf = _Pdf(f"Отчёт по аудиту {a.id}")
    _cover(
        pdf,
        "Отчёт по аудиту",
        [
            *texts.target_rows(r.target),
            *_audit_rows(a),
            ("Отчёт сформирован", texts.fmt_dt(r.generated_at)),
            *_versions(r.versions, web),
        ],
        (1, 2),
    )
    pdf.h2("1. Резюме")
    pdf.tiles(
        [
            ("HTTP-наблюдений", s.http_observations),
            ("Уникальных endpoints", s.unique_endpoints),
            ("Endpoints с 2xx", s.endpoints_success),  # noqa: RUF001 - русский текст (кириллица намеренно)
            ("Endpoints с 401/403", s.endpoints_access_denied),  # noqa: RUF001 - русский текст (кириллица намеренно)
            ("Логических находок", s.findings),
            ("Уникальных правил", s.unique_rules),
        ]
    )
    pdf.h3("1.1. Распределение по severity")
    pdf.bars([(c.severity.value, c.severity, (c.count,)) for c in s.by_severity], "Число находок")
    pdf.grid(
        ["Severity", "Находок"],
        [[texts.SEVERITY[c.severity], str(c.count)] for c in s.by_severity],
        [3, 1],
    )
    pdf.h3("1.2. Распределение по confidence")
    pdf.grid(
        ["Confidence", "Находок"],
        [[c.confidence.value, str(c.count)] for c in s.by_confidence],
        [3, 1],
    )
    for n in r.notices:
        if n.code != texts.PASSIVE_NOTICE.code:
            pdf.notice(n)
    pdf.h2("2. Методология")
    pdf.para(w.methodology)
    pdf.para(w.mode_purpose[a.mode])
    pdf.para(w.coverage_limits)
    pdf.notice(w.passive)
    if isinstance(r, WebAuditReport):
        pdf.h3("2.1. Область аудита")
        pdf.meta(texts.scope_rows(r.audit.scope), (2, 3, 4))
    pdf.h2("3. Детальные находки")
    if not r.findings:
        pdf.para("Находок нет.")
    for i, f in enumerate(r.findings, 1):
        _finding(pdf, f, f"3.{i}")
    pdf.h2("4. Endpoints")
    pdf.grid(
        ["Метод", "Путь", "HTTP-статусы", "2xx", "3xx", "401/403"],
        [
            [
                x.method.value,
                x.path,
                texts.fmt_statuses(x.statuses),
                texts.fmt_bool(x.success),
                texts.fmt_bool(x.redirect),
                texts.fmt_bool(x.access_denied),
            ]
            for x in r.endpoints
        ],
        [1.2, 5, 2, 0.8, 0.8, 1.1],
        mono=(0, 1),
    )
    if isinstance(r, WebAuditReport):
        _coverage(pdf, r)
    pdf.h2("5. Рекомендации")
    _recommendations(pdf, r.recommendations, "5")
    pdf.h2("6. Заключение")
    pdf.para(
        f"Пассивный анализ в режиме {texts.MODE[a.mode]} зафиксировал {s.http_observations} "
        f"HTTP-наблюдений по {s.unique_endpoints} уникальным endpoints; ответы 2xx получены от "
        f"{s.endpoints_success} endpoints, отказ в доступе (401/403) — от "
        f"{s.endpoints_access_denied}."
    )
    if s.findings:
        dist = ", ".join(f"{c.severity.value}: {c.count}" for c in s.by_severity if c.count)
        pdf.para(
            f"Выявлено {s.findings} логических находок по {s.unique_rules} правилам ({dist}). "
            "Рекомендации раздела 5 основаны на утверждённом каталоге правил и относятся к типу "
            "находки; перед изменениями их следует проверить на конкретной конфигурации."
        )
    else:
        pdf.para("Находок не выявлено.")
    pdf.para(w.coverage_limits)
    for n in r.notices:
        pdf.notice(n)
    return bytes(pdf.output())


# --- отчёт по сравнению --------------------------------------------------------------------------


def _set_row(label: str, m: SetMetricsItem) -> list[str]:
    return [
        label,
        str(m.baseline_count),
        str(m.candidate_count),
        str(m.baseline_only_count),
        str(m.candidate_only_count),
        str(m.common_count),
        str(m.union_count),
        texts.fmt_ratio(m.jaccard_similarity),
        texts.fmt_relative(m.relative_change),
    ]


def _side_rows(prefix: str, side: FindingSideItem | None) -> list[tuple[str, str]]:
    if side is None:
        return [(prefix, "не наблюдается")]
    return [
        (f"{prefix}: severity", texts.SEVERITY[side.severity]),
        (f"{prefix}: confidence", texts.CONFIDENCE[side.confidence]),
        (f"{prefix}: CWE", texts.fmt_cwe(side.cwe_id)),
        (f"{prefix}: HTTP-статусы", texts.fmt_statuses(side.observed_statuses)),
        (f"{prefix}: occurrences", str(side.occurrences)),
        (f"{prefix}: attributes_consistent", texts.fmt_bool(side.attributes_consistent)),
        (f"{prefix}: варианты", _variants(side.variants)),
    ]


def _diff_finding(pdf: _Pdf, f: FindingDiffItem, number: str) -> None:
    rows = [
        ("Группа", texts.GROUP[f.group]),
        ("rule_id", f"{f.engine}:{f.rule_id}"),
        ("Метод и путь", f"{f.method.value} {f.path}"),
        *_side_rows("Baseline", f.baseline),
        *_side_rows("Candidate", f.candidate),
    ]
    if f.group is DiffGroup.COMMON:
        changed = ", ".join(texts.FIELD.get(c, c) for c in f.changed_fields) or "нет"
        rows.append(("Изменившиеся атрибуты", changed))
        if f.appeared_variants:
            rows.append(("Варианты только в candidate", _variants(f.appeared_variants)))
        if f.disappeared_variants:
            rows.append(("Варианты только в baseline", _variants(f.disappeared_variants)))
    rows += [("Fingerprint", f.fingerprint), ("Рекомендация", f.remediation)]
    mono = [i for i, (k, _) in enumerate(rows) if k in {"rule_id", "Метод и путь", "Fingerprint"}]
    tables: list[tuple[str, Sequence[VariantItem]]] = [
        ("Baseline: варианты наблюдений", f.baseline.variants if f.baseline else []),
        ("Candidate: варианты наблюдений", f.candidate.variants if f.candidate else []),
    ]
    if f.group is DiffGroup.COMMON:
        tables += [
            ("Варианты только в candidate", f.appeared_variants),
            ("Варианты только в baseline", f.disappeared_variants),
        ]
    pdf.finding_block(f"{number}. {f.title}", rows, mono, tables)


def _findings_block(pdf: _Pdf, items: Sequence[FindingDiffItem], number: str, empty: str) -> None:
    if not items:
        pdf.para(empty)
    for i, f in enumerate(items, 1):
        _diff_finding(pdf, f, f"{number}.{i}")


def _endpoint_diffs(pdf: _Pdf, items: Sequence[EndpointDiffItem]) -> None:
    pdf.grid(
        ["Группа", "Метод", "Путь", "Baseline", "Candidate", "Изменение кодов"],
        [
            [
                texts.GROUP[x.group],
                x.method.value,
                x.path,
                texts.fmt_statuses(x.baseline_statuses),
                texts.fmt_statuses(x.candidate_statuses),
                texts.fmt_bool(x.statuses_changed),
            ]
            for x in items
        ],
        [2.2, 0.9, 3.2, 1.3, 1.3, 1.1],
        mono=(1, 2),
    )


def render_comparison_pdf(r: ComparisonReportCore) -> bytes:
    em, fm = r.endpoint_metrics, r.finding_metrics
    b, c, w = r.baseline, r.candidate, texts.wording(r.target)
    web = isinstance(r, WebComparisonReport)
    pdf = _Pdf(f"Отчёт по сравнению {r.comparison.id}")
    _cover(
        pdf,
        "Отчёт по дифференциальному сравнению",
        [
            ("Идентификатор сравнения", str(r.comparison.id)),
            *texts.target_rows(r.target),
            ("Baseline", f"{b.mode.value} · {b.id}"),
            ("Candidate", f"{c.mode.value} · {c.id}"),
            ("Baseline завершён", texts.fmt_dt(b.finished_at)),
            ("Candidate завершён", texts.fmt_dt(c.finished_at)),
            *texts.session_rows(b, "Baseline: "),
            *texts.session_rows(c, "Candidate: "),
            ("Сравнение создано", texts.fmt_dt(r.comparison.created_at)),
            ("Отчёт сформирован", texts.fmt_dt(r.generated_at)),
            *_versions(r.versions, web),
        ],
        (0, 2, 3, 4),
    )
    pdf.h2("1. Резюме")
    pdf.notice(texts.ABSENCE_NOTICE)
    pdf.grid(
        ["Показатель", "Baseline", "Candidate"],
        [
            [
                "Наблюдаемая поверхность (уникальные endpoints)",
                str(em.unique.baseline_count),
                str(em.unique.candidate_count),
            ],
            ["Endpoints с 2xx", str(em.success.baseline_count), str(em.success.candidate_count)],  # noqa: RUF001 - русский текст (кириллица намеренно)
            [
                "Endpoints с 401/403",  # noqa: RUF001 - русский текст (кириллица намеренно)
                str(em.access_denied.baseline_count),
                str(em.access_denied.candidate_count),
            ],
            ["HTTP-наблюдения", str(em.baseline_observations), str(em.candidate_observations)],
            [
                "Логические находки",
                str(fm.findings.baseline_count),
                str(fm.findings.candidate_count),
            ],
        ],
        [4, 1, 1],
    )
    pdf.tiles(
        [
            ("Общие находки", fm.findings.common_count),
            ("Только в baseline", fm.findings.baseline_only_count),
            ("Только в candidate", fm.findings.candidate_only_count),
            ("Изменившиеся общие находки", fm.common_changed),
            ("Общие endpoints с изменением кодов", em.common_statuses_changed),  # noqa: RUF001 - русский текст (кириллица намеренно)
        ]
    )
    pdf.h2("2. Методология сравнения")
    pdf.para(w.comparison_method)
    pdf.para(texts.JACCARD_DEFINITION)
    pdf.para(w.mode_purpose[b.mode])
    if c.mode != b.mode:
        pdf.para(w.mode_purpose[c.mode])
    pdf.h2("3. Дифференциальный анализ")
    pdf.h3("3.1. Метрики множеств")
    pdf.grid(
        [
            "Множество",
            "B",
            "C",
            "Только B",
            "Только C",
            "Общие",
            "Объединение",
            "Жаккар",
            "Относительное изменение",
        ],
        [
            _set_row("Уникальные endpoints", em.unique),
            _set_row("Endpoints с 2xx", em.success),  # noqa: RUF001 - русский текст (кириллица намеренно)
            _set_row("Endpoints с 401/403", em.access_denied),  # noqa: RUF001 - русский текст (кириллица намеренно)
            _set_row("Логические находки", fm.findings),
            _set_row("Уникальные правила", fm.unique_rules),
        ],
        [2.6, 0.7, 0.7, 0.9, 0.9, 0.9, 1.6, 1.3, 2.3],
        size=7,
    )
    pdf.notice(texts.METRICS_NOTICE)
    pdf.h3("3.2. Распределение по severity")
    pdf.bars(
        [(x.severity.value, x.severity, (x.baseline, x.candidate)) for x in fm.by_severity],
        "Для каждого уровня: верхний столбец — baseline, нижний — candidate",
    )
    pdf.grid(
        [
            "Severity",
            "B",
            "C",
            "Только B",
            "Только C",
            "Общие без смены",
            "Сменили с",  # noqa: RUF001 - русский текст (кириллица намеренно)
            "Сменили на",
            "Относительное изменение",
        ],
        [
            [
                texts.SEVERITY[x.severity],
                str(x.baseline),
                str(x.candidate),
                str(x.baseline_only),
                str(x.candidate_only),
                str(x.common_unchanged),
                str(x.changed_from),
                str(x.changed_to),
                texts.fmt_relative(x.relative_change),
            ]
            for x in fm.by_severity
        ],
        [2.4, 0.6, 0.6, 0.9, 0.9, 1.1, 0.9, 0.9, 2.6],
        size=7,
    )
    pdf.h3("3.3. Изменения severity общих находок")
    pdf.grid(
        ["Было", "Стало", "Находок"],
        [
            [texts.SEVERITY[x.from_severity], texts.SEVERITY[x.to_severity], str(x.count)]
            for x in fm.severity_changes
        ],
        [2, 2, 1],
    )
    pdf.h3("3.4. Изменения HTTP-статусов общих endpoints")
    pdf.grid(
        ["Метод", "Путь", "Baseline", "Candidate", "Только в candidate", "Только в baseline"],
        [
            [
                x.method.value,
                x.path,
                texts.fmt_statuses(x.baseline_statuses),
                texts.fmt_statuses(x.candidate_statuses),
                texts.fmt_statuses(x.appeared_statuses),
                texts.fmt_statuses(x.disappeared_statuses),
            ]
            for x in r.endpoints
            if x.statuses_changed
        ],
        [1, 3.5, 1.4, 1.4, 1.4, 1.4],
        mono=(0, 1),
    )
    changed = [f for f in r.findings if f.changed_fields]
    pdf.h3("3.5. Изменения атрибутов и вариантов наблюдений")
    pdf.grid(
        ["Находка", "Метод и путь", "Изменившиеся атрибуты", "Fingerprint"],
        [
            [
                f.title,
                f"{f.method.value} {f.path}",
                ", ".join(texts.FIELD.get(x, x) for x in f.changed_fields),
                f.fingerprint,
            ]
            for f in changed
        ],
        [2.4, 2.2, 2.2, 3],
        mono=(1, 3),
    )
    groups = {g: [f for f in r.findings if f.group is g] for g in DiffGroup}
    pdf.h2("4. Детализация")
    pdf.h3("4.1. Находки, наблюдаемые только в baseline")
    _findings_block(pdf, groups[DiffGroup.BASELINE_ONLY], "4.1", "Таких находок нет.")
    pdf.h3("4.2. Находки, наблюдаемые только в candidate")
    _findings_block(pdf, groups[DiffGroup.CANDIDATE_ONLY], "4.2", "Таких находок нет.")
    pdf.h3("4.3. Общие находки")
    _findings_block(pdf, groups[DiffGroup.COMMON], "4.3", "Общих находок нет.")
    pdf.h3("4.4. Изменившиеся общие находки")
    pdf.para(
        f"Общих находок с изменившимися атрибутами: {len(changed)}. Подробности — в разделах 3.5 "  # noqa: RUF001 - русский текст (кириллица намеренно)
        "и 4.3 (поле «Изменившиеся атрибуты»)."
    )
    pdf.h3("4.5. Различия endpoints")
    _endpoint_diffs(pdf, r.endpoints)
    if isinstance(r, WebComparisonReport) and r.service_endpoints:
        pdf.h3("4.6. Служебные действия аутентификации")
        pdf.para(texts.SERVICE_INTRO)
        _endpoint_diffs(pdf, r.service_endpoints)
        _findings_block(pdf, r.service_findings, "4.6", "Находок на этих действиях нет.")
    pdf.h2("5. Рекомендации")
    pdf.para(
        "Рекомендации утверждённого каталога по правилам находок обоих аудитов. Находка, не "
        "наблюдаемая в candidate, не считается устранённой."
    )
    _recommendations(pdf, r.recommendations, "5")
    pdf.h2("6. Ограничения")
    for n in r.notices:
        pdf.notice(n)
    pdf.para(w.coverage_limits)
    return bytes(pdf.output())


def render_pdf(report: AuditReportCore | ComparisonReportCore) -> bytes:
    if isinstance(report, AuditReportCore):
        return render_audit_pdf(report)
    return render_comparison_pdf(report)
