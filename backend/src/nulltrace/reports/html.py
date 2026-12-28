"""HTML-рендеринг отчёта (T-019, D-023): автономный документ без JavaScript и внешних ресурсов.

- Все значения данных экранируются `html.escape(quote=True)` (текст и атрибуты); строки не
  превращаются в ссылки или разметку.
- Стили — один встроенный `<style>` из `templates/report.css`; политика CSP документа (тег
  `<meta>` и заголовок ответа API) разрешает только его по хэшу SHA-256: скрипты, внешние
  ресурсы, формы и `<base>` запрещены. Атрибутов `style` нет; графики — встроенный SVG с
  атрибутами представления.
- Шрифты системные: документ открывается без backend и без интернета.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterable, Sequence
from functools import cache
from html import escape
from importlib import resources

from nulltrace.analysis.comparison_schemas import DiffGroup
from nulltrace.db.models import Severity
from nulltrace.reports import texts
from nulltrace.reports.report_schemas import (
    AuditInfo,
    AuditReportCore,
    ComparisonReportCore,
    CoverageItem,
    EndpointDiffItem,
    FindingDiffItem,
    FindingItem,
    FindingSideItem,
    Notice,
    Recommendation,
    SetMetricsItem,
    TargetInfo,
    VariantItem,
    Versions,
    WebAuditReport,
    WebComparisonReport,
    WebTargetInfo,
)

SEVERITY_FILL = {
    Severity.HIGH: "#b91c1c",
    Severity.MEDIUM: "#ea580c",
    Severity.LOW: "#ca8a04",
    Severity.INFO: "#0e7490",
    Severity.UNKNOWN: "#64748b",
}


@cache
def report_css() -> str:
    path = resources.files("nulltrace.reports").joinpath("templates/report.css")
    return path.read_text(encoding="utf-8")


@cache
def content_security_policy(header: bool = False) -> str:
    """CSP документа отчёта: только встроенный стиль по хэшу, никаких скриптов и загрузок.

    `header=True` — для заголовка ответа API (добавлен `frame-ancestors`, который в `<meta>` не
    действует)."""
    digest = base64.b64encode(hashlib.sha256(report_css().encode("utf-8")).digest()).decode()
    policy = (
        f"default-src 'none'; style-src 'sha256-{digest}'; img-src data:; base-uri 'none'; "
        "form-action 'none'"
    )
    return f"{policy}; frame-ancestors 'none'" if header else policy


def e(value: object) -> str:
    return escape(str(value), quote=True)


def _sev(value: Severity) -> str:
    return f'<span class="sev sev-{e(value.value)}">{e(texts.SEVERITY[value])}</span>'


def _table(head: Sequence[str], rows: Iterable[Sequence[str]], *, num: Sequence[int] = ()) -> str:
    """Таблица; ячейки `rows` — уже экранированный HTML."""
    hcells = "".join(
        f'<th class="num">{e(h)}</th>' if i in num else f"<th>{e(h)}</th>"
        for i, h in enumerate(head)
    )
    body = []
    for row in rows:
        cells = "".join(
            f'<td class="num">{c}</td>' if i in num else f"<td>{c}</td>" for i, c in enumerate(row)
        )
        body.append(f"<tr>{cells}</tr>")
    if not body:
        body.append(f'<tr><td colspan="{len(head)}" class="muted">нет данных</td></tr>')
    return f"<table><thead><tr>{hcells}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _meta(rows: Iterable[tuple[str, str]]) -> str:
    body = "".join(f"<tr><th>{e(k)}</th><td>{v}</td></tr>" for k, v in rows)
    return f'<table class="meta"><tbody>{body}</tbody></table>'


def _notice(n: Notice) -> str:
    return (
        f'<div class="notice" data-notice="{e(n.code)}"><span class="notice-code">{e(n.code)}'
        f"</span><p>{e(n.message)}</p></div>"
    )


def _tiles(items: Iterable[tuple[str, object]]) -> str:
    body = "".join(
        f'<div class="tile"><div class="tile-value">{e(v)}</div>'
        f'<div class="tile-label">{e(k)}</div></div>'
        for k, v in items
    )
    return f'<div class="tiles">{body}</div>'


def _bars(title: str, rows: Sequence[tuple[str, Severity, Sequence[int]]], legend: str) -> str:
    """Горизонтальная SVG-диаграмма: строка — подпись и 1–2 столбца (значения подписаны)."""
    series = max((len(v) for _, _, v in rows), default=1)
    top = max((x for _, _, v in rows for x in v), default=0) or 1
    bar_h, gap, label_w, width = 14, 10, 170, 640
    row_h = series * (bar_h + 3) + gap
    height = len(rows) * row_h + 24
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="{e(title)}">'
    ]
    for i, (label, sev, values) in enumerate(rows):
        y = i * row_h + 4
        parts.append(
            f'<text x="0" y="{y + bar_h - 2}" font-size="11" fill="#0f172a">{e(label)}</text>'
        )
        for j, v in enumerate(values):
            by = y + j * (bar_h + 3)
            w = round((width - label_w - 60) * v / top)
            opacity = "1" if j == series - 1 else "0.45"
            parts.append(
                f'<rect x="{label_w}" y="{by}" width="{max(w, 1)}" height="{bar_h}" '
                f'fill="{SEVERITY_FILL[sev]}" fill-opacity="{opacity}"/>'
                f'<text x="{label_w + max(w, 1) + 6}" y="{by + bar_h - 3}" font-size="10" '
                f'fill="#0f172a">{e(v)}</text>'
            )
    parts.append(
        f'<text x="0" y="{height - 4}" font-size="10" fill="#475569">{e(legend)}</text></svg>'
    )
    return f'<figure class="chart">{"".join(parts)}</figure>'


def _versions(v: Versions, web: bool) -> list[tuple[str, str]]:
    rows = [
        ("Версия платформы", e(v.platform)),
        ("Версия движка", e(texts.fmt_version(v.engine))),
        ("Версия нормализации", e(texts.fmt_version(v.normalization))),
    ]
    if not web:  # у веб-аудита сценария нет: покрытие задаёт план
        rows.insert(2, ("Версия сценария", e(texts.fmt_version(v.scenario))))
    if v.comparison_algorithm is not None:
        rows.append(("Версия алгоритма сравнения", e(v.comparison_algorithm)))
    return rows


def _escaped(rows: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, e(v)) for k, v in rows]


def _target_rows(target: TargetInfo | WebTargetInfo) -> list[tuple[str, str]]:
    (name_label, name), (id_label, ident) = texts.target_rows(target)
    return [(name_label, e(name)), (id_label, f'<span class="mono">{e(ident)}</span>')]


def _audit_rows(a: AuditInfo) -> list[tuple[str, str]]:
    return [
        ("Идентификатор аудита", f'<span class="mono">{e(a.id)}</span>'),
        ("Режим", e(f"{a.mode.value} ({texts.MODE[a.mode]})")),
        ("Статус", e(texts.STATUS[a.status])),
        ("Создан", e(texts.fmt_dt(a.created_at))),
        ("Начало", e(texts.fmt_dt(a.started_at))),
        ("Завершение", e(texts.fmt_dt(a.finished_at))),
        *_escaped(texts.session_rows(a)),
    ]


def _variants(items: Sequence[VariantItem]) -> str:
    if not items:
        return '<span class="muted">не сохранены (аудит до T-016)</span>'
    return "<br>".join(
        e(texts.fmt_variant(v.status_code, v.severity, v.confidence, v.cwe_id)) for v in items
    )


def _recommendations(items: Sequence[Recommendation], number: str) -> str:
    if not items:
        return "<p>Рекомендаций нет: находки отсутствуют.</p>"
    out = []
    for i, r in enumerate(items, 1):
        out.append(
            f'<div class="finding" data-rule="{e(r.rule_id)}"><h3>{number}.{i}. {e(r.title)}</h3>'
            + _meta(
                [
                    ("Правило", f'<span class="mono">{e(r.engine)}:{e(r.rule_id)}</span>'),
                    ("Наивысший severity", _sev(r.max_severity)),
                    ("Число находок", e(r.findings)),
                    ("Рекомендация", e(r.remediation)),
                ]
            )
            + "</div>"
        )
    return "".join(out)


def _document(title: str, body: str, report_id: str) -> str:
    return (
        '<!DOCTYPE html>\n<html lang="ru"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{e(content_security_policy())}">'
        '<meta name="referrer" content="no-referrer">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{e(title)}</title><style>{report_css()}</style></head><body>"
        f"{body}<footer>{e(texts.BRAND)} — {e(texts.TAGLINE)} · {e(title)} · "
        f'<span class="mono">{e(report_id)}</span></footer></body></html>\n'
    )


def _cover(kind: str, rows: list[tuple[str, str]]) -> str:
    return (
        '<header class="cover"><div class="brand">'
        f'<span class="brand-name">{e(texts.BRAND)}</span>'
        f'<span class="brand-tagline">{e(texts.TAGLINE)}</span></div>'
        f"<h1>{e(kind)}</h1>{_meta(rows)}</header>"
    )


# --- отчёт по аудиту -----------------------------------------------------------------------------


def _finding(f: FindingItem, number: str) -> str:
    rows = [
        ("rule_id", f'<span class="mono">{e(f.engine)}:{e(f.rule_id)}</span>'),
        ("Severity", _sev(f.severity)),
        ("Confidence", e(texts.CONFIDENCE[f.confidence])),
        ("CWE", e(texts.fmt_cwe(f.cwe_id))),
        ("Метод и путь", f'<span class="mono">{e(f.method.value)} {e(f.path)}</span>'),
        ("Наблюдаемые HTTP-статусы", e(texts.fmt_statuses(f.observed_statuses))),
        ("Число вариантов (occurrences)", e(f.occurrences)),
        (
            "Атрибуты согласованы (attributes_consistent)",
            e(texts.fmt_bool(f.attributes_consistent)),
        ),
        ("Варианты наблюдений", _variants(f.variants)),
        ("Fingerprint", f'<span class="mono">{e(f.fingerprint)}</span>'),
        ("Рекомендация", e(f.remediation)),
    ]
    return (
        f'<div class="finding" data-fingerprint="{e(f.fingerprint)}">'
        f"<h3>{number}. {e(f.title)}</h3>{_meta(rows)}</div>"
    )


def _audit_conclusion(r: AuditReportCore) -> str:
    s = r.summary
    parts = [
        f"<p>Пассивный анализ в режиме {e(texts.MODE[r.audit.mode])} зафиксировал "
        f"{e(s.http_observations)} HTTP-наблюдений по {e(s.unique_endpoints)} уникальным "
        f"endpoints; ответы 2xx получены от {e(s.endpoints_success)} endpoints, отказ в доступе "
        f"(401/403) — от {e(s.endpoints_access_denied)}.</p>"
    ]
    if s.findings:
        dist = ", ".join(f"{c.severity.value}: {c.count}" for c in s.by_severity if c.count)
        parts.append(
            f"<p>Выявлено {e(s.findings)} логических находок по {e(s.unique_rules)} правилам "
            f"({e(dist)}). Рекомендации раздела 5 основаны на утверждённом каталоге правил и "
            "относятся к типу находки; перед изменениями их следует проверить на конкретной "
            "конфигурации.</p>"
        )
    else:
        parts.append("<p>Находок не выявлено.</p>")
    parts.append(f"<p>{e(texts.wording(r.target).coverage_limits)}</p>")
    return "".join(parts) + "".join(_notice(n) for n in r.notices)


def _coverage(items: Sequence[CoverageItem]) -> str:
    return "<h3>4.1. Покрытие плана</h3>" + _table(
        ["Шаг", "Действие", "Метод", "Путь", "Ожидался", "Получен"],
        [
            [
                e(x.ordinal),
                e(texts.ROLE[x.role]),
                f'<span class="mono">{e(x.method.value)}</span>',
                f'<span class="mono">{e(x.path)}</span>',
                e("—" if x.expected_status is None else x.expected_status),
                e(x.status),
            ]
            for x in items
        ],
        num=(0, 4, 5),
    )


def render_audit_html(r: AuditReportCore) -> str:
    a, s, w = r.audit, r.summary, texts.wording(r.target)
    web = isinstance(r, WebAuditReport)
    title = f"Отчёт по аудиту {a.id}"
    cover = _cover(
        "Отчёт по аудиту",
        [
            *_target_rows(r.target),
            *_audit_rows(a),
            ("Отчёт сформирован", e(texts.fmt_dt(r.generated_at))),
            *_versions(r.versions, web),
        ],
    )
    severity_rows = [(c.severity.value, c.severity, (c.count,)) for c in s.by_severity]
    summary = (
        "<h2>1. Резюме</h2>"
        + _tiles(
            [
                ("HTTP-наблюдений", s.http_observations),
                ("Уникальных endpoints", s.unique_endpoints),
                ("Endpoints с 2xx", s.endpoints_success),  # noqa: RUF001 - русский текст (кириллица намеренно)
                ("Endpoints с 401/403", s.endpoints_access_denied),  # noqa: RUF001 - русский текст (кириллица намеренно)
                ("Логических находок", s.findings),
                ("Уникальных правил", s.unique_rules),
            ]
        )
        + "<h3>1.1. Распределение по severity</h3>"
        + _bars("Распределение находок по severity", severity_rows, "Число находок")
        + _table(
            ["Severity", "Находок"],
            [[_sev(c.severity), e(c.count)] for c in s.by_severity],
            num=(1,),
        )
        + "<h3>1.2. Распределение по confidence</h3>"
        + _table(
            ["Confidence", "Находок"],
            [[e(c.confidence.value), e(c.count)] for c in s.by_confidence],
            num=(1,),
        )
        + "".join(_notice(n) for n in r.notices if n.code != texts.PASSIVE_NOTICE.code)
    )
    methodology = (
        "<h2>2. Методология</h2>"
        f"<p>{e(w.methodology)}</p><p>{e(w.mode_purpose[a.mode])}</p>"
        f"<p>{e(w.coverage_limits)}</p>" + _notice(w.passive)
    )
    if isinstance(r, WebAuditReport):
        methodology += "<h3>2.1. Область аудита</h3>" + _meta(
            _escaped(texts.scope_rows(r.audit.scope))
        )
    findings = "<h2>3. Детальные находки</h2>" + (
        "".join(_finding(f, f"3.{i}") for i, f in enumerate(r.findings, 1)) or "<p>Находок нет.</p>"
    )
    endpoints = "<h2>4. Endpoints</h2>" + _table(
        ["Метод", "Путь", "HTTP-статусы", "2xx", "3xx", "401/403"],
        [
            [
                f'<span class="mono">{e(x.method.value)}</span>',
                f'<span class="mono">{e(x.path)}</span>',
                e(texts.fmt_statuses(x.statuses)),
                e(texts.fmt_bool(x.success)),
                e(texts.fmt_bool(x.redirect)),
                e(texts.fmt_bool(x.access_denied)),
            ]
            for x in r.endpoints
        ],
    )
    if isinstance(r, WebAuditReport):
        endpoints += _coverage(r.coverage)
        if r.audit.session_state is not None:
            endpoints += (
                "<h3>4.2. Находки служебных действий аутентификации</h3>"
                f"<p>{e(texts.SERVICE_INTRO)}</p>"
                + (
                    "".join(_finding(f, f"4.2.{i}") for i, f in enumerate(r.service_findings, 1))
                    or "<p>Таких находок нет.</p>"
                )
            )
    recommendations = "<h2>5. Рекомендации</h2>" + _recommendations(r.recommendations, "5")
    conclusion = "<h2>6. Заключение</h2>" + _audit_conclusion(r)
    body = cover + summary + methodology + findings + endpoints + recommendations + conclusion
    return _document(title, f"<main>{body}</main>", str(a.id))


# --- отчёт по сравнению --------------------------------------------------------------------------


def _set_row(label: str, m: SetMetricsItem) -> list[str]:
    return [
        e(label),
        e(m.baseline_count),
        e(m.candidate_count),
        e(m.baseline_only_count),
        e(m.candidate_only_count),
        e(m.common_count),
        e(m.union_count),
        e(texts.fmt_ratio(m.jaccard_similarity)),
        e(texts.fmt_relative(m.relative_change)),
    ]


def _side_rows(prefix: str, side: FindingSideItem | None) -> list[tuple[str, str]]:
    if side is None:
        return [(prefix, '<span class="muted">не наблюдается</span>')]
    return [
        (f"{prefix}: severity", _sev(side.severity)),
        (f"{prefix}: confidence", e(texts.CONFIDENCE[side.confidence])),
        (f"{prefix}: CWE", e(texts.fmt_cwe(side.cwe_id))),
        (f"{prefix}: HTTP-статусы", e(texts.fmt_statuses(side.observed_statuses))),
        (f"{prefix}: occurrences", e(side.occurrences)),
        (f"{prefix}: attributes_consistent", e(texts.fmt_bool(side.attributes_consistent))),
        (f"{prefix}: варианты", _variants(side.variants)),
    ]


def _diff_finding(f: FindingDiffItem, number: str) -> str:
    rows = [
        ("Группа", e(texts.GROUP[f.group])),
        ("rule_id", f'<span class="mono">{e(f.engine)}:{e(f.rule_id)}</span>'),
        ("Метод и путь", f'<span class="mono">{e(f.method.value)} {e(f.path)}</span>'),
        *_side_rows("Baseline", f.baseline),
        *_side_rows("Candidate", f.candidate),
    ]
    if f.group is DiffGroup.COMMON:
        changed = ", ".join(texts.FIELD.get(c, c) for c in f.changed_fields) or "нет"
        rows.append(("Изменившиеся атрибуты", e(changed)))
        if f.appeared_variants:
            rows.append(("Варианты только в candidate", _variants(f.appeared_variants)))
        if f.disappeared_variants:
            rows.append(("Варианты только в baseline", _variants(f.disappeared_variants)))
    rows += [
        ("Fingerprint", f'<span class="mono">{e(f.fingerprint)}</span>'),
        ("Рекомендация", e(f.remediation)),
    ]
    return (
        f'<div class="finding" data-fingerprint="{e(f.fingerprint)}" data-group="{e(f.group)}">'
        f"<h3>{number}. {e(f.title)}</h3>{_meta(rows)}</div>"
    )


def _findings_block(items: Sequence[FindingDiffItem], number: str, empty: str) -> str:
    if not items:
        return f"<p>{e(empty)}</p>"
    return "".join(_diff_finding(f, f"{number}.{i}") for i, f in enumerate(items, 1))


def _endpoint_diffs(items: Sequence[EndpointDiffItem]) -> str:
    return _table(
        ["Группа", "Метод", "Путь", "Baseline", "Candidate", "Изменение кодов"],
        [
            [
                e(texts.GROUP[x.group]),
                f'<span class="mono">{e(x.method.value)}</span>',
                f'<span class="mono">{e(x.path)}</span>',
                e(texts.fmt_statuses(x.baseline_statuses)),
                e(texts.fmt_statuses(x.candidate_statuses)),
                e(texts.fmt_bool(x.statuses_changed)),
            ]
            for x in items
        ],
    )


def render_comparison_html(r: ComparisonReportCore) -> str:
    em, fm = r.endpoint_metrics, r.finding_metrics
    title = f"Отчёт по сравнению {r.comparison.id}"
    b, c, w = r.baseline, r.candidate, texts.wording(r.target)
    web = isinstance(r, WebComparisonReport)
    cover = _cover(
        "Отчёт по дифференциальному сравнению",
        [
            ("Идентификатор сравнения", f'<span class="mono">{e(r.comparison.id)}</span>'),
            *_target_rows(r.target),
            ("Baseline", f'{e(b.mode.value)} · <span class="mono">{e(b.id)}</span>'),
            ("Candidate", f'{e(c.mode.value)} · <span class="mono">{e(c.id)}</span>'),
            ("Baseline завершён", e(texts.fmt_dt(b.finished_at))),
            ("Candidate завершён", e(texts.fmt_dt(c.finished_at))),
            *_escaped(texts.session_rows(b, "Baseline: ")),
            *_escaped(texts.session_rows(c, "Candidate: ")),
            ("Сравнение создано", e(texts.fmt_dt(r.comparison.created_at))),
            ("Отчёт сформирован", e(texts.fmt_dt(r.generated_at))),
            *_versions(r.versions, web),
        ],
    )
    summary = (
        "<h2>1. Резюме</h2>"
        + _notice(texts.ABSENCE_NOTICE)
        + _table(
            ["Показатель", "Baseline", "Candidate"],
            [
                [
                    "Наблюдаемая поверхность (уникальные endpoints)",
                    e(em.unique.baseline_count),
                    e(em.unique.candidate_count),
                ],
                ["Endpoints с 2xx", e(em.success.baseline_count), e(em.success.candidate_count)],  # noqa: RUF001 - русский текст (кириллица намеренно)
                [
                    "Endpoints с 401/403",  # noqa: RUF001 - русский текст (кириллица намеренно)
                    e(em.access_denied.baseline_count),
                    e(em.access_denied.candidate_count),
                ],
                ["HTTP-наблюдения", e(em.baseline_observations), e(em.candidate_observations)],
                [
                    "Логические находки",
                    e(fm.findings.baseline_count),
                    e(fm.findings.candidate_count),
                ],
            ],
            num=(1, 2),
        )
        + _tiles(
            [
                ("Общие находки", fm.findings.common_count),
                ("Только в baseline", fm.findings.baseline_only_count),
                ("Только в candidate", fm.findings.candidate_only_count),
                ("Изменившиеся общие находки", fm.common_changed),
                ("Общие endpoints с изменением кодов", em.common_statuses_changed),  # noqa: RUF001 - русский текст (кириллица намеренно)
            ]
        )
    )
    method = (
        "<h2>2. Методология сравнения</h2>"
        f"<p>{e(w.comparison_method)}</p><p>{e(texts.JACCARD_DEFINITION)}</p>"
        f"<p>{e(w.mode_purpose[b.mode])}</p>"
        + (f"<p>{e(w.mode_purpose[c.mode])}</p>" if c.mode != b.mode else "")
    )
    changed_endpoints = [x for x in r.endpoints if x.statuses_changed]
    changed_findings = [f for f in r.findings if f.changed_fields]
    diff = (
        "<h2>3. Дифференциальный анализ</h2><h3>3.1. Метрики множеств</h3>"
        + _table(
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
            num=(1, 2, 3, 4, 5, 6, 7),
        )
        + _notice(texts.METRICS_NOTICE)
        + "<h3>3.2. Распределение по severity</h3>"
        + _bars(
            "Число находок по severity: baseline и candidate",
            [(x.severity.value, x.severity, (x.baseline, x.candidate)) for x in fm.by_severity],
            "Для каждого уровня: верхний столбец — baseline, нижний — candidate",
        )
        + _table(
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
                    _sev(x.severity),
                    e(x.baseline),
                    e(x.candidate),
                    e(x.baseline_only),
                    e(x.candidate_only),
                    e(x.common_unchanged),
                    e(x.changed_from),
                    e(x.changed_to),
                    e(texts.fmt_relative(x.relative_change)),
                ]
                for x in fm.by_severity
            ],
            num=(1, 2, 3, 4, 5, 6, 7),
        )
        + "<h3>3.3. Изменения severity общих находок</h3>"
        + _table(
            ["Было", "Стало", "Находок"],
            [[_sev(x.from_severity), _sev(x.to_severity), e(x.count)] for x in fm.severity_changes],
            num=(2,),
        )
        + "<h3>3.4. Изменения HTTP-статусов общих endpoints</h3>"
        + _table(
            ["Метод", "Путь", "Baseline", "Candidate", "Только в candidate", "Только в baseline"],
            [
                [
                    f'<span class="mono">{e(x.method.value)}</span>',
                    f'<span class="mono">{e(x.path)}</span>',
                    e(texts.fmt_statuses(x.baseline_statuses)),
                    e(texts.fmt_statuses(x.candidate_statuses)),
                    e(texts.fmt_statuses(x.appeared_statuses)),
                    e(texts.fmt_statuses(x.disappeared_statuses)),
                ]
                for x in changed_endpoints
            ],
        )
        + "<h3>3.5. Изменения атрибутов и вариантов наблюдений</h3>"
        + _table(
            ["Находка", "Метод и путь", "Изменившиеся атрибуты", "Fingerprint"],
            [
                [
                    e(f.title),
                    f'<span class="mono">{e(f.method.value)} {e(f.path)}</span>',
                    e(", ".join(texts.FIELD.get(x, x) for x in f.changed_fields)),
                    f'<span class="mono">{e(f.fingerprint)}</span>',
                ]
                for f in changed_findings
            ],
        )
    )
    groups = {g: [f for f in r.findings if f.group is g] for g in DiffGroup}
    details = (
        "<h2>4. Детализация</h2>"
        "<h3>4.1. Находки, наблюдаемые только в baseline</h3>"
        + _findings_block(groups[DiffGroup.BASELINE_ONLY], "4.1", "Таких находок нет.")
        + "<h3>4.2. Находки, наблюдаемые только в candidate</h3>"
        + _findings_block(groups[DiffGroup.CANDIDATE_ONLY], "4.2", "Таких находок нет.")
        + "<h3>4.3. Общие находки</h3>"
        + _findings_block(groups[DiffGroup.COMMON], "4.3", "Общих находок нет.")
        + "<h3>4.4. Изменившиеся общие находки</h3>"
        + (
            "<p>"
            + e(f"Общих находок с изменившимися атрибутами: {len(changed_findings)}. ")  # noqa: RUF001 - русский текст (кириллица намеренно)
            + "Подробности — в разделах 3.5 и 4.3 (поле «Изменившиеся атрибуты»).</p>"
        )
        + "<h3>4.5. Различия endpoints</h3>"
        + _endpoint_diffs(r.endpoints)
    )
    if isinstance(r, WebComparisonReport) and r.service_endpoints:
        details += (
            "<h3>4.6. Служебные действия аутентификации</h3>"
            f"<p>{e(texts.SERVICE_INTRO)}</p>"
            + _endpoint_diffs(r.service_endpoints)
            + _findings_block(r.service_findings, "4.6", "Находок на этих действиях нет.")
        )
    recommendations = (
        "<h2>5. Рекомендации</h2><p>Рекомендации утверждённого каталога по правилам находок обоих "
        "аудитов. Находка, не наблюдаемая в candidate, не считается устранённой.</p>"
        + _recommendations(r.recommendations, "5")
    )
    limits = (
        "<h2>6. Ограничения</h2>"
        + "".join(_notice(n) for n in r.notices)
        + f"<p>{e(w.coverage_limits)}</p>"
    )
    body = cover + summary + method + diff + details + recommendations + limits
    return _document(title, f"<main>{body}</main>", str(r.comparison.id))


def render_html(report: AuditReportCore | ComparisonReportCore) -> str:
    if isinstance(report, AuditReportCore):
        return render_audit_html(report)
    return render_comparison_html(report)
