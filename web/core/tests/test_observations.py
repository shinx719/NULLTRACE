"""Снимок `nulltrace-obs/1` и операция `observations` (T-028 шаг 4 §15; ред. 4 §2–§5, §7, §8).

Точные байты элементов и digest, жадное разбиение, максимальный кадр, повторная выдача тех же
байтов, проверка клиента и отрицательные случаи сериализатора."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

import pytest

from nulltrace_webcore import observations as obs
from nulltrace_webcore import protocol as p

INSTANCE = uuid.UUID("11111111-2222-4333-8444-555555555555")
AUDIT = uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
PLAN = "sha256:" + "b" * 64
ENGINE = "web-executor-0.2.0"
HEADER = obs.Header(AUDIT, PLAN, ENGINE)


def step(i: int, s: int = 200, rd: str | None = None, **changes: Any) -> dict[str, Any]:
    item = obs.step_item(i, f"r{i}", "GET", "/items/{id:int}", s, rd)
    item.update(changes)
    return item


def finding(i: int, ref: str = "10020-1", **changes: Any) -> dict[str, Any]:
    item = obs.finding_item(i, ref, int(ref.split("-")[0]), "MEDIUM", "HIGH", 1021)
    item.update(changes)
    return item


# --- точные байты и digest ------------------------------------------------------------------------


def test_canonical_bytes_and_digest_are_exact() -> None:
    """Golden: канонические элементы, заголовок и digest по формуле §8.1, вычисленные независимо."""
    snap = obs.build(
        HEADER,
        [step(0), step(1, 302, "OUT_OF_SCOPE", m="HEAD", tp="/about")],
        [finding(1, "10038", rk=1, cf=2, cwe=None), finding(0)],
    )
    expected = [
        b'{"i":0,"m":"GET","rd":null,"rid":"r0","s":200,"t":"S","tp":"/items/{id:int}"}',
        b'{"i":1,"m":"HEAD","rd":"OUT_OF_SCOPE","rid":"r1","s":302,"t":"S","tp":"/about"}',
        b'{"cf":3,"cwe":1021,"i":0,"pl":10020,"r":"10020-1","rk":2,"t":"F"}',
        b'{"cf":2,"cwe":null,"i":1,"pl":10038,"r":"10038","rk":1,"t":"F"}',
    ]
    assert snap.pages == (tuple(expected),)
    header = (
        b'{"audit_id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","engine_version":"web-executor-0.2.0",'
        b'"format":"nulltrace-obs/1","plan_digest":"sha256:'
        + b"b" * 64
        + b'","zap_version":"2.17.1"}'
    )
    assert HEADER.canonical() == header
    manual = hashlib.sha256(header + b"\n" + b"".join(c + b"\n" for c in expected)).hexdigest()
    assert snap.digest == "sha256:" + manual
    assert snap.digest == "sha256:" + GOLDEN_DIGEST  # регрессия формата
    assert snap.summary() == {
        "format": "nulltrace-obs/1",
        "plan_digest": PLAN,
        "engine_version": ENGINE,
        "zap_version": "2.17.1",
        "steps": 2,
        "findings": 2,
        "pages": 1,
        "digest": snap.digest,
    }
    assert snap.page_json(0) == b"[" + b",".join(expected) + b"]"


GOLDEN_DIGEST = "4ace7bae55a0c570360c6ada253c9e859dc6afffd68328d1d14e5fed480b46d5"


@pytest.mark.parametrize(
    "changed",
    [
        obs.Header(uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeef"), PLAN, ENGINE),
        obs.Header(AUDIT, "sha256:" + "c" * 64, ENGINE),
        obs.Header(AUDIT, PLAN, "web-executor-0.2.1"),
        obs.Header(AUDIT, PLAN, ENGINE, "2.17.2"),
    ],
    ids=["audit", "plan", "engine", "zap"],
)
def test_digest_binds_header(changed: obs.Header) -> None:
    items = [step(0)]
    assert obs.build(changed, items, []).digest != obs.build(HEADER, items, []).digest


def test_findings_canonical_order_and_duplicates_kept() -> None:
    """Порядок (`i`, `pl`, `r`, `rk`, `cf`, `cwe`; null < целого); совпадающие `F` — подряд."""
    fs = [
        finding(1, "10020-1"),
        finding(0, "10038"),
        finding(0, "10020-2"),
        finding(0, "10020-1", cwe=None),
        finding(0, "10020-1"),
        finding(0, "10020-1"),  # точный повтор
    ]
    snap = obs.build(HEADER, [step(0), step(1)], fs)
    items = [json.loads(c) for c in snap.pages[0]][2:]
    assert [(f["i"], f["pl"], f["r"], f["cwe"]) for f in items] == [
        (0, 10020, "10020-1", None),
        (0, 10020, "10020-1", 1021),
        (0, 10020, "10020-1", 1021),
        (0, 10020, "10020-2", 1021),
        (0, 10038, "10038", 1021),
        (1, 10020, "10020-1", 1021),
    ]
    assert snap.findings == 6


# --- максимальные элементы, страницы, кадр (§7) ---------------------------------------------------


MAX_TEMPLATE = "/" + "/".join([f"{{p{k}:int}}" for k in range(51)])  # ≤ 512, параметры
MAX_TEMPLATE = MAX_TEMPLATE + "/" + "a" * (512 - len(MAX_TEMPLATE) - 1)


def max_step(i: int) -> dict[str, Any]:
    return obs.step_item(i, "r" * 32, "HEAD", MAX_TEMPLATE, 399, "OUT_OF_SCOPE")


def max_finding(i: int) -> dict[str, Any]:
    return obs.finding_item(i, "999999-999", 999999, "HIGH", "CONFIRMED", 99999)


def test_max_elements_length() -> None:
    assert len(MAX_TEMPLATE) == 512
    s, f = obs.check_item(max_step(199)), obs.check_item(max_finding(199))
    assert len(s) == 617 and len(f) == 72  # фактические длины ≤ 1 024
    assert len(s) <= obs.MAX_ITEM_BYTES


def test_max_snapshot_pages_and_frames_fit() -> None:
    """200 максимальных `S` и 5 000 максимальных `F`: страниц ≤ 64, каждая ≤ 12 288 байт, жадно;
    максимальный кадр `observations` < 16 384."""
    snap = obs.build(
        HEADER, [max_step(i) for i in range(200)], [max_finding(199)] * obs.MAX_FINDINGS
    )
    assert len(snap.pages) == 41
    biggest = 0
    for k, page in enumerate(snap.pages):
        used = sum(len(c) + 1 for c in page)
        assert 0 < used <= obs.MAX_PAGE_BYTES
        if k + 1 < len(snap.pages):
            assert used + len(snap.pages[k + 1][0]) + 1 > obs.MAX_PAGE_BYTES  # жадно
        frame = page_frame(snap, k)
        assert len(frame) <= p.MAX_FRAME_BYTES
        biggest = max(biggest, len(frame))
    assert biggest == 12496  # фактический наибольший кадр


def test_page_byte_limit_is_exact() -> None:
    """Элементы ровно на 12 288 байт — одна страница; ещё один байт — вторая."""
    one = obs.check_item(max_finding(0))  # 72 байта + 1
    count = obs.MAX_PAGE_BYTES // (len(one) + 1)
    rest = obs.MAX_PAGE_BYTES - count * (len(one) + 1)
    assert obs.paginate([one] * count) == ((one,) * count,)
    assert rest > 0  # 12 288 не кратно 73: следующий элемент не помещается
    assert len(obs.paginate([one] * (count + 1))) == 2


def test_more_than_64_pages_is_limit() -> None:
    item = obs.check_item(max_step(0))
    per_page = obs.MAX_PAGE_BYTES // (len(item) + 1)
    assert len(obs.paginate([item] * per_page * 64)) == 64
    with pytest.raises(obs.ObservationsLimitError):
        obs.paginate([item] * (per_page * 64 + 1))


def test_too_many_findings_is_limit() -> None:
    with pytest.raises(obs.ObservationsLimitError):
        obs.build(HEADER, [step(0)], [finding(0)] * (obs.MAX_FINDINGS + 1))


# --- схема элемента (отрицательные) ---------------------------------------------------------------


@pytest.mark.parametrize(
    "item",
    [
        {**step(0), "x": 1},  # лишний ключ
        {k: v for k, v in step(0).items() if k != "rd"},  # недостающий
        {**step(0), "i": True},  # true вместо целого
        {**step(0), "i": 200},
        {**step(0), "s": 504},
        {**step(0), "s": 199},
        {**step(0), "s": 600},
        {**step(0), "rd": "IN_SCOPE"},  # rd при 2xx
        {**step(0), "s": 302, "rd": None},  # rd null при 3xx
        {**step(0), "s": 302, "rd": "ELSEWHERE"},
        {**step(0), "m": "POST"},
        {**step(0), "rid": "Bad"},
        {**step(0), "tp": "/items?id=7"},  # query — не шаблон
        {**step(0), "tp": "/../etc"},
        {**step(0), "tp": "items"},
        {**step(0), "tp": "/" + "a" * 512},
        {**step(0), "path": "/items/7"},  # конкретного пути в схеме нет
        {**step(0), "t": "X"},
        {**finding(0), "pl": 10021},  # числовая часть `r` ≠ `pl`
        {**finding(0), "r": "10020-1000"},
        {**finding(0), "rk": 4},
        {**finding(0), "cf": 0},  # «False Positive» не передаётся
        {**finding(0), "cwe": 0},
        {**finding(0), "cwe": 100000},
        {**finding(0), "cwe": False},
        {**finding(0), "name": "Cookie without flag"},  # свободный текст ZAP
        {**finding(0), "evidence": "Set-Cookie: a=b"},
        [],
        "S",
    ],
)
def test_item_schema_violations(item: Any) -> None:
    with pytest.raises(obs.ObservationsError):
        obs.check_item(item)


def test_unknown_risk_or_confidence_rejected() -> None:
    with pytest.raises(obs.ObservationsError):
        obs.finding_item(0, "10020", 10020, "CRITICAL", "HIGH", None)
    with pytest.raises(obs.ObservationsError):
        obs.finding_item(0, "10020", 10020, "HIGH", "False Positive", None)


@pytest.mark.parametrize(
    ("steps", "findings"),
    [
        ([], []),  # нет шагов
        ([step(1)], []),  # не с 0
        ([step(0), step(0)], []),  # повтор S
        ([step(1), step(0)], []),  # не по порядку
        ([step(0)], [finding(1)]),  # F.i ≥ N
    ],
)
def test_build_rejects_bad_structure(
    steps: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> None:
    with pytest.raises(obs.ObservationsError):
        obs.build(HEADER, steps, findings)


# --- проверка клиента (§6, §8.4) ------------------------------------------------------------------


def sample() -> obs.Snapshot:
    """Снимок на 3 страницы (максимальные `S`)."""
    return obs.build(HEADER, [max_step(i) for i in range(40)], [max_finding(39), finding(0)])


def pages_of(snap: obs.Snapshot) -> list[list[dict[str, Any]]]:
    return [[json.loads(c) for c in page] for page in snap.pages]


def verify(snap: obs.Snapshot, pages: list[list[dict[str, Any]]], **changes: Any) -> Any:
    args: dict[str, Any] = {
        "header": HEADER,
        "steps": snap.steps,
        "findings": snap.findings,
        "digest_value": snap.digest,
        "pages": pages,
    }
    args.update(changes)
    return obs.verify(**args)


def test_verify_accepts_own_snapshot() -> None:
    snap = sample()
    assert len(snap.pages) == 3
    items = verify(snap, pages_of(snap))
    assert len(items) == 42 and [obs.canonical_item(i) for i in items] == [
        c for page in snap.pages for c in page
    ]


def test_verify_rejects_tampering() -> None:
    snap = sample()
    good = pages_of(snap)

    def bad(pages: list[list[dict[str, Any]]], **changes: Any) -> None:
        with pytest.raises(obs.ObservationsError):
            verify(snap, pages, **changes)

    moved = [good[0][:-1], [good[0][-1], *good[1]], good[2]]  # не жадное разбиение
    bad(moved)
    bad([good[0] + good[1][:0], good[1], good[2]], steps=39)  # счётчик S
    bad(good, findings=1)
    bad(good, digest_value="sha256:" + "0" * 64)
    bad(good, header=obs.Header(AUDIT, PLAN, "web-executor-0.2.1"))  # заголовок другой
    bad(good[:2])  # нет последней страницы
    bad([*good, good[2]])  # лишняя страница
    bad([good[0], [], good[2]])  # пустая страница
    swapped = [list(page) for page in good]
    swapped[0][0], swapped[0][1] = swapped[0][1], swapped[0][0]  # порядок S
    bad(swapped)
    tail = [list(page) for page in good]
    tail[2][-2], tail[2][-1] = tail[2][-1], tail[2][-2]  # порядок F
    bad(tail)
    changed = [list(page) for page in good]
    changed[2][-1] = {**changed[2][-1], "cwe": 79}  # элемент по схеме, но digest иной
    bad(changed)
    over = [list(page) for page in good]
    over[0] = over[0] + [over[1][0]]  # страница > 12 288 байт
    bad(over)
    bad([[finding(0)], *good])  # F до S
    bad([[*good[0], finding(45)], good[1], good[2]], findings=3)  # F.i ≥ N


# --- протокол: операция `observations` и `result.observations` ------------------------------------


def page_frame(snap: obs.Snapshot, page: int) -> bytes:
    """Ответ исполнителя: поля + `items` из сохранённых байтов (`RawJson`)."""
    return p.encode_reply(
        INSTANCE,
        {
            "audit_id": str(AUDIT),
            "page": page,
            "pages": len(snap.pages),
            "digest": snap.digest,
            "items": p.RawJson(snap.page_json(page)),
        },
    )


def test_page_reply_roundtrip_and_same_bytes() -> None:
    snap = sample()
    frames = [page_frame(snap, k) for k in range(len(snap.pages))]
    assert frames == [page_frame(snap, k) for k in range(len(snap.pages))]  # те же байты
    assert frames[0].startswith(
        b'{"v":2,"ok":true,"instance":"11111111-2222-4333-8444-555555555555",'
        b'"audit_id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","page":0,"pages":3,"digest":"'
    )
    assert frames[0].endswith(b',"items":' + snap.page_json(0) + b"}\n")
    replies = [p.decode_reply("observations", f, AUDIT) for f in frames]
    assert all(r.ok and r.instance == INSTANCE for r in replies)
    pages = [r.fields["items"] for r in replies]
    assert verify(snap, pages)


def test_observations_request_codec() -> None:
    req = p.ObservationsPage(AUDIT, 63)
    data = p.encode_request(req)
    prefix = b'{"v":2,"op":"observations","audit_id":"'
    assert data == prefix + str(AUDIT).encode() + b'","page":63}\n'
    assert p.decode_request(data) == req


@pytest.mark.parametrize(
    "changes",
    [
        {"page": 3},  # page ≥ pages
        {"pages": 65},
        {"pages": 0},
        {"page": True},
        {"digest": "sha256:XYZ"},
        {"items": []},
        {"items": [{**step(0), "x": 1}]},
        {"items": [max_step(0)] * 20},  # > 12 288 байт элементов
        {"audit_id": str(uuid.uuid4())},  # чужой audit_id
        {"extra": 1},
    ],
)
def test_observations_reply_violations(changes: dict[str, Any]) -> None:
    fields = {"audit_id": str(AUDIT), "page": 0, "pages": 3, "digest": "sha256:" + "a" * 64}
    fields["items"] = [step(0)]
    fields.update(changes)
    with pytest.raises(p.ReplyError):
        p.decode_reply("observations", p.encode_reply(INSTANCE, fields), AUDIT)


@pytest.mark.parametrize(
    "code",
    ["NOT_FINISHED", "NOT_FOUND", "NO_OBSERVATIONS", "EXPIRED", "PAGE_OUT_OF_RANGE", "INTERNAL"],
)
def test_observations_error_codes(code: str) -> None:
    reply = p.decode_reply("observations", p.encode_error(INSTANCE, p.ErrorCode(code)))
    assert not reply.ok and reply.error is p.ErrorCode(code)


def test_observations_instance_mismatch_is_not_a_valid_error() -> None:
    """В запросе нет `instance` — `INSTANCE_MISMATCH` для этой операции невозможен (ред. 4 §4)."""
    with pytest.raises(p.ReplyError):
        p.decode_reply("observations", p.encode_error(INSTANCE, p.ErrorCode.INSTANCE_MISMATCH))


def result_fields(state: str, observations: Any, total: int = 2) -> dict[str, Any]:
    return {
        "audit_id": str(AUDIT),
        "state": state,
        "outcome": state,
        "error_code": "TIMEOUT" if state == "FAILED" else None,
        "steps_total": total,
        "steps_done": total if state == "COMPLETED" else 0,
        "observations": observations,
        "session_state": None,
    }


def test_result_completed_carries_summary() -> None:
    summary = obs.build(HEADER, [step(0), step(1)], []).summary()
    raw = p.encode_reply(INSTANCE, result_fields("COMPLETED", summary))
    assert p.decode_reply("result", raw, AUDIT).fields["observations"] == summary


@pytest.mark.parametrize(
    ("state", "observations"),
    [
        ("COMPLETED", None),  # COMPLETED без объекта
        ("FAILED", "summary"),  # FAILED с объектом
        ("STOPPED", "summary"),
        ("COMPLETED", {"steps": 3}),  # steps ≠ steps_total
        ("COMPLETED", {"zap_version": "2.16.0"}),
        ("COMPLETED", {"format": "nulltrace-obs/2"}),
        ("COMPLETED", {"pages": 65}),
        ("COMPLETED", {"findings": 5001}),
        ("COMPLETED", {"digest": "md5:x"}),
        ("COMPLETED", {"plan_digest": "x"}),
        ("COMPLETED", {"engine_version": "bad version"}),
        ("COMPLETED", {"extra": 1}),
    ],
)
def test_result_observations_violations(state: str, observations: Any) -> None:
    summary = obs.build(HEADER, [step(0), step(1)], []).summary()
    value = summary if observations == "summary" else observations
    if isinstance(observations, dict):
        value = {**summary, **observations}
    raw = p.encode_reply(INSTANCE, result_fields(state, value))
    with pytest.raises(p.ReplyError):
        p.decode_reply("result", raw, AUDIT)


# --- nulltrace-obs/2 (T-030 §6) -------------------------------------------------------------------


def step2(i: int, role: str, rid: str | None, m: str, tp: str, s: int) -> dict[str, Any]:
    return obs.step_item_v2(i, role, rid, m, tp, s, "IN_SCOPE" if 300 <= s < 400 else None)


def gray_steps() -> list[dict[str, Any]]:
    return [
        step2(0, "AUTH_LOGIN", None, "POST", "/login", 303),
        step2(1, "AUTH_VERIFY", None, "GET", "/account", 200),
        step2(2, "ROUTE", "account", "GET", "/account", 200),
        step2(3, "AUTH_LOGOUT", None, "POST", "/logout", 303),
        step2(4, "AUTH_POST_LOGOUT_VERIFY", None, "GET", "/account", 401),
    ]


def test_obs2_bytes_round_trip_and_separate_digest() -> None:
    header = obs.Header(AUDIT, PLAN, ENGINE, format=obs.FORMAT_V2)
    snap = obs.build(header, gray_steps(), [finding(2)])
    assert snap.pages[0][0] == (
        b'{"i":0,"m":"POST","rd":"IN_SCOPE","rid":null,"rl":"AUTH_LOGIN","s":303,"t":"S",'
        b'"tp":"/login"}'
    )
    assert b'"format":"nulltrace-obs/2"' in header.canonical()
    assert snap.brief().to_json()["format"] == obs.FORMAT_V2
    black = obs.build(HEADER, [step(0)], [])
    assert black.brief().to_json()["format"] == "nulltrace-obs/1"


@pytest.mark.parametrize(
    "item",
    [
        step2(0, "ROUTE", "r", "POST", "/x", 200),
        step2(0, "ROUTE", None, "GET", "/x", 200),
        step2(0, "AUTH_LOGIN", "r", "POST", "/x", 200),
        step2(0, "AUTH_LOGIN", None, "GET", "/x", 200),
        step2(0, "AUTH_VERIFY", None, "POST", "/x", 200),
        step2(0, "OTHER", None, "GET", "/x", 200),
        step2(204, "ROUTE", "r", "GET", "/x", 200),
        step(0),  # элемент `/1` в снимке `/2`
    ],
)
def test_obs2_refuses(item: dict[str, Any]) -> None:
    with pytest.raises(obs.ObservationsError):
        obs.check_item(item, obs.FORMAT_V2)


def test_obs1_refuses_role() -> None:
    with pytest.raises(obs.ObservationsError):
        obs.check_item(gray_steps()[2], obs.FORMAT)


def test_result_session_state_matches_format() -> None:
    header = obs.Header(AUDIT, PLAN, ENGINE, format=obs.FORMAT_V2)
    summary = obs.build(header, gray_steps(), []).brief().to_json()

    def reply(session: Any, brief: dict[str, Any]) -> None:
        fields = {
            "audit_id": str(AUDIT),
            "state": "COMPLETED",
            "outcome": "COMPLETED",
            "error_code": None,
            "steps_total": brief["steps"],
            "steps_done": brief["steps"],
            "observations": brief,
            "session_state": session,
        }
        p.decode_reply("result", p.encode_reply(INSTANCE, fields), AUDIT)

    reply("TERMINATED", summary)
    reply("NOT_TERMINATED", summary)
    black = obs.build(HEADER, [step(0)], []).brief().to_json()
    reply(None, black)
    for session, brief in ((None, summary), ("TERMINATED", black), ("OTHER", summary)):
        with pytest.raises(p.ReplyError):
            reply(session, brief)
