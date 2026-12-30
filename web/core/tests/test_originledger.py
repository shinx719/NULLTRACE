"""Бюджет источника `origin-ledger/1` (T-036; У1, У10, REQ-214): временные файлы и условные часы."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from nulltrace_webcore import originledger as ol
from nulltrace_webcore.manifest import ManifestError
from nulltrace_webcore.originledger import (
    LedgerError,
    LedgerReason,
    OriginLedger,
    ProbeOutcome,
    TicketKind,
)

T0 = 1_800_000_000
DAY = 24 * 3600
HOST = "shop.test"
CONTROL, AUDIT = TicketKind.CONTROL, TicketKind.AUDIT


@pytest.fixture
def path(tmp_path: Path) -> Path:
    path = tmp_path / "ledger.json"
    OriginLedger(path).init(T0)
    return path


def refused(ledger: OriginLedger, now: int, kind: TicketKind = CONTROL,
            host: str = HOST) -> LedgerReason:  # fmt: skip
    before = ledger._path.read_bytes() if ledger._path.exists() else None
    with pytest.raises(LedgerError) as err:
        ledger.reserve(host, kind, now)
    after = ledger._path.read_bytes() if ledger._path.exists() else None
    assert after == before
    return err.value.reason


def use(ledger: OriginLedger, now: int, outcome: ProbeOutcome | None = ProbeOutcome.CONFIRMED,
        kind: TicketKind = CONTROL) -> None:  # fmt: skip
    ticket = ledger.reserve(HOST, kind, now)
    if outcome is not None:
        ledger.record(ticket.ticket_id, outcome, now)


def test_init_is_explicit_and_never_replaces(tmp_path: Path) -> None:
    ledger = OriginLedger(tmp_path / "l.json")
    assert refused(ledger, T0) is LedgerReason.MISSING
    ledger.init(T0)
    ledger.reserve(HOST, CONTROL, T0)
    data = (tmp_path / "l.json").read_bytes()
    with pytest.raises(LedgerError) as err:
        ledger.init(T0)
    assert err.value.reason is LedgerReason.EXISTS
    assert (tmp_path / "l.json").read_bytes() == data


def test_ten_tickets_per_window(path: Path) -> None:
    ledger = OriginLedger(path)
    for i in range(10):
        use(ledger, T0 + i * 300)
    assert refused(ledger, T0 + 3000) is LedgerReason.TICKET_LIMIT
    assert refused(ledger, T0 + DAY - 1) is LedgerReason.TICKET_LIMIT
    use(ledger, T0 + DAY)  # первый билет вышел из окна ровно через 24 часа
    assert refused(ledger, T0 + DAY + 299) is LedgerReason.TICKET_LIMIT


@pytest.mark.parametrize("outcome", [ProbeOutcome.FAILED, None])
def test_three_failed_or_lost_probes(path: Path, outcome: ProbeOutcome | None) -> None:
    ledger = OriginLedger(path)
    for i in range(3):
        use(ledger, T0 + i * 300, outcome)
    assert refused(ledger, T0 + 900) is LedgerReason.PROBE_LIMIT
    assert refused(ledger, T0 + DAY - 1) is LedgerReason.PROBE_LIMIT
    use(ledger, T0 + DAY)  # 4-я попытка после окна


def test_unused_ticket_stays_counted(path: Path) -> None:
    ledger = OriginLedger(path)
    for i in range(10):
        use(ledger, T0 + i * 300, ProbeOutcome.NOT_SENT)
    assert refused(ledger, T0 + 3000) is LedgerReason.TICKET_LIMIT


def test_pauses(path: Path) -> None:
    ledger = OriginLedger(path)
    use(ledger, T0, kind=AUDIT)
    assert refused(ledger, T0) is LedgerReason.TOO_SOON
    assert refused(ledger, T0 + 299) is LedgerReason.TOO_SOON
    use(ledger, T0 + 300)
    assert refused(ledger, T0 + 899, AUDIT) is LedgerReason.TOO_SOON
    use(ledger, T0 + 900, kind=AUDIT)
    assert refused(ledger, T0 + 1799, AUDIT) is LedgerReason.TOO_SOON


def test_budget_belongs_to_origin_not_to_stack(path: Path) -> None:
    """Перезапуск и второй стек — новый объект на том же файле; `site_id` в ключ не входит."""
    use(OriginLedger(path), T0)
    assert refused(OriginLedger(path), T0 + 1) is LedgerReason.TOO_SOON
    OriginLedger(path).reserve("www.shop.test", CONTROL, T0 + 1)  # другой источник
    for host in ("SHOP.test", "shop.test.", "shop.test:443"):
        with pytest.raises(ManifestError):
            OriginLedger(path).reserve(host, CONTROL, T0 + 600)


def test_outcome_is_recorded_once(path: Path) -> None:
    ledger = OriginLedger(path)
    ticket = ledger.reserve(HOST, CONTROL, T0)
    ledger.record(ticket.ticket_id, ProbeOutcome.FAILED, T0)
    for ticket_id, reason in ((ticket.ticket_id, LedgerReason.OUTCOME_RECORDED),
                              ("0" * 32, LedgerReason.UNKNOWN_TICKET)):  # fmt: skip
        with pytest.raises(LedgerError) as err:
            ledger.record(ticket_id, ProbeOutcome.CONFIRMED, T0)
        assert err.value.reason is reason
    assert ledger.tickets(T0)[0].outcome is ProbeOutcome.FAILED


def test_clock_backwards(path: Path) -> None:
    ledger = OriginLedger(path)
    assert refused(ledger, T0 - 1) is LedgerReason.CLOCK_BACKWARDS
    use(ledger, T0 + 100)
    assert refused(ledger, T0 + 99) is LedgerReason.CLOCK_BACKWARDS
    for bad in (1.5, True, -1):
        with pytest.raises(ValueError, match="время"):
            ledger.reserve(HOST, CONTROL, bad)  # type: ignore[arg-type]


def test_damaged_or_incomplete_file(path: Path) -> None:
    ledger = OriginLedger(path)
    use(ledger, T0)
    good = path.read_bytes()
    doc = json.loads(good)
    doc["tickets"] = []
    damaged = [
        b"", good[:-1], good[: len(good) // 2], good + b"\n", good + good,
        good.replace(b"CONFIRMED", b"NOT_SENT"), json.dumps(doc).encode(), b"[]", b"\xff\xfe",
        good.replace(b"origin-ledger/1", b"origin-ledger/2"), b"[" * 100_000,
        b" " * (ol.MAX_LEDGER_BYTES + 1),
    ]  # fmt: skip
    for data in damaged:
        path.write_bytes(data)
        assert refused(ledger, T0 + 600) is LedgerReason.CORRUPT, data[:40]
    path.write_bytes(good)
    use(ledger, T0 + 600)
    path.unlink()
    assert refused(ledger, T0 + 1200) is LedgerReason.MISSING


def test_directory_or_link_instead_of_file(path: Path, tmp_path: Path) -> None:
    good = path.read_bytes()
    path.unlink()
    path.mkdir()
    with pytest.raises(LedgerError) as err:
        OriginLedger(path).reserve(HOST, CONTROL, T0)
    assert err.value.reason is LedgerReason.CORRUPT
    path.rmdir()
    if os.name == "posix":
        (tmp_path / "real.json").write_bytes(good)
        path.symlink_to(tmp_path / "real.json")
        assert refused(OriginLedger(path), T0) is LedgerReason.CORRUPT


@pytest.mark.parametrize("failing", ["fsync", "replace", "open"])
def test_write_failure_issues_no_ticket(
    path: Path, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    ledger = OriginLedger(path)
    use(ledger, T0)
    original_open = os.open

    def fail(*args: object, **kwargs: object) -> int:
        if failing == "open" and not str(args[0]).endswith(".tmp"):
            return original_open(*args, **kwargs)  # type: ignore[arg-type]
        raise OSError("диск")

    with monkeypatch.context() as m:
        m.setattr(os, failing, fail)
        assert refused(ledger, T0 + 300) is LedgerReason.WRITE_FAILED
    use(ledger, T0 + 300)  # остаток .tmp не мешает
    assert len(ledger.tickets(T0 + 300)) == 2


@pytest.mark.skipif(os.name != "posix", reason="fsync каталога — только POSIX")
def test_failure_after_replace_keeps_place_taken(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = OriginLedger(path)
    calls: list[int] = []
    real = os.fsync

    def second_fails(fd: int) -> None:
        calls.append(fd)
        if len(calls) == 2:
            raise OSError("диск")
        real(fd)

    with monkeypatch.context() as m:
        m.setattr(os, "fsync", second_fails)
        with pytest.raises(LedgerError) as err:
            ledger.reserve(HOST, CONTROL, T0)
    assert err.value.reason is LedgerReason.WRITE_FAILED
    assert refused(ledger, T0 + 1) is LedgerReason.TOO_SOON  # билет не выдан, место занято


def test_concurrent_reservations_issue_one(path: Path) -> None:
    def attempt(_: int) -> str:
        try:
            OriginLedger(path).reserve(HOST, CONTROL, T0)
        except LedgerError as exc:
            return exc.reason.value
        return "OK"

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert sorted(results) == ["OK", *["TOO_SOON"] * 7]
    assert len(OriginLedger(path).tickets(T0)) == 1


def test_lock_held_by_other_process_and_released_by_its_death(path: Path) -> None:
    code = (
        "import sys, time, pathlib\n"
        "from nulltrace_webcore.originledger import OriginLedger\n"
        "with OriginLedger(pathlib.Path(sys.argv[1]))._locked():\n"
        "    print('locked', flush=True)\n    time.sleep(60)\n"
    )
    proc = subprocess.Popen(  # noqa: S603 - собственный интерпретатор и код теста
        [sys.executable, "-c", code, str(path)], stdout=subprocess.PIPE
    )
    try:
        assert proc.stdout is not None
        assert proc.stdout.readline().strip() == b"locked"
        assert refused(OriginLedger(path, lock_timeout_s=0.1), T0) is LedgerReason.BUSY
    finally:
        proc.kill()
        proc.communicate()
    use(OriginLedger(path), T0)
