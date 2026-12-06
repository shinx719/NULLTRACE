"""Файловый шлюз: билет `area-ticket/1` и подтверждение области на реальных файлах (review #5)."""

from __future__ import annotations

import datetime
import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import protocol as p
from nulltrace_webcore.ticket import build_ticket, file_digest

from nulltrace_webexec import gate as g
from nulltrace_webexec.engine import EngineConfig, Ticket, WebEngine
from tests.test_engine import FakeRunner, finish, make_job, op, submit

NOW = 1_800_000_000.0
MANIFEST = "sha256:" + "1" * 64
FINGERPRINT = "sha256:" + "3" * 64
PLAN = "sha256:" + "b" * 64
EXECUTOR_IP = "172.30.0.3"


class Clock:
    def __init__(self) -> None:
        self.t = NOW

    def __call__(self) -> float:
        return self.t


def iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat()


class Area:
    """Каталог подтверждений с файлом подтверждения и билетом, как после `check` и `arm`."""

    def __init__(self, directory: Path, instance: uuid.UUID) -> None:
        self.dir = directory
        self.instance = instance
        self.clock = Clock()
        self.address: str | None = EXECUTOR_IP
        self.netns = True
        self.write_attestation()

    def write_attestation(self, checked: float = NOW - 60, **changes: Any) -> None:
        doc: dict[str, Any] = {
            "schema": "area-attestation/1",
            "area": "catalog",
            "manifest_digest": MANIFEST,
            "checked_at": iso(checked),
            "expires_at": iso(checked + 86400),
            "fingerprint_digest": FINGERPRINT,
        }
        doc.update(changes)
        (self.dir / "catalog.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")

    def attestation_digest(self) -> str:
        return file_digest((self.dir / "catalog.json").read_bytes())

    def arm(
        self,
        audit_id: uuid.UUID,
        plan: str = PLAN,
        *,
        purpose: str = "execute",
        ticket_id: str | None = None,
        **changes: Any,
    ) -> str:
        tid = ticket_id or uuid.uuid4().hex
        kwargs: dict[str, Any] = {
            "ticket_id": tid,
            "purpose": purpose,
            "area": "catalog",
            "instance": str(self.instance),
            "stand_id": "catalog",
            "manifest_digest": MANIFEST,
            "attestation_digest": self.attestation_digest(),
            "fingerprint_digest": FINGERPRINT,
            "stand_address": "172.30.0.2",
            "executor_address": EXECUTOR_IP,
            "issued_at": int(self.clock.t),
            "subject": (str(audit_id), plan),
        }
        kwargs.update(changes)
        path = self.dir / "catalog.ticket.json"
        tmp = self.dir / ".ticket.tmp"
        tmp.write_bytes(build_ticket(**kwargs))
        os.replace(tmp, path)  # атомарная публикация, как в `arm`
        return tid

    def verifier(self, instance: uuid.UUID | None = None) -> g.TicketVerifier:
        return g.TicketVerifier(
            self.dir,
            area="catalog",
            stand_id="catalog",
            manifest_digest=MANIFEST,
            instance=instance or self.instance,
            own_address=lambda: self.address,
            netns_ok=lambda: self.netns,
            now=self.clock,
        )


@pytest.fixture
def area(tmp_path: Path) -> Area:
    return Area(tmp_path, uuid.uuid4())


def subject(audit: uuid.UUID, plan: str = PLAN) -> tuple[str, str]:
    return (str(audit), plan)


def test_valid_ticket_is_consumed_once(area: Area) -> None:
    audit = uuid.uuid4()
    tid = area.arm(audit)
    v = area.verifier()
    ticket = v.verify("execute", subject(audit))
    assert isinstance(ticket, Ticket) and ticket.ticket_id == tid
    assert v.verify("execute", subject(audit)) == ticket  # проверка без побочных эффектов
    assert v.consume(ticket, "execute", subject(audit)) is None
    assert v.verify("execute", subject(audit)) is g.UNCONFIRMED  # повторное использование
    assert v.consume(ticket, "execute", subject(audit)) is g.UNCONFIRMED


def test_file_replaced_between_check_and_commit(area: Area) -> None:
    audit = uuid.uuid4()
    area.arm(audit)
    v = area.verifier()
    ticket = v.verify("execute", subject(audit))
    assert isinstance(ticket, Ticket)
    area.arm(audit)  # новый билет для того же допуска опубликован после проверки
    assert v.consume(ticket, "execute", subject(audit)) is g.UNCONFIRMED


def test_expiry_between_check_and_commit(area: Area) -> None:
    audit = uuid.uuid4()
    area.arm(audit)
    v = area.verifier()
    ticket = v.verify("execute", subject(audit))
    assert isinstance(ticket, Ticket)
    area.clock.t += 120
    assert v.consume(ticket, "execute", subject(audit)) is g.UNCONFIRMED


@pytest.mark.parametrize(
    "annul",
    [
        lambda a: (a.dir / "catalog.json").unlink(),  # подтверждение аннулировано
        lambda a: a.write_attestation(checked=NOW - 30),  # новый check: другое подтверждение
        lambda a: (a.dir / "unclean-nt-v02dev-areacheck-1.txt").write_text("run: x\n"),
        lambda a: (a.dir / "pending-nt-v02dev-areacheck-1.txt").write_text("run: x\n"),
    ],
)
def test_annulment_between_check_and_commit(area: Area, annul: Any) -> None:
    audit = uuid.uuid4()
    area.arm(audit)
    v = area.verifier()
    ticket = v.verify("execute", subject(audit))
    assert isinstance(ticket, Ticket)
    annul(area)
    assert v.consume(ticket, "execute", subject(audit)) is g.UNCONFIRMED


def other_area_ticket(a: Area, audit: uuid.UUID) -> None:
    a.arm(audit, area="helpdesk")


def no_netns(a: Area, audit: uuid.UUID) -> None:
    a.netns = False
    a.arm(audit)


def no_address(a: Area, audit: uuid.UUID) -> None:
    a.address = None
    a.arm(audit)


@pytest.mark.parametrize(
    ("name", "prepare", "check_subject"),
    [
        ("no ticket", lambda a, u: None, None),
        ("purpose admit", lambda a, u: a.arm(u, purpose="admit"), None),
        ("foreign audit", lambda a, u: a.arm(uuid.uuid4()), None),
        ("foreign plan", lambda a, u: a.arm(u, "sha256:" + "c" * 64), None),
        ("foreign area", other_area_ticket, None),
        ("foreign stand", lambda a, u: a.arm(u, stand_id="helpdesk"), None),
        ("foreign manifest", lambda a, u: a.arm(u, manifest_digest="sha256:" + "9" * 64), None),
        ("foreign instance", lambda a, u: a.arm(u, instance=str(uuid.uuid4())), None),
        ("foreign attestation", lambda a, u: a.arm(u, attestation_digest=FINGERPRINT), None),
        ("foreign fingerprint", lambda a, u: a.arm(u, fingerprint_digest=MANIFEST), None),
        ("foreign executor ip", lambda a, u: a.arm(u, executor_address="172.30.0.9"), None),
        ("issued in future", lambda a, u: a.arm(u, issued_at=int(NOW) + 60), None),
        ("expired", lambda a, u: a.arm(u, issued_at=int(NOW) - 120), None),
        (
            "attestation stale",
            lambda a, u: (a.write_attestation(checked=NOW - 901), a.arm(u)),
            None,
        ),
        (
            "attestation expired",
            lambda a, u: (
                a.write_attestation(expires_at=iso(NOW - 1), checked_at=iso(NOW - 60)),
                a.arm(u),
            ),
            None,
        ),
        (
            "attestation other area",
            lambda a, u: (a.write_attestation(area="helpdesk"), a.arm(u)),
            None,
        ),
        (
            "attestation no tz",
            lambda a, u: (a.write_attestation(checked_at="2027-01-15T08:00:00"), a.arm(u)),
            None,
        ),
        ("netns", no_netns, None),
        ("own ip unknown", no_address, None),
        ("corrupt ticket", lambda a, u: (a.dir / "catalog.ticket.json").write_bytes(b"{"), None),
    ],
)
def test_ticket_refused(area: Area, name: str, prepare: Any, check_subject: Any) -> None:
    audit = uuid.uuid4()
    prepare(area, audit)
    assert area.verifier().verify("execute", subject(audit)) is g.UNCONFIRMED, name


def test_unreadable_directory_is_fail_closed(tmp_path: Path) -> None:
    a = Area(tmp_path, uuid.uuid4())
    audit = uuid.uuid4()
    a.arm(audit)
    v = g.TicketVerifier(
        tmp_path / "missing",
        area="catalog",
        stand_id="catalog",
        manifest_digest=MANIFEST,
        instance=a.instance,
        own_address=lambda: EXECUTOR_IP,
        netns_ok=lambda: True,
        now=a.clock,
    )
    assert v.verify("execute", subject(audit)) is g.UNCONFIRMED


def test_restart_invalidates_ticket(area: Area) -> None:
    audit = uuid.uuid4()
    area.arm(audit)
    restarted = area.verifier(instance=uuid.uuid4())  # новый процесс — новый instance
    assert restarted.verify("execute", subject(audit)) is g.UNCONFIRMED


def test_used_limit_and_expiry_purge(area: Area, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(g, "MAX_USED", 3)
    v = area.verifier()
    for _ in range(3):
        audit = uuid.uuid4()
        area.arm(audit)
        t = v.verify("execute", subject(audit))
        assert isinstance(t, Ticket) and v.consume(t, "execute", subject(audit)) is None
    audit = uuid.uuid4()
    area.arm(audit)
    t = v.verify("execute", subject(audit))
    assert isinstance(t, Ticket)
    assert v.consume(t, "execute", subject(audit)) is g.UNCONFIRMED  # учёт заполнен
    area.clock.t += 121  # прежние билеты истекли: записи удаляются
    area.arm(audit)
    t = v.verify("execute", subject(audit))
    assert isinstance(t, Ticket) and v.consume(t, "execute", subject(audit)) is None


def fake_proc(root: Path, eth0_disable: str = "1", lo_disable: str = "0") -> Path:
    """Сетевое пространство контейнера области: lo (IPv6 включён, ::1) и eth0 без IPv6."""
    (root / "net").mkdir(parents=True)
    (root / "net/route").write_text(
        "Iface\tDestination\tGateway\tFlags\neth0\t00001EAC\t00000000\t0001\n"
    )
    (root / "net/dev").write_text("Inter-|   Receive\n face |bytes\n    lo: 0 0\n  eth0: 0 0\n")
    (root / "net/if_inet6").write_text("00000000000000000000000000000001 01 80 10 80       lo\n")
    for name, value in (("all", "0"), ("lo", lo_disable), ("eth0", eth0_disable)):
        conf = root / "sys/net/ipv6/conf" / name
        conf.mkdir(parents=True)
        (conf / "disable_ipv6").write_text(value + "\n")
    return root


def test_netns_check_reads_proc(tmp_path: Path) -> None:
    proc = fake_proc(tmp_path / "ok")
    assert g.netns_isolated(proc)  # conf/all = 0 из-за lo — не нарушение (как probe.py ipv6)
    route = proc / "net/route"
    route.write_text(route.read_text() + "eth0\t00000000\t01001EAC\t0003\n")  # маршрут по умолчанию
    assert not g.netns_isolated(proc)
    assert not g.netns_isolated(fake_proc(tmp_path / "eth0-on", eth0_disable="0"))
    assert not g.netns_isolated(fake_proc(tmp_path / "eth0-odd", eth0_disable="2"))
    addr = fake_proc(tmp_path / "addr")  # адрес IPv6 на eth0 при disable_ipv6 = 1 (состояние гонки)
    (addr / "net/if_inet6").write_text("fe800000000000000000000000000001 02 40 20 80     eth0\n")
    assert not g.netns_isolated(addr)
    only_lo = fake_proc(tmp_path / "lo")
    (only_lo / "net/dev").write_text("h\nh\n    lo: 0 0\n")
    assert not g.netns_isolated(only_lo)
    no_flag = fake_proc(tmp_path / "noflag")
    (no_flag / "sys/net/ipv6/conf/eth0/disable_ipv6").unlink()
    assert not g.netns_isolated(no_flag)
    assert not g.netns_isolated(tmp_path / "none")


# --- интеграция с движком ----------------------------------------------------------------------


class FakeStand:
    """Сверка по манифесту (`stand.TrustedStand`): план — метка задания; отказ — `reason`."""

    def __init__(self, reason: p.ErrorCode | None = None, rsd: str | None = None) -> None:
        self.reason = reason
        self.rsd = rsd or "sha256:" + "e" * 64

    def check_job(self, job: p.Job) -> p.ErrorCode | object:
        return self.reason or ("plan", job.audit_id)

    def check_admit(self, request: p.Admit) -> p.ErrorCode | str:
        return self.reason or self.rsd


def area_engine(area: Area) -> tuple[WebEngine, FakeRunner]:
    runner = FakeRunner()
    gate = g.AreaGate(area.verifier(), FakeStand())
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10)
    return WebEngine(cfg, gate, runner, instance=area.instance), runner


def test_engine_with_area_gate(area: Area) -> None:
    engine, runner = area_engine(area)
    job = make_job()
    assert submit(engine, job).error is p.ErrorCode.AREA_UNCONFIRMED  # билета нет
    area.arm(job.audit_id, job.plan_digest)
    reply = submit(engine, job)
    assert reply.ok and reply.fields["ticket_id"] is not None
    other = make_job()
    area.arm(other.audit_id, other.plan_digest)
    assert submit(engine, other).error is p.ErrorCode.BUSY  # билет не расходуется
    assert submit(engine, job).fields["duplicate"]  # известный audit_id — без билета
    finish(engine, runner)
    assert submit(engine, other).ok  # тот же билет действителен после BUSY
    finish(engine, runner)
    assert runner.started == [job.audit_id, other.audit_id]
    assert op(engine, "status", other.audit_id).fields["state"] == "COMPLETED"


def test_admit_ticket(area: Area) -> None:
    rsd = "sha256:" + "e" * 64
    gate = g.AreaGate(area.verifier(), FakeStand(rsd=rsd))
    revision = uuid.uuid4()
    req = p.Admit(revision, "catalog", MANIFEST, "web-policy/1", ("home",))
    assert gate.admit(req) == (p.ErrorCode.AREA_UNCONFIRMED, None)
    tid = area.arm(revision, rsd, purpose="admit")
    assert gate.admit(req) == (None, tid)
    assert gate.admit(req) == (p.ErrorCode.AREA_UNCONFIRMED, None)  # одноразовый
    unknown = g.AreaGate(area.verifier(), FakeStand(p.ErrorCode.UNKNOWN_ROUTE))
    assert unknown.admit(req) == (p.ErrorCode.UNKNOWN_ROUTE, None)


def test_stand_refusal_comes_first_and_consumes_no_ticket(area: Area) -> None:
    """Сверка по манифесту — до билета (§4 пп. 5–6): отказ не расходует билет."""
    stand = FakeStand(p.ErrorCode.PLAN_MISMATCH)
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10)
    runner = FakeRunner()
    engine = WebEngine(cfg, g.AreaGate(area.verifier(), stand), runner, instance=area.instance)
    job = make_job()
    tid = area.arm(job.audit_id, job.plan_digest)
    assert submit(engine, job).error is p.ErrorCode.PLAN_MISMATCH
    stand.reason = None
    assert submit(engine, job).fields["ticket_id"] == tid  # тот же билет
    finish(engine, runner)


def test_runner_gets_verified_plan_and_ticket_stand_address(area: Area) -> None:
    """Review #7: план и адрес стенда — из проверенного и потреблённого снимка; новый билет с
    другим адресом, опубликованный после допуска, прогон не видит."""
    engine, runner = area_engine(area)
    job = make_job()
    area.arm(job.audit_id, job.plan_digest)
    assert submit(engine, job).ok
    area.arm(uuid.uuid4(), stand_address="172.30.0.9")
    finish(engine, runner)
    (ticket,) = runner.tickets
    assert ticket.plan == ("plan", job.audit_id)
    assert ticket.stand_address == "172.30.0.2"


def test_commit_refuses_snapshot_without_plan(area: Area) -> None:
    gate = g.AreaGate(area.verifier(), FakeStand())
    job = make_job()
    area.arm(job.audit_id, job.plan_digest)
    ticket = gate.check(job)
    assert isinstance(ticket, Ticket) and ticket.plan is not None
    bare = Ticket(ticket.ticket_id, ticket.snapshot, ticket.stand_address)
    assert gate.commit(job, bare) is p.ErrorCode.AREA_UNCONFIRMED
    assert gate.commit(job, ticket) is None
