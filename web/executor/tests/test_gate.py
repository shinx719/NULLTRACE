"""Файловый шлюз: билет `area-ticket/2` (T-028 §28.7.2) и подтверждение области на реальных файлах
(review #5)."""

from __future__ import annotations

import datetime
import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import protocol as p
from nulltrace_webcore.ticket import build_ticket_v2, file_digest

from nulltrace_webexec import gate as g
from nulltrace_webexec.engine import EngineConfig, Ticket, WebEngine
from nulltrace_webexec.stand import VerifiedPlan
from tests.test_engine import FakeRunner, finish, make_job, op, sealed, submit

NOW = 1_800_000_000.0
MANIFEST = "sha256:" + "1" * 64
FINGERPRINT = "sha256:" + "3" * 64
PLAN = "sha256:" + "b" * 64
EXECUTOR_IP = "172.30.0.3"  # zap-net
EXECUTOR_CTL_IP = "172.30.0.35"  # ctl-net
BOOT = "0b0b0b0b-1111-4222-8333-444444444444"
STAND_MAC = "02:42:0a:e7:28:12"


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
        self.addresses: frozenset[str] | None = frozenset({EXECUTOR_IP, EXECUTOR_CTL_IP})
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
            "gate_boot": BOOT,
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
        stand = changes.pop("stand_address", "172.30.0.18")
        executor = changes.pop("executor_address", EXECUTOR_IP)
        zap_ip = changes.pop("zap_address", "172.30.0.4")
        addresses = {
            "stand-net": {"stand": stand, "gate": "172.30.0.19"},
            "zap-net": {"executor": executor, "zap": zap_ip, "gate": "172.30.0.5"},
            "ctl-net": {"executor": EXECUTOR_CTL_IP, "gate": "172.30.0.36"},
        }
        kwargs: dict[str, Any] = {
            "ticket_id": tid,
            "purpose": purpose,
            "area": "catalog",
            "instance": str(self.instance),
            "stand_id": "catalog",
            "manifest_digest": MANIFEST,
            "attestation_digest": self.attestation_digest(),
            "fingerprint_digest": FINGERPRINT,
            "addresses": addresses,
            "stand_port": 8080,
            "stand_mac": STAND_MAC,
            "gate_boot": BOOT,
            "gate_container": "c" * 64,
            "issued_at": int(self.clock.t),
            "subject": (str(audit_id), plan),
        }
        kwargs.update(changes)
        path = self.dir / "catalog.ticket.json"
        tmp = self.dir / ".ticket.tmp"
        tmp.write_bytes(build_ticket_v2(**kwargs))
        os.replace(tmp, path)  # атомарная публикация, как в `arm`
        return tid

    def verifier(self, instance: uuid.UUID | None = None) -> g.TicketVerifier:
        return g.TicketVerifier(
            self.dir,
            area="catalog",
            stand_id="catalog",
            manifest_digest=MANIFEST,
            instance=instance or self.instance,
            own_addresses=lambda: self.addresses,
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
    a.addresses = None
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
        own_addresses=lambda: frozenset({EXECUTOR_IP, EXECUTOR_CTL_IP}),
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


def fake_plan(job: p.Job) -> VerifiedPlan:
    return VerifiedPlan(
        str(job.audit_id), job.plan_digest, "catalog", MANIFEST, "http", "stand", 8080, 65536, ()
    )


class FakeStand:
    """Сверка по манифесту (`stand.TrustedStand`): план — метка задания; отказ — `reason`."""

    def __init__(self, reason: p.ErrorCode | None = None, rsd: str | None = None) -> None:
        self.reason = reason
        self.rsd = rsd or "sha256:" + "e" * 64

    def check_job(self, job: p.Job) -> p.ErrorCode | VerifiedPlan:
        return self.reason or fake_plan(job)

    def check_admit(self, request: p.Admit) -> p.ErrorCode | str:
        return self.reason or self.rsd


def area_engine(area: Area) -> tuple[WebEngine, FakeRunner]:
    runner = FakeRunner()
    gate = g.AreaGate(area.verifier(), FakeStand())
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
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
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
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
    area.arm(uuid.uuid4(), stand_address="172.30.0.9", zap_address="172.30.0.8")
    finish(engine, runner)
    (ticket,) = runner.tickets
    assert ticket.plan == fake_plan(job)
    assert ticket.stand_address == "172.30.0.18"
    assert ticket.zap_address == "172.30.0.4"  # T-028 §3: адрес web-zap — из того же снимка
    assert ticket.gate is not None and ticket.gate.ctl_address == "172.30.0.36"
    assert ticket.gate.proxy_address == "172.30.0.5" and ticket.gate.boot == BOOT
    assert (ticket.gate.stand_port, ticket.gate.stand_mac) == (8080, STAND_MAC)


def test_commit_refuses_snapshot_without_plan(area: Area) -> None:
    gate = g.AreaGate(area.verifier(), FakeStand())
    job = make_job()
    area.arm(job.audit_id, job.plan_digest)
    ticket = gate.check(job)
    assert isinstance(ticket, Ticket) and ticket.plan is not None
    bare = Ticket(ticket.ticket_id, ticket.snapshot, ticket.stand_address)
    assert gate.commit(job, bare) is p.ErrorCode.AREA_UNCONFIRMED
    assert gate.commit(job, ticket) is None


# --- V2-08: свой IPv4 — актуальный адрес из таблицы ядра при каждой проверке ---


def fib_trie(*addresses: str) -> str:
    """Фрагмент /proc/net/fib_trie сетевого пространства контейнера: lo и адреса области."""
    lines = [
        "Main:",
        "  +-- 0.0.0.0/0 3 0 5",
        "     +-- 127.0.0.0/8 2 0 2",
        "        |-- 127.0.0.1",
        "           /32 host LOCAL",
        "        |-- 127.255.255.255",
        "           /32 link BROADCAST",
        "     +-- 172.30.0.0/16 2 0 2",
    ]
    for addr in addresses:
        lines += [f"        |-- {addr}", "           /32 host LOCAL"]
    lines += ["        |-- 172.30.255.255", "           /32 link BROADCAST", "Local:"]
    for addr in addresses:  # та же запись в таблице Local — не второй адрес
        lines += [f"        |-- {addr}", "           /32 host LOCAL"]
    return "\n".join(lines) + "\n"


def proc_with(root: Path, *addresses: str) -> Path:
    (root / "net").mkdir(parents=True, exist_ok=True)
    (root / "net/fib_trie").write_text(fib_trie(*addresses))
    return root


def test_own_ipv4s_reads_kernel_table(tmp_path: Path) -> None:
    assert g.own_ipv4s(proc_with(tmp_path / "one", EXECUTOR_IP)) == frozenset({EXECUTOR_IP})
    assert g.own_ipv4s(proc_with(tmp_path / "none")) is None  # только loopback
    two = proc_with(tmp_path / "two", EXECUTOR_IP, EXECUTOR_CTL_IP)
    assert g.own_ipv4s(two) == frozenset({EXECUTOR_IP, EXECUTOR_CTL_IP})
    assert g.own_ipv4s(tmp_path / "missing") is None  # таблица не прочитана
    broken = proc_with(tmp_path / "broken")
    (broken / "net/fib_trie").write_text("        |-- not-an-ip\n           /32 host LOCAL\n")
    assert g.own_ipv4s(broken) is None


def test_own_address_change_after_start_refuses_ticket(area: Area, tmp_path: Path) -> None:
    """Регрессия V2-08: адрес сменился после старта — билет со старым адресом отклоняется."""
    proc = proc_with(tmp_path / "proc", EXECUTOR_IP, EXECUTOR_CTL_IP)
    v = g.TicketVerifier(
        area.dir,
        area="catalog",
        stand_id="catalog",
        manifest_digest=MANIFEST,
        instance=area.instance,
        own_addresses=lambda: g.own_ipv4s(proc),
        netns_ok=lambda: True,
        now=area.clock,
    )
    audit = uuid.uuid4()
    area.arm(audit)
    assert isinstance(v.verify("execute", subject(audit)), Ticket)
    (proc / "net/fib_trie").write_text(fib_trie("172.30.0.7", EXECUTOR_CTL_IP))  # новый адрес
    assert v.verify("execute", subject(audit)) is p.ErrorCode.AREA_UNCONFIRMED
    (proc / "net/fib_trie").write_text(fib_trie(EXECUTOR_IP))  # потеря ctl-net
    assert v.verify("execute", subject(audit)) is p.ErrorCode.AREA_UNCONFIRMED
    extra = fib_trie(EXECUTOR_IP, EXECUTOR_CTL_IP, "172.30.0.20")  # лишняя сеть (stand-net)
    (proc / "net/fib_trie").write_text(extra)
    assert v.verify("execute", subject(audit)) is p.ErrorCode.AREA_UNCONFIRMED
    (proc / "net/fib_trie").write_text(fib_trie(EXECUTOR_IP, EXECUTOR_CTL_IP))
    assert isinstance(v.verify("execute", subject(audit)), Ticket)


# --- review #8: билет и подтверждение — только обычные файлы, ограниченное чтение ---


@pytest.mark.parametrize("name", ["catalog.ticket.json", "catalog.json"])
def test_ticket_files_must_be_regular(area: Area, tmp_path: Path, name: str) -> None:
    audit = uuid.uuid4()
    area.arm(audit)
    v = area.verifier()
    assert isinstance(v.verify("execute", subject(audit)), Ticket)
    target = area.dir / name
    saved = tmp_path / ("saved-" + name)
    target.rename(saved)
    target.mkdir()  # каталог вместо файла
    assert v.verify("execute", subject(audit)) is p.ErrorCode.AREA_UNCONFIRMED
    target.rmdir()
    try:
        target.symlink_to(saved)  # ссылка на корректный файл
    except OSError:
        pass  # символические ссылки недоступны (Windows без прав)
    else:
        assert v.verify("execute", subject(audit)) is p.ErrorCode.AREA_UNCONFIRMED
        target.unlink()
    saved.rename(target)
    assert isinstance(v.verify("execute", subject(audit)), Ticket)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO только в POSIX")
@pytest.mark.parametrize("name", ["catalog.ticket.json", "catalog.json"])
def test_fifo_does_not_block_engine(area: Area, name: str) -> None:
    import threading

    audit = uuid.uuid4()
    area.arm(audit)
    (area.dir / name).unlink()
    os.mkfifo(area.dir / name)
    result: list[object] = []
    t = threading.Thread(
        target=lambda: result.append(area.verifier().verify("execute", subject(audit))), daemon=True
    )
    t.start()
    t.join(timeout=5)
    assert not t.is_alive(), "чтение FIFO заблокировало проверку"
    assert result == [p.ErrorCode.AREA_UNCONFIRMED]


def test_oversized_ticket_refused(area: Area) -> None:
    audit = uuid.uuid4()
    area.arm(audit)
    path = area.dir / "catalog.ticket.json"
    path.chmod(0o644)
    path.write_bytes(path.read_bytes() + b" " * g.MAX_TICKET_BYTES)
    assert area.verifier().verify("execute", subject(audit)) is p.ErrorCode.AREA_UNCONFIRMED


# --- V2-09: коды отказа route_ids от кадра до ответа ---


def raw_reply(engine: WebEngine, request: dict[str, Any]) -> dict[str, Any]:
    from nulltrace_webexec.dispatch import handle_raw

    frame = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")
    reply: dict[str, Any] = json.loads(handle_raw(engine, frame))
    return reply


@pytest.mark.parametrize(
    ("route_ids", "code"),
    [
        ([], "BAD_REQUEST"),  # пусто — кодек
        (["home", "home"], "BAD_REQUEST"),  # повтор — кодек
        ([f"r{i}" for i in range(201)], "BAD_REQUEST"),  # > 200 — кодек
        (["home", "Bad Id"], "BAD_REQUEST"),  # не по формату — кодек
        ("home", "BAD_REQUEST"),  # не массив — кодек
        (["home", "admin-panel"], "UNKNOWN_ROUTE"),  # допустимый список, маршрута нет в манифесте
    ],
)
def test_route_ids_refusal_codes_end_to_end(area: Area, route_ids: Any, code: str) -> None:
    from nulltrace_webexec.stand import TrustedStand
    from tests.test_stand import CATALOG, MANIFEST_DIGEST, POLICIES, expected_plan

    gate = g.AreaGate(area.verifier(), TrustedStand.load(CATALOG, POLICIES))
    cfg = EngineConfig("catalog", POLICIES, "web-executor-0.2.0", 10, seal=sealed)
    engine = WebEngine(cfg, gate, FakeRunner(), instance=area.instance)
    job = {
        "audit_id": str(uuid.uuid4()),
        "mode": "BLACK_BOX",
        "stand_id": "catalog",
        "manifest_digest": MANIFEST_DIGEST,
        "policy_version": "web-policy/1",
        "plan_digest": expected_plan(("home",)),
        "route_ids": route_ids,
        "secret_slot": None,
    }
    submit_reply = raw_reply(
        engine, {"v": 2, "op": "submit", "instance": str(area.instance), "job": job}
    )
    assert (submit_reply["ok"], submit_reply["error"]) == (False, code)
    admit_reply = raw_reply(
        engine,
        {
            "v": 2,
            "op": "admit",
            "revision_id": str(uuid.uuid4()),
            "stand_id": "catalog",
            "manifest_digest": MANIFEST_DIGEST,
            "policy_version": "web-policy/1",
            "route_ids": route_ids,
        },
    )
    if code == "BAD_REQUEST":
        assert (admit_reply["ok"], admit_reply["error"]) == (False, code)
    else:  # admit отвечает решением, а не ошибкой запроса
        assert (admit_reply["admitted"], admit_reply["reason"]) == (False, code)
