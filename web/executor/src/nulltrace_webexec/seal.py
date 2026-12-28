"""Ожидание печати области `area-seal/1` (T-028 §28.7.14, GATE-I02).

Вызывается движком после предварительного `COMPLETED`: сеть прогона доказанно прекращена, срок
T_end уже проверен. Привязка печати объявляется для хоста (`seal_pending`), затем не дольше
S_seal = 120 с ожидается файл `<область>.seal.json` каталога подтверждений (только чтение).
Действительна только печать, у которой совпали **все** поля привязки, итог `PASS`, наблюдение
началось не позже выпуска билета и закончено не раньше объявления. Любой иной файл печати — отказ
сразу: `arm` удаляет прежнюю печать до выпуска билета, поэтому чужой печати здесь быть не может.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from nulltrace_webcore.files import FileReadError, read_regular
from nulltrace_webcore.protocol import Job
from nulltrace_webcore.seal import (
    MAX_BYTES,
    PASS,
    TTL_S,
    SealBinding,
    SealError,
    parse_seal,
    result_digest,
)

from nulltrace_webexec.engine import RunReport, Ticket

S_SEAL_S = float(TTL_S)
CLOCK_SKEW_S = 5  # как у билета: часы контейнера и хоста — одни, запас на перевод

log = logging.getLogger("nulltrace_webexec.seal")


class AreaSeal:
    """`engine.SealWait` по каталогу подтверждений."""

    def __init__(
        self,
        directory: Path,
        *,
        area: str,
        stand_id: str,
        instance: uuid.UUID,
        engine_version: str,
        wait_s: float = S_SEAL_S,
        poll_s: float = 0.25,
        now: Callable[[], float] = time.time,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._path = directory / f"{area}.seal.json"
        self._area = area
        self._stand_id = stand_id
        self._instance = str(instance)
        self._engine_version = engine_version
        self._wait_s = wait_s
        self._poll_s = poll_s
        self._now = now
        self._clock = clock

    def __call__(
        self,
        job: Job,
        ticket: Ticket,
        report: RunReport,
        stop: threading.Event,
        announce: Callable[[SealBinding], None],
    ) -> bool:
        binding = self._binding(job, ticket, report)
        if binding is None or ticket.area is None:
            log.error("job %s: preliminary result has no seal binding", job.audit_id)
            return False
        deadline = self._clock() + self._wait_s
        since = self._now()
        announce(binding)
        log.info("job %s: preliminary result, awaiting area seal", job.audit_id)
        while not stop.is_set():
            if self._clock() >= deadline:
                log.warning("job %s: area seal not received in time", job.audit_id)
                return False
            reason = self._refusal(binding, ticket.area.issued_at, since)
            if reason is None:
                # Срок — и после чтения; остановка важнее печати.
                return self._clock() < deadline and not stop.is_set()
            if reason:
                log.warning("job %s: area seal refused (%s)", job.audit_id, reason)
                return False
            stop.wait(min(self._poll_s, max(deadline - self._clock(), 0.0)))
        return False

    def _binding(self, job: Job, ticket: Ticket, report: RunReport) -> SealBinding | None:
        if (
            ticket.area is None
            or ticket.gate is None
            or report.run_id is None
            or report.snapshot is None
        ):
            return None
        return SealBinding(
            area=self._area,
            stand_id=self._stand_id,
            instance=self._instance,
            audit_id=str(job.audit_id),
            ticket_digest=ticket.area.ticket_digest,
            attestation_digest=ticket.area.attestation_digest,
            identity_digest=ticket.area.identity_digest,
            gate_boot=ticket.gate.boot,
            run_id=report.run_id,
            result_digest=result_digest(
                instance=self._instance,
                audit_id=str(job.audit_id),
                plan_digest=job.plan_digest,
                ticket_id=ticket.ticket_id,
                run_id=report.run_id,
                steps_total=report.steps_total,
                steps_done=report.steps_done,
                engine_version=self._engine_version,
                observations_digest=report.snapshot.digest,
                session_state=report.session.value if report.session is not None else None,
            ),
        )

    def _refusal(self, binding: SealBinding, ticket_issued: int, since: float) -> str | None:
        """None — печать действительна; "" — файла ещё нет; иначе причина отказа."""
        try:
            raw = read_regular(self._path, MAX_BYTES)
        except FileNotFoundError:
            return ""
        except (OSError, FileReadError):
            return "unreadable"
        try:
            seal = parse_seal(raw)
        except SealError as exc:
            return f"format: {exc}"
        expected, actual = binding.to_json(), seal.binding.to_json()
        wrong = [k for k in expected if actual[k] != expected[k]]
        now = self._now()
        if wrong:
            return "mismatch: " + ", ".join(wrong)
        if seal.verdict != PASS:
            return f"verdict: {seal.reason}"
        if seal.observed_from_ms >= (ticket_issued + 1) * 1000:
            return "observation started after the ticket"
        if seal.observed_to_ms < (since - CLOCK_SKEW_S) * 1000:
            return "observation ended before the result"
        if not seal.issued_at <= now + CLOCK_SKEW_S or not now < seal.expires_at:
            return "expired"
        return None
