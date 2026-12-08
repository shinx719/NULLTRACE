"""Состояние «ZAP не доказан» (`zap_unproven`) и его снятие (T-028 §4.4, §19.1, ZAP-02a).

Любой экземпляр исполнителя стартует с поднятым флагом: `ping.available: false`, `submit` —
`ENGINE_UNAVAILABLE`. Положительного `ping` до подтверждения нет, поэтому backend не получает
подтверждения смены экземпляра (контракт v2 §6 требует `available: true`) и держит прежний аудит
RUNNING (D-017).

Флаг снимает только хостовое подтверждение `area-zap-clear/1` (`area-check.sh check`), привязанное
к этому экземпляру, области, стенду и текущему подтверждению области, после чего исполнитель сам
проверяет web-zap по адресу из подтверждения: DNS имени web-zap → тот же адрес, закреплённые версия
и дополнения, нет правил активного анализа, очистка очереди и новая пустая сессия (0/0/0 в двух
чтениях с интервалом). Проверочный трафик `check` к этому моменту завершён (подтверждение
выпускается после получения всех ответов и удаления временных контейнеров проверки).

Проверка выполняется фоновым потоком (опрос), не в обработчике сокета и не под блокировкой
движка; `available()` только читает флаг. Флаг, поднятый во время работы (`retire`), этим путём не
снимается: нужен новый экземпляр после пересоздания области.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from nulltrace_webcore.files import FileReadError, read_regular
from nulltrace_webcore.ticket import file_digest
from nulltrace_webcore.zapclear import MAX_BYTES, ZapClearError, parse_zap_clear

from nulltrace_webexec import zap
from nulltrace_webexec.gate import CLOCK_SKEW_S, MARKER_PREFIXES, MAX_ATTEST_BYTES

log = logging.getLogger("nulltrace_webexec.zapstate")

POLL_S = 1.0
DNS_TIMEOUT_S = 2.0
SETTLE_S = 1.0  # интервал между двумя проверками пустой сессии


class ZapClearance:
    def __init__(
        self,
        directory: Path,
        *,
        area: str,
        stand_id: str,
        instance: uuid.UUID,
        zap_host: str,
        api_for: Callable[[str], zap.ZapApi],
        resolve: Callable[[str, float], str | None],
        now: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._dir = directory
        self._area = area
        self._stand_id = stand_id
        self._instance = instance
        self._zap_host = zap_host
        self._api_for = api_for
        self._resolve = resolve
        self._now = now
        self._sleep = sleep
        self._started_at = now()
        self._cleared = threading.Event()
        # Флаг поднят во время работы: снимается только новым экземпляром.
        self._retired = threading.Event()
        self._lock = threading.Lock()  # одна попытка снятия одновременно
        self._last_reason: str | None = None

    # --- состояние -------------------------------------------------------------------------------

    def available(self) -> bool:
        """ZAP доказан чистым для этого экземпляра (только чтение флага)."""
        return self._cleared.is_set() and not self._retired.is_set()

    def retire(self) -> None:
        """Поднять `zap_unproven` окончательно (прекращение трафика или очистка не доказаны)."""
        self._retired.set()
        self._cleared.clear()
        log.warning("zap state unproven: recreate the area")

    # --- снятие флага ---------------------------------------------------------------------------

    def try_clear(self) -> str | None:
        """Одна попытка снятия: `None` — флаг снят, иначе причина (фиксированный код)."""
        with self._lock:
            if self._retired.is_set():
                return "retired"
            if self._cleared.is_set():
                return None
            reason = self._attempt()
            if reason is None:
                self._cleared.set()
                log.info("zap state proven clean (area-zap-clear/1)")
            elif reason != self._last_reason:
                log.info("zap state not proven: %s", reason)
            self._last_reason = reason
            return reason

    def run(self, stop: threading.Event, poll_s: float = POLL_S) -> None:
        """Фоновый опрос до снятия флага, окончательного подъёма или остановки."""
        while not stop.is_set() and not self._cleared.is_set() and not self._retired.is_set():
            try:
                self.try_clear()
            except Exception as exc:  # опрос не должен останавливаться; флаг остаётся поднятым
                log.warning("zap clearance error: %s", type(exc).__name__)
            stop.wait(poll_s)

    def start(self, stop: threading.Event) -> threading.Thread:
        thread = threading.Thread(target=self.run, args=(stop,), name="zap-clearance", daemon=True)
        thread.start()
        return thread

    # --- внутреннее -----------------------------------------------------------------------------

    def _markers_present(self) -> bool:
        try:
            names = os.listdir(self._dir)
        except OSError:
            return True  # каталог не читается — fail-closed
        return any(n.startswith(MARKER_PREFIXES) for n in names)

    def _read(self, name: str, limit: int) -> bytes | None:
        try:
            return read_regular(self._dir / name, limit)
        except (OSError, FileReadError):
            return None

    def _attempt(self) -> str | None:
        if self._markers_present():
            return "markers"
        raw = self._read(f"{self._area}.zap-clear.json", MAX_BYTES)
        if raw is None:
            return "no-file"
        try:
            clear = parse_zap_clear(raw)
        except ZapClearError:
            return "invalid-file"
        now = self._now()
        if (
            clear.instance != self._instance
            or clear.area != self._area
            or clear.stand_id != self._stand_id
        ):
            return "other-binding"
        if not (
            self._started_at - CLOCK_SKEW_S <= clear.issued_at <= now + CLOCK_SKEW_S
            and now < clear.expires_at
        ):
            return "time"
        attest = self._read(f"{self._area}.json", MAX_ATTEST_BYTES)
        if attest is None or file_digest(attest) != clear.attestation_digest:
            return "attestation"
        try:
            resolved = self._resolve(self._zap_host, DNS_TIMEOUT_S)
        except TimeoutError:
            return "dns"
        if resolved != clear.zap_address:
            return "dns"
        try:
            api = self._api_for(clear.zap_address)
            zap.check_engine(api)
            zap.new_empty_session(api)
            self._sleep(SETTLE_S)
            if zap.counts(api) != (0, 0, 0):
                return "zap-session"
        except zap.ZapError:
            return "zap"
        except ValueError:
            return "zap-config"
        return None
