"""`ExecutorRouter`: исполнитель аудита по типу цели и режиму развёртывания (контракт T-027 §8).

- `NULLTRACE_EXECUTOR=lab|web` — взаимоисключающие режимы, фиксируются при старте backend.
  Исполнитель определяется **типом цели** (`TRAINING_LAB` → лабораторный, `WEB_APPLICATION` →
  веб): в режиме `web` лабораторный — «недоступен», в режиме `lab` — веб.
- Recovery: RUNNING-аудит, исполнитель типа которого не активен в текущем режиме, подтвердить
  нельзя — аудит остаётся RUNNING, управляющий процесс блокируется (`CONTROLLER_BLOCKED`), новые
  аудиты не допускаются. Возврат прежнего режима даёт подтверждённую остановку; смена режима аудит
  не теряет.
- `stop_grace_s` — значение активного исполнителя (lab — его значение, web — из последнего
  валидного `ping`, без него 10 с). Режим `unavailable` (по умолчанию, тесты) — наибольшее.
"""

from __future__ import annotations

from dataclasses import dataclass

from nulltrace.audits.executor import AuditExecutor
from nulltrace.db.models import TargetType
from nulltrace.web.executor import WebAuditExecutor

MODES = ("unavailable", "lab", "web")


@dataclass(frozen=True, slots=True)
class ExecutorRouter:
    mode: str
    lab: AuditExecutor
    web: WebAuditExecutor

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"unknown executor mode: {self.mode}")

    def foreign(self, target_type: TargetType) -> bool:
        """Исполнитель этого типа цели не активен в текущем режиме: остановку не подтвердить.
        У `EXTERNAL_SITE` исполнителя нет ни в одном режиме (T-036)."""
        if target_type is TargetType.EXTERNAL_SITE:
            return True
        if self.mode == "web":
            return target_type is TargetType.TRAINING_LAB
        if self.mode == "lab":
            return target_type is TargetType.WEB_APPLICATION
        return False

    @property
    def stop_grace_s(self) -> float:
        if self.mode == "lab":
            return self.lab.stop_grace_s
        if self.mode == "web":
            return self.web.stop_grace_s
        return max(self.lab.stop_grace_s, self.web.stop_grace_s)
