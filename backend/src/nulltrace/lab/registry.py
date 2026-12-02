"""Статический реестр разрешённых учебных профилей (REQ-001).

Профиль — единственный способ указать цель аудита. Реестр не содержит URL, хостов, команд,
скриптов и учётных данных: как профиль развёртывается и где лежат его секреты, решает лаборатория
(T-014, D-012, D-013). Сценарий профиля версионируется (REQ-021).
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class LabProfile:
    id: str
    display_name: str
    scenario_version: str


_PROFILES = (
    LabProfile(
        id="training-lab-v1",
        display_name="Собственное учебное приложение NULLTRACE (v1)",
        scenario_version="training-lab-v1/scenario-1",
    ),
)

REGISTRY: MappingProxyType[str, LabProfile] = MappingProxyType({p.id: p for p in _PROFILES})


def get_profile(profile_id: str) -> LabProfile | None:
    return REGISTRY.get(profile_id)


def list_profiles() -> tuple[LabProfile, ...]:
    return tuple(sorted(REGISTRY.values(), key=lambda p: p.id))
