"""Статический реестр разрешённых учебных профилей (REQ-001).

Профиль — единственный способ указать цель аудита. Реестр не содержит URL, хостов, команд,
скриптов, путей файлов и учётных данных: как профиль развёртывается и где лежат его секреты, решает
лаборатория (T-014, D-012, D-018). Сценарий профиля версионируется (REQ-021) и должен совпадать
с версией сценария lab-runner.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class LabProfile:
    id: str
    display_name: str
    description: str
    scenario_version: str
    supported_modes: tuple[str, ...]
    available: bool


_PROFILES = (
    LabProfile(
        id="training-lab-v1",
        display_name="NULLTRACE Training Lab v1",
        description=(
            "Собственное учебное приложение вымышленной компании: публичные страницы, вход "
            "по учебной учётной записи и закрытый кабинет с синтетическими данными."
        ),
        scenario_version="training-lab-v1/scenario-1",
        supported_modes=("BLACK_BOX", "GRAY_BOX"),
        available=True,
    ),
)

REGISTRY: MappingProxyType[str, LabProfile] = MappingProxyType({p.id: p for p in _PROFILES})


def get_profile(profile_id: str) -> LabProfile | None:
    return REGISTRY.get(profile_id)


def list_profiles() -> tuple[LabProfile, ...]:
    return tuple(sorted(REGISTRY.values(), key=lambda p: p.id))
