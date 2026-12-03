"""Статический реестр разрешённых учебных профилей (REQ-001).

Профиль — единственный способ указать цель аудита. Реестр не содержит URL, хостов, команд,
скриптов, путей файлов и учётных данных: как профиль развёртывается и где лежат его секреты, решает
лаборатория (T-014, D-012, D-018). Сценарий профиля версионируется (REQ-021) и должен совпадать
с версией сценария lab-runner.

Для семантической проверки результата (ревью PR #7, E3) реестр хранит обязательные шаги сценария
каждого режима (метод, путь в пределах профиля, ожидаемый код ответа) — копию сценария
`lab/runner/src/lab_runner/scenarios.py` той же версии — и утверждённую конфигурацию движка
анализа (D-019). Шаги не публикуются через API.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType

# Утверждённая конфигурация движка пассивного анализа (D-019): версия ZAP и дополнений, которую
# lab-runner сообщает в `result.engine_version`.
APPROVED_ANALYSIS_ENGINE = "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0"


@dataclass(frozen=True, slots=True)
class ScenarioStep:
    method: str
    path: str
    status: int


@dataclass(frozen=True, slots=True)
class LabProfile:
    id: str
    display_name: str
    description: str
    scenario_version: str
    supported_modes: tuple[str, ...]
    available: bool
    # Обязательные шаги сценария по режимам (не публикуются через API).
    steps: MappingProxyType[str, tuple[ScenarioStep, ...]] = field(
        default_factory=lambda: MappingProxyType({}), repr=False
    )

    def expected_steps(self, mode: str) -> tuple[ScenarioStep, ...] | None:
        return self.steps.get(mode)


_PUBLIC = (
    ScenarioStep("GET", "/", 200),
    ScenarioStep("GET", "/about", 200),
    ScenarioStep("GET", "/services", 200),
    ScenarioStep("GET", "/login", 200),
)
_PRIVATE_DENIED = (
    ScenarioStep("GET", "/account", 401),
    ScenarioStep("GET", "/account/profile", 401),
    ScenarioStep("GET", "/account/documents", 401),
    ScenarioStep("GET", "/account/stats", 401),
)
_TRAINING_LAB_V1_STEPS = MappingProxyType(
    {
        "BLACK_BOX": _PUBLIC + _PRIVATE_DENIED,
        "GRAY_BOX": (
            *_PUBLIC,
            ScenarioStep("POST", "/login", 303),
            ScenarioStep("GET", "/account", 200),
            ScenarioStep("GET", "/account/profile", 200),
            ScenarioStep("GET", "/account/documents", 200),
            ScenarioStep("GET", "/account/documents/doc-001", 200),
            ScenarioStep("GET", "/account/stats", 200),
            ScenarioStep("POST", "/logout", 303),
            ScenarioStep("GET", "/account", 401),
        ),
    }
)


_PROFILES = (
    LabProfile(
        id="training-lab-v1",
        display_name="NULLTRACE Training Lab v1",
        description=(
            "Собственное учебное приложение вымышленной компании: публичные страницы, вход "
            "по учебной учётной записи и закрытый кабинет с синтетическими данными."  # noqa: RUF001 - русский текст (кириллица намеренно)
        ),
        scenario_version="training-lab-v1/scenario-1",
        supported_modes=("BLACK_BOX", "GRAY_BOX"),
        available=True,
        steps=_TRAINING_LAB_V1_STEPS,
    ),
)

REGISTRY: MappingProxyType[str, LabProfile] = MappingProxyType({p.id: p for p in _PROFILES})


def get_profile(profile_id: str) -> LabProfile | None:
    return REGISTRY.get(profile_id)


def list_profiles() -> tuple[LabProfile, ...]:
    return tuple(sorted(REGISTRY.values(), key=lambda p: p.id))
