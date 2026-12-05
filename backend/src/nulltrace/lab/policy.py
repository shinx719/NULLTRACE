"""Политика целей: какие цели можно создавать и запускать.

Проверяется при создании цели и повторно перед каждым запуском аудита.
"""

from __future__ import annotations

from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.models import LAB_PROFILE_ID_RE
from nulltrace.lab.registry import LabProfile, get_profile


def require_registered_profile(profile_id: str) -> LabProfile:
    """Профиль для новой цели: формат и регистрация в реестре."""
    if not LAB_PROFILE_ID_RE.fullmatch(profile_id):
        raise AppError(ErrorCode.UNKNOWN_LAB_PROFILE)
    profile = get_profile(profile_id)
    if profile is None:
        raise AppError(ErrorCode.UNKNOWN_LAB_PROFILE)
    return profile


def require_runnable(profile_id: str | None, enabled: bool) -> LabProfile:
    """Повторная проверка перед запуском: цель включена, профиль всё ещё зарегистрирован.

    `profile_id = None` — цель не `TRAINING_LAB` (D-025, T-025): путь лаборатории её не запускает.
    """
    if not enabled:
        raise AppError(ErrorCode.TARGET_DISABLED)
    if profile_id is None:
        raise AppError(ErrorCode.LAB_PROFILE_UNAVAILABLE)
    profile = get_profile(profile_id)
    if profile is None or not profile.available:
        raise AppError(ErrorCode.LAB_PROFILE_UNAVAILABLE)
    return profile
