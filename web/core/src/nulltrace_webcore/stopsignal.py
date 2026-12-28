"""Сигнал остановки прогона с различением отмены и отзыва области (T-030 §4).

`set()` — обычная остановка (отмена, тайм-аут, завершение работы): открытая тестовая сессия
закрывается. `revoke()` — область отозвана: новые HTTP-запросы к стенду запрещены, включая выход из
сессии. Отзыв может прийти и после обычной остановки. Используют backend и исполнитель.
"""

from __future__ import annotations

import threading


class StopSignal(threading.Event):
    def __init__(self) -> None:
        super().__init__()
        self.revoked = threading.Event()

    def revoke(self) -> None:
        self.revoked.set()  # раньше `set()`: увидевший остановку видит и её причину
        self.set()


def revoked_event(stop: threading.Event) -> threading.Event:
    """Событие отзыва; у обычного `Event` отзыва не бывает."""
    return stop.revoked if isinstance(stop, StopSignal) else threading.Event()
