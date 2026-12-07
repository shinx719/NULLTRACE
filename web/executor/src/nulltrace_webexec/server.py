"""Сервер web-executor на Unix Domain Socket (контракт v2 §1; по образцу lab-runner v1, D-018).

- Сокет в выделенном каталоге с правами 0660; сетевые порты не используются.
- Соединение: один кадр ≤ 16 384 байт (лимит чтения — на уровне сокета), один ответ; **абсолютный
  срок соединения** `deadline_s` (5 с) — на чтение, ответ и отбрасывание остатка вместе (V2-06).
- Одновременно не больше `max_handlers` обработчиков; сверх — соединение сразу закрывается (для
  клиента — неопределённость, повтор). Занятый обработчик освобождается не позже срока соединения,
  поэтому `stop`/`status` при перегрузке обслуживаются в пределах срока.
- Любой некорректный запрос — ответ с кодом; исключение обработчика — `INTERNAL`; сервер продолжает
  принимать соединения.
- Сокет создаётся только под блокировкой экземпляра (C2): второй экземпляр не стартует и чужой
  активный сокет не удаляет.
"""

from __future__ import annotations

import logging
import os
import socket
import socketserver
import stat
import threading
import time
from pathlib import Path
from typing import Any

from nulltrace_webcore.protocol import IO_TIMEOUT_S, MAX_FRAME_BYTES, ProtocolError, encode_error
from nulltrace_webcore.transport import read_frame, set_deadline

from nulltrace_webexec.dispatch import handle_raw
from nulltrace_webexec.engine import WebEngine
from nulltrace_webexec.instance_lock import InstanceLock

log = logging.getLogger("nulltrace_webexec.server")
SOCKET_MODE = 0o660
DRAIN_LIMIT = 4 * MAX_FRAME_BYTES  # остаток отклонённого запроса, отбрасываемый без накопления
MAX_HANDLERS = 16


class SocketInUseError(RuntimeError):
    pass


class _Handler(socketserver.BaseRequestHandler):
    server: WebSocketServer

    def handle(self) -> None:
        sock: socket.socket = self.request
        deadline = time.monotonic() + self.server.deadline_s
        try:
            try:
                reply = handle_raw(self.server.engine, read_frame(sock, deadline=deadline))
            except ProtocolError as exc:  # кадр не прочитан целиком: TOO_LARGE, BAD_REQUEST
                set_deadline(sock, deadline)
                sock.sendall(encode_error(self.server.engine.instance, exc.code))
                _drain(sock, deadline)
                return
            set_deadline(sock, deadline)
            sock.sendall(reply)
        except OSError as exc:  # срок соединения истёк или клиент разорвал соединение
            log.info("connection dropped: %s", type(exc).__name__)


def _drain(sock: socket.socket, deadline: float) -> None:
    """После отказа без чтения всего запроса: закрыть запись и отбросить ограниченный остаток.

    Закрытие сокета с непрочитанными данными сбрасывает соединение (ECONNRESET): клиент не получит
    код отказа. Остаток не накапливается: не больше `DRAIN_LIMIT` байт и не дольше срока соединения.
    """
    left = DRAIN_LIMIT
    sock.shutdown(socket.SHUT_WR)
    while left > 0:
        set_deadline(sock, deadline)
        chunk = sock.recv(min(4096, left))
        if not chunk:
            return
        left -= len(chunk)


class WebSocketServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        path: Path,
        engine: WebEngine,
        lock: InstanceLock,
        max_handlers: int = MAX_HANDLERS,
        deadline_s: float = IO_TIMEOUT_S,
    ) -> None:
        if not lock.held:
            raise SocketInUseError("сокет создаётся только под блокировкой экземпляра")
        self.engine = engine
        self.deadline_s = deadline_s
        self._slots = threading.BoundedSemaphore(max_handlers)
        prepare_socket_path(path)
        super().__init__(str(path), _Handler)
        os.chmod(path, SOCKET_MODE)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            log.warning("too many connections: refused")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)  # поток обработчика
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def prepare_socket_path(path: Path) -> None:
    """Под блокировкой экземпляра оставшийся файл сокета принадлежит завершившемуся процессу."""
    if not path.exists() and not path.is_symlink():
        return
    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        raise SocketInUseError("по пути сокета находится не сокет")
    path.unlink()
