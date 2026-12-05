"""Сервер web-executor на Unix Domain Socket (контракт v2 §1; по образцу lab-runner v1, D-018).

- Сокет в выделенном каталоге с правами 0660; сетевые порты не используются.
- Соединение: один кадр ≤ 16 384 байт (лимит чтения — на уровне сокета), тайм-аут 5 с, один ответ.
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
from pathlib import Path

from nulltrace_webcore.protocol import IO_TIMEOUT_S, MAX_FRAME_BYTES, ProtocolError, encode_error
from nulltrace_webcore.transport import read_frame

from nulltrace_webexec.dispatch import handle_raw
from nulltrace_webexec.engine import WebEngine
from nulltrace_webexec.instance_lock import InstanceLock

log = logging.getLogger("nulltrace_webexec.server")
SOCKET_MODE = 0o660
DRAIN_LIMIT = 4 * MAX_FRAME_BYTES  # остаток отклонённого запроса, отбрасываемый без накопления


class SocketInUseError(RuntimeError):
    pass


class _Handler(socketserver.BaseRequestHandler):
    server: WebSocketServer

    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(IO_TIMEOUT_S)
        try:
            try:
                reply = handle_raw(self.server.engine, read_frame(sock))
            except ProtocolError as exc:  # кадр не прочитан целиком: TOO_LARGE, BAD_REQUEST
                sock.sendall(encode_error(self.server.engine.instance, exc.code))
                _drain(sock)
                return
            sock.sendall(reply)
        except OSError as exc:  # тайм-аут или разрыв соединения клиентом
            log.info("connection dropped: %s", type(exc).__name__)


def _drain(sock: socket.socket) -> None:
    """После отказа без чтения всего запроса: закрыть запись и отбросить ограниченный остаток.

    Закрытие сокета с непрочитанными данными сбрасывает соединение (ECONNRESET): клиент не получит
    код отказа. Остаток не накапливается: не больше `DRAIN_LIMIT` байт в пределах тайм-аута сокета.
    """
    left = DRAIN_LIMIT
    sock.shutdown(socket.SHUT_WR)
    while left > 0 and (chunk := sock.recv(min(4096, left))):
        left -= len(chunk)


class WebSocketServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, path: Path, engine: WebEngine, lock: InstanceLock) -> None:
        if not lock.held:
            raise SocketInUseError("сокет создаётся только под блокировкой экземпляра")
        self.engine = engine
        prepare_socket_path(path)
        super().__init__(str(path), _Handler)
        os.chmod(path, SOCKET_MODE)


def prepare_socket_path(path: Path) -> None:
    """Под блокировкой экземпляра оставшийся файл сокета принадлежит завершившемуся процессу."""
    if not path.exists() and not path.is_symlink():
        return
    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        raise SocketInUseError("по пути сокета находится не сокет")
    path.unlink()
