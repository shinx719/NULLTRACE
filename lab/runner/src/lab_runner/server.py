"""Сервер lab-runner на Unix Domain Socket (D-018).

- Сокет создаётся в выделенном каталоге (общий volume только для backend и lab-runner)
  с правами 0660 (общая группа gid 10010). Сеть для обмена не используется.
- Каждое соединение: один запрос ≤ 4 КиБ, тайм-аут ввода-вывода 5 с, один ответ.
- Единственность экземпляра обеспечивает блокировка `instance_lock` (C2), взятая до подготовки
  сокета: второй экземпляр не стартует и чужой активный сокет не удаляет.
"""

from __future__ import annotations

import logging
import os
import socket
import socketserver
import stat
from pathlib import Path
from typing import Any

from lab_runner.engine import LabEngine
from lab_runner.instance_lock import RunnerInstanceLock
from lab_runner.protocol import (
    IO_TIMEOUT_S,
    MAX_MESSAGE_BYTES,
    ErrorCode,
    ProtocolError,
    Request,
    decode_request,
    encode,
    error,
)

log = logging.getLogger("lab_runner.server")
SOCKET_MODE = 0o660


class SocketInUseError(RuntimeError):
    pass


def read_message(sock: socket.socket) -> bytes:
    """Прочитать одну строку ≤ MAX_MESSAGE_BYTES. Больше — ProtocolError(TOO_LARGE)."""
    buf = bytearray()
    while True:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf.extend(chunk)
        if b"\n" in buf:
            line, _, _ = bytes(buf).partition(b"\n")
            if len(line) > MAX_MESSAGE_BYTES:
                raise ProtocolError(ErrorCode.TOO_LARGE)
            return line
        if len(buf) > MAX_MESSAGE_BYTES:
            raise ProtocolError(ErrorCode.TOO_LARGE)
    if not buf:
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    if len(buf) > MAX_MESSAGE_BYTES:
        raise ProtocolError(ErrorCode.TOO_LARGE)
    return bytes(buf)


def dispatch(engine: LabEngine, request: Request) -> dict[str, Any]:
    if request.op == "ping":
        return engine.ping()
    if request.op == "submit" and request.job is not None:
        return engine.submit(request.job, request.instance)
    if request.audit_id is None:
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    if request.op == "status":
        return engine.status(request.audit_id)
    if request.op == "stop":
        return engine.stop(request.audit_id)
    if request.op == "result":
        return engine.result(request.audit_id)
    if request.op == "observations" and request.page is not None:
        return engine.observations(request.audit_id, request.page)
    raise ProtocolError(ErrorCode.BAD_REQUEST)


def handle_raw(engine: LabEngine, raw: bytes) -> dict[str, Any]:
    try:
        return dispatch(engine, decode_request(raw))
    except ProtocolError as exc:
        return error(exc.code)
    except Exception as exc:
        log.warning("request failed: %s", type(exc).__name__)
        return error(ErrorCode.INTERNAL)


class _Handler(socketserver.BaseRequestHandler):
    server: LabSocketServer

    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(IO_TIMEOUT_S)
        try:
            try:
                raw = read_message(sock)
                reply = handle_raw(self.server.engine, raw)
            except ProtocolError as exc:
                reply = error(exc.code)
            sock.sendall(encode(reply))
        except OSError as exc:  # тайм-аут или разрыв соединения клиентом
            log.info("connection dropped: %s", type(exc).__name__)


class LabSocketServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, path: Path, engine: LabEngine, lock: RunnerInstanceLock) -> None:
        if not lock.held:
            raise SocketInUseError("сокет создаётся только под блокировкой экземпляра")
        self.engine = engine
        prepare_socket_path(path)
        super().__init__(str(path), _Handler)
        os.chmod(path, SOCKET_MODE)


def prepare_socket_path(path: Path) -> None:
    """Подготовить путь сокета. Вызывается только под блокировкой экземпляра (C2).

    Под блокировкой другой живой экземпляр невозможен, поэтому оставшийся файл сокета принадлежит
    завершившемуся процессу и заменяется. Файл другого типа по этому пути не трогается.
    """
    if not path.exists() and not path.is_symlink():
        return
    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        raise SocketInUseError("по пути сокета находится не сокет")
    path.unlink()
