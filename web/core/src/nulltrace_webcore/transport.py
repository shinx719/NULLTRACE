"""Транспорт протокола v2 (контракт §1): одно соединение UDS — один запрос и один ответ.

Кадр читается из сокета с ограничением размера **до** накопления данных: из сокета никогда не
читается больше `MAX_FRAME_BYTES` байт (V2-04). Общий для сервера исполнителя и клиента backend.
"""

from __future__ import annotations

import socket
import uuid
from pathlib import Path

from nulltrace_webcore.protocol import (
    IO_TIMEOUT_S,
    MAX_FRAME_BYTES,
    ErrorCode,
    ProtocolError,
    Reply,
    ReplyError,
    Request,
    decode_reply,
    encode_request,
)


class TransportError(Exception):
    """Соединение не установлено, разорвано или истёк тайм-аут: для клиента — неопределённость."""


def read_frame(sock: socket.socket, limit: int = MAX_FRAME_BYTES) -> bytes:
    """Прочитать один кадр (с `\\n`) не длиннее `limit`.

    `ProtocolError(TOO_LARGE)` — `limit` байт без `\\n`; `ProtocolError(BAD_REQUEST)` — конец потока
    до `\\n` или данные после кадра в прочитанном блоке. `OSError` (тайм-аут, разрыв) не ловится.
    """
    buf = bytearray()
    while True:
        chunk = sock.recv(limit - len(buf))  # не больше остатка лимита
        if not chunk:
            raise ProtocolError(ErrorCode.BAD_REQUEST)
        buf += chunk
        end = buf.find(b"\n")
        if end >= 0:
            if end + 1 != len(buf):
                raise ProtocolError(ErrorCode.BAD_REQUEST)  # второе сообщение в соединении
            return bytes(buf)
        if len(buf) >= limit:
            raise ProtocolError(ErrorCode.TOO_LARGE)


def call(
    path: Path,
    request: Request,
    audit_id: uuid.UUID | None = None,
    timeout_s: float = IO_TIMEOUT_S,
) -> Reply:
    """Клиент: отправить запрос и получить проверенный ответ.

    `TransportError` и `ReplyError` — неопределённость (контракт §6): ни то ни другое не является
    подтверждением; повтор той же операции тому же экземпляру.
    """
    data = encode_request(request)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s)
            sock.connect(str(path))
            sock.sendall(data)
            raw = read_frame(sock)
    except ProtocolError as exc:
        raise ReplyError(f"frame: {exc.code.value}") from None
    except OSError as exc:
        raise TransportError(type(exc).__name__) from None
    return decode_reply(request.op, raw, audit_id)
