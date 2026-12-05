"""Кадр запроса → кадр ответа (без сокета: проверяется на любой платформе)."""

from __future__ import annotations

import logging

from nulltrace_webcore.protocol import (
    ErrorCode,
    FrameTooLargeError,
    ProtocolError,
    decode_request,
    encode_error,
    encode_reply,
)

from nulltrace_webexec.engine import WebEngine

log = logging.getLogger("nulltrace_webexec.dispatch")


def handle_raw(engine: WebEngine, raw: bytes) -> bytes:
    """Кадр запроса → кадр ответа. Не выбрасывает исключений."""
    try:
        return encode_reply(engine.instance, engine.handle(decode_request(raw)))
    except ProtocolError as exc:
        return encode_error(engine.instance, exc.code)
    except FrameTooLargeError:
        log.error("reply does not fit the frame")
        return encode_error(engine.instance, ErrorCode.INTERNAL)
    except Exception as exc:
        log.warning("request failed: %s", type(exc).__name__)
        return encode_error(engine.instance, ErrorCode.INTERNAL)
