"""Клиент управления gate (T-028 §28.7.3, §28.7.4, §28.7.5): исполнитель — единственный клиент.

Транспорт — `ctl-net`, адрес gate из потреблённого билета `area-ticket/2`, порт 3129; HTTP/1.1, одно
соединение — один запрос (`Connection: close`), тело — JSON ≤ 4 КиБ, ответ ≤ 1 МиБ, заголовок
`X-NT-Gate-Key` = `gate_key`. Срок вызова — 2 с на все попытки. Повтор после транспортного отказа —
**с тем же телом и тем же `op_id`** (≤ 3 попыток): gate хранит результат по `(run_id, op_id)`,
поэтому повтор не создаёт нового действия (AG-05). Ответ gate (HTTP-код ≠ 200) не повторяется.

`GateRun` — один прогон: `begin` (сверка `boot` с `gate_boot` билета), разрешение на шаг (`permit`:
токен генерирует исполнитель, в gate — только `sha256` его hex-записи), `revoke`, `end` (`run/end`
и подтверждение `quiesced` того же `boot` и `run_id` до срока), чтение и проверка учёта
(`nulltrace_webcore.gateledger`). `boot` проверяется в **каждом** ответе: иной — `BootChangedError`.

`classify` — исход шага по учёту (§28.7.5): О1 (полный ответ стенда), О2 (соединения не было),
О3 (обрыв до ответа), О4 (неполный или неоднозначный ответ), нарушение целостности
(`ANALYSIS_FAILED`: изменённый запрос, чужой MAC, код, противоречащий учёту). Заголовки ответа
(в т. ч. поддельный `X-NT-Gate` стенда) не используются. Токены, ключ и тела не журналируются.
"""

from __future__ import annotations

import enum
import hashlib
import hmac
import json
import re
import secrets
import socket
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from nulltrace_webcore import gateledger
from nulltrace_webcore.protocol import loads_strict

GATE_CTL_PORT = 3129
GATE_PROXY_PORT = 3128
CALL_TIMEOUT_S = 2.0  # §28.7.3: срок вызова (все попытки)
ATTEMPTS = 3  # §28.7.4: повтор с тем же op_id
MAX_RESPONSE = 1024 * 1024 + 16 * 1024  # тело ≤ 1 МиБ + заголовок
LEDGER_PAGE = 200
D_GATE_S = 6.0  # §28.7.7: срок обмена в gate (допущен для испытаний)
END_WAIT_S = D_GATE_S + 2.0  # §28.7.4: ожидание CLOSED/quiesced после run/end
END_RETRY_S = 0.2  # пауза между повторами run/end (тот же op_id)
LEDGER_WAIT_S = 4.0  # GATE-I01: срок чтения учёта (все страницы и повторы)
KEY_RE = re.compile(r"[0-9a-f]{64}")
STATUS_RE = re.compile(rb"HTTP/1\.1 ([1-5][0-9]{2}) [\x20-\x7e]*")
FINAL_STATES = frozenset({"REVOKED", "EXPIRED", "DENIED", "CLOSED"})
UNAMBIGUOUS = re.compile(r"length:[0-9]+|chunked|none")
SYNTHETIC_CODES = frozenset({502, 504})  # ответы ZAP/gate без ответа стенда


class GateError(Exception):
    """Базовый отказ управления gate."""


class GateUnavailableError(GateError):
    """Нет ответа gate за срок вызова (все попытки): результат действия неизвестен."""


class GateRefusedError(GateError):
    """gate ответил отказом (HTTP-код ≠ 200): действие не выполнено."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(f"{status} {reason}")
        self.status = status
        self.reason = reason


class BootChangedError(GateError):
    """`boot` ответа ≠ `gate_boot` билета: перезапуск или подмена gate (AG-04)."""


def load_key(path: str) -> str:
    with open(path, encoding="ascii") as fh:
        key = fh.read().strip()
    if KEY_RE.fullmatch(key) is None:
        raise ValueError("gate key")
    return key


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def body_mac(token: str, body: bytes) -> str:
    """T-030 §2: HMAC-SHA256 тела действия аутентификации; ключ — токен разрешения."""
    return hmac.new(token.encode("ascii"), body, hashlib.sha256).hexdigest()


SocketFactory = Callable[[], socket.socket]


def _tcp() -> socket.socket:
    return socket.socket(socket.AF_INET, socket.SOCK_STREAM)


class GateClient:
    """Вызовы управления gate. Без состояния: каждый вызов — новое соединение."""

    def __init__(
        self,
        address: str,
        key: str,
        *,
        port: int = GATE_CTL_PORT,
        timeout_s: float = CALL_TIMEOUT_S,
        attempts: int = ATTEMPTS,
        clock: Callable[[], float] = time.monotonic,
        new_socket: SocketFactory = _tcp,
    ) -> None:
        self._addr = (address, port)
        self._key = key
        self._timeout = timeout_s
        self._attempts = attempts
        self._clock = clock
        self._new_socket = new_socket

    def call(
        self,
        method: str,
        target: str,
        body: dict[str, Any] | None = None,
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        """Ответ 200 — тело (dict с `boot`); иной код — `GateRefusedError`; нет ответа за срок
        (все попытки) — `GateUnavailableError`.

        GATE-I01: срок вызова — абсолютный монотонный (`clock() + timeout_s`, не позже `deadline`)
        на всё: соединение, отправку, чтение и повторы. Ответ, полученный после срока, не
        принимается."""
        payload = b"" if body is None else json.dumps(body, sort_keys=True).encode()
        head = (
            f"{method} {target} HTTP/1.1\r\nHost: {self._addr[0]}:{self._addr[1]}\r\n"
            f"X-NT-Gate-Key: {self._key}\r\nConnection: close\r\n"
        )
        if body is not None:
            head += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        request = (head + "\r\n").encode("ascii") + payload
        end = self._clock() + self._timeout
        if deadline is not None:
            end = min(end, deadline)
        for _ in range(self._attempts):
            if end - self._clock() <= 0:
                break
            try:
                status, doc = self._exchange(request, end)
            except (OSError, ValueError):
                continue  # транспорт или искажённый ответ: повтор с тем же телом (op_id)
            if self._clock() > end:
                break  # поздний ответ (в т. ч. отказ) не принимается: итог неизвестен
            if status != 200:
                raise GateRefusedError(status, str(doc.get("error", "")))
            return doc
        raise GateUnavailableError(target.split("?", 1)[0])

    def _left(self, end: float) -> float:
        left = end - self._clock()
        if left <= 0:
            raise TimeoutError("gate call deadline")
        return left

    def _exchange(self, request: bytes, end: float) -> tuple[int, dict[str, Any]]:
        """Один обмен до абсолютного срока `end`: остаток пересчитывается перед каждой
        блокирующей операцией (медленная передача частями не продлевает срок)."""
        sock = self._new_socket()
        try:
            sock.settimeout(self._left(end))
            sock.connect(self._addr)
            sock.settimeout(self._left(end))
            sock.sendall(request)
            buf = b""
            while len(buf) <= MAX_RESPONSE:
                sock.settimeout(self._left(end))
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
        finally:
            sock.close()
        if len(buf) > MAX_RESPONSE:
            raise ValueError("response too large")
        head, sep, body = buf.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        match = STATUS_RE.fullmatch(lines[0]) if sep else None
        if match is None:
            raise ValueError("status line")
        lengths = [
            ln.split(b":", 1)[1].strip()
            for ln in lines[1:]
            if ln.lower().startswith(b"content-length:")
        ]
        if len(lengths) != 1 or not lengths[0].isdigit() or int(lengths[0]) != len(body):
            raise ValueError("content-length")
        doc = loads_strict(body.decode("utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("boot"), str):
            raise ValueError("body")
        return int(match.group(1)), doc

    def state(self, deadline: float | None = None) -> dict[str, Any]:
        return self.call("GET", "/v1/state", deadline=deadline)


@dataclass(frozen=True, slots=True)
class Permit:
    step: int
    permit_id: str
    token: str = field(repr=False)  # 32 hex — только в памяти потока прогона


class GateRun:
    """Один прогон в gate (§28.7.4). Вызывается только потоком прогона."""

    def __init__(
        self,
        client: GateClient,
        *,
        boot: str,
        target: str,
        stand_mac: str,
        run_id: str | None = None,
        end_wait_s: float = END_WAIT_S,
        ledger_wait_s: float = LEDGER_WAIT_S,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self.boot = boot
        self.target = target
        self.stand_mac = stand_mac
        self.run_id = run_id or str(uuid.uuid4())
        self._end_wait = end_wait_s
        self._ledger_wait = ledger_wait_s
        self._clock = clock
        self._sleep = sleep
        self._end_op = str(uuid.uuid4())
        self.sent_with_permit = False  # хотя бы один запрос с разрешением передан в web-zap
        self.ended = False  # `end` вызывался (итог `run/end` — его результат)

    def _checked(self, doc: dict[str, Any]) -> dict[str, Any]:
        if doc.get("boot") != self.boot:
            raise BootChangedError("boot")
        return doc

    def begin(self) -> None:
        """GATE-I04: `expected_boot` — загрузка из билета; gate сверяет её до изменения состояния
        (409 `boot-mismatch` — прогон не открыт, `BootChangedError`). GATE-I02: `stand_mac` — MAC
        стенда из билета; gate сверяет с ним соседа каждого соединения до отправки байтов."""
        body = {
            "op_id": str(uuid.uuid4()),
            "run_id": self.run_id,
            "target": self.target,
            "expected_boot": self.boot,
            "stand_mac": self.stand_mac,
        }
        try:
            doc = self._client.call("POST", "/v1/run/begin", body)
        except GateRefusedError as exc:
            if exc.reason == "boot-mismatch":
                raise BootChangedError("boot") from None
            raise
        self._checked(doc)

    def permit(
        self, step: int, method: str, path: str, *, action: str | None = None, content: bytes = b""
    ) -> Permit:
        """`action` (T-030 §2) — `login` или `logout`: gate получает длину и `body_mac` тела."""
        token = secrets.token_bytes(16).hex()
        body: dict[str, Any] = {
            "op_id": str(uuid.uuid4()),
            "run_id": self.run_id,
            "step": step,
            "method": method,
            "path": path,
            "token_sha256": token_sha256(token),
        }
        if action is not None:
            body["auth"] = {
                "action": action,
                "body_len": len(content),
                "body_mac": body_mac(token, content),
            }
        doc = self._checked(self._client.call("POST", "/v1/permit", body))
        pid = doc.get("permit_id")
        if not isinstance(pid, str) or doc.get("state") != "ISSUED":
            raise GateRefusedError(200, "permit-state")
        return Permit(step, pid, token)

    def revoke(self, permit: Permit) -> str:
        """Конечное или текущее состояние разрешения после отзыва (идемпотентно по состоянию)."""
        body = {"op_id": str(uuid.uuid4()), "run_id": self.run_id, "permit_id": permit.permit_id}
        state = self._checked(self._client.call("POST", "/v1/revoke", body)).get("state")
        return state if isinstance(state, str) else ""

    def end(self) -> bool:
        """`run/end` (тот же `op_id` при повторах) и подтверждение `quiesced` этого `boot` и
        `run_id` до срока `END_WAIT_S`. False — прекращение не доказано (О6).

        GATE-I01: один абсолютный срок на все вызовы `run/end`, паузы и опрос `/v1/state`; каждый
        вызов ограничен остатком, подтверждение после срока не принимается."""
        self.ended = True
        body = {"op_id": self._end_op, "run_id": self.run_id}
        deadline = self._clock() + self._end_wait
        while True:
            try:
                self._checked(self._client.call("POST", "/v1/run/end", body, deadline=deadline))
                break
            except (BootChangedError, GateRefusedError):
                return False
            except GateUnavailableError:
                left = deadline - self._clock()
                if left <= 0:
                    return False
                self._sleep(min(END_RETRY_S, left))  # отказ соединения не превращается в цикл
        verdict = gateledger.await_quiesced(
            lambda: self._client.state(deadline),
            boot=self.boot,
            run_id=self.run_id,
            timeout_s=max(deadline - self._clock(), 0.0),
            clock=self._clock,
            sleep=self._sleep,
        )
        return verdict == "QUIESCED"

    def ledger(self) -> tuple[gateledger.LedgerRead, list[str]]:
        """Учёт прогона страницами с фиксированной границей и критерии 1–9 (§28.7.3); все страницы
        — до одного абсолютного срока `LEDGER_WAIT_S` (GATE-I01)."""
        deadline = self._clock() + self._ledger_wait

        def fetch(after: int, upto: int | None) -> dict[str, Any]:
            q = f"run_id={self.run_id}&after={after}&limit={LEDGER_PAGE}"
            if upto is not None:
                q += f"&upto={upto}"
            return self._client.call("GET", f"/v1/ledger?{q}", deadline=deadline)

        read = gateledger.read_ledger(fetch)
        return read, gateledger.verify_ledger(read, boot=self.boot)


# --- §28.7.5: исход шага по учёту ---------------------------------------------------------------


class StepClass(enum.StrEnum):
    O1 = "O1"  # полный ответ стенда
    O2 = "O2"  # соединения со стендом не было
    O3 = "O3"  # обрыв до ответа
    O4 = "O4"  # неполный или неоднозначный ответ
    INTEGRITY = "INTEGRITY"  # нарушение целостности → ANALYSIS_FAILED


@dataclass(frozen=True, slots=True)
class StepAttempt:
    """Шаг, для которого выдано разрешение. `sent` — запрос с токеном передан в web-zap;
    `code_exec` — код, прочитанный исполнителем из ответа web-zap (или None)."""

    ordinal: int
    permit_id: str
    sent: bool
    code_exec: int | None


@dataclass(frozen=True, slots=True)
class StepVerdict:
    ordinal: int
    cls: StepClass | None  # None — запрос не отправлялся и gate его не видел
    status: int | None  # код стенда по учёту (О1, О4)
    why: str


def _verdict(
    a: StepAttempt, evs: list[dict[str, Any]], stand_mac: str
) -> tuple[StepClass | None, int | None, str]:
    kinds = [e.get("ev") for e in evs]
    if any(e.get("ev") == "deny" and e.get("transition") is True for e in evs):
        return StepClass.INTEGRITY, None, "permit-denied"  # запрос изменён по пути
    code = a.code_exec
    if "admit" not in kinds:
        if not a.sent:
            return None, None, "not-sent"
        if code is None or code in SYNTHETIC_CODES:
            return StepClass.O2, None, "no-admit"
        return StepClass.INTEGRITY, None, "response-without-admit"
    if not a.sent:
        return StepClass.INTEGRITY, None, "admit-without-send"
    if "upstream-connect-failed" in kinds:
        ok = code is None or code in SYNTHETIC_CODES
        return (
            (StepClass.O2, None, "connect-failed")
            if ok
            else (
                StepClass.INTEGRITY,
                None,
                "response-without-connect",
            )
        )
    connects = [e for e in evs if e.get("ev") == "upstream-connect"]
    if len(connects) != 1 or connects[0].get("peer_mac") != stand_mac:
        return StepClass.INTEGRITY, None, "peer-mac"
    closed = [e for e in evs if e.get("ev") == "upstream-closed"]
    if len(closed) != 1:
        return StepClass.INTEGRITY, None, "not-closed"
    responses = [e for e in evs if e.get("ev") == "upstream-response"]
    if not responses:
        if code is None or code in SYNTHETIC_CODES:
            return StepClass.O3, None, str(closed[0].get("why"))
        return StepClass.INTEGRITY, None, "response-without-upstream"
    status = responses[0].get("status")
    c = closed[0]
    if (
        c.get("why") == "complete"
        and c.get("complete") is True
        and c.get("bytes_down") == c.get("bytes_up")
        and c.get("synthetic") is None
        and isinstance(responses[0].get("framing"), str)
        and UNAMBIGUOUS.fullmatch(responses[0]["framing"]) is not None
        and isinstance(status, int)
    ):
        if code is not None and code != status:
            return StepClass.INTEGRITY, status, "code-mismatch"
        return StepClass.O1, status, "complete"
    if code is not None and code != status and code not in SYNTHETIC_CODES:
        return StepClass.INTEGRITY, None, "code-mismatch"
    return StepClass.O4, status if isinstance(status, int) else None, str(c.get("why"))


def classify(
    events: Sequence[dict[str, Any]], attempts: Sequence[StepAttempt], stand_mac: str
) -> list[StepVerdict]:
    """Исход каждого шага по **целостному** учёту (критерии 1–9 уже выполнены). Разрешение в учёте
    без шага исполнителя или с допуском без отправки — нарушение целостности."""
    by_permit: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        pid = e.get("permit_id")
        if isinstance(pid, str):
            by_permit.setdefault(pid, []).append(e)
    out: list[StepVerdict] = []
    known = {a.permit_id for a in attempts}
    for a in attempts:
        cls, status, why = _verdict(a, by_permit.get(a.permit_id, []), stand_mac)
        out.append(StepVerdict(a.ordinal, cls, status, why))
    for pid in sorted(set(by_permit) - known):
        out.append(StepVerdict(-1, StepClass.INTEGRITY, None, f"foreign-permit:{pid}"))
    return out
