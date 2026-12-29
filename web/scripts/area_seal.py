"""Печать области `area-seal/1` на хосте (T-028 §28.7.14, GATE-I02): наблюдатель и выпуск файла.

Непрерывность области от `arm` до печати доказывает наблюдатель — фоновый процесс `area-check.sh
arm` (не служба): он читает один поток `docker events` с момента до проверок `arm`. История
`docker events --since` для этого непригодна: буфер демона ограничен. Поток не возобновляется: его
конец (перезапуск демона, сбой), сигнал или предельный срок — строка `lost`; убитый процесс виден по
`/proc`. Сигнал и срок ждёт отдельный поток (`sigwait`): чтение пустого потока их не задерживает.
Полнота чтения — барьер: `docker exec … true nt-barrier-<nonce>` в участнике области порождает
событие, и всё, что было раньше него, наблюдатель уже записал.

    python3 area_seal.py watch ПОДТВЕРЖДЕНИЕ ЖУРНАЛ СРОК_С
        наблюдать участников и сети из подтверждения; журнал — строки JSON
    python3 area_seal.py status ЖУРНАЛ NONCE
        `OK <с, мс> <по, мс>` (код 0) | `WAIT` (3) | `<причина>` (1)
    python3 area_seal.py match ОБЛАСТЬ АУДИТ БИЛЕТ ПОДТВЕРЖДЕНИЕ  < привязка исполнителя (JSON)
        `OK` (0) | `<поля>` (1): привязка совпадает с выпущенным билетом и подтверждением
    python3 area_seal.py build ПРИЧИНА|- С_МС ПО_МС ФАЙЛ  < привязка: записать печать
    python3 area_seal.py show АУДИТ ФАЙЛ
        `PASS` | `FAIL <причина>` | `OTHER` | `NONE` — уже выпущенная печать (повторный вызов)

Не защищает от злонамеренного администратора узла Docker.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "core/src")]

from area_inspect import event_change  # noqa: E402
from nulltrace_webcore.files import FileReadError, read_regular  # noqa: E402
from nulltrace_webcore.seal import (  # noqa: E402
    MAX_BYTES,
    PASS,
    SealError,
    build_seal,
    parse_binding,
    parse_seal,
)
from nulltrace_webcore.ticket import (  # noqa: E402
    MAX_TICKET_BYTES,
    TicketError,
    file_digest,
    parse_ticket_v2,
)

BARRIER = "exec_create: true nt-barrier-"
MAX_ATTEST_BYTES = 64 * 1024
REAP_S = 2.0  # предел ожидания потомка после SIGKILL; меньше 3 с до SIGKILL от watch_stop


def proc_start(pid: int) -> str | None:
    """Время запуска процесса (такты): защита от повторного использования pid; зомби — нет."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    fields = stat.rpartition(")")[2].split()
    return None if fields[0] in ("Z", "X") else fields[19]


def watch(attest: str, log: str, max_s: int) -> int:
    fp = json.loads(read_regular(attest, MAX_ATTEST_BYTES))["fingerprint"]
    ids = {p["container_id"] for p in fp["participants"]}
    nets = {n["id"] for n in fp["networks"].values()}
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)

    stops = {signal.SIGTERM, signal.SIGALRM}
    signal.pthread_sigmask(signal.SIG_BLOCK, stops)  # до записи start; маску наследуют все потоки
    lock, closed = threading.Lock(), False

    def put(*, last: bool = False, **doc: Any) -> None:
        nonlocal closed
        with lock:
            if closed:  # lost — последняя строка журнала
                return
            closed = last
            os.write(fd, json.dumps(doc).encode() + b"\n")

    def reap() -> None:
        proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(REAP_S)

    def on_signal() -> None:
        # Обработчик signal.signal непригоден: его код выполняет только основной поток, а тот может
        # уже войти в read() — тогда сигнал ждал бы следующего события.
        try:
            why = "expired" if signal.sigwait(stops) == signal.SIGALRM else "terminated"
            put(last=True, ev="lost", why=why)
        finally:  # и при ошибке записи: потомок убран, а выход наблюдателя — потеря наблюдения
            try:
                reap()
            finally:
                os._exit(1)

    since = time.time()
    put(ev="start", ms=int(since * 1000), pid=os.getpid(), pidstart=proc_start(os.getpid()))
    signal.alarm(max_s)
    cmd = ["docker", "events", "--format", "{{json .}}", "--since", f"{since:.6f}"]
    cmd += ["--filter", "type=container", "--filter", "type=network"]
    proc = subprocess.Popen(  # noqa: S603
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        # Потомок маску не наследует. Других потоков ещё нет — preexec_fn безопасен.
        preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, stops),
    )
    try:
        threading.Thread(target=on_signal, daemon=True).start()
        assert proc.stdout is not None  # noqa: S101
        for line in proc.stdout:
            try:
                ev = json.loads(line)
                action = str(ev["Action"])
                if action.startswith(BARRIER) and ev["Actor"]["ID"] in ids:
                    nonce = action[len(BARRIER) :].strip()
                    put(ev="barrier", nonce=nonce, ms=int(ev["timeNano"]) // 10**6)
                    continue
                change = event_change(ev, nets, ids)
            except (ValueError, KeyError, TypeError, AttributeError):
                put(last=True, ev="lost", why="format")
                return 1
            if change is not None:
                put(ev="change", what=change)
        put(last=True, ev="lost", why="stream-ended")
        return 1
    finally:
        reap()


def status(log: str, nonce: str) -> tuple[int, str]:
    try:
        lines = [json.loads(x) for x in Path(log).read_text(encoding="utf-8").splitlines()]
    except FileNotFoundError:
        return 1, "observation-missing"
    except (OSError, ValueError):
        return 1, "observation-unreadable"
    kinds = [x.get("ev") for x in lines]
    if kinds[:1] != ["start"] or kinds.count("start") != 1:
        return 1, "observation-unreadable"
    if "change" in kinds:
        return 1, "area-event"
    start = lines[0]
    if (
        "lost" in kinds
        or start["pidstart"] is None
        or proc_start(start["pid"]) != start["pidstart"]
    ):
        return 1, "observation-lost"
    seen = [x["ms"] for x in lines if x["ev"] == "barrier" and x["nonce"] == nonce]
    return (0, f"OK {start['ms']} {seen[0]}") if seen else (3, "WAIT")


def match(area: str, audit: str, ticket_file: str, attest_file: str, doc: Any) -> tuple[int, str]:
    """Привязка, объявленная исполнителем, против файлов, выпущенных хостом."""
    try:
        binding = parse_binding(doc)
        raw = read_regular(ticket_file, MAX_TICKET_BYTES)
        attest = read_regular(attest_file, MAX_ATTEST_BYTES)
        ticket = parse_ticket_v2(raw)
    except (OSError, FileReadError, TicketError, SealError) as exc:
        return 1, f"unavailable {type(exc).__name__}"
    want = {
        "area": area,
        "audit_id": audit,
        "stand_id": ticket.stand_id,
        "instance": str(ticket.instance),
        "ticket_digest": file_digest(raw),
        "attestation_digest": file_digest(attest),
        "identity_digest": ticket.fingerprint_digest,
        "gate_boot": ticket.gate_boot,
    }
    have = binding.to_json()
    wrong = [k for k, v in want.items() if have[k] != v]
    if ticket.purpose != "execute" or ticket.subject[0] != audit or ticket.area != area:
        wrong.append("ticket")
    if ticket.attestation_digest != want["attestation_digest"]:
        wrong.append("attestation")
    return (1, " ".join(wrong)) if wrong else (0, "OK")


def show(audit: str, path: str) -> str:
    try:
        seal = parse_seal(read_regular(path, MAX_BYTES))
    except FileNotFoundError:
        return "NONE"
    except (OSError, FileReadError, SealError):
        return "OTHER"
    if seal.binding.audit_id != audit:
        return "OTHER"
    return PASS if seal.verdict == PASS else f"FAIL {seal.reason}"


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "watch":
        return watch(argv[1], argv[2], int(argv[3]))
    if len(argv) == 3 and argv[0] == "status":
        code, text = status(argv[1], argv[2])
        print(text)
        return code
    if len(argv) == 5 and argv[0] == "match":
        code, text = match(argv[1], argv[2], argv[3], argv[4], json.load(sys.stdin))
        print(text)
        return code
    if len(argv) == 5 and argv[0] == "build":
        raw = build_seal(
            parse_binding(json.load(sys.stdin)),
            reason=None if argv[1] == "-" else argv[1],
            observed_from_ms=int(argv[2]),
            observed_to_ms=int(argv[3]),
            issued_at=int(time.time()),
        )
        Path(argv[4]).write_bytes(raw)
        return 0
    if len(argv) == 3 and argv[0] == "show":
        print(show(argv[1], argv[2]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
