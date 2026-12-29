"""Граница остановки в gray-check.sh по учёту gate (T-032): какой обмен начат до отмены или отзыва.

Снимок учёта берётся до отправки остановки, пока стенд удержан: gate уже допустил и отправил ровно
один запрос, ответа нет, а исполнитель последователен. `seq` gate растёт под одной блокировкой,
поэтому всё, что позже снимка, началось после границы. Журнал стенда сверяется с учётом отдельно.

    open СНИМОК                                      # есть ровно один начатый обмен
    verify СНИМОК ИТОГ МАНИФЕСТ cancel|revoke ВЫХОД КОНТРОЛЬ < строки журнала стенда после границы

ВЫХОД и КОНТРОЛЬ — ожидаемые строки журнала. Код 0 — доказано; 1 — нет (причина в выводе).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

Event = dict[str, Any]
CLOSED = {"upstream-closed", "upstream-connect-failed"}
# События, которыми новый запрос проявляется в учёте; у ранее начатого обмена их после снимка нет.
STARTS = {"permit", "admit", "deny", "deny-aggregate", "upstream-connect", "upstream-request-sent"}


class BoundaryError(Exception):
    pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _of(events: list[Event], pid: str) -> list[str]:
    return [str(e["ev"]) for e in events if e.get("permit_id") == pid]


def open_exchange(events: list[Event]) -> Event:
    """Событие `permit` единственного начатого и не отвеченного обмена."""
    permits = [e for e in events if e["ev"] == "permit"]
    pending = [p for p in permits if not CLOSED & set(_of(events, p["permit_id"]))]
    if len(pending) != 1 or pending[0] is not permits[-1]:
        raise BoundaryError(f"незавершённых обменов: {len(pending)}")
    kinds = _of(events, pending[0]["permit_id"])
    if "admit" not in kinds or "upstream-request-sent" not in kinds:
        raise BoundaryError("запрос выдан, но стенду не отправлен")
    if "upstream-response" in kinds:
        raise BoundaryError("ответ уже получен: стенд не удержан")
    return pending[0]


def _route_line(manifest: dict[str, Any], permit: Event) -> str:
    for r in manifest["routes"]:
        path = re.sub(
            r"\{(\w+):\w+\}", lambda m, r=r: str(r["params"][m.group(1)]), r["path_template"]
        )
        if r["method"] == permit["method"] and _sha(path) == permit["path_sha256"]:
            return f"{r['method']} {r['path_template']}"
    raise BoundaryError("начатый обмен — не маршрут плана")


def verify(
    before: list[Event],
    after: list[Event],
    manifest: dict[str, Any],
    kind: str,
    closing: tuple[str, str],
    stand: list[str],
) -> str:
    begun = open_exchange(before)
    bound = max(int(e["seq"]) for e in before)
    if [e for e in after if int(e["seq"]) <= bound] != before:
        raise BoundaryError("снимок не является началом итогового учёта")
    new = [e for e in after if int(e["seq"]) > bound]
    if any(e["ev"] in STARTS and e.get("permit_id") == begun["permit_id"] for e in new):
        raise BoundaryError("начатый обмен повторён после границы")
    if any(e["ev"] in {"deny", "deny-aggregate"} for e in new):
        raise BoundaryError("после границы gate отказал запросу")
    auth = manifest["auth"]
    want = []
    if kind == "cancel":
        want = [("POST", auth["logout"]["path"]), ("GET", auth["post_logout_verify"]["path"])]
    got = [e for e in new if e["ev"] == "permit"]
    if [(e["method"], e["path_sha256"]) for e in got] != [(m, _sha(p)) for m, p in want]:
        raise BoundaryError(f"новых запросов после границы: {len(got)}, допустимо: {len(want)}")
    known = {e["permit_id"] for e in got} | {begun["permit_id"]}
    if any(e["ev"] in STARTS and e["permit_id"] not in known for e in new):
        raise BoundaryError("после границы — обмен по прежнему разрешению")
    if any("upstream-response" not in _of(new, e["permit_id"]) for e in got):
        raise BoundaryError("выход или контроль без ответа стенда")
    # Независимый счёт стенда: начатый обмен (обязателен, если gate получил ответ), затем закрытие.
    tail = list(closing) if kind == "cancel" else []
    head = stand[: len(stand) - len(tail)]
    if stand[len(head) :] != tail:
        raise BoundaryError("журнал стенда: после границы не только выход и контроль")
    answered = "upstream-response" in _of(new, begun["permit_id"])
    route = _route_line(manifest, begun)
    if len(head) > 1 or (answered and not head):
        raise BoundaryError(f"журнал стенда: маршрутов после границы {len(head)}")
    if head and head[0].rsplit(" ", 1)[0] != route:
        raise BoundaryError("журнал стенда: завершён не тот обмен, который был начат")
    return f"seq {bound}: начат {route}; новых запросов {len(got)}"


def _events(path: str) -> list[Event]:
    events: list[Event] = json.loads(Path(path).read_text(encoding="utf-8")).get("events") or []
    return events


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 2 and argv[0] == "open":
            open_exchange(_events(argv[1]))
            return 0
        if len(argv) == 7 and argv[0] == "verify" and argv[4] in ("cancel", "revoke"):
            manifest = json.loads(Path(argv[3]).read_text(encoding="utf-8"))
            stand = [line for line in sys.stdin.read().split(";") if line.strip()]
            closing = (argv[5], argv[6])
            print(verify(_events(argv[1]), _events(argv[2]), manifest, argv[4], closing, stand))
            return 0
    except BoundaryError as exc:
        print(exc)
        return 1
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        print(f"учёт не разобран: {type(exc).__name__}")
        return 1
    print("использование: см. описание модуля")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
