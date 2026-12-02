"""Проверки секрета лаборатории с закрытым отказом (ревью PR #6, D3).

Режимы (запуск: `python3 -I lab/scripts/secret_scan.py <режим> <файл секрета> [...]`):

- `validate SECRET` — проверить файл секрета: обычный файл, JSON-объект ровно с ключами
  `username` и `password`, значения — строки 8–128 символов из алфавита генератора
  `[A-Za-z0-9._~-]`. В этом алфавите значения не меняются при URL- и JSON-кодировании, поэтому
  поиск точного значения покрывает и закодированные формы.
- `scan SECRET TARGET [--min-files N]` — искать значения в файле или каталоге. Любой
  нечитаемый объект (битая ссылка, нет доступа, FIFO, устройство, ошибка обхода) — отказ.
  Вывод содержит только количества, без имён файлов (имя файла может содержать секрет).
- `redact SECRET` — копировать stdin в stdout, заменяя значения на `<REDACTED>`. Если секрет
  недоступен или некорректен, не выводится ни один байт stdin.

Коды выхода: 0 — успех/чисто, 1 — значения найдены, 2 — проверка невозможна (закрытый отказ).
Значения секрета никогда не печатаются и не передаются через аргументы командной строки.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path

ALLOWED = re.compile(r"[A-Za-z0-9._~-]{8,128}")
KEYS = {"username", "password"}
LABELS = {"username": "логин", "password": "пароль"}
REDACTED = b"<REDACTED>"
MAX_SECRET_BYTES = 4096


class ScanError(Exception):
    """Проверку выполнить невозможно; сообщение не содержит значений и имён файлов."""


def load_secret(path: str) -> dict[str, bytes]:
    try:
        st = os.lstat(path)
    except OSError:
        raise ScanError("файл секрета недоступен") from None
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SECRET_BYTES:
        raise ScanError("файл секрета не является обычным файлом допустимого размера")
    try:
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        raise ScanError("файл секрета не читается или повреждён") from None
    if not isinstance(data, dict) or set(data) != KEYS:
        raise ScanError("файл секрета: неверная структура")
    values: dict[str, bytes] = {}
    for key in sorted(KEYS):
        value = data[key]
        if not isinstance(value, str) or not ALLOWED.fullmatch(value):
            raise ScanError(f"файл секрета: недопустимое значение ({LABELS[key]})")
        values[key] = value.encode("ascii")
    if values["username"] == values["password"]:
        raise ScanError("файл секрета: логин совпадает с паролем")
    return values


def _files(target: str) -> list[str]:
    """Все файлы цели; любой объект, который нельзя прочитать как обычный файл, — отказ."""
    try:
        st = os.lstat(target)
    except OSError:
        raise ScanError("цель проверки недоступна") from None
    if stat.S_ISREG(st.st_mode):
        return [target]
    if not stat.S_ISDIR(st.st_mode):
        raise ScanError("цель проверки не является файлом или каталогом")
    errors: list[OSError] = []
    found: list[str] = []
    bad = 0
    for root, dirs, names in os.walk(target, onerror=errors.append, followlinks=False):
        for name in dirs:
            if os.path.islink(os.path.join(root, name)):
                bad += 1  # ссылка на каталог не обходится — содержимое не проверено
        for name in names:
            path = os.path.join(root, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError:
                bad += 1
                continue
            if stat.S_ISREG(mode):
                found.append(path)
            else:
                bad += 1  # ссылка, FIFO, сокет, устройство
    if errors or bad:
        raise ScanError(f"непроверяемых объектов: {len(errors) + bad}")
    return found


def scan(values: dict[str, bytes], target: str, min_files: int) -> tuple[dict[str, int], int]:
    files = _files(target)
    if len(files) < min_files:
        raise ScanError(f"файлов меньше ожидаемого ({len(files)} < {min_files})")
    hits = dict.fromkeys(values, 0)
    for path in files:
        try:
            with open(path, "rb") as fh:
                blob = fh.read()
        except OSError:
            raise ScanError("файл не читается") from None
        for key, value in values.items():
            if value in blob:
                hits[key] += 1
    return hits, len(files)


def redact(values: dict[str, bytes]) -> None:
    ordered = sorted(values.values(), key=len, reverse=True)
    out = sys.stdout.buffer
    for line in sys.stdin.buffer:
        for value in ordered:
            line = line.replace(value, REDACTED)
        out.write(line)
    out.flush()


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in {"validate", "scan", "redact"}:
        print(
            "usage: secret_scan.py validate|scan|redact SECRET [TARGET] [--min-files N]",
            file=sys.stderr,
        )
        return 2
    mode, secret = argv[0], argv[1]
    try:
        values = load_secret(secret)
        if mode == "validate":
            print("OK: файл секрета корректен")
            return 0
        if mode == "redact":
            if len(argv) != 2:
                raise ScanError("лишние аргументы")
            redact(values)
            return 0
        rest = argv[2:]
        min_files = 0
        if len(rest) == 3 and rest[1] == "--min-files" and rest[2].isdigit():
            min_files = int(rest[2])
        elif len(rest) != 1:
            raise ScanError("неверные аргументы scan")
        hits, total = scan(values, rest[0], min_files)
    except ScanError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    found = {k: n for k, n in hits.items() if n}
    if found:
        detail = ", ".join(f"{LABELS[k]}: файлов {n}" for k, n in sorted(found.items()))
        print(f"FOUND: {detail} (проверено файлов: {total})")
        return 1
    print(f"CLEAN: проверено файлов: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
