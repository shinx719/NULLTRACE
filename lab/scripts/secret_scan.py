"""Проверки секретов лаборатории с закрытым отказом (ревью PR #6, D3; T-015, D-019).

Файлы секретов:
- учебные учётные данные — JSON-объект ровно с ключами `username` и `password`, значения — строки
  8–128 символов из алфавита генератора `[A-Za-z0-9._~-]`. В этом алфавите значения не меняются при
  URL- и JSON-кодировании, поэтому поиск точного значения покрывает и закодированные формы;
- ключ API ZAP — одна строка `[A-Za-z0-9]{32,128}` (допускается завершающий перевод строки).

Режимы (запуск: `python3 -I lab/scripts/secret_scan.py <режим> ...`):

- `validate SECRET...` — проверить файлы секретов (обычный файл, допустимый формат и значения);
- `scan --target TARGET [--min-files N] SECRET...` — искать значения в файле или каталоге. Любой
  нечитаемый объект (битая ссылка, нет доступа, FIFO, устройство, ошибка обхода) — отказ.
  Вывод содержит только количества, без имён файлов (имя файла может содержать секрет);
- `redact SECRET...` — копировать stdin в stdout, заменяя значения на `<REDACTED>`. Если хотя бы
  один секрет недоступен или некорректен, не выводится ни один байт stdin.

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
API_KEY = re.compile(rb"[A-Za-z0-9]{32,128}\n?")
KEYS = {"username", "password"}
LABELS = {"username": "логин", "password": "пароль", "api_key": "ключ API ZAP"}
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
    except OSError:
        raise ScanError("файл секрета не читается") from None
    if not raw.startswith(b"{"):
        if not API_KEY.fullmatch(raw):
            raise ScanError("файл ключа: недопустимое значение")
        return {"api_key": raw.rstrip(b"\n")}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ScanError("файл секрета повреждён") from None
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


USAGE = (
    "usage: secret_scan.py validate|redact SECRET... | scan --target T [--min-files N] SECRET..."
)


def load_all(paths: list[str]) -> dict[str, bytes]:
    """Значения всех секретов; метки повторяющихся видов нумеруются."""
    if not paths:
        raise ScanError("не указаны файлы секретов")
    values: dict[str, bytes] = {}
    for index, path in enumerate(paths):
        for label, value in load_secret(path).items():
            values[label if label not in values else f"{label}#{index}"] = value
    return values


def _parse_scan(args: list[str]) -> tuple[str, int, list[str]]:
    target: str | None = None
    min_files = 0
    rest = list(args)
    while rest and rest[0].startswith("--"):
        flag = rest.pop(0)
        if not rest:
            raise ScanError("неверные аргументы scan")
        value = rest.pop(0)
        if flag == "--target" and target is None:
            target = value
        elif flag == "--min-files" and value.isdigit():
            min_files = int(value)
        else:
            raise ScanError("неверные аргументы scan")
    if target is None:
        raise ScanError("не указана цель scan")
    return target, min_files, rest


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in {"validate", "scan", "redact"}:
        print(USAGE, file=sys.stderr)
        return 2
    mode = argv[0]
    try:
        if mode == "scan":
            target, min_files, secrets = _parse_scan(argv[1:])
            values = load_all(secrets)
            hits, total = scan(values, target, min_files)
        else:
            values = load_all(argv[1:])
            if mode == "validate":
                print(f"OK: файлы секретов корректны ({len(argv) - 1})")
                return 0
            redact(values)
            return 0
    except ScanError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    found = {k: n for k, n in hits.items() if n}
    if found:
        detail = ", ".join(
            f"{LABELS[k.split('#')[0]]}: файлов {n}" for k, n in sorted(found.items())
        )
        print(f"FOUND: {detail} (проверено файлов: {total})")
        return 1
    print(f"CLEAN: проверено файлов: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
