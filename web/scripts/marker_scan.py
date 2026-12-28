"""Маркерная проверка секретов тестовой сессии (T-030 §8, REQ-112).

    marker_scan.py ПОВЕРХНОСТЬ=КАТАЛОГ_ИЛИ_ФАЙЛ ... < markers.json

Маркеры — JSON `{"имя": "значение", …}` через stdin (не в аргументах). Ищутся значения в исходном
виде и в кодировках: URL (обычное и полное), base64 (все три выравнивания, обычный и URL-алфавит),
hex. Выводятся только имена маркеров и поверхностей — значения и пути файлов не печатаются.

Положительный контроль обязателен для каждой поверхности: в копию её файла подкладывается каждый
вариант каждого маркера, и тот же поиск обязан его найти. Пустая поверхность — отказ: «не найдено»
в отсутствующих данных ничего не доказывает.

Коды: 0 — маркеров нет, контроли сработали; 1 — маркер найден или контроль не сработал; 2 — ошибка.
"""

from __future__ import annotations

import base64
import json
import shutil
import sys
import tempfile
import urllib.parse
from pathlib import Path

MIN_LEN = 8  # короче — случайные совпадения


def variants(value: str) -> dict[str, bytes]:
    """Кодировка → искомые байты. base64 — часть, не зависящая от соседних байтов."""
    raw = value.encode("utf-8")
    out = {
        "raw": raw,
        "url": urllib.parse.quote(value, safe="").encode(),
        "url-form": urllib.parse.quote_plus(value).encode(),
        "url-full": "".join(f"%{b:02X}" for b in raw).encode(),
        "hex": raw.hex().encode(),
    }
    for shift in range(3):
        encoded = base64.b64encode(b"\0" * shift + raw)
        start = {0: 0, 1: 2, 2: 3}[shift]
        end = len(encoded) - {0: 0, 1: 3, 2: 2}[(shift + len(raw)) % 3]
        out[f"base64-{shift}"] = encoded[start:end]
        out[f"base64url-{shift}"] = encoded[start:end].translate(bytes.maketrans(b"+/", b"-_"))
    return out


def files_of(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def scan(files: list[Path], markers: dict[str, str]) -> set[tuple[str, str]]:
    """Найденные (маркер, кодировка). Регистр hex и %XX не различается."""
    needles = [(name, kind, v) for name, m in markers.items() for kind, v in variants(m).items()]
    found: set[tuple[str, str]] = set()
    for file in files:
        data = file.read_bytes()
        lowered = data.lower()
        for name, kind, needle in needles:
            folded = kind in ("hex", "url-full")
            if (needle.lower() if folded else needle) in (lowered if folded else data):
                found.add((name, kind))
    return found


def control(files: list[Path], markers: dict[str, str]) -> set[tuple[str, str]]:
    """Подложить каждый вариант в копию файла поверхности; вернуть ненайденные."""
    missed: set[tuple[str, str]] = set()
    source = min(files, key=lambda p: p.stat().st_size)
    with tempfile.TemporaryDirectory(prefix="nt-marker-") as tmp:
        for name, value in markers.items():
            for kind, planted in variants(value).items():
                copy = Path(tmp) / "planted"
                shutil.copyfile(source, copy)
                with copy.open("ab") as fh:
                    fh.write(b"\n" + planted + b"\n")
                if (name, kind) not in scan([copy], {name: value}):
                    missed.add((name, kind))
    return missed


def main(argv: list[str]) -> int:
    try:
        markers = json.load(sys.stdin)
        surfaces = {name: Path(path) for name, _, path in (a.partition("=") for a in argv)}
        if not surfaces or not markers or not all(len(v) >= MIN_LEN for v in markers.values()):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        print("ОШИБКА: маркеры или поверхности не заданы", file=sys.stderr)
        return 2
    bad = 0
    for name, path in surfaces.items():
        files = [f for f in files_of(path) if f.stat().st_size]
        if not files:
            print(f"FAIL: {name}: данных нет — проверять нечего")
            bad += 1
            continue
        found, missed = scan(files, markers), control(files, markers)
        size = sum(f.stat().st_size for f in files)
        if found:
            print(f"FAIL: {name}: найдены маркеры {sorted(found)}")
        if missed:
            print(f"FAIL: {name}: положительный контроль не сработал {sorted(missed)}")
        bad += bool(found or missed)
        if not found and not missed:
            print(f"OK:   {name}: маркеров нет (файлов {len(files)}, {size} Б); контроль сработал")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
