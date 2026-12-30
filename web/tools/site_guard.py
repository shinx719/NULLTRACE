"""Проверка отслеживаемых файлов Git: настоящих внешних сайтов в репозитории нет (T-036, REQ-219).

Архитектура v0.3.0 §3.1: манифест `web-site/1` и разрешение `web-permit/1` создаёт и хранит
оператор. Отклоняются:

- любой отслеживаемый файл в `web/.sites/` (каталог оператора, он же в `.gitignore`);
- JSON-документ `web-site/1`, который не проходит строгую проверку или называет имя вне `.test`;
- любой JSON-документ `web-permit/1`, даже с вымышленными данными: тесты строят его сами;
- файл `.json`, который не разбирается, и любой JSON, который не удалось проверить целиком.

Каждый файл индекса Git пробуется как JSON (или несколько документов подряд) в UTF-8, UTF-16 или
UTF-32, независимо от расширения: поле `schema` сравнивается **после** декодирования, поэтому
экранирование его не скрывает. Обычный текст и двоичные файлы — не JSON, они пропускаются.

Не находит: документ внутри другого текста, кода, строки JSON или архива и имя сайта в прозе или
коммите. Имена файлов и причины печатаются, содержимое — нет.

    python3 -I web/tools/site_guard.py [КОРЕНЬ]
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core" / "src"))

from nulltrace_webcore import permit, site
from nulltrace_webcore.manifest import ManifestError

OPERATOR_DIR = "web/.sites/"
FORMATS = (site.SCHEMA, permit.SCHEMA)
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_INT_DIGITS = 20
SPACE = " \t\r\n"


def tracked(root: Path) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True
    ).stdout
    return [name for name in out.decode("utf-8", "surrogateescape").split("\0") if name]


def staged(root: Path, name: str) -> bytes:
    """Содержимое из индекса: то, что попадёт в коммит, а не рабочая копия."""
    return subprocess.run(
        ["git", "-C", str(root), "cat-file", "blob", f":{name}"], capture_output=True, check=True
    ).stdout


class IncompleteError(Exception):
    """Файл похож на JSON, но проверен не целиком: это отказ, а не успех."""


def documents(data: bytes, is_json: bool) -> tuple[list[dict[str, object]], bool]:
    """Все объекты JSON с полем `schema` одного из форматов и признак повтора ключей.

    Объекты собирает сам разбор (`object_pairs_hook`), поэтому обход полон при любой вложенности и
    числе узлов; повтор ключа не скрывает прежнее значение.
    """
    found: list[dict[str, object]] = []
    repeated = False

    def collect(pairs: list[tuple[str, object]]) -> dict[str, object]:
        nonlocal repeated
        item = dict(pairs)
        repeated |= len(item) != len(pairs)
        for key, value in pairs:
            if key == "schema" and isinstance(value, str) and value in FORMATS:
                found.append({**item, "schema": value})
        return item

    def integer(text: str) -> object:
        # Длинное число int() отклоняет ошибкой, и документ выглядел бы как не-JSON.
        return int(text) if len(text) <= MAX_INT_DIGITS else text

    try:
        text = data.decode(json.detect_encoding(data))
    except UnicodeDecodeError:
        if is_json:
            raise IncompleteError from None
        return [], False
    decoder = json.JSONDecoder(object_pairs_hook=collect, parse_int=integer)
    end = len(text.rstrip(SPACE))
    pos = len(text) - len(text.lstrip(SPACE))
    if len(data) > MAX_JSON_BYTES and (is_json or text[pos : pos + 1] in ("{", "[")):
        raise IncompleteError
    while pos < end:
        try:
            _, pos = decoder.raw_decode(text, pos)
        except RecursionError:
            raise IncompleteError from None
        except ValueError:  # дальше не JSON; найденное до этого места проверяется
            if is_json:
                raise IncompleteError from None
            break
        while pos < end and text[pos] in SPACE:
            pos += 1
    return found, repeated


def problem(name: str, data: bytes) -> str | None:
    if name.startswith(OPERATOR_DIR):
        return "файл из каталога оператора"
    try:
        found, repeated = documents(data, name.lower().endswith(".json"))
    except IncompleteError:
        return "JSON не проверен целиком"
    for doc in found:
        if doc["schema"] == permit.SCHEMA:
            return "разрешение web-permit/1 в Git не хранится"
        try:
            site.parse(doc)
        except ManifestError:
            return "манифест web-site/1 не принят (допустимы только имена .test)"
    if found and repeated:
        return "манифест web-site/1 с повтором ключей"
    return None


def main(argv: list[str]) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parents[2]
    names = tracked(root)
    bad = 0
    for name in names:
        # Ссылки на подмодули содержимого не имеют; в репозитории их нет.
        reason = problem(name, b"" if name.startswith(OPERATOR_DIR) else staged(root, name))
        if reason:
            print(f"FAIL {name!r}: {reason}")
            bad += 1
    if not names:
        print("FAIL: отслеживаемых файлов нет")
        return 1
    print(f"проверено файлов: {len(names)}, отклонено: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
