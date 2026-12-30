"""Проверка отслеживаемых файлов Git: настоящих внешних сайтов в репозитории нет (T-036, REQ-219).

Архитектура v0.3.0 §3.1: манифест `web-site/1` и разрешение `web-permit/1` создаёт и хранит
оператор. Отклоняются:

- любой отслеживаемый файл в `web/.sites/` (каталог оператора, он же в `.gitignore`);
- JSON-документ `web-site/1`, который не проходит строгую проверку или называет имя вне `.test`;
- любой JSON-документ `web-permit/1`, даже с вымышленными данными: тесты строят его сами;
- файл `.json`, который называет один из этих форматов, но не разбирается.

Проверяется содержимое индекса Git целым документом, независимо от расширения. Имя сайта в прозе,
коде или коммите эта проверка не находит. Имена файлов и причины печатаются, содержимое — нет.

    python3 -I web/tools/site_guard.py [КОРЕНЬ]
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core" / "src"))

from nulltrace_webcore import permit, site
from nulltrace_webcore.manifest import ManifestError, loads

OPERATOR_DIR = "web/.sites/"
FORMATS = (site.SCHEMA, permit.SCHEMA)
MAX_NODES = 100_000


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


def documents(value: object) -> Iterator[dict[str, object]]:
    """Все объекты JSON с полем `schema` одного из форматов, на любой глубине."""
    queue, seen = [value], 0
    while queue:
        item = queue.pop()
        seen += 1
        if seen > MAX_NODES:
            raise ManifestError("документ слишком велик")
        if isinstance(item, dict):
            if item.get("schema") in FORMATS:
                yield item
            queue.extend(item.values())
        elif isinstance(item, list):
            queue.extend(item)


def problem(name: str, data: bytes) -> str | None:
    if name.startswith(OPERATOR_DIR):
        return "файл из каталога оператора"
    is_json = name.endswith(".json")
    named = any(f.encode() in data for f in FORMATS)
    if not (is_json or named):
        return None
    try:
        found = list(documents(loads(data.decode("utf-8"))))
    except (ManifestError, UnicodeDecodeError):
        return "назван формат внешнего сайта, но JSON не разобран" if is_json and named else None
    for doc in found:
        if doc["schema"] == permit.SCHEMA:
            return "разрешение web-permit/1 в Git не хранится"
        try:
            site.parse(doc)
        except ManifestError:
            return "манифест web-site/1 не принят (допустимы только имена .test)"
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
