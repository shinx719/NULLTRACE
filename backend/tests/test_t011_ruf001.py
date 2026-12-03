"""T-011: правило RUF001 включено и действительно обнаруживает подмену символов.

Положительный контроль: синтетическая строка с кириллической «а» внутри латинского слова должна
давать RUF001 при конфигурации проекта; обычный русский текст в непроверяемом каталоге — тоже
(исключения точечные, кириллица глобально не разрешена); символы формул разрешены.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def ruf001(tmp_path: Path, source: str) -> list[str]:
    target = tmp_path / "probe.py"
    target.write_text(source, encoding="utf-8")
    result = subprocess.run(  # noqa: S603 - фиксированная команда, локальный файл
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--config",
            str(BACKEND / "pyproject.toml"),
            "--select",
            "RUF001",
            "--output-format",
            "json",
            "--no-cache",
            str(target),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return [e["code"] for e in json.loads(result.stdout)]


def test_homoglyph_in_latin_word_is_detected(tmp_path: Path) -> None:
    # Кириллическая «а» (U+0430) в латинском слове. Символы собираются через chr(), чтобы сам
    # тест не содержал подмены.
    assert ruf001(tmp_path, f'VALUE = "p{chr(0x430)}ssword"\n') == ["RUF001"]


def test_cyrillic_lookalikes_are_not_allowed_globally(tmp_path: Path) -> None:
    # Предлог «с» (U+0441) вне каталогов текстов и без noqa обнаруживается.
    assert ruf001(tmp_path, f'TEXT = "Цель {chr(0x441)} таким именем"\n') == ["RUF001"]


def test_formula_symbols_are_allowed(tmp_path: Path) -> None:
    formula = f"|B {chr(0x222A)} C|, |C| {chr(0x2212)} |B|"
    assert ruf001(tmp_path, f'FORMULA = "{formula}"\n') == []


def test_plain_ascii_is_clean(tmp_path: Path) -> None:
    assert ruf001(tmp_path, 'VALUE = "password"\n') == []
