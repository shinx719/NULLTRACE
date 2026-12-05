"""T-010: все базовые образы закреплены по digest и перечислены в ENVIRONMENT.md.

Проверяются все `FROM` во всех Dockerfile репозитория (включая многоэтапные сборки): ссылка
`образ[:тег]@sha256:<64 hex>`; тот же digest записан в таблице закреплённых образов
(`docs/ENVIRONMENT.md`), чтобы обновление шло только через документированную процедуру.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PINNED = re.compile(r"^FROM\s+(?P<ref>[^\s@]+@sha256:(?P<digest>[0-9a-f]{64}))(\s+AS\s+\w+)?\s*$")
SKIP = {".git", "node_modules", ".venv"}


def dockerfiles() -> list[Path]:
    return sorted(
        p
        for p in ROOT.rglob("Dockerfile*")
        if not SKIP.intersection(p.relative_to(ROOT).parts)
        and p.suffix != ".dockerignore"  # список файлов контекста, не Dockerfile
    )


def from_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip().upper().startswith("FROM ")
    ]


def test_every_from_is_pinned_by_digest() -> None:
    files = dockerfiles()
    assert len(files) >= 5  # backend, frontend, lab-runner, training-app, zap
    for path in files:
        lines = from_lines(path)
        assert lines, path
        for line in lines:
            assert PINNED.match(line), f"{path.relative_to(ROOT)}: {line}"


def test_pinned_digests_are_documented() -> None:
    environment = (ROOT / "docs" / "ENVIRONMENT.md").read_text(encoding="utf-8")
    for path in dockerfiles():
        for line in from_lines(path):
            match = PINNED.match(line)
            assert match is not None
            assert match["digest"] in environment, f"digest из {path.name} не описан"
