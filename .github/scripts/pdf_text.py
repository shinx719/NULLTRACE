"""Извлечь текст PDF (pypdf, dev-зависимость backend) для проверки REQ-040 (T-020 §9).

Использование:
  uv run --project backend --frozen python .github/scripts/pdf_text.py OUTDIR FILE.pdf...
Для каждого FILE.pdf пишет OUTDIR/FILE.pdf.txt (текст всех страниц). Содержимое не печатается.
"""

from __future__ import annotations

import sys
from pathlib import Path

from pypdf import PdfReader


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name in argv[2:]:
        src = Path(name)
        reader = PdfReader(src)
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        if not text.strip():
            print(f"пустой текст: {src.name}", file=sys.stderr)
            return 1
        (out / f"{src.name}.txt").write_text(text, encoding="utf-8")
    print(f"извлечён текст PDF: {len(argv) - 2}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
