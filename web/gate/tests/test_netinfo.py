"""GATE-I03: сведения `/proc` для `quiesced` — недоступный, пустой или искажённый снимок даёт −1
(доказательства нет), а не «сокетов нет». Переносимо: файлы снимка во временном каталоге."""

from __future__ import annotations

from pathlib import Path

import pytest

from nulltrace_gate.netinfo import downstream_sockets, listening, upstream_sockets

HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout"
LISTEN = "   0: 0428E70A:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1 0 1 1"
UP = "   1: 1328E70A:9C40 1228E70A:1F90 01 00000000:00000000 00:00000000 00000000 1 0 2 1"
DOWN = "   2: 0428E70A:0C38 0328E70A:A000 01 00000000:00000000 00:00000000 00000000 1 0 3 1"

PROXY, STAND = "10.231.40.4:3128", "10.231.40.18:8080"


def snap(tmp_path: Path, text: str | None) -> Path:
    p = tmp_path / "tcp"
    if text is not None:
        p.write_text(text)
    return p


def test_counts_from_kernel_table(tmp_path: Path) -> None:
    p = snap(tmp_path, "\n".join([HEAD, LISTEN, UP, DOWN]) + "\n")
    assert listening(PROXY, p) == 1
    assert downstream_sockets(PROXY, p) == 1
    assert upstream_sockets(STAND, p) == {"upstream_sockets": 1, "time_wait": 0}
    idle = snap(tmp_path, HEAD + "\n")
    assert (listening(PROXY, idle), downstream_sockets(PROXY, idle)) == (0, 0)


@pytest.mark.parametrize(
    "text",
    [
        None,  # нет файла
        "",  # пустой снимок
        "\n".join([LISTEN, UP]),  # без заголовка
        "garbage\n" + LISTEN,  # иной заголовок
        HEAD + "\n   0: 0428E70A:0C38\n",  # строка короче четырёх полей
    ],
)
def test_unavailable_or_malformed_is_fail_closed(tmp_path: Path, text: str | None) -> None:
    p = snap(tmp_path, text)
    assert listening(PROXY, p) == -1
    assert downstream_sockets(PROXY, p) == -1
    assert upstream_sockets(STAND, p) == {"upstream_sockets": -1, "time_wait": -1}
