"""Запуск gate: конфигурация из окружения (доверенная конфигурация области), два слушающих сокета.

- `GATE_TARGET` — `<IPv4 стенда в stand-net>:<порт манифеста>`, единственное назначение (AG-01);
- `GATE_PROXY_LISTEN` — адрес gate в `zap-net` и порт 3128; `GATE_CTL_LISTEN` — адрес gate в
`ctl-net` и порт
  3129 (оба — конкретный IPv4, не `0.0.0.0`; §28.7.1);
- `GATE_AUTH_ACTIONS` — `login=<путь> logout=<путь>` из манифеста стенда (T-030 §2; сверяет
`area_inspect`);
  не задано — POST запрещён полностью;
- `GATE_KEY_FILE` — файл секрета `gate_key` (64 hex), по умолчанию `/run/secrets/gate_key`.

Первая строка журнала — `{"ev": "ready", "boot": …}` (AG-04): `boot` создаётся при старте процесса и
возвращается в каждом ответе управления. Ошибка конфигурации — выход с кодом 2 без открытия сокетов.
"""

from __future__ import annotations

import ipaddress
import os
import re
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import FrameType

from nulltrace_gate.core import AUTH_ACTIONS, GateCore, valid_path
from nulltrace_gate.ctl import Ctl
from nulltrace_gate.netinfo import downstream_sockets, listening, peer_mac, upstream_sockets
from nulltrace_gate.proxy import Proxy, log

_KEY = re.compile(r"^[0-9a-f]{64}$")


class ConfigError(Exception):
    pass


def endpoint(value: str, name: str, *, listen: bool = False) -> tuple[str, int]:
    """`IPv4:порт` в канонической записи; для слушающих — не `0.0.0.0`."""
    host, sep, port = value.rpartition(":")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        raise ConfigError(name) from None
    if not sep or str(ip) != host or not port.isdigit() or str(int(port)) != port:
        raise ConfigError(name)
    if not 1 <= int(port) <= 65535 or ip.is_unspecified or ip.is_multicast:
        raise ConfigError(name)
    if (
        not listen
        and not (ip.is_private and not ip.is_loopback)
        and os.environ.get("GATE_TEST") != "1"
    ):
        raise ConfigError(name)
    return host, int(port)


def read_key(path: Path) -> bytes:
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        raise ConfigError("GATE_KEY_FILE") from None
    if not _KEY.match(text):
        raise ConfigError("GATE_KEY_FILE")
    return text.encode()


def auth_actions(value: str) -> dict[str, str]:
    """T-030 §2: `login=<путь> logout=<путь>` — оба действия; пусто — POST запрещён полностью."""
    if not value:
        return {}
    pairs = [item.partition("=") for item in value.split(" ")]
    actions = {name: path for name, _, path in pairs}
    if (
        len(pairs) != len(AUTH_ACTIONS)
        or set(actions) != set(AUTH_ACTIONS)
        or not all(valid_path(p) for p in actions.values())
    ):
        raise ConfigError("GATE_AUTH_ACTIONS")
    return actions


def test_connect_delay() -> Callable[[str], None] | None:
    """Только испытания (GATE-S02: остановка gate в CONNECTING): `GATE_TEST=1` и
    `GATE_TEST_CONNECT_DELAY_S` — пауза между допуском и connect(). Без `GATE_TEST=1` не
    действует."""
    raw = os.environ.get("GATE_TEST_CONNECT_DELAY_S")
    if os.environ.get("GATE_TEST") != "1" or not raw:
        return None
    delay = float(raw)
    return lambda _pid: time.sleep(delay)


def test_peer_mac() -> Callable[[str], str | None] | None:
    """Только испытания на loopback (ARP нет): `GATE_TEST=1` и `GATE_TEST_PEER_MAC` — MAC соседа
    вместо `/proc/net/arp`. Без `GATE_TEST=1` не действует."""
    raw = os.environ.get("GATE_TEST_PEER_MAC")
    if os.environ.get("GATE_TEST") != "1" or not raw:
        return None
    return lambda _ip: raw


def listen(addr: tuple[str, int]) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr)
    s.listen(64)
    return s


def main() -> None:
    try:
        target_ip, target_port = endpoint(os.environ.get("GATE_TARGET", ""), "GATE_TARGET")
        proxy_addr = endpoint(
            os.environ.get("GATE_PROXY_LISTEN", ""), "GATE_PROXY_LISTEN", listen=True
        )
        ctl_addr = endpoint(os.environ.get("GATE_CTL_LISTEN", ""), "GATE_CTL_LISTEN", listen=True)
        if proxy_addr == ctl_addr:
            raise ConfigError("GATE_CTL_LISTEN")
        actions = auth_actions(os.environ.get("GATE_AUTH_ACTIONS", ""))
        key = read_key(Path(os.environ.get("GATE_KEY_FILE", "/run/secrets/gate_key")))
    except ConfigError as e:
        print(f"gate: неверная конфигурация: {e}", file=sys.stderr)
        sys.exit(2)
    target = f"{target_ip}:{target_port}"
    core = GateCore(target, auth_actions=actions)
    proxy = Proxy(
        core, target, mac_of=test_peer_mac() or peer_mac, before_connect=test_connect_delay()
    )
    listen_proxy = f"{proxy_addr[0]}:{proxy_addr[1]}"

    def sockets() -> dict[str, int]:
        return upstream_sockets(target) | {
            "downstream_sockets": downstream_sockets(listen_proxy),
            "proxy_listening": listening(listen_proxy),
        }

    ctl = Ctl(core, key, sockets, proxy=proxy)
    p_sock, c_sock = listen(proxy_addr), listen(ctl_addr)
    stop = threading.Event()

    def on_signal(_sig: int, _frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    threads = [
        threading.Thread(target=proxy.serve, args=(p_sock, stop), daemon=True),
        threading.Thread(target=ctl.serve, args=(c_sock, stop), daemon=True),
    ]
    log(
        ev="ready",
        boot=core.boot,
        target=target,
        proxy=f"{proxy_addr[0]}:{proxy_addr[1]}",
        ctl=f"{ctl_addr[0]}:{ctl_addr[1]}",
        auth=sorted(actions),
    )
    for t in threads:
        t.start()
    stop.wait()
    p_sock.close()
    c_sock.close()


if __name__ == "__main__":
    main()
