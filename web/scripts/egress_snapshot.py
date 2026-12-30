"""Снимок сетевого состояния машины и строгая сверка с исходным (T-037, REQ-212).

    python3 -I web/scripts/egress_snapshot.py --out каталог    # только чтение; нужен root

Допустимо лишь то, что принадлежит стенду **по точной идентичности**: полный ID сети или
контейнера, имя
и индекс интерфейса, адрес. Совпадение подстроки или префикса ничего не доказывает. Исчезновение
любой
строки, новая политика, sysctl, таблица или цепочка - всегда расхождение.

В публикуемом виде (`publish`) имена и идентификаторы посторонних объектов заменены псевдонимами.
Они
одинаковы во всех снимках с одним файлом соли; сама соль не публикуется.
"""

import argparse
import collections
import hashlib
import itertools
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

Snapshot = dict[str, list[str]]
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
# Меняются сами по себе и настройками не являются.
VOLATILE = {"netfilter/nf_conntrack_count"}
SECRET = ("/stable_secret", "/tcp_fastopen_key")  # ключи ядра: не читаем вовсе
# Модули, которые ядро загружает само для правила `log group` и для veth. Настройками не являются.
MODULES = {"nft_log", "nfnetlink_log", "veth"}
IPTABLES_TABLES = {"filter", "nat", "raw", "mangle", "security"}


@dataclass
class Own:
    """Ресурсы стенда. Пополняется только по факту создания, значениями, прочитанными из ядра и
    Docker."""

    networks: set[str] = field(default_factory=set)  # полные ID
    containers: set[str] = field(default_factory=set)  # полные ID
    interfaces: dict[str, int] = field(default_factory=dict)  # имя -> ifindex
    addresses: set[str] = field(default_factory=set)  # адреса и подсети, как их печатает iptables


def _run(*args: str) -> str:
    done = subprocess.run(
        args, capture_output=True, text=True, timeout=30,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC"},
    )  # fmt: skip
    if done.returncode:
        raise RuntimeError(f"снимок: {args[0]} {args[1:3]}: {done.stderr.strip()[:200]}")
    return done.stdout


def _sysctl() -> list[str]:
    """Все настройки сети, а не выбранный список: заранее неизвестно, что именно изменится."""
    root = Path("/proc/sys/net")
    out = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        name = path.relative_to(root).as_posix()
        if name in VOLATILE or name.endswith(SECRET):
            continue
        try:
            value = " ".join(path.read_text().split())
        except OSError as error:
            value = f"<не читается: {error.errno}>"
        out.append(f"{name} = {value}")
    return out


def nft_objects(text: str) -> tuple[list[str], list[str]]:
    """Таблицы и цепочки - все; правила - только вне таблиц iptables (те сверяются отдельно)."""
    shape, rules = [], []
    for item in json.loads(text)["nftables"]:
        kind, body = next(iter(item.items()))
        if kind == "metainfo":
            continue
        clean = json.dumps(_strip(body), sort_keys=True, ensure_ascii=False)
        table = body.get("table", body.get("name"))
        if kind in ("table", "chain"):
            shape.append(f"{kind} {clean}")
        elif not (body.get("family") in ("ip", "ip6") and table in IPTABLES_TABLES):
            rules.append(f"{kind} {clean}")
    return sorted(shape), rules


def _strip(value: object) -> object:
    if isinstance(value, dict):
        skip = {"handle", "expires"}
        return {
            k: (None if k == "counter" and isinstance(v, dict) else _strip(v))
            for k, v in value.items()
            if k not in skip
        }
    return [_strip(v) for v in value] if isinstance(value, list) else value


def iptables(text: str) -> list[str]:
    """Каждая строка - с именем таблицы; счётчики убраны, политики остаются."""
    table, out = "", []
    for line in text.splitlines():
        if line.startswith("*"):
            table = line[1:]
            out.append(f"{table}: таблица")
        elif line and not line.startswith("#") and line != "COMMIT":
            out.append(f"{table}: " + re.sub(r" ?\[\d+:\d+\]", "", line).strip())
    return out


def collect() -> Snapshot:
    """Полный снимок. Любая ошибка чтения - исключение: неполный снимок ничего не подтверждает."""
    shape, rules = nft_objects(_run("nft", "-j", "list", "ruleset"))
    links = json.loads(_run("ip", "-j", "-d", "link", "show"))
    names = {x["ifindex"]: x["ifname"] for x in links}
    interfaces = [
        json.dumps(
            {
                "name": x["ifname"], "index": x["ifindex"], "master": x.get("master"),
                "kind": x.get("linkinfo", {}).get("info_kind"),
                "peer": "снаружи" if "link_netnsid" in x else names.get(x.get("link_index")),
                "up": "UP" in x["flags"], "mtu": x["mtu"],
            },
            ensure_ascii=False,
        )
        for x in links
    ]  # fmt: skip
    networks = _run(
        *DOCKER, "network", "ls", "--no-trunc", "--format", "{{.ID}} {{.Name}} {{.Driver}}"
    )
    containers = _run(
        *DOCKER, "ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}} {{.State}} {{.Image}}"
    )
    return {
        "машина": [
            "boot_id " + Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "ядро " + os.uname().release,
            "docker " + _run(*DOCKER, "version", "--format", "{{.Server.Version}}").strip(),
            "демон " + _run(*DOCKER, "info", "--format", "{{.ID}}").strip(),
        ],
        "sysctl": _sysctl(),
        "iptables": iptables(_run("iptables-save")),
        "ip6tables": iptables(_run("ip6tables-save")),
        "nft: таблицы и цепочки": shape,
        "nft: остальное": rules,
        "маршруты IPv4": _routes("-4"),
        "маршруты IPv6": _routes("-6"),
        "правила маршрутизации": _run("ip", "-4", "rule").splitlines()
        + _run("ip", "-6", "rule").splitlines(),
        "адреса": _addresses(),
        "интерфейсы": sorted(interfaces),
        "сети Docker": sorted(networks.splitlines()),
        "контейнеры": sorted(containers.splitlines()),
        "модули": sorted(x.split()[0] for x in Path("/proc/modules").read_text().splitlines()),
    }


def _routes(family: str) -> list[str]:
    text = _run("ip", family, "route", "show", "table", "all")
    return [re.sub(r" expires \S+", "", x).strip() for x in text.splitlines()]


def _addresses() -> list[str]:
    out = []
    for item in json.loads(_run("ip", "-j", "addr", "show")):
        for a in item["addr_info"]:
            out.append(f"{item['ifname']} {a['local']}/{a['prefixlen']} {a['scope']}")
    return sorted(out)


# --- Сверка: чистые функции


def _own_rule(line: str, own: Own) -> bool:
    """Правило iptables: КАЖДЫЙ названный в нём интерфейс и адрес - свой, и хотя бы один назван."""
    body = line.partition(": ")[2]
    if not body.startswith("-A "):
        return False
    words, named = shlex.split(body), []
    for word, value in itertools.pairwise(words):
        if word in ("-i", "-o", "--in-interface", "--out-interface"):
            named.append(value in own.interfaces)
        elif word in ("-s", "-d", "--to-destination", "--to-source"):
            named.append(value in own.addresses)
    return bool(named) and all(named)


def _own_route(line: str, own: Own) -> bool:
    words = line.split()
    devices = [v for w, v in itertools.pairwise(words) if w == "dev"]
    return len(devices) == 1 and devices[0] in own.interfaces and " via " not in line


def _own_interface(line: str, own: Own) -> bool:
    item = json.loads(line)
    if own.interfaces.get(item["name"]) != item["index"]:
        return False
    return item["master"] is None or item["master"] in own.interfaces


def _own_sysctl(line: str, own: Own) -> bool:
    match = re.match(r"(?:ipv4|ipv6)/(?:conf|neigh)/([^/]+)/", line)
    return bool(match) and match[1] in own.interfaces


def _allowed(section: str, line: str, own: Own) -> bool:
    if section in ("iptables", "ip6tables"):
        return _own_rule(line, own)
    if section in ("маршруты IPv4", "маршруты IPv6"):
        return _own_route(line, own)
    if section == "интерфейсы":
        return _own_interface(line, own)
    if section == "адреса":
        return line.split()[0] in own.interfaces
    if section == "sysctl":
        return _own_sysctl(line, own)
    if section == "сети Docker":
        return line.split()[0] in own.networks
    if section == "контейнеры":
        return line.split()[0] in own.containers
    return section == "модули" and line in MODULES


def differences(before: Snapshot, now: Snapshot, own: Own) -> list[str]:
    """Всё, что не объяснено собственными ресурсами. Пустой список - расхождений нет."""
    if set(before) != set(now):
        return ["состав снимка изменился"]
    found = []
    for section in before:
        old, new = collections.Counter(before[section]), collections.Counter(now[section])
        found += [f"{section}: исчезло: {x}" for x in (old - new).elements()]
        found += [
            f"{section}: появилось: {x}"
            for x in (new - old).elements()
            if not _allowed(section, x, own)
        ]
    return found


# --- Публикация


def _cleaner(snapshot: Snapshot, salt: bytes, keep: set[str]) -> Callable[[str], str]:
    """Посторонние имена, идентификаторы и адреса - псевдонимами; значения настроек остаются."""

    def alias(kind: str, value: str) -> str:
        if value in keep:
            return value
        return f"<{kind}-{hashlib.sha256(salt + value.encode()).hexdigest()[:8]}>"

    names: dict[str, str] = {}
    for line in snapshot["сети Docker"]:
        ident, name, _ = line.split(" ", 2)
        names[ident] = alias("сеть", ident)
        if name not in ("bridge", "host", "none"):
            names[name] = alias("сеть", name)
    for line in snapshot["контейнеры"]:
        ident, name, _, image = line.split(" ", 3)
        names |= {ident: alias("контейнер", ident), name: alias("контейнер", name)}
        names[image] = alias("образ", image)
    for line in snapshot["интерфейсы"]:
        name = json.loads(line)["name"]
        if name not in ("lo", "eth0", "docker0"):
            names[name] = alias("интерфейс", name)
    for line in snapshot["машина"]:
        kind, _, value = line.partition(" ")
        if kind in ("boot_id", "демон"):
            names[value] = alias(kind, value)
    known = sorted((n for n in names if n not in keep), key=len, reverse=True)
    whole = re.compile("|".join(rf"(?<![\w.-]){re.escape(n)}(?![\w-])" for n in known) or r"(?!)")
    v4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
    v6 = re.compile(
        r"(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}(?::?[0-9a-f]{1,4})+(?![\w:])|fe80::[0-9a-f:]+"
    )
    mac = re.compile(r"(?<![\w:])[0-9a-f]{2}(?::[0-9a-f]{2}){5}(?![\w:])")

    def clean(line: str) -> str:
        line = whole.sub(lambda m: names[m[0]], line)
        line = mac.sub(lambda m: alias("mac", m[0]), line)
        line = v6.sub(lambda m: alias("ip6", m[0]), line)
        return v4.sub(lambda m: m[0] if _public_constant(m[0]) else alias("ip", m[0]), line)

    return clean


def publish(snapshot: Snapshot, salt: bytes, keep: set[str] = frozenset()) -> Snapshot:
    clean = _cleaner(snapshot, salt, keep)
    return {
        section: lines if section == "модули" else [clean(x) for x in lines]
        for section, lines in snapshot.items()
    }


def alias_lines(lines: list[str], snapshot: Snapshot, salt: bytes, keep: set[str]) -> list[str]:
    """Те же псевдонимы для отдельных строк, например списка отличий."""
    return [_cleaner(snapshot, salt, keep)(x) for x in lines]


def _public_constant(address: str) -> bool:
    return address.startswith(("127.", "0.", "255.", "224.", "203.0.113."))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="каталог для снимка; создаётся закрытым")
    parser.add_argument("--salt", help="файл соли прежнего снимка, чтобы псевдонимы совпали")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    salt = Path(args.salt).read_bytes() if args.salt else secrets.token_bytes(32)
    (out / "salt.private").write_bytes(salt)
    (out / "salt.private").chmod(0o600)
    first = collect()
    time.sleep(3)
    second = collect()
    changed = differences(first, second, Own())
    save = {"снят": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **publish(second, salt)}
    text = json.dumps(save, ensure_ascii=False, indent=1)
    (out / "snapshot.json").write_text(text, encoding="utf-8")
    print("состояние устойчиво" if not changed else f"состояние меняется: {len(changed)} строк")
    return bool(changed)


if __name__ == "__main__":
    sys.exit(main())
