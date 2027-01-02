"""Снимок сетевого состояния машины и строгая сверка с исходным (T-037, REQ-212).

    python3 -I web/scripts/egress_snapshot.py --out каталог --salt файл    # чтение; нужен root

Допустимо лишь то, что принадлежит стенду **по точной идентичности**: полный ID сети или
контейнера, имя
и индекс интерфейса, адрес. Совпадение подстроки или префикса ничего не доказывает. Исчезновение
любой
строки, новая политика, sysctl, таблица или цепочка - всегда расхождение.

В публикуемом виде (`Publisher`) имена и идентификаторы посторонних объектов заменены псевдонимами.
Они
одинаковы во всех снимках с одним файлом соли; сама соль не публикуется.
"""

import argparse
import collections
import functools
import hashlib
import hmac
import ipaddress
import itertools
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

Snapshot = dict[str, list[str]]
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
# Меняются сами по себе и настройками не являются.
VOLATILE = {"netfilter/nf_conntrack_count"}
SECRET = {  # ключи ядра: не читаем вовсе
    "stable_secret",
    "tcp_fastopen_key",
    "netdev_rss_key",
}
# Путь говорит о ключе. Незнакомый такой параметр останавливает снимок до чтения; эти разобраны по
# исходникам ядра и ключей не содержат. По одному на строку: соседние имена сканер секретов
# принимает за пару «ключ, значение».
SUSPECT = re.compile(r"key|secret|seed|salt|token|cookie|passw|hmac|random")
REVIEWED = {
    "ipv4/fib_multipath_hash_seed",
    "ipv4/ipfrag_secret_interval",
    "ipv4/tcp_syncookies",
    "ipv6/ip6frag_secret_interval",
    "ipv6/conf/*/seg6_require_hmac",
    "netfilter/nf_conntrack_sctp_timeout_cookie_echoed",
    "netfilter/nf_conntrack_sctp_timeout_cookie_wait",
}
# Только эти настройки публикуются значением: полный путь и точный вид. Остальные скрываются
# целиком, но их изменение видно: сверка идёт по исходным значениям, а псевдоним меняется вместе с
# ними.
OPEN = [
    (re.compile(path), re.compile(value))
    for path, value in (
        (
            r"ipv4/conf/\*/(accept_local|accept_redirects|accept_source_route|arp_accept|arp_announce"
            r"|arp_filter|arp_ignore|bc_forwarding|forwarding|log_martians|mc_forwarding"
            r"|promote_secondaries|proxy_arp|proxy_arp_pvlan|route_localnet|rp_filter"
            r"|secure_redirects|send_redirects|shared_media|src_valid_mark)"
            r"|ipv6/conf/\*/(accept_dad|accept_ra|accept_redirects|accept_source_route|addr_gen_mode"
            r"|autoconf|disable_ipv6|force_forwarding|forwarding|mc_forwarding|proxy_ndp"
            r"|use_tempaddr)"
            r"|ipv4/(ip_forward|ip_nonlocal_bind|tcp_syncookies)|ipv6/ip_nonlocal_bind"
            r"|bridge/bridge-nf-call-(arptables|ip6tables|iptables)|netfilter/nf_log_all_netns"
            r"|netfilter/nf_conntrack_(acct|checksum|events|tcp_be_liberal|tcp_loose|timestamp)",
            r"-?\d",
        ),
        (
            r"(netfilter/)?nf_conntrack_max|netfilter/nf_conntrack_(buckets|expect_max)"
            r"|netfilter/nf_conntrack_(generic|icmp|icmpv6|udp)_timeout"
            r"|netfilter/nf_conntrack_(udp_timeout_stream|tcp_timeout_[a-z_]+)"
            r"|ipv4/ip_unprivileged_port_start",
            r"\d{1,7}",
        ),
        (r"ipv4/ip_local_port_range", r"\d{1,5} \d{1,5}"),
        (r"ipv4/fib_multipath_hash_seed", r"0"),
    )
]
UNREADABLE = re.compile(r"<не читается: \d{1,3}>")
# Модули, которые ядро загружает само для правила `log group` и для veth. Настройками не являются.
MODULES = {"nft_log", "nfnetlink_log", "veth"}
# Только для стенда на одноразовой машине GitHub: эти два модуля появлялись между снимками до и
# после первого `docker start`. Допускаются один раз, на этом шаге, и только вместе с доказанной
# там же причиной, см. `egress_cause`; сами собой после уборки не исчезают.
START_MODULES = frozenset({"xt_nat", "nf_conntrack_netlink"})
START_DOCKER = "29.10.1"
FIRST_CREATE, FIRST_START = "docker create: первый узел", "docker start: первый узел"


@dataclass
class Own:
    """Ресурсы стенда. Пополняется только по факту создания, значениями, прочитанными из ядра и
    Docker."""

    networks: set[str] = field(default_factory=set)  # полные ID
    containers: set[str] = field(default_factory=set)  # полные ID
    interfaces: dict[str, int] = field(default_factory=dict)  # имя -> ifindex
    rules: dict[str, int] = field(default_factory=dict)  # строка iptables-save -> место в цепочке
    modules: set[str] = field(default_factory=set)  # допущены на `FIRST_START`, см. `admitted`


def _run(*args: str) -> str:
    done = subprocess.run(
        args, capture_output=True, text=True, timeout=30,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC"},
    )  # fmt: skip
    if done.returncode:
        raise RuntimeError(f"снимок: {args[0]} {args[1:3]}: {done.stderr.strip()[:200]}")
    return done.stdout


def strict(text: str) -> Any:
    """JSON без повторных ключей и нечисел: повтор спрятал бы первое значение от проверки."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(dict(items)) != len(items):
            raise ValueError
        return dict(items)

    def refuse(_: str) -> None:
        raise ValueError

    return json.loads(text, object_pairs_hook=pairs, parse_constant=refuse)


def general(name: str) -> str:
    """Полный путь параметра без имени интерфейса."""
    return re.sub(r"^(ipv[46]/(?:conf|neigh)/)[^/]+/", r"\1*/", name)


def keylike(name: str) -> bool:
    path = general(name)
    return path.rpartition("/")[2] in SECRET or bool(SUSPECT.search(path) and path not in REVIEWED)


def is_open(name: str, value: str) -> bool:
    """Значение этого параметра можно публиковать как есть."""
    path = general(name)
    known = any(p.fullmatch(path) and v.fullmatch(value) for p, v in OPEN)
    return known or bool(UNREADABLE.fullmatch(value))


def _sysctl(root: Path = Path("/proc/sys/net")) -> list[str]:
    """Все настройки сети, а не выбранный список: заранее неизвестно, что именно изменится."""
    out = []
    files = (Path(top) / name for top, _, names in os.walk(root) for name in names)
    for path in sorted(files):  # os.walk не падает, если интерфейс исчез во время обхода
        name = path.relative_to(root).as_posix()
        if name in VOLATILE or path.name in SECRET:
            continue
        if keylike(name):
            raise RuntimeError(f"снимок: незнакомая настройка похожа на ключ: {name}")
        try:
            value = " ".join(path.read_text().split())
        except OSError as error:
            value = f"<не читается: {error.errno}>"
        out.append(f"{name} = {value}")
    return out


def nft_objects(text: str) -> tuple[list[str], list[str]]:
    """Таблицы и цепочки; правила и прочее - в порядке ядра. Правила iptables здесь тоже есть: имя
    таблицы не доказывает, что объект создан именно iptables."""
    shape, rules = [], []
    for item in json.loads(text)["nftables"]:
        kind, body = next(iter(item.items()))
        if kind == "metainfo":
            continue
        clean = json.dumps(_strip(body), sort_keys=True, ensure_ascii=False)
        if kind in ("table", "chain"):
            shape.append(f"{kind} {clean}")
        else:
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


def settled(text: str) -> str:
    """Вывод nft без того, что меняется само. Номера правил (handle) остаются."""
    return re.sub(r'"(packets|bytes|expires)": \d+', r'"\1": 0', text)


NF_TABLES = "iptables читает nf_tables, старых таблиц нет"


def backend() -> list[str]:
    """Доказательство, что `iptables-save` печатает те же правила ядра, что и `nft`: обе программы
    собраны для nf_tables, а в старом интерфейсе ядра таблиц нет."""
    versions = [_run(x, "--version").strip() for x in ("iptables", "iptables-save")]
    old = Path("/proc/net/ip_tables_names")
    legacy = old.read_text().split() if old.exists() else []
    proven = all(x.endswith("(nf_tables)") for x in versions) and not legacy
    return [*versions, NF_TABLES if proven else "происхождение правил iptables не доказано"]


def iptables(text: str) -> list[str]:
    """Каждая строка - с именем таблицы; счётчики убраны, политики остаются. Таблица, которую
    iptables не смогла прочитать, - ошибка: вид неполон."""
    if "incompatible" in text:
        raise RuntimeError("iptables не разобрала часть таблиц nft")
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
    # Два представления одних правил читаются между двумя одинаковыми чтениями nft: иначе сравнивать
    # их по местам нельзя.
    ruleset = _run("nft", "-j", "list", "ruleset")
    v4, v6 = iptables(_run("iptables-save")), iptables(_run("ip6tables-save"))
    if settled(_run("nft", "-j", "list", "ruleset")) != settled(ruleset):
        raise RuntimeError("правила менялись во время чтения")
    shape, rules = nft_objects(ruleset)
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
            *backend(),
        ],
        "sysctl": _sysctl(),
        "iptables": v4,
        "ip6tables": v6,
        "nft: таблицы и цепочки": shape,
        "nft: правила": rules,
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


def network_rules(bridge: str, subnet: str, routed: bool) -> dict[str, int]:
    """ВСЕ правила, которые Docker 29.10.1 создаёт для сети IPv4: moby docker-v29.10.1,
    daemon/libnetwork/drivers/bridge/internal/iptabler/network.go. Строка сравнивается целиком,
    поэтому другая цепочка, отрицание, лишнее условие или другое действие - уже чужое правило.
    Число задаёт порядок правил одной сети внутри цепочки. Другая версия Docker требует своего
    списка."""
    rules = {
        f"filter: -A DOCKER ! -i {bridge} -o {bridge} -j DROP": 2,
        f"filter: -A DOCKER-BRIDGE -o {bridge} -j DOCKER": 0,
        f"filter: -A DOCKER-CT -o {bridge} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT": 0,
        f"filter: -A DOCKER-FORWARD -i {bridge} -j ACCEPT": 0,
    }
    if routed:
        rules[f"filter: -A DOCKER -o {bridge} -p icmp -j ACCEPT"] = 1
    else:
        rules[f"nat: -A POSTROUTING -s {subnet} ! -o {bridge} -j MASQUERADE"] = 0
    return rules


def port_rules(bridge: str, ip: str, ports: list[tuple[str, int]]) -> dict[str, int]:
    """Опубликованные порты в режиме routed (port.go той же версии): они вставляются перед DROP."""
    return {
        f"filter: -A DOCKER -d {ip}/32 ! -i {bridge} -o {bridge} "
        f"-p {proto} -m {proto} --dport {port} -j ACCEPT": 0
        for proto, port in ports
    }


def _misplaced(lines: list[str], own: Own) -> bool:
    """DROP сети раньше её разрешений: набор тот же, смысл другой."""
    last: dict[tuple[str, str], int] = {}
    for line in lines:
        if line in own.rules:
            words = line.split()
            place = (words[0] + words[2], words[words.index("-o" if "-o" in words else "-i") + 1])
            if own.rules[line] < last.get(place, 0):
                return True
            last[place] = own.rules[line]
    return False


VERDICTS = {"ACCEPT": "accept", "DROP": "drop"}


def _conditions(line: str) -> tuple[list[tuple], set[str], str]:
    """Условия строки iptables, имена её модулей и действие."""
    words, found, modules = line.split()[3:], [], set()
    proto, negated = "", False
    while words:
        word = words.pop(0)
        if word == "!":
            negated = True
            continue
        value, sign = words.pop(0), "!=" if negated else "=="
        negated = False
        if word == "-j":
            return found, modules, value
        if word == "-m":
            modules.add(value)
        elif word == "-p":
            proto = value
            found.append(("proto", sign, value))
        elif word == "--ctstate":
            found.append(("ct", sign, tuple(sorted(value.lower().split(",")))))
        elif word == "--dport":
            found.append((f"{proto} dport", sign, int(value)))
        else:
            key = {"-i": "iifname", "-o": "oifname", "-s": "saddr", "-d": "daddr"}[word]
            found.append((key, sign, value.removesuffix("/32")))
    raise ValueError("правило без действия")


def _native(match: dict) -> tuple:
    """Одно выражение nft в том же виде. Незнакомая форма - исключение, то есть чужое правило."""
    ((kind, left),) = match["left"].items()
    sign, right = match["op"], match["right"]
    if kind == "meta" and left == {"key": left["key"]}:
        key = {"iifname": "iifname", "oifname": "oifname", "l4proto": "proto"}[left["key"]]
    elif kind == "payload" and set(left) == {"protocol", "field"}:
        name = (left["protocol"], left["field"])
        if name in (("tcp", "dport"), ("udp", "dport")):
            key = " ".join(name)
        else:
            key = {("ip", "saddr"): "saddr", ("ip", "daddr"): "daddr", ("ip", "protocol"): "proto"}[
                name
            ]
    elif kind == "ct" and left == {"key": "state"}:
        key, sign, right = "ct", {"in": "=="}.get(sign, sign), tuple(sorted(right))
    else:
        raise ValueError(kind)
    if isinstance(right, dict):
        prefix = right["prefix"]
        right = f"{prefix['addr']}/{prefix['len']}"
    if sign not in ("==", "!=") or not isinstance(right, str | int | tuple):
        raise ValueError(sign)
    return key, sign, right


OPAQUE = {"conntrack": "ct"}  # только то, у чего в iptables-nft нет собственной формы nft


def same_rule(line: str, text: str, proven: bool = False) -> bool:
    """Правило nft - то же самое, что строка iptables-save: таблица, цепочка, каждое условие
    вместе с отрицанием, действие. Ничего сверх строки быть не может.

    Содержимого `conntrack` и `MASQUERADE` nft не показывает. Имя модуля ничего не доказывает,
    поэтому такое правило принимается лишь при `proven`: это то же правило ядра, что и строка, а
    его точные значения разобрала iptables и они совпали с ожидаемыми. Прочее непрозрачное - отказ.
    """
    try:
        body = json.loads(text.removeprefix("rule "))
        if set(body) != {"family", "table", "chain", "expr"} or not text.startswith("rule "):
            return False
        words = line.split()
        if (body["family"], body["table"] + ":", body["chain"]) != ("ip", words[0], words[2]):
            return False
        wanted, modules, target = _conditions(line)
        native, hidden, verdict = [], [], None
        for item in body["expr"]:
            ((kind, value),) = item.items()
            if verdict is not None:
                return False  # после действия ничего быть не может
            if kind == "match":
                native.append(_native(value))
            elif kind == "xt" and value == {"type": "match", "name": value["name"]}:
                if not proven or value["name"] not in modules:
                    return False
                hidden.append(OPAQUE[value["name"]])
            elif kind == "xt" and value == {"type": "target", "name": "MASQUERADE"}:
                verdict = proven and target == "MASQUERADE"
            elif kind in ("accept", "drop"):
                verdict = VERDICTS.get(target) == kind
            elif kind == "masquerade":
                verdict = value is None and target == "MASQUERADE"
            elif kind == "jump":
                verdict = value == {"target": target}
            elif kind != "counter":
                return False
    except (KeyError, ValueError, TypeError, AttributeError, IndexError):
        return False
    # Протокол nft опускает, когда его уже требует условие на порт.
    ports = {x[0].split()[0] for x in native if x[0].endswith(" dport") and x[1] == "=="}
    seen = [x[0] for x in native] + hidden
    implied = [x for x in wanted if x[:2] == ("proto", "==") and x[2] in ports and x not in native]
    rest = [x for x in wanted if x not in native and x not in implied]
    return (
        bool(verdict)
        and all(x in wanted for x in native)
        and sorted(x[0] for x in rest) == sorted(hidden)
        and len(seen) == len(set(seen))
    )


IPTABLES = ("raw", "mangle", "nat", "filter", "security")


def _unpaired(now: Snapshot, extra: list[str], own: Own) -> list[str]:
    """Оба вида сравниваются по местам: в каждой цепочке таблиц iptables правил поровну, и
    добавленное правило nft стоит на том же месте, что и повторяемая им строка. Так видно и правило,
    вписанное в обход iptables."""
    lines: dict[tuple[str, str], list[str]] = {}
    rules: dict[tuple[str, str], list[str]] = {}
    for line in now["iptables"]:
        words = line.split()
        if words[1] == "-A":
            lines.setdefault((words[0][:-1], words[2]), []).append(line)
    left = collections.Counter(extra)
    added, wrong = [], []
    for text in now["nft: правила"]:
        body = json.loads(text.partition(" ")[2])
        place = (body.get("table"), body.get("chain"))
        inside = text.startswith("rule ") and body.get("family") == "ip" and place[0] in IPTABLES
        if inside:
            rules.setdefault(place, []).append(text)
        if _take(left, text):
            if inside:
                added.append((place, len(rules[place]) - 1))
            else:
                wrong.append(text)
    proven = NF_TABLES in now["машина"]
    for place in lines.keys() | rules.keys():
        if len(lines.get(place, [])) != len(rules.get(place, [])):
            wrong.append(f"{place[0]} {place[1]}: в iptables и nft разное число правил")
    for place, n in added:
        line = lines.get(place, [])[n : n + 1]
        if not line or line[0] not in own.rules or not same_rule(line[0], rules[place][n], proven):
            wrong.append(rules[place][n])
    return wrong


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
    if section == "iptables":
        return line in own.rules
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
    return section == "модули" and (line in MODULES or line in own.modules)


def _take(left: collections.Counter, line: str) -> bool:
    if left[line] <= 0:
        return False
    left[line] -= 1
    return True


def _added(lines: list[str], extra: collections.Counter) -> list[str]:
    left = collections.Counter(extra)
    return [x for x in lines if _take(left, x)]


# Здесь порядок строк меняет смысл: первое подошедшее правило решает.
ORDERED = ("iptables", "ip6tables", "nft: правила", "правила маршрутизации")


def differences(before: Snapshot, now: Snapshot, own: Own) -> list[str]:
    """Всё, что не объяснено собственными ресурсами. Пустой список - расхождений нет."""
    if set(before) != set(now):
        return ["состав снимка изменился"]
    found = []
    for section in before:
        old, new = collections.Counter(before[section]), collections.Counter(now[section])
        extra = new - old
        wrong = [f"{section}: исчезло: {x}" for x in (old - new).elements()]
        if section == "nft: правила":
            added = _added(now[section], extra)
            wrong += [f"{section}: появилось: {x}" for x in _unpaired(now, added, own)]
        else:
            wrong += [
                f"{section}: появилось: {x}"
                for x, count in extra.items()
                if not _allowed(section, x, own) or (section == "iptables" and count > 1)
            ]
        if section == "iptables" and _misplaced(now[section], own):
            wrong.append(f"{section}: собственные правила не в том порядке")
        if section in ORDERED and not wrong:
            left = collections.Counter(extra)
            rest = [x for x in now[section] if not _take(left, x)]
            if rest != before[section]:
                wrong = [f"{section}: порядок правил изменился"]
        found += wrong
    return found


def admitted(step: str, before: Snapshot, now: Snapshot, disposable: bool) -> set[str]:
    """Модули, которые появились на единственном шаге, где это допустимо. Иначе - ничего."""
    if step != FIRST_START or disposable is not True:
        return set()
    return (set(now["модули"]) - set(before["модули"])) & START_MODULES


def absent(now: Snapshot, own: Own) -> list[str]:
    """Ожидаемые правила Docker, которых нет: список версии неверен, и сверке по нему верить
    нельзя."""
    gone = [f"допущенный модуль исчез: {x}" for x in sorted(own.modules) if x not in now["модули"]]
    return [f"нет ожидаемого правила: {x}" for x in own.rules if x not in now["iptables"]] + gone


def reordered(built: Snapshot, now: Snapshot) -> list[str]:
    """После сборки стенда правила не меняются вовсе: ни чужие, ни собственные, ни их порядок."""
    return [f"{x}: не так, как после сборки" for x in ORDERED if built[x] != now[x]]


# --- Публикация


# Словарь публикации закрыт: слова исходников стенда и выхода (они и так опубликованы) и этот
# список.
# Любое другое слово, в том числе не латиницей, может быть чужим именем и заменяется псевдонимом.
SYNTAX = """
Error response from the a an is in to of not no such file or directory found exist exists does
already use running exited created device busy operation permitted permission denied invalid
argument syntax unexpected could cannot failed failure timeout expired element refused connection
reset resource unavailable temporarily overlaps with other one on this pool space daemon API CLI
bridge host null local default via dev proto kernel scope link src metric table main broadcast
anycast multicast unreachable prohibit blackhole pref medium low high dhcp ra static linkdown
onlink error mtu global from all lookup lo eth0 docker0 veth dummy tun ipv4 ipv6 ip ip6 inet arp
netdev filter nat raw mangle security INPUT OUTPUT FORWARD PREROUTING POSTROUTING DOCKER USER
BRIDGE CT INTERNAL ISOLATION STAGE INGRESS ACCEPT DROP REJECT RETURN MASQUERADE DNAT SNAT LOG
MARK RELATED ESTABLISHED NEW INVALID LOCAL tcp udp icmp icmpv6 dport sport conntrack ctstate
ctorigdst addrtype dst type limit mark comment family chain hook prio policy accept drop expr
match left right op payload protocol field saddr daddr iifname oifname l4proto state prefix addr
len xt target jump goto return masquerade handle position input output forward prerouting
postrouting set map flags timeout interval elem rule counter verdict cubic reno bbr fq_codel
pfifo_fast fq noqueue NONE none azure generic microsoft standard WSL2 v0 utility iproute2 libbpf
nf_tables legacy ubuntu24 """
KINDS = "сеть|контейнер|образ|интерфейс|boot_id|демон|id|mac|ip|ip6|текст|слово|модуль|число"
# Имена модулей ядра, которые публикуются как есть: точный список, а не приставка. Это не список
# допустимых изменений (`MODULES`): тот решает, что считать отличием, и сверяет исходные имена.
OPEN_MODULES = set(
    """br_netfilter bridge ip6_tables ip6table_filter ip6table_nat ip6table_raw ip_set ip_tables
    iptable_filter iptable_nat iptable_raw llc nf_conntrack nf_conntrack_netlink nf_defrag_ipv4
    nf_defrag_ipv6 nf_log_syslog nf_nat nf_reject_ipv4 nf_reject_ipv6 nf_tables nfnetlink
    nfnetlink_log nft_chain_nat nft_compat nft_counter nft_ct nft_limit nft_log nft_masq nft_nat
    nft_redir nft_reject nft_reject_inet nft_reject_ipv4 nft_reject_ipv6 overlay stp tap tun veth
    x_tables xt_LOG xt_MASQUERADE xt_addrtype xt_comment xt_conntrack xt_mark xt_nat xt_owner xt_set
    xt_tcpudp""".split()  # noqa: SIM905
)
ADDRESS = r"(?<![\w.])[0-9a-fA-F:.]*[0-9a-fA-F:](?!\w)"


# Похоже на ключ в любой записи: группы через «:» или «-» (в том числе частично скрытые), длинный
# ряд чисел, длинное число, base64. Скрывается целиком: разбор по кускам и привёл к инциденту.
_GROUP = r"(?:[0-9a-fA-F]{2,8}|<\w+-[0-9a-f]{8}>)"
_B64 = r"[A-Za-z0-9+/_-]"
KEYLIKE = re.compile(
    rf"(?<![\w<:-]){_GROUP}(?P<sep>[:-]){_GROUP}(?:(?P=sep){_GROUP}){{2,}}(?![\w:])"
    r"|(?<![\w.])\d{1,20}(?: \d{1,20}){8,}(?![\w.])|\d{21,}"
    rf"|(?<![\w+/=-])(?={_B64}*\d)(?={_B64}*[A-Z])(?={_B64}*[a-z]){_B64}{{32,}}=*"
)
ALIAS = re.compile(rf"<(?:{KINDS})-[0-9a-f]{{8}}>")


def _key_in(text: str, own: set[str]) -> re.Match[str] | None:
    """Адрес IPv6 без сокращений выглядит так же, но ключом не является; одни псевдонимы и свои
    имена тоже."""
    for match in KEYLIKE.finditer(text):
        if match[0] in own:
            continue
        try:
            ipaddress.ip_address(match[0])
        except ValueError:
            if re.search(r"\w", ALIAS.sub("", match[0])):
                return match
    return None


@functools.cache
def vocabulary() -> set[str]:
    here = Path(__file__).resolve().parent
    names = ("cause", "check", "final", "flows", "host", "publish", "snapshot", "verdict")
    text = "".join((here / f"egress_{n}.py").read_text(encoding="utf-8") for n in names)
    return {x.lower() for x in re.findall(r"\w+", text)}


class Publisher:
    """Замена посторонних имён, идентификаторов и адресов псевдонимами. Значения настроек остаются.

    Публикуется только то, что проходит через `line`, `tree` или `publish`. Имена накапливаются
    из ВСЕХ снимков; имя, которого не было ни в одном, скроет закрытый словарь. `keep` -
    собственные имена стенда. Соль псевдонимов нигде не публикуется."""

    def __init__(self, salt: bytes, keep: Callable[[], set[str]] = set) -> None:
        self.salt, self.keep = salt, keep
        self.names: dict[str, str] = {}
        self.known = vocabulary()

    def alias(self, kind: str, value: str) -> str:
        if value in self.keep():
            return value
        digest = hashlib.sha256(self.salt + value.encode("utf-8", "surrogatepass")).hexdigest()
        return f"<{kind}-{digest[:8]}>"

    def stamp(self, snapshot: Snapshot) -> str:
        """Отпечаток исходного снимка с ключом, который нигде не публикуется."""
        text = json.dumps(snapshot, sort_keys=True, ensure_ascii=False)
        data = text.encode("utf-8", "surrogatepass")
        return "k" + hmac.new(self.salt, data, hashlib.sha256).hexdigest()[:11]

    def learn(self, snapshot: Snapshot) -> None:
        def add(kind: str, *values: str) -> None:
            for value in values:
                if value not in ("lo", "eth0", "docker0", "bridge", "host", "none"):
                    self.names[value] = kind

        for line in snapshot["сети Docker"]:
            add("сеть", *line.split(" ", 2)[:2])
        for line in snapshot["контейнеры"]:
            ident, name, _, image = line.split(" ", 3)
            add("контейнер", ident, name)
            add("образ", image)
        for line in snapshot["интерфейсы"]:
            add("интерфейс", json.loads(line)["name"])
        for line in snapshot["машина"]:
            kind, _, value = line.partition(" ")
            if kind in ("boot_id", "демон"):
                add(kind, value)

    def line(self, text: str) -> str:
        """Одна строка любого происхождения, в том числе вывод чужой программы."""
        keep = self.keep()
        names = sorted((n for n in self.names if n not in keep), key=len, reverse=True)
        if names:
            whole = "|".join(re.escape(n) for n in names)
            text = re.sub(
                rf"(?<![\w.-])(?:{whole})(?![\w-])",
                lambda m: self.alias(self.names[m[0]], m[0]),
                text,
            )
        # Комментарий к правилу пишет его автор: чужой текст целиком.
        note = r'(--comment )("(?:[^"\\]|\\.)*"|\S+)'
        text = re.sub(note, lambda m: m[1] + self.alias("текст", m[2]), text)
        hexes = r"(?<![\w-])(?:[0-9a-f]{12,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?!\w)"
        text = re.sub(hexes, lambda m: self.alias("id", m[0]), text)
        mac = r"(?<![\w:])[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}(?![\w:])"
        text = re.sub(mac, lambda m: self.alias("mac", m[0]), text)
        while found := _key_in(text, keep):
            text = text[: found.start()] + self.alias("слово", found[0]) + text[found.end() :]
        text = re.sub(ADDRESS, self._address, text)
        own = "|".join(re.escape(x) for x in sorted(keep, key=len, reverse=True)) or r"(?!)"
        # Готовые псевдонимы, свои имена и открытые адреса - как есть; остальное - по словарю.
        parts = re.compile(
            rf"(?P<done><(?:{KINDS})-[0-9a-f]{{8}}>|(?<![\w-])(?:{own})(?![\w-]))"
            rf"|(?P<address>{ADDRESS})|(?P<word>\w+)|(?P<odd>[^\x20-\x7e«»–—…])"
        )
        shown = parts.sub(self._part, text)
        # Что контроль всё равно отвергнет, скрывается целиком: иначе пропал бы весь прогон.
        return shown if closed(shown, keep) else self.alias("текст", shown)

    def _part(self, match: re.Match[str]) -> str:
        value = match[0]
        if match["done"]:
            return value
        if match["odd"]:
            return "?"
        if match["address"]:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                return re.sub(r"\w+", self._word, value)
            return value
        return self._word(match)

    def _word(self, match: re.Match[str]) -> str:
        value = match[0]
        if re.fullmatch(r"[0-9]+", value):
            return (
                value
                if len(value) < 7 or re.fullmatch(r"20[0-9]{6}", value)
                else self.alias("число", value)
            )
        plain = value.lower() in self.known or re.fullmatch(
            r"[0-9]{1,6}(?:ms|s)|0x[0-9a-f]{1,4}", value
        )
        return value if plain else self.alias("слово", value)

    def _address(self, match: re.Match[str]) -> str:
        """Адрес распознаёт `ipaddress`, а не образец: любая законная запись, в том числе сжатая."""
        text = match[0]
        head = text[: len(text) - len(text.lstrip(":"))] if not text.startswith("::") else ""
        body = text[len(head) :]
        tail = ""
        if body.endswith(":") and not body.endswith("::"):
            body, tail = body[:-1], ":"
        try:
            address = ipaddress.ip_address(body)
        except ValueError:  # не адрес целиком: «адрес:порт» или приписанное спереди поле
            v4 = r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"
            return re.sub(v4, self._address, text) if text != match.string else text
        kind = "ip" if address.version == 4 else "ip6"
        value = body if _public_constant(address) else self.alias(kind, str(address))
        return head + value + tail

    def _setting(self, line: str) -> str:
        """sysctl: имя ключа задаёт ядро, кроме имени интерфейса внутри него."""
        key, _, value = line.partition(" = ")
        parts = key.split("/")
        for i, part in enumerate(parts):
            named = i == 2 and parts[1] in ("conf", "neigh") and part not in ("all", "default")
            if named or not re.fullmatch(r"[a-z0-9_-]+", part):
                parts[i] = self.alias("интерфейс", part) if part not in KERNEL_LINKS else part
        shown = value if is_open(key, value) else self.alias("слово", value)  # целиком, не частями
        return "/".join(parts) + " = " + shown

    def publish(self, snapshot: Snapshot) -> Snapshot:
        self.learn(snapshot)
        out: Snapshot = {}
        for section, lines in snapshot.items():
            if section == "sysctl":
                out[section] = [self._setting(x) for x in lines]
            elif section == "модули":
                out[section] = [x if x in OPEN_MODULES else self.alias("модуль", x) for x in lines]
            elif section == "интерфейсы":
                out[section] = [self._json(x) for x in lines]
            elif section.startswith("nft"):
                out[section] = [
                    self._nft(kind, body) for kind, _, body in (x.partition(" ") for x in lines)
                ]
            else:
                out[section] = [self.line(x) for x in lines]
        return out

    def _nft(self, kind: str, body: str) -> str:
        """Объект nft незнакомой формы скрывается целиком: разбирать его по словам нельзя."""
        line = self.line(kind) + " "
        shown = line + self._json(body)
        return shown if shape(shown, self.keep()) else line + self.alias("текст", body)

    def _json(self, text: str) -> str:
        def number(digits: str) -> int | str:
            return int(digits) if len(digits) < 7 else self.alias("число", digits)

        return json.dumps(self.tree(json.loads(text, parse_int=number)), ensure_ascii=False)

    def tree(self, value: object, key: str = "") -> object:
        """Строки и ключи внутри JSON. Комментарий правила - чужой текст, даже из знакомых слов."""
        if isinstance(value, dict):
            return {self.line(str(k)): self.tree(v, str(k)) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [self.tree(v, key) for v in value]
        if isinstance(value, str):
            return self.alias("текст", value) if key == "comment" else self.line(value)
        return value

    def guard(self) -> None:
        """Необработанная ошибка в любом потоке печатается без трассировки и только через
        словарь."""

        def show(kind: type[BaseException] | None, error: BaseException | None) -> None:
            name = kind.__name__ if kind else "?"
            text = self.line(f"{name}: {error}")
            if not closed(text, self.keep()):
                text = "текст скрыт: не прошёл контроль"
            print("ОШИБКА:", text, file=sys.stderr, flush=True)

        sys.excepthook = lambda kind, error, _: show(kind, error)
        threading.excepthook = lambda args: show(args.exc_type, args.exc_value)
        sys.unraisablehook = lambda args: show(args.exc_type, args.exc_value)


KERNEL_LINKS = ("lo", "eth0", "docker0")
OPEN_NETS = [
    ipaddress.ip_network(x)
    for x in ("127.0.0.0/8", "0.0.0.0/32", "224.0.0.0/4", "255.0.0.0/8", "203.0.113.0/24")
] + [ipaddress.ip_network(x) for x in ("::/127", "2001:db8::/32", "ff00::/8", "fe80::/128")]


def _public_constant(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(address in net for net in OPEN_NETS if net.version == address.version)


TRACES = (
    re.compile(r"(?<!\w)(?=[0-9]*[a-fA-F])[0-9a-fA-F]{12,}(?!\w)"),
    re.compile(r"\bgh[a-z]_\w{20}|github_pat_|PRIVATE KEY|[\w.+-]+@[\w-]+\.\w"),
)


def without(text: str, own: set[str]) -> str:
    """Текст без собственных имён стенда и готовых псевдонимов."""
    names = "|".join(re.escape(x) for x in sorted(own, key=len, reverse=True)) or "(?!)"
    return ALIAS.sub(" ", re.sub(rf"(?<![\w-])(?:{names})(?![\w-])", " ", text))


SERIES = 20  # знаков подряд: 64 бита ключа сюда не помещаются


def closed(text: object, own: set[str]) -> bool:
    """Строка состоит только из открытых слов, коротких чисел, открытых адресов, псевдонимов и
    собственных имён стенда. Проверяет готовый текст и не знает, как он получен."""
    if not isinstance(text, str) or len(text) > 20000 or _key_in(text, own):
        return False
    clean = without(text, own)
    if any(x.search(clean) for x in TRACES) or re.search(r"[^\x20-\x7e\u0400-\u04ff«»–—…]", clean):
        return False
    for found in re.finditer(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*::?[0-9a-fA-F:.]*", clean):
        try:
            address = ipaddress.ip_address(
                found[0].strip(":") if "::" not in found[0] else found[0]
            )
        except ValueError:
            continue  # не адрес: решает словарь
        if not _public_constant(address):
            return False
        clean = clean.replace(found[0], " " * len(found[0]), 1)
    # Ключ, разбитый на короткие числа, остаётся ключом: длина ряда чисел подряд ограничена.
    series = re.finditer(r"(?:0x)?\d\w*(?:[^\w]+\d\w*)*", clean)
    if any(len(re.sub(r"\W", "", x[0])) > SERIES for x in series):
        return False
    number = r"\d{1,6}|20\d{6}|\d{1,6}(?:ms|s)|0x[0-9a-f]{1,4}"
    known = vocabulary()
    return all(w.lower() in known or re.fullmatch(number, w) for w in re.findall(r"\w+", clean))


FAMILY = ("ip", "ip6", "inet", "arp", "bridge", "netdev")
FIELDS = {  # выражение nft -> его точные поля и допустимые значения
    "payload": {
        "protocol": ("ip", "ip6", "tcp", "udp", "icmp", "icmpv6"),
        "field": ("saddr", "daddr", "protocol", "nexthdr", "sport", "dport", "type"),
    },
    "meta": {"key": ("iifname", "oifname", "l4proto", "nfproto", "mark")},
    "ct": {"key": ("state", "status", "mark")},
}
BARE = ("accept", "drop", "return", "counter", "masquerade")


def shape(line: str, own: set[str]) -> bool:
    """`вид {JSON}` - таблица, цепочка или правило nft точной формы: каждое поле и его тип."""

    def short(value: object, high: int, low: int = 0) -> bool:
        return type(value) is int and low <= value <= high

    def name(value: object) -> bool:
        return isinstance(value, str) and 0 < len(value) <= 80 and closed(value, own)

    def left(value: Any) -> bool:
        ((kind, body),) = value.items()
        fields = FIELDS[kind]
        return body.keys() == fields.keys() and all(body[k] in v for k, v in fields.items())

    def right(value: Any) -> bool:
        if isinstance(value, list):
            return len(value) <= 16 and all(name(x) or short(x, 65535) for x in value)
        if isinstance(value, dict):
            ((kind, body),) = value.items()
            if kind == "set":
                return isinstance(body, list) and right(body)
            fine = kind == "prefix" and body.keys() == {"addr", "len"}
            return fine and name(body["addr"]) and short(body["len"], 128)
        return name(value) or short(value, 65535)

    def step(value: Any) -> bool:
        ((kind, body),) = value.items()
        if kind in BARE:
            return body is None
        if kind in ("jump", "goto"):
            return body.keys() == {"target"} and name(body["target"])
        if kind == "xt":
            known = body["type"] in ("match", "target", "watcher")
            return body.keys() == {"type", "name"} and known and name(body["name"])
        fine = kind == "match" and body.keys() == {"op", "left", "right"}
        return (
            fine
            and body["op"] in ("==", "!=", "in")
            and left(body["left"])
            and right(body["right"])
        )

    try:
        kind, _, text = line.partition(" ")
        body = json.loads(text)
        if body.pop("family") not in FAMILY:
            return False
        if kind == "table":
            return body.keys() == {"name"} and name(body["name"])
        if not name(body.pop("table")):
            return False
        if kind == "rule":
            steps = body.pop("expr")
            fine = isinstance(steps, list) and len(steps) <= 32 and all(map(step, steps))
            return fine and body.keys() == {"chain"} and name(body["chain"])
        if kind != "chain" or not name(body.pop("name")):
            return False
        return not body or (
            body.keys() == {"type", "hook", "prio", "policy"}
            and body["type"] in ("filter", "nat", "route")
            and body["hook"] in ("prerouting", "input", "forward", "output", "postrouting")
            and short(body["prio"], 1000, -1000)
            and body["policy"] in ("accept", "drop")
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="новый каталог для публикуемого снимка")
    parser.add_argument("--salt", required=True, help="файл соли ВНЕ --out; создаётся, если нет")
    args = parser.parse_args()
    out, salt = Path(args.out).resolve(), Path(args.salt).resolve()
    if salt.is_relative_to(out):
        parser.error("соль не должна лежать рядом с публикуемым снимком")
    if not salt.exists():
        with open(os.open(salt, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(secrets.token_bytes(32))
    names = Publisher(salt.read_bytes())
    names.guard()
    first = collect()
    time.sleep(3)
    second = collect()
    changed = differences(first, second, Own())
    save = {"снят": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **names.publish(second)}
    text = json.dumps(save, ensure_ascii=False, indent=1)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from egress_publish import checked

    with checked(out, set()) as work:
        (work / "snapshot.json").write_text(text, encoding="utf-8")
    print("состояние устойчиво" if not changed else f"состояние меняется: {len(changed)} строк")
    return bool(changed)


if __name__ == "__main__":
    sys.exit(main())
