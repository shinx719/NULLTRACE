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

Snapshot = dict[str, list[str]]
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
# Меняются сами по себе и настройками не являются.
VOLATILE = {"netfilter/nf_conntrack_count"}
SECRET = ("/stable_secret", "/tcp_fastopen_key")  # ключи ядра: не читаем вовсе
# Модули, которые ядро загружает само для правила `log group` и для veth. Настройками не являются.
MODULES = {"nft_log", "nfnetlink_log", "veth"}


@dataclass
class Own:
    """Ресурсы стенда. Пополняется только по факту создания, значениями, прочитанными из ядра и
    Docker."""

    networks: set[str] = field(default_factory=set)  # полные ID
    containers: set[str] = field(default_factory=set)  # полные ID
    interfaces: dict[str, int] = field(default_factory=dict)  # имя -> ifindex
    rules: dict[str, int] = field(default_factory=dict)  # строка iptables-save -> место в цепочке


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
    files = (Path(top) / name for top, _, names in os.walk(root) for name in names)
    for path in sorted(files):  # os.walk не падает, если интерфейс исчез во время обхода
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
    return section == "модули" and line in MODULES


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


def absent(now: Snapshot, own: Own) -> list[str]:
    """Ожидаемые правила Docker, которых нет: список версии неверен, и сверке по нему верить
    нельзя."""
    return [f"нет ожидаемого правила: {x}" for x in own.rules if x not in now["iptables"]]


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
MODULE = re.compile(r"(?:nf|nft|xt|ip|ip6|ipt|br|veth|bridge|overlay|tun|tap|llc|stp)[a-z0-9_]*")
ADDRESS = r"(?<![\w.])[0-9a-fA-F:.]*[0-9a-fA-F:](?!\w)"


def vocabulary() -> set[str]:
    here = Path(__file__).resolve().parent
    names = ("egress_check", "egress_host", "egress_flows", "egress_snapshot")
    text = "".join((here / f"{n}.py").read_text(encoding="utf-8") for n in names)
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
        text = re.sub(ADDRESS, self._address, text)
        own = "|".join(re.escape(x) for x in sorted(keep, key=len, reverse=True)) or r"(?!)"
        # Готовые псевдонимы, свои имена и открытые адреса - как есть; остальное - по словарю.
        parts = re.compile(
            rf"(?P<done><(?:{KINDS})-[0-9a-f]{{8}}>|(?<![\w-])(?:{own})(?![\w-]))"
            rf"|(?P<address>{ADDRESS})|(?P<word>\w+)|(?P<odd>[^\x20-\x7e«»–—…])"
        )
        return parts.sub(self._part, text)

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
            r"[0-9]+(?:ms|s)|0x[0-9a-f]{1,8}", value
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
        plain = re.fullmatch(r"[0-9 .-]*", value)
        return "/".join(parts) + " = " + (value if plain else self.line(value))

    def publish(self, snapshot: Snapshot) -> Snapshot:
        self.learn(snapshot)
        out: Snapshot = {}
        for section, lines in snapshot.items():
            if section == "sysctl":
                out[section] = [self._setting(x) for x in lines]
            elif section == "модули":
                out[section] = [
                    x if MODULE.fullmatch(x) else self.alias("модуль", x) for x in lines
                ]
            elif section == "интерфейсы":
                out[section] = [self._json(x) for x in lines]
            elif section.startswith("nft"):
                out[section] = [
                    self.line(kind) + " " + self._json(body)
                    for kind, _, body in (x.partition(" ") for x in lines)
                ]
            else:
                out[section] = [self.line(x) for x in lines]
        return out

    def _json(self, text: str) -> str:
        return json.dumps(self.tree(json.loads(text)), ensure_ascii=False)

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
            print("ОШИБКА:", self.line(f"{name}: {error}"), file=sys.stderr, flush=True)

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
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    first = collect()
    time.sleep(3)
    second = collect()
    changed = differences(first, second, Own())
    save = {"снят": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **names.publish(second)}
    text = json.dumps(save, ensure_ascii=False, indent=1)
    (out / "snapshot.json").write_text(text, encoding="utf-8")
    print("состояние устойчиво" if not changed else f"состояние меняется: {len(changed)} строк")
    return bool(changed)


if __name__ == "__main__":
    sys.exit(main())
