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
import ipaddress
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


def _own_nft(line: str, own: Own) -> bool:
    """То же для правила nft: каждый названный интерфейс и адрес - свой, и хотя бы один назван."""
    kind, _, text = line.partition(" ")
    body = json.loads(text)
    known = body.get("family") in ("ip", "ip6") and body.get("table") in IPTABLES_TABLES
    if kind != "rule" or not known:
        return False
    named = []
    for item in body["expr"]:
        match = item.get("match", {})
        left, right = match.get("left", {}), match.get("right")
        if not isinstance(left, dict):
            return False
        if left.get("meta", {}).get("key") in ("iif", "oif", "iifname", "oifname"):
            named.append(isinstance(right, str) and right in own.interfaces)
        elif left.get("payload", {}).get("field") in ("saddr", "daddr"):
            net = right.get("prefix", {}) if isinstance(right, dict) else {"addr": right, "len": 32}
            named.append(f"{net.get('addr')}/{net.get('len')}" in own.addresses)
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
    if section == "nft: правила":
        return _own_nft(line, own)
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
        wrong += [
            f"{section}: появилось: {x}" for x in extra.elements() if not _allowed(section, x, own)
        ]
        if section in ORDERED and not wrong:
            rest = []
            for line in now[section]:
                if extra[line] > 0:
                    extra[line] -= 1
                else:
                    rest.append(line)
            if rest != before[section]:
                wrong = [f"{section}: порядок правил изменился"]
        found += wrong
    return found


def reordered(built: Snapshot, now: Snapshot) -> list[str]:
    """После сборки стенда правила не меняются вовсе: ни чужие, ни собственные, ни их порядок."""
    return [f"{x}: не так, как после сборки" for x in ORDERED if built[x] != now[x]]


# --- Публикация


KNOWN_NAMES = {"lo", "eth0", "docker0", "bridge", "host", "none"}
# Имена таблиц и цепочек, которые создают ядро, iptables и Docker; остальные считаются чужими.
STANDARD = re.compile(
    r"filter|nat|raw|mangle|security|INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING|DOCKER[A-Z0-9-]*"
)
# Слова, которые остаются в тексте ошибок. Прочее латиницей заменяется: это может быть чужое имя.
WORDS = {
    "docker", "network", "container", "create", "start", "stop", "restart", "kill", "pause",
    "rm", "inspect", "ps", "ls", "info", "version", "logs", "exec", "connect", "wait", "daemon",
    "error", "response", "from", "the", "a", "an", "is", "in", "to", "of", "not", "no", "such",
    "file", "or", "directory", "found", "exist", "exists", "does", "already", "use", "running",
    "device", "busy", "operation", "permitted", "permission", "denied", "invalid", "argument",
    "syntax", "unexpected", "could", "cannot", "failed", "failure", "timeout", "expired",
    "process", "rule", "table", "chain", "set", "element", "link", "address", "route", "ip",
    "nft", "nsenter", "unshare", "sh", "sysctl", "iptables-save", "ip6tables-save", "netlink",
    "rtnetlink", "answers", "refused", "connection", "reset", "resource", "unavailable",
    "temporarily", "overlaps", "with", "other", "one", "on", "this", "pool", "space", "tcp",
    "udp", "proto", "ethertype", "port", "opening", "created", "armed", "renewed", "closed",
    "cleanup", "gate", "executor", "zap", "egress", "ACTIVE", "CLOSED", "SPENT", "SIGKILL",
    "SIGSTOP", "IPv4", "IPv6", "Docker", "API", "CLI", "Error", "OSError", "ValueError",
    "KeyError", "RuntimeError", "TrialError", "EgressError", "EvidenceError",
    "HostChangedError", "FileNotFoundError", "PermissionError", "TimeoutExpired",
    "TimeoutError", "StopIteration", "IndexError", "True", "False", "None", "site", "forbidden",
}  # fmt: skip


class Publisher:
    """Замена посторонних имён, идентификаторов и адресов псевдонимами. Значения настроек остаются.

    Имена накапливаются из ВСЕХ увиденных снимков: объект, появившийся после исходного, тоже чужой.
    `keep` - собственные имена стенда. Соль псевдонимов нигде не публикуется."""

    def __init__(self, salt: bytes, keep: Callable[[], set[str]] = set) -> None:
        self.salt, self.keep = salt, keep
        self.names: dict[str, str] = {}

    def alias(self, kind: str, value: str) -> str:
        if value in self.keep():
            return value
        return f"<{kind}-{hashlib.sha256(self.salt + value.encode()).hexdigest()[:8]}>"

    def learn(self, snapshot: Snapshot) -> None:
        def add(kind: str, *values: str) -> None:
            for value in values:
                if value not in KNOWN_NAMES:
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
        for line in snapshot["iptables"] + snapshot["ip6tables"]:
            if found := re.match(r"\w+: :(\S+)", line):
                self._chain(found[1])
        for line in snapshot["nft: таблицы и цепочки"]:
            body = json.loads(line.partition(" ")[2])
            for key in ("name", "table"):
                self._chain(body.get(key, "filter"))

    def _chain(self, name: str) -> None:
        if not STANDARD.fullmatch(name):
            self.names[name] = "цепочка"

    def clean(self, line: str) -> str:
        keep = self.keep()
        known = sorted((n for n in self.names if n not in keep), key=len, reverse=True)
        if known:
            whole = "|".join(re.escape(n) for n in known)
            line = re.sub(
                rf"(?<![\w.-])(?:{whole})(?![\w-])",
                lambda m: self.alias(self.names[m[0]], m[0]),
                line,
            )
        # Комментарий к правилу пишет его автор: чужой текст.
        line = re.sub(
            r'(--comment )("(?:[^"\\]|\\.)*"|\S+)', lambda m: m[1] + self.alias("текст", m[2]), line
        )
        line = re.sub(
            r'("comment": )("(?:[^"\\]|\\.)*")',
            lambda m: f'{m[1]}"{self.alias("текст", m[2])}"',
            line,
        )
        hexes = r"(?<![\w-])(?:[0-9a-f]{12,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?!\w)"
        line = re.sub(hexes, lambda m: self.alias("id", m[0]), line)
        mac = r"(?<![\w:])[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}(?![\w:])"
        line = re.sub(mac, lambda m: self.alias("mac", m[0]), line)
        return re.sub(r"(?<![\w.])[0-9a-fA-F:.]*[0-9a-fA-F:](?!\w)", self._address, line)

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

    def publish(self, snapshot: Snapshot) -> Snapshot:
        self.learn(snapshot)
        return {s: [self.clean(x) for x in lines] for s, lines in snapshot.items()}

    def words(self, text: str) -> str:
        """Текст ошибки: вывод чужих программ. Незнакомое слово латиницей может быть именем."""
        keep = self.keep()

        def word(match: re.Match[str]) -> str:
            value = match[0]
            fine = value in keep or value in WORDS or value.lower() in WORDS
            return value if fine else self.alias("слово", value)

        parts = re.split(r"(<[а-яa-z0-9_]+-[0-9a-f]{8}>)", self.clean(text))
        return "".join(
            x if i % 2 else re.sub(r"[A-Za-z][A-Za-z0-9_./@-]*", word, x)
            for i, x in enumerate(parts)
        )

    def tree(self, value: object) -> object:
        """Строки внутри JSON; ключи - из собственного кода."""
        if isinstance(value, dict):
            return {k: self.tree(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.tree(v) for v in value]
        return self.words(value) if isinstance(value, str) else value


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
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        first = collect()
        time.sleep(3)
        second = collect()
    except Exception as error:
        print("снимок не получен:", names.words(f"{type(error).__name__}: {error}"))
        return 2
    changed = differences(first, second, Own())
    save = {"снят": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **names.publish(second)}
    text = json.dumps(save, ensure_ascii=False, indent=1)
    (out / "snapshot.json").write_text(text, encoding="utf-8")
    print("состояние устойчиво" if not changed else f"состояние меняется: {len(changed)} строк")
    return bool(changed)


if __name__ == "__main__":
    sys.exit(main())
