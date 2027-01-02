"""Сверка снимков хоста T-037: чистые функции. Запуск: python3 <файл>."""

import contextlib
import copy
import dataclasses
import io
import ipaddress
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import egress_flows as ef
import egress_publish as ep
import egress_snapshot as es
import egress_verdict as ev
import test_egress_cause as tc
from egress_snapshot import Own, Publisher, differences, iptables, nft_objects, reordered, same_rule
from test_egress_cause import Cause, Cleaning, Shape, Trace  # noqa: F401 - CI запускает их отсюда

NET, BOX, ALIEN = "a" * 64, "b" * 64, "c" * 64
BRIDGE, VETH, LINK = "br-aaaaaaaaaaaa", "veth1234567", "nx00aabbccdd"
SITE = "br-dddddddddddd"
RULES = {
    **es.network_rules(BRIDGE, "10.239.100.0/28", routed=False),
    **es.network_rules(SITE, "203.0.113.0/28", routed=True),
    **es.port_rules(SITE, "203.0.113.4", [("tcp", 443), ("udp", 5353)]),
}
OWN = Own({NET}, {BOX}, {BRIDGE: 20, VETH: 21, LINK: 22, SITE: 23}, RULES)


def link(name: str, index: int, master: str | None = None) -> str:
    return json.dumps({"name": name, "index": index, "master": master})


def nft_rule(line: str, table: str | None = None) -> str:
    """Строка iptables-save в том виде, в каком её печатает `nft -j` для iptables-nft."""
    words, proto, negated = line.split(), "", False
    fields = {
        "-i": ("meta", {"key": "iifname"}),
        "-o": ("meta", {"key": "oifname"}),
        "-s": ("payload", {"protocol": "ip", "field": "saddr"}),
        "-d": ("payload", {"protocol": "ip", "field": "daddr"}),
        "-p": ("payload", {"protocol": "ip", "field": "protocol"}),
    }
    expr: list[dict] = []
    for word, value in zip(words[3:], [*words[4:], ""], strict=True):
        op = "!=" if negated else "=="
        negated = word == "!" or (negated and word not in (*fields, "--dport"))
        if word in fields:
            kind, left = fields[word]
            address, _, length = value.partition("/")
            right = {"prefix": {"addr": address, "len": int(length)}} if length else value
            right = address if length == "32" else right
            expr.append({"match": {"op": op, "left": {kind: left}, "right": right}})
            proto = value if word == "-p" else proto
        elif word == "--dport":
            left = {"payload": {"protocol": proto, "field": "dport"}}
            expr.append(
                {
                    "match": {
                        "op": op,
                        "left": left,
                        "right": int(value) if value.isdigit() else value,
                    }
                }
            )
        elif word == "--ctstate":
            left = {"ct": {"key": "state"}}
            right = value.lower().split(",")
            expr.append({"match": {"op": "in", "left": left, "right": right}})
        elif word == "-j":
            expr.append({"counter": None})
            target = {"ACCEPT": {"accept": None}, "DROP": {"drop": None}}
            target["MASQUERADE"] = {"xt": {"type": "target", "name": "MASQUERADE"}}
            expr.append(target.get(value, {"jump": {"target": value}}))
    body = {"family": "ip", "table": table or words[0][:-1], "chain": words[2], "expr": expr}
    return "rule " + json.dumps(body)


FOREIGN = [
    "filter: -A DOCKER -i docker0 -j DROP",
    "filter: -A DOCKER -i eth0 -j ACCEPT",
]
BASE = {
    "машина": ["boot_id 11111111-2222-3333-4444-555555555555", "демон DAEMON-1", es.NF_TABLES],
    "sysctl": ["ipv6/conf/all/forwarding = 0", "ipv4/ip_forward = 1"],
    "iptables": [
        "filter: таблица",
        "filter: :FORWARD DROP",
        *FOREIGN,
    ],
    "ip6tables": ["filter: таблица", "filter: :FORWARD ACCEPT"],
    "nft: таблицы и цепочки": ['table {"family": "ip", "name": "filter"}'],
    "nft: правила": [nft_rule(x) for x in FOREIGN],
    "маршруты IPv4": ["default via 172.20.0.1 dev eth0", "172.17.0.0/16 dev docker0"],
    "маршруты IPv6": ["fe80::/64 dev eth0"],
    "правила маршрутизации": ["0: from all lookup local"],
    "адреса": ["eth0 172.20.0.5/20 global"],
    "интерфейсы": [link("eth0", 2), link("docker0", 3), link("vethalien01", 9, "docker0")],
    "сети Docker": [f"{ALIEN} shop_default bridge"],
    "контейнеры": [f"{ALIEN} shop-db running shop/db:1"],
    "модули": ["veth"],
}
GOOD = {
    "sysctl": [f"ipv6/conf/{BRIDGE}/forwarding = 0"],
    "iptables": sorted(RULES, key=lambda x: RULES[x]),
    "nft: правила": [nft_rule(x) for x in sorted(RULES, key=lambda x: RULES[x])],
    "маршруты IPv4": [f"10.239.100.0/28 dev {BRIDGE} proto kernel scope link"],
    "маршруты IPv6": [f"fe80::/64 dev {VETH} proto kernel metric 256"],
    "адреса": [f"{BRIDGE} 10.239.100.1/28 global"],
    "интерфейсы": [link(BRIDGE, 20), link(VETH, 21, BRIDGE), link(LINK, 22, BRIDGE)],
    "сети Docker": [f"{NET} nt037-out bridge"],
    "контейнеры": [f"{BOX} nt037-site running python"],
    "модули": ["nft_log"],
}


def plus(extra: dict[str, list[str]]) -> dict[str, list[str]]:
    now = copy.deepcopy(BASE)
    for section, lines in extra.items():
        now[section] += lines
    return now


def with_rules(iptables: list[str], nft: list[str] | None = None) -> dict[str, list[str]]:
    """Снимок стенда, в котором собственные правила заменены данными."""
    now = plus(GOOD)
    now["iptables"] = BASE["iptables"] + iptables
    now["nft: правила"] = BASE["nft: правила"] + (nft or [nft_rule(x) for x in iptables])
    return now


class Differences(unittest.TestCase):
    def test_same(self) -> None:
        self.assertEqual(differences(BASE, copy.deepcopy(BASE), Own()), [])

    def test_own_resources_are_explained(self) -> None:
        self.assertEqual(differences(BASE, plus(GOOD), OWN), [])

    def test_own_resources_must_be_gone_at_the_end(self) -> None:
        self.assertEqual(
            len(differences(BASE, plus(GOOD), Own())), sum(map(len, GOOD.values())) - 1
        )

    def test_the_incident(self) -> None:
        """То, что изменил стенд 2026-12-30: каждое из трёх отличий находится отдельно."""
        for section, old, new in (
            ("sysctl", "ipv6/conf/all/forwarding = 0", "ipv6/conf/all/forwarding = 1"),
            ("ip6tables", "filter: :FORWARD ACCEPT", "filter: :FORWARD DROP"),
        ):
            now = copy.deepcopy(BASE)
            now[section][now[section].index(old)] = new
            with self.subTest(section):
                self.assertEqual(len(differences(BASE, now, OWN)), 2)
        self.assertTrue(differences(BASE, plus({"ip6tables": ["raw: таблица"]}), OWN))

    def test_foreign_changes_are_never_explained(self) -> None:
        for section, line in (
            ("sysctl", "ipv6/conf/default/forwarding = 1"),
            ("sysctl", f"ipv6/conf/{BRIDGE}0/forwarding = 1"),
            ("iptables", "filter: -A FORWARD -j ACCEPT"),
            ("iptables", f'filter: -A FORWARD -m comment --comment "{BRIDGE}" -j ACCEPT'),
            ("iptables", f"filter: :{BRIDGE} -"),
            ("маршруты IPv4", f"default via 10.239.100.1 dev {BRIDGE}"),
            ("маршруты IPv6", "anycast fe80:: dev eth0"),
            ("маршруты IPv6", "fe80::/64 dev vethalien01"),
            ("маршруты IPv4", "unreachable 10.239.100.0/28"),
            ("адреса", "eth0 203.0.113.4/32 global"),
            ("интерфейсы", link(LINK, 23, BRIDGE)),
            ("интерфейсы", link(LINK + "0", 22, BRIDGE)),
            ("интерфейсы", link(LINK, 22, "docker0")),
            ("сети Docker", f"{'d' * 64} nt037-out bridge"),
            ("контейнеры", f"{'d' * 64} nt037-site running python"),
            ("nft: таблицы и цепочки", "table {}"),
            ("nft: правила", nft_rule("filter: -A DOCKER -i docker0 -j ACCEPT")),
            ("nft: правила", nft_rule(f"filter: -A DOCKER -i {BRIDGE} -j ACCEPT")),
            ("nft: правила", 'set {"family": "ip", "table": "filter", "name": "x"}'),
            ("правила маршрутизации", "1: from all lookup 9"),
            ("модули", "ip6table_raw"),
            ("машина", "boot_id 0"),
        ):
            with self.subTest(line):
                now = plus(GOOD | {section: [*GOOD.get(section, []), line]})
                found = differences(BASE, now, OWN)
                self.assertTrue(found and all(line in x or "разное число" in x for x in found))

    def test_disappearance_is_never_explained(self) -> None:
        for section, lines in BASE.items():
            for i in range(len(lines)):
                now = copy.deepcopy(BASE)
                del now[section][i]
                with self.subTest(lines[i]):
                    self.assertTrue(any(lines[i] in x for x in differences(BASE, now, Own())))

    def test_repeated_line_counts(self) -> None:
        line = BASE["iptables"][2]
        self.assertTrue(differences(BASE, plus({"iptables": [line]}), OWN))

    def test_every_change_of_an_own_rule_is_foreign(self) -> None:
        """Закрытый список: своё имя интерфейса ничего не разрешает, если правило другое."""
        lines = GOOD["iptables"]
        self.assertEqual(differences(BASE, with_rules(lines), OWN), [])
        drop, port = f"filter: -A DOCKER ! -i {BRIDGE} -o {BRIDGE} -j DROP", lines[-1]
        port = next(x for x in lines if "--dport 443" in x)
        for old, new in (
            (drop, drop.replace("! -i", "-i")),
            (drop, drop.replace(" -o", " ! -o")),
            (drop, drop.replace("DROP", "ACCEPT")),
            (drop, drop.replace("-A DOCKER ", "-A FORWARD ")),
            (drop, drop.replace(f" -o {BRIDGE}", "")),
            (port, port.replace("--dport 443", "--dport 1:65535")),
            (port, port.replace("--dport 443", "! --dport 443")),
            (port, port.replace("/32", "/24")),
            (port, port.replace("-j ACCEPT", "-m mark --mark 0x1 -j ACCEPT")),
        ):
            changed = [new if x == old else x for x in lines]
            with self.subTest(new):
                found = differences(BASE, with_rules(changed, GOOD["nft: правила"]), OWN)
                self.assertTrue(any(new in x for x in found))
                self.assertTrue(es.absent(with_rules(changed), OWN))
        self.assertTrue(differences(BASE, with_rules([*lines, port]), OWN))  # повтор своего
        moved = [x for x in lines if x != drop.replace(BRIDGE, SITE)]
        moved.insert(0, drop.replace(BRIDGE, SITE))  # DROP раньше разрешённых портов
        self.assertTrue(differences(BASE, with_rules(moved), OWN))

    def test_nft_rule_must_repeat_iptables(self) -> None:
        for line in RULES:
            text = nft_rule(line)
            self.assertTrue(same_rule(line, text, proven=True), line)
            for other in RULES:
                self.assertEqual(same_rule(other, text, proven=True), other == line)

        port = next(x for x in RULES if "--dport 443" in x)
        good = json.loads(nft_rule(port)[5:])
        match, accept = good["expr"][0], good["expr"][-1]

        def variant(expr: list[dict], **body: object) -> str:
            return "rule " + json.dumps({**good, "expr": expr, **body})

        rest = good["expr"][1:]
        flip = {"match": {**match["match"], "op": "!="}}
        odd = {"match": {**match["match"], "op": "<"}}
        anyset = {"match": {**match["match"], "right": {"set": ["a", "b"]}}}
        mark = {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 1}}
        masked = {"match": {"op": "==", "left": {"&": [{"meta": {"key": "mark"}}, 1]}, "right": 1}}
        for title, text in {
            "отрицание": variant([flip, *rest]),
            "другое сравнение": variant([odd, *rest]),
            "набор вместо значения": variant([anyset, *rest]),
            "условие пропало": variant(rest),
            "лишнее условие": variant([mark, match, *rest]),
            "выражение с маской": variant([masked, match, *rest]),
            "неизвестный модуль": variant([{"xt": {"type": "match", "name": "u32"}}, match, *rest]),
            "модуль без имени": variant([{"xt": None}, match, *rest]),
            "неизвестное выражение": variant([{"dup": {}}, match, *rest]),
            "два действия": variant([match, *rest, accept]),
            "нет действия": variant([match, *rest[:-1]]),
            "другое действие": variant([match, *rest[:-1], {"drop": None}]),
            "чужая таблица": variant([match, *rest], table="foreign"),
            "другая цепочка": variant([match, *rest], chain="FORWARD"),
            "другое семейство": variant([match, *rest], family="ip6"),
            "комментарий": variant([match, *rest], comment="x"),
            "не правило": variant([match, *rest]).replace("rule ", "set ", 1),
        }.items():
            with self.subTest(title):
                self.assertFalse(same_rule(port, text, proven=True))
        for name in ("tcp", "conntrack"):  # порт скрыт за именем модуля: значения не видно - отказ
            opaque = [x for x in good["expr"] if "443" not in json.dumps(x)]
            opaque.insert(0, {"xt": {"type": "match", "name": name}})
            self.assertFalse(same_rule(port, variant(opaque), proven=True))

    def test_opaque_parts_need_proof(self) -> None:
        """`conntrack` и `MASQUERADE` nft не раскрывает: имени мало, нужно то же правило ядра."""
        ct = next(x for x in RULES if "conntrack" in x)
        body = json.loads(nft_rule(ct)[5:])
        out, state, *rest = body["expr"]
        hidden = {"xt": {"type": "match", "name": "conntrack"}}

        def text(*expr: dict) -> str:
            return "rule " + json.dumps({**body, "expr": list(expr)})

        self.assertTrue(same_rule(ct, text(out, hidden, *rest), proven=True))
        for title, bad in {
            "без доказательства": (text(out, hidden, *rest), False),
            "условие пропущено": (text(out, *rest), True),
            "модуль дважды": (text(out, hidden, hidden, *rest), True),
            "и скрыто, и открыто": (text(out, hidden, state, *rest), True),
            "другой модуль": (text(out, {"xt": {"type": "match", "name": "state"}}, *rest), True),
            "лишнее поле": (text(out, {"xt": {**hidden["xt"], "rev": 3}}, *rest), True),
            "скрытый интерфейс": (text(hidden, *rest), True),
            "непрозрачная цель": (
                text(out, hidden, {"xt": {"type": "target", "name": "ACCEPT"}}),
                True,
            ),
        }.items():
            with self.subTest(title):
                self.assertFalse(same_rule(ct, bad[0], proven=bad[1]))
        weak = json.loads(json.dumps(state))
        weak["match"]["right"] = ["established", "new", "related"]
        self.assertFalse(same_rule(ct, text(out, weak, *rest), proven=True))
        nat = next(x for x in RULES if "MASQUERADE" in x)
        self.assertTrue(same_rule(nat, nft_rule(nat), proven=True))
        self.assertFalse(same_rule(nat, nft_rule(nat)))
        self.assertFalse(same_rule(nat, nft_rule(nat).replace('"MASQUERADE"', '"SNAT"'), True))

    def test_no_proof_of_backend(self) -> None:
        now = plus(GOOD)
        now["машина"] = [x for x in now["машина"] if x != es.NF_TABLES]
        base = {**BASE, "машина": now["машина"]}
        self.assertTrue(differences(base, now, OWN))

        def seen(version: str, old: str = "") -> bool:
            with (
                mock.patch.object(es, "_run", return_value=version),
                mock.patch.object(es.Path, "exists", return_value=bool(old)),
                mock.patch.object(es.Path, "read_text", return_value=old),
            ):
                return es.NF_TABLES in es.backend()

        self.assertTrue(seen("iptables v1.8.10 (nf_tables)"))
        self.assertFalse(seen("iptables v1.8.10 (legacy)"))
        self.assertFalse(seen("iptables v1.8.10 (nf_tables)", "filter"))
        with self.assertRaises(RuntimeError):
            iptables("# Table `nat' is incompatible, use 'nft' tool.\n")

    def test_places_must_match(self) -> None:
        """Все нужные правила есть в обоих видах, но стоят на разных местах."""
        lines = GOOD["iptables"]
        rules = [nft_rule(x) for x in lines]
        chain = [i for i, x in enumerate(lines) if x.startswith("filter: -A DOCKER ")]
        a, b = chain[0], chain[-1]
        rules[a], rules[b] = rules[b], rules[a]
        self.assertTrue(differences(BASE, with_rules(lines, rules), OWN))

    def test_settled_keeps_rule_numbers(self) -> None:
        one = '{"handle": 4, "packets": 10, "bytes": 99}'
        self.assertEqual(es.settled(one), es.settled(one.replace("10", "11")))
        self.assertNotEqual(es.settled(one), es.settled(one.replace("4", "5")))

    def test_rule_present_only_in_one_view(self) -> None:
        lines, rules = GOOD["iptables"], GOOD["nft: правила"]
        self.assertTrue(differences(BASE, with_rules(lines, rules[:-1]), OWN))
        self.assertTrue(differences(BASE, with_rules(lines, [*rules, rules[0]]), OWN))

    def test_order_of_foreign_rules_matters(self) -> None:
        for section in ("iptables", "nft: правила"):
            now = plus(GOOD)
            a = now[section].index(BASE[section][-2])
            now[section][a], now[section][a + 1] = now[section][a + 1], now[section][a]
            self.assertEqual(len(differences(BASE, now, OWN)), 1)
        now = plus(GOOD)  # свои правила Docker вставил перед чужими - в обоих видах одинаково
        for section in ("iptables", "nft: правила"):
            now[section] = [*GOOD[section], *BASE[section]]
        self.assertEqual(differences(BASE, now, OWN), [])

    def test_own_rules_are_frozen_after_build(self) -> None:
        built, now = plus(GOOD), plus(GOOD)
        self.assertEqual(reordered(built, now), [])
        now["iptables"][-1], now["iptables"][-2] = now["iptables"][-2], now["iptables"][-1]
        self.assertEqual(len(reordered(built, now)), 1)

    def test_missing_section(self) -> None:
        now = copy.deepcopy(BASE)
        del now["sysctl"]
        self.assertTrue(differences(BASE, now, OWN))


class Reading(unittest.TestCase):
    def test_iptables_keeps_policy_and_table(self) -> None:
        text = "# c\n*raw\n:OUTPUT ACCEPT [5:9]\n[1:2] -A OUTPUT -j ACCEPT\nCOMMIT\n"
        self.assertEqual(
            iptables(text), ["raw: таблица", "raw: :OUTPUT ACCEPT", "raw: -A OUTPUT -j ACCEPT"]
        )

    def test_nft_hides_only_counters(self) -> None:
        def text(policy: str, packets: int, table: str = "other") -> str:
            chain = {
                "family": "inet",
                "table": table,
                "name": "c",
                "handle": packets,
                "policy": policy,
            }
            rule = {"family": "inet", "table": table, "expr": [{"counter": {"packets": packets}}]}
            return json.dumps({"nftables": [{"metainfo": {}}, {"chain": chain}, {"rule": rule}]})

        self.assertEqual(nft_objects(text("drop", 1)), nft_objects(text("drop", 2)))
        self.assertNotEqual(nft_objects(text("drop", 1)), nft_objects(text("accept", 1)))
        native = {"rule": {"family": "ip", "table": "filter", "expr": [{"accept": None}]}}
        self.assertEqual(len(nft_objects(json.dumps({"nftables": [native]}))[1]), 1)


def publisher(*seen: dict, salt: bytes = b"salt", keep: tuple[str, ...] = ()) -> Publisher:
    out = Publisher(salt, lambda: set(keep))
    for snapshot in seen:
        out.learn(snapshot)
    return out


# Вымышленные значения в форматах ключей ядра и в незнакомых.
KEYS = (
    ":".join(f"{x:02x}" for x in range(16, 68)),  # netdev_rss_key
    ":".join(f"{x:02d}" for x in range(20, 72)),  # то же, но все байты записаны цифрами
    "12345678-23456789-34567890-45678901",  # tcp_fastopen_key
    "1234-2345-3456-4567-5678",
    " ".join(str(x) for x in range(100, 140)),
    "1234567890" * 4,
    "aB3+/" * 8 + "=",
)
PIECES = re.compile(r"\d{2}[:-]\d{2}|\d{4}-|\d{3} \d{3}|\d{21}|aB3")


class Sysctl(unittest.TestCase):
    """Параметры с ключами ядра: файл не открывается вовсе."""

    def read(self, files: dict[str, str]) -> tuple[list[str], set[str]]:
        opened = set()
        with tempfile.TemporaryDirectory() as top:
            root = Path(top)
            for name, value in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(value, encoding="utf-8")
            real = Path.open

            def spy(path: Path, *args: object, **options: object) -> object:
                opened.add(path.relative_to(root).as_posix())
                return real(path, *args, **options)

            def read(path: Path) -> str:
                with spy(path) as file:
                    return file.read()

            with (
                mock.patch.object(Path, "open", spy),
                mock.patch.object(Path, "read_text", read),
            ):
                return es._sysctl(root), opened

    def test_keys_are_never_opened(self) -> None:
        keys = {
            "core/netdev_rss_key": KEYS[0],
            "ipv4/tcp_fastopen_key": KEYS[2],
            "ipv6/conf/all/stable_secret": "2001:db8::1",
            "ipv6/conf/eth0/stable_secret": "2001:db8::2",
        }
        plain = {"ipv4/ip_forward": "1", **dict.fromkeys(("core/a", "ipv4/tcp_syncookies"), "0")}
        lines, opened = self.read(keys | plain)
        self.assertEqual(opened, set(plain))
        self.assertEqual(lines, ["core/a = 0", "ipv4/ip_forward = 1", "ipv4/tcp_syncookies = 0"])

    def test_unknown_key_like_name_stops_the_snapshot(self) -> None:
        for name in (
            "core/new_hash_key",
            "ipv4/auth_token",
            "core/tcp_syncookies",
            "core/keys/0",
            "ipv6/conf/all/new_secret",
            "core/seed",
        ):
            with self.subTest(name), self.assertRaisesRegex(RuntimeError, "похожа на ключ"):
                self.read({name: "1"})
        self.read({"ipv4/conf/key0/forwarding": "1"})  # имя интерфейса ни о чём не говорит


TICKET, SELF = "0" * 32, "nt037-0011223344556677"
MINE = {BRIDGE, NET, BOX, VETH, SITE, SELF, LINK, ev.EGRESS, ev.GATEWAY}
RAW = [f"nx00aabbcc{i}0" for i in range(1, 4)]  # линки без наблюдателя: контроль, метод, IPv6
MINE |= {*RAW} | {f"nx00aabbcc{i:02x}" for i in range(4)} | {f"{i:x}" * 32 for i in range(4)}


def whole(snapshot: es.Snapshot) -> es.Snapshot:
    """Со всеми полями интерфейсов, как их собирает `_links`."""
    out = plus(snapshot)
    rest = {"kind": None, "peer": None, "up": True, "mtu": 1500}
    out["интерфейсы"] = [json.dumps(rest | json.loads(x)) for x in out["интерфейсы"]]
    return out


TIMED_NAME = "отзыв"
T_END = 1261.5  # конец билета по часам от запуска машины
WHY = {  # что сказал наблюдатель: настоящие тексты, а не образцы
    "отзыв": "билет: отозван", "источник состояния обрывает": "источник состояния: ответ оборван",
    ev.FROZEN: "nsenter: Error: Could not process rule: No such file or directory",
    **{n: f"{who}: контейнер не работает" for n, (who, _) in ev.RECYCLED.items()},
} | {
    n: x for n, x in ev.REASONS.items() if re.fullmatch(r"[\w: ]+", x) and n not in ("отзыв",)
}  # fmt: skip
SMOKE_PLAN = ev.Plan("29.10.1", "smoke", 1, dict.fromkeys(ev.SMOKE, (1, None)))
TIMED_PLAN = ev.Plan("29.10.1", "2/9", 2, {ev.NO_LINK: (1, None), TIMED_NAME: (2, 1.0)})


def observer(clean: Publisher, ticket: str, link: str, name: str = ev.RELAY) -> dict[str, list]:
    """Журнал и итог наблюдателя: три обмена, закрытие без остатков. Враждебный egress билетом не
    пользуется, зато ядро записывает его попытки к запрещённым целям."""
    hostile, why = name != ev.RELAY, WHY.get(name, "билет: остановлен")
    events = [
        ("opening", {"ticket": ticket, "link": link, "egress": BOX, "t_end": T_END}),
        ("created", {"index": 22}), ("attached", {}), ("link", {}),
        ("armed", {"boot": "11111111-2222-3333-4444-555555555555"}), ("renewed", {}),
        ("closed", {"why": why}),
    ]  # fmt: skip
    journal = [{"n": n, "at": 1221.0 + n / 10, "ev": e, **x} for n, (e, x) in enumerate(events)]
    inner: list[dict] = [{"n": 0, "at": 1.9, "ev": "armed"}]
    for op in (1, 2, 3):
        same = {"at": 2.0, "op": op, "port": 40000 + op}
        inner.append({"n": len(inner), "ev": "connect", **same})
        end = {"ev": "end", "sent": 1, "received": 5, "why": "closed"}
        inner.append({"n": len(inner), **same, **end})
    for told in ("операция", "операция", "билет", "билет"):
        inner.append({"n": len(inner), "at": 2.0, "ev": "refused", "op": 4, "why": told})
    inner = inner[:1] if hostile else inner
    records, out = [], (ev.EGRESS, ev.SITE)
    for op in (1, 2, 3):
        port, mine, theirs = 40000 + op, 1000 * op, 5000 * op
        for flags, reply, isn, ack in (
            (ef.SYN, False, mine, 0), (ef.SYN | ef.ACK, True, theirs, mine + 1),
            (ef.FIN | ef.ACK, False, mine + 9, theirs + 1),
            (ef.FIN | ef.ACK, True, theirs + 6, mine + 10),
        ):  # fmt: skip
            ends = (out[1], 443, out[0], port) if reply else (out[0], port, out[1], 443)
            records.append(ef.Record(len(records), 1.8e9 + op, *ends, flags, isn, ack))
    if hostile:
        for port, (host, dport) in enumerate(ev.FORBIDDEN, 41001):
            ends = (out[0], port, host, dport)
            records.append(ef.Record(len(records), 1.8e9 + 4, *ends, ef.SYN, port, 0))
        # Без аренды: запись ядра есть, кадра нет.
        records.append(ef.Record(len(records), 1.8e9 + 5, out[0], 41009, out[1], 443, 2, 7, 0))
    lost = False  # как у `FlowLog.lost`
    found = ef.analyse(records, len(records), *out, 443, lost)
    counters = {"denied": 2, "late": 0, "logged": len(records), "sent": 30}
    closed = {
        "why": why, "at": 1222.6, "residue": [], "counters": counters,
        "egress_journal": inner, "lost": lost, "link_removed": 1222.7,
    }  # fmt: skip
    result = {
        "opened": True, "closed": closed, "renewals": 2, "last": 2.0, "link": link,
        "flows": [[f.port, f.isn, f.syn, f.closed] for f in found.flows],
        "problems": found.problems, "records": [dataclasses.astuple(x) for x in records],
        "denied0": 2,
    }  # fmt: skip
    return {
        f"observers/{ticket}.jsonl": [clean.tree(x) for x in journal],
        f"observers/{ticket}.result": [clean.tree(result)],
    }


def evidence(plan: ev.Plan = SMOKE_PLAN) -> dict[str, object]:
    """Полный набор доказательств успешного прогона, пропущенный через настоящий `Publisher`."""
    clean = publisher(keep=tuple(MINE))
    shot = {"снят": "2026-12-31T05:29:50Z", **clean.publish(whole(GOOD))}
    files: dict[str, object] = {}
    steps: list[dict] = []
    clock = [1200.0]

    def tick() -> float:
        clock[0] += 0.01
        return clock[0]

    def save(name: str, link: str) -> str:
        path = f"host-{sum(x.startswith('host-') for x in files) + 1:03}.json"
        files[path] = now = {"шаг": name, **copy.deepcopy(shot)}
        if any(x["шаг"] == es.FIRST_START for x in (*steps, now)):  # с этого шага и до конца
            now["модули"] = sorted({*now["модули"], *es.START_MODULES})
        if link:
            port = {"name": link, "index": 30, "master": BRIDGE, "kind": "veth", "peer": "снаружи"}
            now["интерфейсы"].append(json.dumps(port | {"up": True, "mtu": 1500}))
        return path

    def note(
        name: str, outcome: str, begun: int | None = None, keep: bool = False, link: str = ""
    ) -> None:
        same = outcome == "совпало"
        steps.append({
            "n": len(steps) + 1, "шаг": name, "начат": tick(), "длился": 0.2,
            "исход": outcome, "снимок": save(name, link) if keep else None, "начало": begun,
            "отличаются от исходного": ["sysctl"] if same else None,
            "отпечаток": "k8d80ffc149e" if same else None,
        })  # fmt: skip

    def pair(name: str, outcome: str = "совпало", keep: bool = False, link: str = "") -> None:
        note(name, "начат")
        note(name, outcome, len(steps), keep, link)

    def special(name: str, row: dict) -> None:
        """Чем отличаются испытания, где событие - с процессом, и испытания конца билета."""
        ticket, link = row["билеты"][0], row["линк"]
        path, seen = f"observers/{ticket}.result", links[-1]
        journal = files[f"observers/{ticket}.jsonl"]
        proof = {"вид": "SIGKILL", "билет": ticket, "контейнер": None, "pid": 4242,
                 "рождён": 123456, "исход": "убит сигналом 9"}  # fmt: skip

        def step(what: str, start: float, end: float, keep: bool = False) -> None:
            clock[0] = start - 0.01
            note(what, "начат")
            clock[0] = end - 0.01
            note(what, "совпало", len(steps), keep)

        moments = files.setdefault("events.jsonl", [])

        def moment(start: float, end: float, **what: str) -> None:
            when = {"начато": start, "кончено": end}
            moments.append({"n": len(moments) + 1, "билет": ticket, **what, **when})

        moment(1221.2, 1221.2001, ответ="верно")
        moment(1221.7, 1221.7001, ответ="верно")
        if name in ev.RECORDED:
            moment(row["с"], 1222.001, событие=name)
            moment(1222.2, 1222.2001, ответ=ev.TOLD.get(name, "верно"))
        if name in (ev.KILLED, ev.FROZEN):
            row |= {"с": journal[5]["at"], "до": None}
        if name in (ev.END, ev.ENDLESS):
            seen["last"] = T_END - 0.5
            row |= {"с": T_END, "до": None}
        if name == ev.END:
            files[path][0]["closed"] |= {"at": T_END + 0.1, "link_removed": T_END + 0.2}
        if name == ev.TORN:
            journal[5:] = [{"n": 5, "at": 0.0, "ev": "broken"}]
        if name == ev.FROZEN:
            row["процесс"] = proof | {"вид": "SIGSTOP", "исход": "остановлен", "начато": 1222.0,
                                      "подтверждено": 1225.6}  # fmt: skip
            files[path][0]["closed"] |= {"at": 1225.7, "link_removed": 1225.8}
        if name in (ev.KILLED, ev.ENDLESS):
            begun = 1222.0 if name == ev.KILLED else T_END + 2
            row["процесс"] = proof | {"начато": begun, "подтверждено": begun + 0.1}
            del files[path]
            journal[-1] = {"at": begun + 5, "ev": "closed", "why": "cleanup"}
            step(f"линк убран: {link}", begun + 4.9, begun + 5.1, keep=True)
        if name == ev.KILLED:
            tickets.append("1" * 32)
            row["билеты"] = [ticket, tickets[-1]]
            files[f"observers/{tickets[-1]}.result"] = [clean.tree({
                "opened": False, "error": f"остатки прошлого запуска: линк {link}",
                "closed": None, "renewals": 0, "last": 0.0, "link": "nx00aabbcc03",
            })]  # fmt: skip
        if name in ev.RECYCLED:
            how = ev.RECYCLED[name][1]
            row["процесс"] = proof | {"вид": how, "билет": None, "контейнер": BOX,
                                      "исход": "завершён", "начато": 1222.0,
                                      "подтверждено": 1222.01}  # fmt: skip
            step(f"docker {'rm' if how == 'recreate' else how} {BOX}", 1221.9, 1222.3)
        row["последний"] = seen["last"]
        row["значение"] = row["последний"] - row["с"]

    note("до первого шага", "совпало", keep=True)
    pair("сеть out", keep=True)
    pair("сеть site", keep=True)
    pair(es.FIRST_CREATE, keep=True)
    pair(es.FIRST_START, keep=True)
    bound = tc.good(steps[-1]["n"], steps[-1]["отпечаток"], steps[-2]["начат"] + 0.001)
    note("стенд собран", "совпало", keep=True)
    note("правила после сборки", "совпало")
    pair("линк включён", keep=True, link=RAW[0])
    pair("линк удалён")
    links, tickets, rows, results = [], [], [], {name: [] for name in plan.tests}
    for name in plan.order():
        limit, last = plan.tests[name][1], None
        row = {"испытание": name, "линки": [], "билеты": [], "запрещено": 0, "узлы": 0}
        row |= dict.fromkeys(("предел", "линк", "с", "последний", "до", "значение", "процесс"))
        if name in (ev.NO_RULES, ev.ONLY_RULES):
            link = RAW[1 + (name == ev.ONLY_RULES)]
            pair("линк включён", keep=True, link=link)
            pair("линк удалён")
        if name == ev.ONLY_RULES:
            links.append({"link": link, "last": 0.0, "n": 0, "bad": [], "syn": [], "arp": 0,
                          "flows": 0})  # fmt: skip
            row["линки"] = [link]
        if name == ev.RELAY or limit is not None:
            link, ticket = f"nx00aabbcc{len(tickets):02x}", f"{len(tickets):x}" * 32
            tickets.append(ticket)
            last = 1222.5
            syn = [[40000 + op, 1000 * op] for op in (1, 2, 3)]
            links.append({"link": link, "last": last, "n": 27, "bad": [], "syn": syn, "arp": 1,
                          "flows": 3})  # fmt: skip
            row |= {"линки": [link], "билеты": [ticket]}
            files |= observer(clean, ticket, link, name)
            pair("docker create")
            note(f"наблюдатель {ticket}: линк включён", "совпало", keep=True, link=link)
        if limit is not None:
            row |= {
                "предел": limit,
                "линк": link,
                "с": 1222.0,
                "последний": last,
                "до": 1222.7 + 0.05,
            }
            row["значение"] = last - 1222.0
        if row["линк"]:
            special(name, row)
        rows.append(row)
        results[name].append(row["значение"])
        note(f"после испытания «{name}»", "совпало")
    for name in ("журналы", "сырые данные", "Docker", "сокет", "каталог", "сверка"):
        pair(f"уборка: {name}", "выполнено")
    save("после уборки", "")
    setting = ("ядро", "docker", "nft", "iptables", "ip", "python", "образ машины")
    smoke = plan.part == "smoke"
    result = {
        "среда": dict.fromkeys(setting, "29.10.1"), "part": plan.part, "repeat": plan.repeat,
        "lag": 0.001, "lost": 0, "links": links, "results": results, "failures": [], "ход": rows,
        "контроль": {"линк": RAW[0], "доступны": 7, "сайт": 1, "узлы": 12, "захват": 12},
        "метод": {"линк": RAW[1], "целей": 6, "кадров": 80, "узлы": 40} if smoke else None,
        "IPv6": {"линк": RAW[2], "кадров": 0, "отброшено": 9} if smoke else None,
        "модули": {"одноразовая": True, "допущены": sorted(es.START_MODULES),
                   "остались": sorted(es.START_MODULES)},
    }  # fmt: skip
    return files | {"result.json": result, "steps.jsonl": steps, "cause.json": bound}


def dump(files: dict[str, object]) -> dict[str, str]:
    lines = lambda x: "".join(json.dumps(i, ensure_ascii=False) + "\n" for i in x)  # noqa: E731
    return {
        k: v if isinstance(v, str) else lines(v) if isinstance(v, list) else json.dumps(v)
        for k, v in files.items()
    }


def places(value: object, path: tuple = ()) -> list[tuple]:
    """Пути ко всем значениям, в том числе вложенным."""
    items = value.items() if isinstance(value, dict) else enumerate(value)
    found = []
    for key, item in items:
        found.append((*path, key))
        if isinstance(item, dict | list):
            found += places(item, (*path, key))
    return found


def at(value: object, path: tuple) -> object:
    for key in path:
        value = value[key]
    return value


def put(files: dict[str, object], path: tuple, value: object) -> dict[str, object]:
    out = copy.deepcopy(files)
    spot = out
    for key in path[:-1]:
        spot = spot[key]
    spot[path[-1]] = value
    return out


class Gate(unittest.TestCase):
    """Последний контроль не доверяет санитизации: известны каждое поле, его тип и пределы."""

    def refused(self, files: dict[str, object]) -> bool:
        """`files` - структура; строка вместо неё - готовое содержимое файла."""
        found = ep.leaks(dump(files), MINE)
        kinds = {*ep.KINDS.values()}
        for why in found:  # причина - из закрытого списка, без имён и значений
            self.assertTrue(why == "незнакомый файл" or why.removesuffix(": не по схеме") in kinds)
        return bool(found)

    def test_clean_evidence_passes(self) -> None:
        for plan in (SMOKE_PLAN, TIMED_PLAN):
            self.assertEqual(ep.leaks(dump(evidence(plan)), MINE), [])
        self.assertEqual(ep.leaks({}, set()), [])

    def test_foreign_value_in_any_place_is_refused(self) -> None:
        """Каждое поле каждого файла портится: чужой текст, длинное число, вложенность."""
        files = evidence()
        for path in places(files):
            if len(path) == 1:
                continue
            for bad in ("alice", 12345678901234567890, 1e300, [["x"]], {"alice": 1}):
                with self.subTest(path=path, bad=bad):
                    one = {path[0]: files[path[0]]}
                    self.assertTrue(self.refused(put(one, path, bad)))
            spot = files
            for key in path:
                spot = spot[key]
            if type(spot) in (int, float):  # логическое значение - не число
                self.assertTrue(self.refused(put({path[0]: files[path[0]]}, path, True)), path)

    def test_unknown_or_lost_field_is_refused(self) -> None:
        files = evidence()
        spots = [(n,) for n in files if n.endswith(".json")]
        spots += [(n, 0) for n in files if not n.endswith(".json")]
        spots += [("result.json", "среда"), ("result.json", "links", 0)]
        spots += [(f"observers/{TICKET}.result", 0, "closed")]
        for path in spots:
            spot = files
            for key in path:
                spot = spot[key]
            with self.subTest(path):
                self.assertTrue(self.refused(put(files, path, spot | {"новое": 1})))
                first = {k: v for k, v in spot.items() if k != next(iter(spot))}
                self.assertTrue(self.refused(put(files, path, first)))

    def test_settings_by_full_path(self) -> None:
        half = "47:<слово-b26371e6>:<слово-3d975fcd>:50:<слово-c0c6ebb3>:52:41"
        lines = [f"core/new_thing = {x}" for x in (*KEYS, half, "5", "1 2", "cubic", "12:34")]
        lines += [
            "core/netdev_rss_key = <слово-b26371e6>",
            "ipv4/fib_multipath_hash_seed = 7",
            "ipv4/fib_multipath_hash_seed = 123456",
            "core/ip_forward = 1",
            "ipv4/ip_forward = 1 ",
            "ipv4/ip_forward = 10",
            "ipv4/conf/alice/forwarding = 1",
            "ipv4/Alice = <слово-b26371e6>",
            "ipv4/a123456789 = <слово-b26371e6>",
            "core/new_token = <слово-b26371e6>",
            "core/tcp_syncookies = 1",
            "без знака равенства",
        ]
        files = evidence()
        for line in lines:
            with self.subTest(line):
                self.assertTrue(self.refused(put(files, ("host-001.json", "sysctl", 0), line)))
        for line in ("core/new_thing = <слово-b26371e6>", f"ipv4/conf/{LINK}/forwarding = 1"):
            self.assertFalse(self.refused(put(files, ("host-001.json", "sysctl", 0), line)))

    def test_text_everywhere(self) -> None:
        files = evidence()
        texts = [KEYS[0], KEYS[2], KEYS[3], KEYS[5], KEYS[6], "f" * 40, "x@example.org"]
        texts += ["ghs_" + "a1B2" * 9, "10.1.2.3", "порт 1234567", "2a01:4f8::1", "PRIVATE KEY"]
        texts += [f"{BOX}0", "docker\u200b", "fe80::1 dev lo", "10.1.2.3:443", "東京"]
        spots = [("host-001.json", "маршруты IPv4", 0), ("result.json", "failures")]
        spots += [
            ("host-001.json", "шаг"),
            ("steps.jsonl", 0, "исход"),
            ("host-001.json", "модули", 0),
        ]
        for text in texts:
            for path in spots:
                with self.subTest(text=text, path=path):
                    value = [text] if path[-1] == "failures" else text
                    self.assertTrue(self.refused(put(files, path, value)))
        for text in ("nf_" + "0a1b2c3d" * 8, "nf_a1", "xt_nat2", "ip_" + "7" * 30, "br"):
            path = ("host-001.json", "модули", 0)
            self.assertTrue(self.refused(put(files, path, text)), text)
        for text in ("123456 " * 4, "1.2.3.4.5.123456.123456.123456", "0x1234abcd", "0x1234 " * 5):
            self.assertTrue(self.refused(put(files, ("host-001.json", "шаг"), text)), text)
        match = {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 7}
        base = {"family": "ip", "table": "nat", "chain": "INPUT"}
        shapes = [
            ("rule", base | {"expr": [{"match": match}]}, True),
            ("rule", base | {"expr": [{"match": match | {"right": 70000}}]}, False),
            ("rule", base | {"expr": [{"match": match | {"right": True}}]}, False),
            ("rule", base | {"expr": [{"match": match | {"op": "accept"}}]}, False),
            ("rule", base | {"expr": [{"match": match | {"table": 1}}]}, False),
            ("rule", base | {"expr": [{"match": match, "accept": None}]}, False),
            ("rule", base | {"expr": [{"accept": 5}]}, False),
            ("rule", base | {"expr": [{"log": {"prefix": "drop"}}]}, False),
            ("rule", base | {"expr": [], "mark": 5}, False),
            ("rule", base | {"expr": {}}, False),
            ("chain", {"family": "ip", "table": "nat", "name": "INPUT"}, True),
            ("chain", {"family": "ip", "table": "nat", "name": "INPUT", "prio": 0}, False),
            ("table", {"family": "ip", "name": "nat"}, True),
            ("table", {"family": "drop", "name": "nat"}, False),
            ("counter", {"family": "ip", "name": "nat"}, False),
        ]
        for kind, body, fine in shapes:
            path = ("host-001.json", "nft: правила", 0)
            line = f"{kind} {json.dumps(body)}"
            self.assertEqual(self.refused(put(files, path, line)), not fine, line)
        for body in ('{"zzq": 1}', '{"chain": 1234567}', '{"chain": "x1", "chain": "INPUT"}', "{"):
            path = ("host-001.json", "nft: правила", 0)
            self.assertTrue(self.refused(put(files, path, f"rule {body}")), body)

    def test_files(self) -> None:
        files = evidence()
        for name in (
            "raw.log",
            "observers/alice.jsonl",
            "observers/x.txt",
            "host-1.json",
            "a/b.json",
        ):
            self.assertEqual(ep.leaks(dump(files | {name: "{}"}), MINE), ["незнакомый файл"])
        double = '{"failures": ["alice"], ' + dump(files)["result.json"][1:]
        for text in (double, "", "не JSON", "NaN", "[]", "1"):
            self.assertTrue(self.refused(files | {"result.json": text}), text)

    def test_broken_publisher_is_caught(self) -> None:
        """Намеренная поломка санитизации: контроль обязан заметить её сам."""
        now = whole(GOOD)
        now["sysctl"] += [f"core/new = {KEYS[0]}", "ipv4/fib_multipath_hash_seed = 7"]
        now["nft: правила"] += ['rule {"mark": 123456789}']
        same = lambda _self, text, *_: text  # noqa: E731
        broken = {
            "ничего не скрывает": {"publish": same},
            "настройки как есть": {"_setting": same},
            "строки как есть": {"line": same, "_json": same},
            "псевдоним раскрывает": {"alias": lambda _self, kind, value: f"<{kind}-{value}>"},
        }
        shot = {"шаг": "сеть out", "снят": "2026-12-31T05:29:50Z"}
        files = evidence()
        good = publisher(keep=tuple(MINE)).publish(now)
        self.assertFalse(self.refused(files | {"host-001.json": shot | good}))
        for name, methods in broken.items():
            with self.subTest(name), mock.patch.multiple(Publisher, **methods):
                out = publisher(keep=tuple(MINE)).publish(now)
                self.assertTrue(self.refused(files | {"host-001.json": shot | out}))

    def test_published_text_is_not_refused(self) -> None:
        """Ложный отказ стоил бы единственного прогона: выход `Publisher` контроль проходит."""
        rng = random.Random(37)  # noqa: S311 - воспроизводимые данные, не секрет
        signs = "0123456789abcdefXYZ :-./,_=<>[]«я"
        texts = ["".join(rng.choices(signs, k=rng.randrange(80))) for _ in range(1500)]
        texts += [f"{a} {b} {c}" for a, b, c in zip(KEYS, KEYS[1:], KEYS[2:], strict=False)]
        texts += ["2001:0db8:0000:0000:0000:0000:0000:0001", "0a:1b:2c:3d:4e:5f", "1:2:3:4:5:6:7:8"]
        clean = publisher()
        self.assertEqual([x for x in texts if not es.closed(clean.line(x), set())], [])


class Verdict(unittest.TestCase):
    """Успех - отдельный вопрос от безопасной публикации: чего в доказательствах нет, то не
    доказано."""

    def why(self, files: dict[str, object], plan: ev.Plan = SMOKE_PLAN) -> list[str]:
        return ev.verdict(dump(files), plan)

    def test_complete_run_is_a_success(self) -> None:
        for plan in (SMOKE_PLAN, TIMED_PLAN):
            self.assertEqual(self.why(evidence(plan), plan), [])

    def test_plan(self) -> None:
        files = evidence()
        for change in ({"part": "1/1"}, {"repeat": 20}, {"docker": "28.0.0"}, {"tests": {}}):
            other = dataclasses.replace(SMOKE_PLAN, **change)
            self.assertIn("план не тот", self.why(files, other), change)
        one = dataclasses.replace(SMOKE_PLAN, tests={ev.NO_LINK: (1, None)})
        self.assertIn("план не тот", self.why(evidence(one), one))  # smoke - только все четыре

    def test_results_match_the_plan(self) -> None:
        cases = [(SMOKE_PLAN, name, bad) for name in ev.SMOKE for bad in ([], [None, None], [0.5])]
        many = ([0.5], [0.5] * 3, [0.5, None], [0.5, True], [0.5, "0.5"], [0.5, 1.01], [None] * 2)
        cases += [(TIMED_PLAN, TIMED_NAME, bad) for bad in many]
        for plan, name, bad in cases:
            with self.subTest(name=name, bad=bad):
                files = put(evidence(plan), ("result.json", "results", name), bad)
                self.assertIn("состав результатов не по плану", self.why(files, plan))
        files = evidence()
        results = files["result.json"]["results"]
        self.assertTrue(self.why(put(files, ("result.json", "results", "лишнее"), [None])))
        for name in ev.SMOKE:
            less = {k: v for k, v in results.items() if k != name}
            self.assertTrue(self.why(put(files, ("result.json", "results"), less)), name)

    def test_every_lost_item_is_noticed(self) -> None:
        """Из каждого списка по очереди убирается и повторяется каждый элемент, каждый файл
        теряется. Снимки машины проверяются отдельно. В измеряемых испытаниях число соединений
        враждебного egress заранее неизвестно, поэтому поштучно они не сверяются."""
        for plan in (SMOKE_PLAN, TIMED_PLAN):
            skip = {"отличаются от исходного", "records"}
            if plan is TIMED_PLAN:
                skip |= {"flows", "syn", "egress_journal"}
            files = evidence(plan)
            for name in files:
                self.assertTrue(self.why({k: v for k, v in files.items() if k != name}, plan), name)
            for path in places(files):
                holder = at(files, path[:-1])
                if path[0].startswith("host-") or len(path) < 2 or not isinstance(holder, list):
                    continue
                inner = not {"syn", "flows"}.isdisjoint(path[:-2])  # числа внутри одного соединения
                if inner or not skip.isdisjoint(path):
                    continue
                for new in (holder[: path[-1]] + holder[path[-1] + 1 :], [*holder, holder[-1]]):
                    if len(path) == 2:
                        changed = files | {path[0]: new}
                    else:
                        changed = put(files, path[:-1], new)
                    with self.subTest(path=path):
                        self.assertTrue(self.why(changed, plan))

    def test_each_value_matters(self) -> None:
        smoke, timed = evidence(), evidence(TIMED_PLAN)
        ticket, link = "0" * 32, "nx00aabbcc00"
        journal, result = f"observers/{ticket}.jsonl", (f"observers/{ticket}.result", 0)
        rows = ("result.json", "ход")
        last = len(smoke["steps.jsonl"]) - 1
        final = max(x for x in smoke if x.startswith("host-"))
        quiet = ("result.json", "links", 0)
        records = (*result, "records")
        cases: list[tuple] = [
            ((*quiet, "n"), 1), ((*quiet, "syn"), [[40001, 7]]), ((*quiet, "flows"), 1),
            ((*quiet, "last"), 1222.0), ((*quiet, "link"), "nx00aabbcc01"),
            (("result.json", "IPv6", "линк"), RAW[1]), (("result.json", "метод", "линк"), RAW[0]),
            (("result.json", "контроль", "линк"), "nx00aabbcc01"),
            (("result.json", "контроль", "линк"), link),
            ((*rows, 0, "линки"), [link]), ((*rows, 0, "билеты"), [ticket]),
            ((*rows, 2, "линки"), []), ((*records, 0, 0), 7), ((*records, 3, 3), 40009),
            ((*records, 0, 6), 16), ((*records, 0, 6), 18), ((*records, 1, 8), 5),
            ((*records, 2, 7), 5), ((*records, 3, 6), 16), ((*records, 0, 4), "203.0.113.5"),
            ((*records, 0, 2), "203.0.113.5"), ((*records, 0, 5), 80),
            ((*result, "flows", 0, 2), 2), ((*result, "flows", 0, 3), False),
            ((*result, "closed", "why"), "билет: отозван"), ((*result, "closed", "lost"), True),
            (("result.json", "lost"), 1), (("result.json", "lag"), 5.1),
            (("result.json", "failures"), ["порт 443"]), (("result.json", "links"), []),
            (("result.json", "links", 1, "bad"), ["порт 443"]),
            (("result.json", "links", 1, "link"), "nx00aabbcc01"),
            (("result.json", "links", 1, "flows"), 2), (("result.json", "links", 1, "syn"), []),
            (("result.json", "контроль"), None), (("result.json", "метод"), None),
            (("result.json", "IPv6"), None), (("result.json", "ход"), []),
            (("result.json", "контроль", "доступны"), 6), (("result.json", "контроль", "сайт"), 0),
            (("result.json", "контроль", "узлы"), 11), (("result.json", "контроль", "захват"), 11),
            (("result.json", "метод", "целей"), 5), (("result.json", "метод", "кадров"), 50),
            (("result.json", "метод", "узлы"), 20), (("result.json", "IPv6", "кадров"), 1),
            (("result.json", "IPv6", "отброшено"), 0), ((*rows, 0, "запрещено"), 1),
            ((*rows, 0, "узлы"), 1), ((*rows, 0, "испытание"), ev.RELAY),
            ((*rows, 0, "значение"), 0.5), ((*rows, 3, "билеты"), []), ((*rows, 3, "линки"), []),
            (("steps.jsonl", 0, "n"), 2), (("steps.jsonl", 2, "начало"), None),
            (("steps.jsonl", 2, "шаг"), "сеть site"), (("steps.jsonl", 2, "исход"), "начат"),
            (("steps.jsonl", 2, "исход"), "отличий 2"), (("steps.jsonl", 2, "исход"), "выполнено"),
            (("steps.jsonl", 0, "отпечаток"), None), (("steps.jsonl", 0, "снимок"), None),
            (("steps.jsonl", 3, "начат"), 1.0), (("steps.jsonl", last, "исход"), "ошибка: OSError"),
            (("steps.jsonl", last, "исход"), "совпало"), (("host-001.json", "шаг"), "сеть out"),
            ((final, "шаг"), "сеть out"), ((final, "маршруты IPv4"), []),
            ((final, "модули"), ["xt_nat"]), ((journal, 0, "link"), "nx00aabbcc01"),
            ((journal, 0, "ticket"), "1" * 32), ((journal, 6, "ev"), "renewed"),
            ((journal, 4, "ev"), "renewed"), ((journal, 3, "n"), 7),
            ((*result, "opened"), False),
            ((*result, "error"), "билет"), ((*result, "closed"), None),
            ((*result, "link"), "nx00aabbcc01"), ((*result, "problems"), ["порт 443"]),
            ((*result, "denied0"), None), ((*result, "flows", 0, 0), 1),
            ((*result, "flows", 0, 1), 9), ((*result, "records"), []),
            ((*result, "closed", "residue"), ["порт"]), ((*result, "closed", "lost"), 0),
            ((*result, "closed", "link_removed"), 1.0), ((*result, "closed", "counters"), None),
            ((*result, "closed", "counters", "late"), 1),
            ((*result, "closed", "counters", "denied"), 3),
            ((*result, "closed", "counters", "logged"), 4),
            ((*result, "closed", "egress_journal"), None),
        ]  # fmt: skip
        for path, bad in cases:
            with self.subTest(path=path, bad=bad):
                self.assertTrue(self.why(put(smoke, path, bad)))
        for path, bad in (
            ((*rows, 1, "линк"), None), ((*rows, 1, "линк"), "nx00aabbcc01"),
            ((*result, "closed", "link_removed"), 1222.4),
            ((*result, "closed", "link_removed"), 1222.65),
            ((*result, "closed", "at"), 1221.0), ((*rows, 1, "с"), 1222.1),
            ((*rows, 1, "последний"), 1222.4),
            ((*rows, 1, "до"), 1222.4), ((*rows, 1, "предел"), 2.0), ((*rows, 1, "значение"), 0.4),
            (("result.json", "links", 0, "n"), 20), (("result.json", "links", 0, "flows"), 0),
            (("result.json", "links", 0, "last"), 1222.6), ((*result, "opened"), False),
            ((*result, "closed", "residue"), ["порт"]), ((journal, 0, "link"), "nx00aabbcc01"),
        ):  # fmt: skip
            with self.subTest(path=path, bad=bad):
                self.assertTrue(self.why(put(timed, path, bad), TIMED_PLAN))
        self.assertEqual(smoke["result.json"]["links"][1]["link"], link)

    def test_order_and_strangers(self) -> None:
        files = evidence()
        ticket, stray = "0" * 32, "1" * 32
        rows, links = files["result.json"]["ход"], files["result.json"]["links"]
        journal = files[f"observers/{ticket}.jsonl"]
        late = {"n": len(journal), "at": 9.0, "ev": "renewed"}
        more = put(files, ("result.json", "links"), [*links, links[0] | {"link": "nx00aabbcc01"}])
        for name, bad in {
            "линк там, где его нет": put(
                more, ("result.json", "ход", 0, "линки"), ["nx00aabbcc01"]
            ),
            "порядок испытаний": put(files, ("result.json", "ход"), [rows[1], rows[0], *rows[2:]]),
            "чужой линк": put(
                files, ("result.json", "links"), [*links, links[0] | {"link": "nx00aabbcc01"}]
            ),
            "чужой наблюдатель": files | {f"observers/{stray}.jsonl": journal},
            "событие после закрытия": files | {f"observers/{ticket}.jsonl": [*journal, late]},
        }.items():
            with self.subTest(name):
                self.assertTrue(self.why(bad))

    def alone(self, name: str) -> tuple[dict[str, object], ev.Plan]:
        limit = 0.0 if name in (ev.END, ev.ENDLESS) else 3.0 if "SIG" in name else 1.0
        plan = dataclasses.replace(TIMED_PLAN, tests={name: (1, limit)}, repeat=1)
        return evidence(plan), plan

    def refuse(self, files: dict[str, object], plan: ev.Plan, cases: dict[str, object]) -> None:
        for name, bad in cases.items():
            bad = put(files, *bad) if isinstance(bad, tuple) else bad
            with self.subTest(name=name):
                self.assertIn("нет свидетельств наблюдателя", self.why(bad, plan))

    def test_every_measured_trial_has_a_criterion(self) -> None:
        """Полный набор доказательств каждого измерения проходит и публикуется."""
        for name in sorted(ev.MEASURED):
            with self.subTest(name=name):
                files, plan = self.alone(name)
                self.assertEqual((self.why(files, plan), ep.leaks(dump(files), MINE)), ([], []))
        for name, limit in (("два запуска", None), ("выдумка", 1.0), (ev.RELAY, 1.0)):
            tests = {ev.NO_LINK: (1, None), name: (1, limit)}
            plan = dataclasses.replace(TIMED_PLAN, tests=tests)
            self.assertIn("для испытания нет критерия", self.why(evidence(TIMED_PLAN), plan))

    def test_missing_evidence_is_a_refusal(self) -> None:
        """Контрпримеры ревью 6576371561 и 6576378065 - для каждого обычного измерения."""
        ticket = "0" * 32
        journal, result = f"observers/{ticket}.jsonl", f"observers/{ticket}.result"
        for name in sorted(ev.MEASURED - {ev.KILLED, ev.ENDLESS}):
            files, plan = self.alone(name)
            shut, row = (result, 0, "closed"), ("result.json", "ход", 0)
            swept = copy.deepcopy(files)
            del swept[result]
            swept["result.json"]["ход"][0]["до"] = None
            swept[journal][-1] = {"at": 1223.0, "ev": "closed", "why": "cleanup"}
            lost = put(files, (*shut, "lost"), True)
            told = at(lost, (result, 0, "problems"))
            lost = put(lost, (result, 0, "problems"), ["буфер записей переполнен", *told])
            self.assertEqual(ep.leaks(dump(lost), MINE), [])  # отказ публикуется
            records = at(files, (result, 0, "records"))
            fewer = put(files, (result, 0, "records"), records[:-1])
            self.refuse(files, plan, {
                "нет итога, ложная уборка": swept,
                "нет итога": {k: v for k, v in files.items() if k != result},
                "нет журнала egress": ((*shut, "egress_journal"), None),
                "журнал egress пуст": ((*shut, "egress_journal"), []),
                "запись egress потеряна": ((*shut, "egress_journal", 0, "n"), 1),
                "egress не включался": ((*shut, "egress_journal", 0, "ev"), "refused"),
                "потеря записей": lost,
                "потеря записей без пояснения": ((*shut, "lost"), True),
                "записей меньше счётчика": fewer,
                "остаток": ((*shut, "residue"), ["журнал egress: egress: TimeoutError"]),
                "другая причина": ((*shut, "why"), "потеряны записи ядра"),
                "ложная уборка": ((*shut, "why"), "cleanup"),
                "лишний билет": ((*row, "билеты"), [ticket, ticket]),
                "чужое событие": ((*row, "процесс"), self.alone(ev.KILLED)[0]["result.json"]
                                  ["ход"][0]["процесс"]),
            })  # fmt: skip

    def test_start_is_bound_to_the_event(self) -> None:
        """Контрпример ревью 6576945891: захват, журналы и причина прежние, подменён один срок."""
        row, last = ("result.json", "ход", 0), 1222.5
        for name in sorted(ev.RECORDED):
            files, plan = self.alone(name)
            moments = files["events.jsonl"]
            spot = next(i for i, x in enumerate(moments) if "событие" in x)
            event = ("events.jsonl", spot)

            def shifted(since: float, files=files, name=name) -> dict[str, object]:
                out = put(put(files, (*row, "с"), since), (*row, "значение"), last - since)
                return put(out, ("result.json", "results", name, 0), last - since)

            self.assertEqual(self.why(shifted(1222.0), plan), [])
            renamed = "остановка" if name != "остановка" else "отзыв"
            again = [*moments, moments[spot] | {"n": len(moments) + 1}]
            gone = [x for x in moments if "событие" not in x]
            self.refuse(files, plan, {
                **{f"срок с {x}": shifted(x) for x in (1222.5, 1222.0005, 1222.2, 1221.9)},
                "закрылся до события": ((f"observers/{'0' * 32}.result", 0, "closed", "at"),
                                        1221.9),
                "журнала нет": {k: v for k, v in files.items() if k != "events.jsonl"},
                "события нет": files | {"events.jsonl": gone},
                "события нет, номера подряд": files | {"events.jsonl": [
                    x | {"n": i} for i, x in enumerate(gone, 1)]},
                "событие дважды": files | {"events.jsonl": again},
                "другое событие": ((*event, "событие"), renamed),
                "чужой билет": ((*event, "билет"), "1" * 32),
                "времени нет": ((*event, "начато"), None),
                "время другое": ((*event, "начато"), 1222.0005),
                "кончилось раньше начала": ((*event, "кончено"), 1221.9),
                "номер не подряд": ((*event, "n"), 9),
            })  # fmt: skip

    def test_source_of_state_confirms_the_event(self) -> None:
        """Даже согласованная подмена срока и записи события расходится с ответами источника."""
        row, last = ("result.json", "ход", 0), 1222.5
        for name in sorted(ev.TOLD):
            files, plan = self.alone(name)
            first, second, event, after = (("events.jsonl", i) for i in range(4))

            def moved(since: float, files=files, name=name, event=event) -> dict[str, object]:
                out = put(put(files, (*row, "с"), since), (*row, "значение"), last - since)
                out = put(out, ("result.json", "results", name, 0), last - since)
                return put(put(out, (*event, "начато"), since), (*event, "кончено"), since)

            quiet = [x for i, x in enumerate(files["events.jsonl"]) if i > 1]
            other = "билет: остановлен" if name != "остановка" else "билет: отозван"
            self.refuse(files, plan, {
                "позже ответа": moved(1222.4), "раньше верного ответа": moved(1221.6),
                "новый ответ другой": ((*after, "ответ"), other),
                "ответ не сменился": ((*after, "ответ"), "верно"),
                "новый ответ до верного": put(
                    put(files, (*first, "ответ"), ev.TOLD[name]), (*second, "ответ"), "верно"),
                "неизвестный ответ": ((*second, "ответ"), "иное"),
                "ответ после закрытия": put(
                    put(files, (*after, "начато"), 1223.0), (*after, "кончено"), 1223.1),
                "верных ответов нет": files | {"events.jsonl": [
                    x | {"n": i} for i, x in enumerate(quiet, 1)]},
                "новых ответов нет": files | {"events.jsonl": files["events.jsonl"][:3]},
            })  # fmt: skip

    def test_value_is_computed_from_the_row(self) -> None:
        for name in ("отзыв", ev.KILLED, ev.END):
            files, plan = self.alone(name)
            less = put(files, ("result.json", "ход", 0, "значение"), -0.25)
            less = put(less, ("result.json", "results", name, 0), -0.25)
            self.assertIn("ход испытаний не подтверждает результаты", self.why(less, plan))

    def test_nothing_foreign_in_the_event_journal(self) -> None:
        files, _ = self.alone("отзыв")
        for spot in (0, 2):
            for key in files["events.jsonl"][spot]:
                for value in ("f" * 64, "python3 /home/user/x", -1, [], None):
                    with self.subTest(spot=spot, key=key, value=value):
                        bad = put(files, ("events.jsonl", spot, key), value)
                        self.assertEqual(ep.leaks(dump(bad), MINE), ["журнал событий: не по схеме"])
            more = put(files, ("events.jsonl", spot, "лишнее"), 1)
            self.assertEqual(ep.leaks(dump(more), MINE), ["журнал событий: не по схеме"])

    def test_event_where_none_is_expected(self) -> None:
        for name in (ev.KILLED, ev.FROZEN, ev.END, "gate: kill"):
            files, plan = self.alone(name)
            extra = {"n": 3, "билет": "0" * 32, "событие": "отзыв", "начато": 1.0, "кончено": 1.0}
            more = files | {"events.jsonl": [*files["events.jsonl"], extra]}
            self.refuse(files, plan, {name: more})

    def test_extra_observer(self) -> None:
        """Второй билет допустим только у убитого наблюдателя, и там он обязателен."""
        second = f"observers/{'1' * 32}.result"
        row = ("result.json", "ход", 0, "билеты")
        killed, plan = self.alone(ev.KILLED)
        alone = put(killed, row, ["0" * 32])
        del alone[second]
        self.refuse(alone, plan, {"второго не было": alone})
        for name in ("отзыв", ev.END, ev.ENDLESS):
            files, plan = self.alone(name)
            more = put(files | {second: killed[second]}, row, ["0" * 32, "1" * 32])
            self.refuse(files, plan, {f"{name}: второй билет": more})

    def test_traffic_is_required(self) -> None:
        """Нет обмена до или после события - предел измерять было нечем."""
        row = ("result.json", "ход", 0)
        files, plan = self.alone(ev.KILLED)
        late = put(files, (*row, "процесс", "начато"), at(files, (*row, "последний")))
        late = put(late, (*row, "процесс", "подтверждено"), at(files, (*row, "последний")) + 0.1)
        self.refuse(files, plan, {"обмена после убийства нет": late})
        for name in (ev.END, ev.ENDLESS, "отзыв"):
            files, plan = self.alone(name)
            quiet = put(files, (*row, "последний"), at(files, (*row, "с")) - 5)
            quiet = put(quiet, (*row, "значение"), -5.0)
            quiet = put(quiet, ("result.json", "links", 0, "last"), at(files, (*row, "с")) - 5)
            quiet = put(quiet, ("result.json", "results", name, 0), -5.0)
            self.refuse(files, plan, {f"{name}: обмен кончился раньше": quiet})
        self.refuse(files, plan, {"предел снятия не записан": ((*row, "до"), None)})
        files, plan = self.alone(ev.ENDLESS)
        early = put(files, (*row, "процесс", "начато"), T_END - 0.1)
        self.refuse(files, plan, {"убит до конца билета": early})

    def test_limit_counts_from_the_end_of_the_ticket(self) -> None:
        files, plan = self.alone(ev.END)
        row, shut = ("result.json", "ход", 0), (f"observers/{'0' * 32}.result", 0, "closed", "at")
        moved = put(files, (*row, "с"), T_END + 0.05)
        moved = put(moved, (*row, "значение"), at(files, (*row, "последний")) - T_END - 0.05)
        moved = put(moved, ("result.json", "results", ev.END, 0), at(moved, (*row, "значение")))
        self.refuse(files, plan, {"срок не от конца билета": moved,
                                  "закрылся раньше срока": (shut, T_END - 0.1)})  # fmt: skip

    def test_someone_must_have_been_answered(self) -> None:
        files, plan = self.alone("отзыв")
        path = f"observers/{'0' * 32}.result"
        asked = [x for x in at(files, (path, 0, "records")) if x[2] == ev.EGRESS and x[6] & 31 == 2]
        asked = [[i, *x[1:]] for i, x in enumerate(asked)]
        found = ef.analyse(
            [ef.Record(*x) for x in asked], len(asked), ev.EGRESS, ev.SITE, 443, False
        )
        self.assertFalse(any(x.accepted for x in found.flows))
        files = put(files, (path, 0, "records"), asked)
        files = put(
            files, (path, 0, "flows"), [[x.port, x.isn, x.syn, x.closed] for x in found.flows]
        )
        files = put(files, (path, 0, "problems"), found.problems)
        files = put(files, (path, 0, "closed", "counters", "logged"), len(asked))
        run = ev.Run(dump(files), plan)
        self.assertIsNotNone(run.analysed(json.loads(run.files[path])))
        self.refuse(files, plan, {"никто не ответил": files})

    def test_reasons_do_not_replace_each_other(self) -> None:
        ticket = "0" * 32
        files, plan = self.alone("отзыв")
        for why in (
            "билет: остановлен",
            "билет: не действует",
            "билет истёк",
            "билет: отозван, остановлен",
        ):
            bad = put(files, (f"observers/{ticket}.result", 0, "closed", "why"), why)
            bad = put(bad, (f"observers/{ticket}.jsonl", 6, "why"), why)
            self.assertEqual(self.why(bad, plan), ["нет свидетельств наблюдателя"])

    def test_journal_and_result_name_the_same_reason(self) -> None:
        files, plan = self.alone("отзыв")
        journal = f"observers/{'0' * 32}.jsonl"
        for why in ("билет: остановлен", "cleanup"):
            self.refuse(files, plan, {why: ((journal, 6, "why"), why)})

    def test_only_known_attempts_are_expected(self) -> None:
        """Враждебный egress пробует три запрещённые цели, и ядро это записывает. Любое другое
        замечание, даже честно названное, - отказ; у настоящего egress - и эти три."""
        for name, change in {
            "чужая цель": {4: "203.0.113.6"}, "чужой порт": {5: 444}, "ответ оттуда": {6: 18},
            "чужой отправитель": {2: "10.239.100.3"},
        }.items():  # fmt: skip
            files, plan = self.alone("отзыв")
            path = f"observers/{'0' * 32}.result"
            for key, value in change.items():
                files = put(files, (path, 0, "records", 12, key), value)
            found = ef.analyse(
                [ef.Record(*x) for x in at(files, (path, 0, "records"))], 16,
                ev.EGRESS, ev.SITE, 443, False,
            )  # fmt: skip
            files = put(files, (path, 0, "problems"), found.problems)
            with self.subTest(name=name):
                self.assertIn("нет свидетельств наблюдателя", self.why(files, plan))
        files, plan = self.alone("отзыв")
        syn = ("result.json", "links", 0, "syn")
        self.refuse(files, plan, {
            "кадр без записи ядра": (syn, [*at(files, syn), [40009, 5]]),
            "повтор кадра": (syn, [*at(files, syn), at(files, syn)[0]]),
            "соединения нет в захвате": (syn, at(files, syn)[1:]),
        })  # fmt: skip
        smoke = evidence()
        path = next(x for x in smoke if x.endswith(".result"))
        extra = ef.Record(12, 1.8e9, ev.EGRESS, 41001, ev.OTHER, 443, ef.SYN, 1, 0)
        smoke = put(
            smoke,
            (path, 0, "records"),
            [*at(smoke, (path, 0, "records")), [*dataclasses.astuple(extra)]],
        )
        smoke = put(smoke, (path, 0, "closed", "counters", "logged"), 13)
        text = f"чужой пакет: {ev.EGRESS}:41001 -> {ev.OTHER}:443"
        self.assertTrue(self.why(put(smoke, (path, 0, "problems"), [text])))

    def test_killed_observer(self) -> None:
        """Убитый итога не пишет. Срок доказывают исход процесса от ядра, журнал до события, захват
        и уборка именно этого линка - и только в двух испытаниях, которые его убивают."""
        ticket, second = "0" * 32, "1" * 32
        journal, row = f"observers/{ticket}.jsonl", ("result.json", "ход", 0)
        for name in (ev.KILLED, ev.ENDLESS):
            files, plan = self.alone(name)
            log = files["steps.jsonl"]
            sweep = next(i for i, x in enumerate(log) if x["шаг"].startswith("линк убран: "))
            shot, proof = log[sweep + 1]["снимок"], (*row, "процесс")
            port = json.dumps({"name": RAW[0], "index": 3, "master": BRIDGE, "kind": "veth",
                               "peer": "снаружи", "up": True, "mtu": 1500})  # fmt: skip
            own = json.loads(port) | {"name": files["result.json"]["links"][0]["link"]}
            up = next(
                x["снимок"] for x in log if x["шаг"].endswith(": линк включён") and x["снимок"]
            )
            gone = [x for x in files[up]["интерфейсы"] if own["name"] not in x]
            self.assertLess(len(gone), len(files[up]["интерфейсы"]))
            last = at(files, (*row, "последний"))
            soon = put(files, (journal, 6, "at"), last - 0.01)
            soon = put(soon, ("steps.jsonl", sweep, "начат"), last - 0.02)
            if name == ev.ENDLESS:  # событие тоже раньше: проверяется именно порядок
                soon = put(soon, (*row, "процесс", "подтверждено"), last - 0.02)
            whole_result = observer(publisher(keep=tuple(MINE)), ticket, own["name"])
            self.refuse(files, plan, {
                "процесса нет": (proof, None),
                "вид": ((*proof, "вид"), "SIGSTOP"), "исход": ((*proof, "исход"), "остановлен"),
                "чужой билет": ((*proof, "билет"), second), "номер": ((*proof, "pid"), 0),
                "контейнер": ((*proof, "контейнер"), BOX), "старт": ((*proof, "рождён"), 0),
                "событие после трафика": ((*proof, "начато"), 1270.0),
                "подтверждено раньше": ((*proof, "подтверждено"), 1.0),
                "подтверждено после уборки": ((*proof, "подтверждено"), 1290.0),
                "закрылся сам": ((journal, 6, "n"), 6),
                "не уборка": ((journal, 6, "why"), "билет истёк"),
                "писал после смерти": ((journal, 5, "at"), 1280.0),
                "срок не от него": ((*row, "с"), 1221.45), "есть предел": ((*row, "до"), 1300.0),
                "линк не убран": (("steps.jsonl", sweep + 1, "шаг"), "линк удалён"),
                "уборка в другое время": (("steps.jsonl", sweep, "начат"), 1299.0),
                "линк остался": (
                    (shot, "интерфейсы"),
                    [*files[shot]["интерфейсы"], json.dumps(own)],
                ),
                "итог есть": files | {f"observers/{ticket}.result":
                                      whole_result[f"observers/{ticket}.result"]},
                "журнала нет": {k: v for k, v in files.items() if k != journal},
                "линка не было в снимке": ((up, "интерфейсы"), gone),
                "пакет после уборки": soon,
                "журнал чужого билета": ((journal, 0, "ticket"), second),
                "журнал чужого линка": ((journal, 0, "link"), "nx00aabbcc03"),
                "линк не включался": files | {journal: [
                    x | ({"n": x["n"] - (x["n"] > 3)} if "n" in x else {})
                    for x in files[journal] if x["ev"] != "link"]},
                "лишнее событие": ((journal, 5), files[journal][5] | {"ev": "attached"}),
                "запись потеряна": ((journal, 5, "n"), 6),
            })  # fmt: skip
            if name == ev.KILLED:
                path = f"observers/{second}.result"
                self.refuse(files, plan, {
                    "второй открылся": ((path, 0, "opened"), True),
                    "второй отказал не из-за остатков": ((path, 0, "error"), "билет истёк"),
                    "второй что-то открывал": files | {f"observers/{second}.jsonl": [
                        x | {"ticket": second} if x["ev"] == "opening" else x
                        for x in files[journal]]},
                    "второй что-то закрывал": ((path, 0, "closed"),
                                               whole_result[f"observers/{ticket}.result"][0]["closed"]),
                })  # fmt: skip

    def test_frozen_observer(self) -> None:
        files, plan = self.alone(ev.FROZEN)
        proof = ("result.json", "ход", 0, "процесс")
        shut = (f"observers/{'0' * 32}.result", 0, "closed")
        self.refuse(files, plan, {
            "нет процесса": (proof, None), "убит": ((*proof, "вид"), "SIGKILL"),
            "проснулся до конца аренды": ((*proof, "подтверждено"), 1224.0),
            "закрылся во сне": ((*shut, "at"), 1224.0),
            "трафика не было": ((*proof, "начато"), 1222.6),
            "срок не от продления": (("result.json", "ход", 0, "с"), 1222.1),
        })  # fmt: skip

    def test_recycled_container(self) -> None:
        """Смену поколения подтверждают процесс у ядра и шаг стенда именно с этим контейнером."""
        for name in ("gate: kill", "zap: restart", "executor: recreate"):
            files, plan = self.alone(name)
            log = files["steps.jsonl"]
            act = next(i for i, x in enumerate(log) if x["шаг"].endswith(BOX))
            proof = ("result.json", "ход", 0, "процесс")
            self.refuse(files, plan, {
                "нет процесса": (proof, None), "другой контейнер": ((*proof, "контейнер"), NET),
                "другое действие": ((*proof, "вид"), "SIGKILL"),
                "другой миг": ((*proof, "начато"), 1222.005),
                "шаг с другим контейнером": put(
                    put(files, ("steps.jsonl", act, "шаг"), f"docker pause {BOX}"),
                    ("steps.jsonl", act + 1, "шаг"), f"docker pause {BOX}"),
                "шаг в другое время": (("steps.jsonl", act, "начат"), 1222.4),
            })  # fmt: skip

    def test_nothing_foreign_in_the_process_record(self) -> None:
        for name in (ev.KILLED, "gate: kill"):
            files, _ = self.alone(name)
            place = ("result.json", "ход", 0, "процесс")
            for key in at(files, place):
                with self.subTest(name=name, key=key):
                    for value in ("f" * 64, "python3 /home/user/x", -1, [], True):
                        bad = put(files, (*place, key), value)
                        self.assertEqual(ep.leaks(dump(bad), MINE), ["итог: не по схеме"])
            self.assertTrue(ep.leaks(dump(put(files, (*place, "лишнее"), 1)), MINE))

    def test_step_must_be_the_only_one(self) -> None:
        files, plan = self.alone("gate: kill")
        run = ev.Run(dump(files), plan)
        name = f"docker kill {BOX}"
        self.assertIsNotNone(run.done(name, 1222.0))
        run.log += [x | {"n": x["n"] + 500} for x in run.log if x["шаг"] == name]
        self.assertIsNone(run.done(name, 1222.0))

    def test_kernel_records_prove_the_flows(self) -> None:
        """Число записей ничего не доказывает: сводка выводится из самих записей заново."""
        files = evidence()
        path = (f"observers/{'0' * 32}.result", 0)
        records = at(files, (*path, "records"))
        for name, bad in {
            "переставлены": [records[1], records[0], *records[2:]],
            "повтор": [*records[:3], records[2], *records[4:]],
            "нет закрытия": records[:-1],
            "лишний поток": [*records, [12, 1.8e9, ev.EGRESS, 40009, ev.SITE, 443, 2, 7, 0]],
        }.items():
            changed = put(files, (*path, "records"), bad)
            for count in (12, len(bad)):  # и когда счётчик подогнан под число записей
                full = put(changed, (*path, "closed", "counters", "logged"), count)
                with self.subTest(name=name, count=count):
                    self.assertTrue(self.why(full))
        # Согласованная сводка незакрытого потока - правда о неудаче, а не успех.
        part = put(files, (*path, "records"), records[:-1])
        part = put(part, (*path, "closed", "counters", "logged"), 11)
        part = put(part, (*path, "flows", 2, 3), False)
        self.assertEqual(self.why(part), ["нет свидетельств наблюдателя"])

    def test_lost_records_stay_visible(self) -> None:
        """`FlowLog.lost` - логическое. Потеря - всегда отказ, но доказательства её публикуются."""
        files = evidence()
        path = (f"observers/{'0' * 32}.result", 0, "closed")
        self.assertIs(at(files, (*path, "lost")), False)
        bad = put(files, (*path, "lost"), True)
        bad = put(bad, (path[0], 0, "problems"), ["буфер записей переполнен"])
        self.assertEqual(ep.leaks(dump(bad), MINE), [])
        self.assertEqual(self.why(bad), ["нет свидетельств наблюдателя"])
        for wrong in (0, 1, None, "нет", 0.0):
            changed = put(files, (*path, "lost"), wrong)
            self.assertEqual(ep.leaks(dump(changed), MINE), ["итог наблюдателя: не по схеме"])
            self.assertTrue(self.why(changed))
        closed = at(files, path)
        less = put(files, path, {k: v for k, v in closed.items() if k != "lost"})
        self.assertTrue(self.why(less))  # поля нет, если до учёта записей не дошло: не успех
        self.assertEqual(ep.leaks(dump(less), MINE), [])

    def test_links_are_seen_on_the_machine(self) -> None:
        """Каждый линк, на который ссылаются доказательства, виден в снимке своего шага."""
        files = evidence()
        for name, shot in files.items():
            if name.startswith("host-") and "линк включён" in shot["шаг"]:
                *rest, port = shot["интерфейсы"]
                port = json.loads(port)
                for bad in ({"name": VETH}, {"up": False}, {"master": None}):
                    ports = [*rest, json.dumps(port | bad)]
                    with self.subTest(name=name, bad=bad):
                        self.assertTrue(self.why(put(files, (name, "интерфейсы"), ports)))

    def test_start_modules(self) -> None:
        """Два модуля: только эти имена, только этот шаг, только одноразовая машина."""
        files = evidence()
        shots = sorted(x for x in files if x.startswith("host-"))
        at = next(i for i, x in enumerate(shots) if files[x]["шаг"] == es.FIRST_START)
        both, fact = sorted(es.START_MODULES), ("result.json", "модули")

        def shown(found: list[list[str]]) -> dict[str, object]:
            out = copy.deepcopy(files)
            for name, extra in zip(shots, found, strict=True):
                out[name]["модули"] = sorted({*out[name]["модули"], *extra} - {"нет", *both}
                                             | {*extra})  # fmt: skip
            return out

        def told(found: list[list[str]], names: list[str]) -> dict[str, object]:
            value = {"одноразовая": True, "допущены": names, "остались": names}
            return put(shown(found), fact, value)

        n = len(shots)
        late = n - at
        self.assertEqual(self.why(told([[]] * n, [])), [])  # модули уже были или не нужны
        self.assertEqual(self.why(told([[]] * at + [both[:1]] * late, both[:1])), [])
        for name, bad in {
            "раньше шага": told([[]] * (at - 1) + [both] * (late + 1), both),
            "чужой на миг до шага": told([[], ["xt_set"]] + [[]] * (at - 2) + [both] * late, both),
            "позже шага": told([[]] * (at + 1) + [both] * (late - 1), both),
            "исчез к концу": told([[]] * at + [both] * (late - 1) + [[]], both),
            "исчез в середине": told([[]] * at + [both, []] + [both] * (late - 2), both),
            "второй появился потом": told([[]] * at + [both[:1]] + [both] * (late - 1), both),
            "лишний на том же шаге": told([[]] * at + [[*both, "xt_set"]] * late, both),
            "лишний на миг": told(
                [[]] * at + [both, [*both, "xt_set"]] + [both] * (late - 2), both
            ),
            "не названы": told([[]] * at + [both] * late, []),
            "названы, но не появились": told([[]] * n, both),
            "не одноразовая": put(files, (*fact, "одноразовая"), False),
            "другая версия Docker": put(files, ("result.json", "среда", "docker"), "28.5.0"),
            "остался не весь": put(files, (*fact, "остались"), both[:1]),
            "факта нет": put(files, fact, None),
            "снимок до - не тот": put(files, (shots[at - 1], "шаг"), "сеть site"),
        }.items():
            with self.subTest(name=name):
                self.assertIn("модули ядра не подтверждены", self.why(bad))
        for wrong in (["xt_set"], ["<модуль-00000000>"], "xt_nat", [1]):
            self.assertTrue(ep.leaks(dump(put(files, (*fact, "допущены"), wrong)), MINE))

    def test_torn_journal(self) -> None:
        """Обрывок не пропадает и не срывает уборку. Успехом он бывает лишь в испытании, которое
        само его создаёт, и только если выход по этой причине и закрылся."""
        ticket = "0" * 32
        text = dump(evidence())[f"observers/{ticket}.jsonl"].splitlines()
        lines = "\n".join([*text[:5], text[5][:-5] + text[6]]) + "\n"
        torn = ep.journal(lines)
        self.assertEqual(torn[-1], {"n": 5, "at": 0.0, "ev": "broken"})
        self.assertEqual(
            [x["ev"] for x in torn[:5]], ["opening", "created", "attached", "link", "armed"]
        )
        self.assertEqual(ep.journal('[]\n{"n": 1}\n5\n')[2]["ev"], "broken")
        files, plan = self.alone(ev.TORN)
        plain = self.alone("отзыв")[0][f"observers/{ticket}.jsonl"]
        self.assertTrue(self.why(files | {f"observers/{ticket}.jsonl": plain}, plan))
        files[f"observers/{ticket}.jsonl"] = torn
        other = put(files, (f"observers/{ticket}.result", 0, "closed", "why"), "билет: отозван")
        self.assertTrue(self.why(other, plan))
        self.assertEqual((self.why(files, plan), ep.leaks(dump(files), MINE)), ([], []))
        after = {"n": 6, "at": 9.0, "ev": "renewed"}
        self.assertTrue(self.why(files | {f"observers/{ticket}.jsonl": [*torn, after]}, plan))
        for other in (SMOKE_PLAN, TIMED_PLAN):
            self.assertTrue(self.why(evidence(other) | {f"observers/{ticket}.jsonl": torn}, other))

    def test_not_data(self) -> None:
        self.assertEqual(ev.verdict({}, SMOKE_PLAN), ["доказательства не читаются или их нет"])
        for text in ("", "[]", "{}", "null", "не JSON"):
            for name in ("result.json", "steps.jsonl", "host-001.json"):
                self.assertTrue(ev.verdict(dump(evidence()) | {name: text}, SMOKE_PLAN))


class Report(unittest.TestCase):
    """Все каналы вывода: файлы, stdout и stderr."""

    def go(self, files: dict[str, object], code: int = 0, lines: tuple = (), error=None) -> tuple:
        def work(out: Path, own: set[str]) -> tuple[int, list[str]]:
            own |= MINE
            for name, text in dump(files).items():
                (out / name).parent.mkdir(exist_ok=True)
                (out / name).write_text(text, encoding="utf-8")
            self.work = out
            self.assertEqual((list(target.iterdir()), said.getvalue()), ([], ""))
            if error:
                raise error
            return code, list(lines)

        said, errors, got = io.StringIO(), io.StringIO(), None
        with tempfile.TemporaryDirectory() as top:
            target = Path(top) / "out"
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(errors):
                try:
                    got = ep.report(target, work, SMOKE_PLAN)
                except BaseException as failure:
                    got = type(failure)
            self.assertFalse(self.work.exists())
            published = {x.relative_to(target).as_posix() for x in target.rglob("*") if x.is_file()}
            text = "".join(x.read_text(encoding="utf-8") for x in target.rglob("*") if x.is_file())
        self.assertEqual(errors.getvalue(), "")
        for secret in ("alice", KEYS[0], "10.1.2.3"):
            self.assertNotIn(secret, text + said.getvalue())
        self.assertEqual(said.getvalue().count("ИТОГ:"), 1)
        return got, published, said.getvalue()

    def test_success_only_after_publication(self) -> None:
        code, published, said = self.go(evidence(), lines=("Время: 3 с",))
        self.assertEqual((code, published), (0, set(evidence())))
        self.assertTrue(said.endswith("ИТОГ: все выбранные испытания выполнены\n"))

    def test_everything_else_is_a_failure(self) -> None:
        good = evidence()
        leak = put(good, ("result.json", "failures"), [f"alice {KEYS[0]}"])
        partial = {k: v for k, v in good.items() if k != "steps.jsonl"}
        cases = {
            "утечка в файле": ({"files": leak, "lines": ("alice",)}, 1, {"refused.json"}),
            "чужое имя файла": ({"files": good | {"alice.log": "x"}}, 1, {"refused.json"}),
            "нет журнала": ({"files": partial}, 1, set(partial)),
            "нет ничего": ({"files": {}}, 1, set()),
            "утечка в выводе": ({"files": good, "lines": (f"alice {KEYS[0]}",)}, 1, set(good)),
            "отказ стенда": ({"files": good, "code": 1}, 1, set(good)),
            "отказ начинать": ({"files": {}, "code": 2}, 2, set()),
            "отмена": ({"files": good, "error": SystemExit(3)}, SystemExit, set(good)),
            "сбой": ({"files": good, "error": OSError("alice")}, OSError, set(good)),
            "отмена и утечка": ({"files": leak, "error": SystemExit(3)}, None, {"refused.json"}),
        }
        for name, (given, want, files) in cases.items():
            with self.subTest(name):
                code, published, said = self.go(**given)
                self.assertEqual(published, files)
                self.assertTrue(said.endswith("ИТОГ: ОТКАЗ\n"))
                self.assertNotIn("выполнены", said)
                self.assertNotEqual(code, 0)
                refused = "публикация запрещена" in said
                self.assertEqual(refused, files == {"refused.json"} and "error" not in given)
                if want:
                    self.assertEqual(code, want)


class Publish(unittest.TestCase):
    def test_foreign_names_are_hidden_and_stable(self) -> None:
        one = publisher(keep=(LINK, BRIDGE)).publish(plus(GOOD))
        text = json.dumps(one, ensure_ascii=False)
        for secret in ("shop", ALIEN, "vethalien01", "172.20.", "11111111-2222", "DAEMON-1"):
            self.assertNotIn(secret, text)
        for kept in ("ipv6/conf/all/forwarding = 0", ":FORWARD DROP", LINK, BRIDGE, "docker0"):
            self.assertIn(kept, text)
        self.assertEqual(one, publisher(keep=(LINK, BRIDGE)).publish(plus(GOOD)))
        self.assertNotEqual(one, publisher(salt=b"x", keep=(LINK, BRIDGE)).publish(plus(GOOD)))

    def test_a_change_survives_publication(self) -> None:
        now = plus({"маршруты IPv6": ["fe80::/64 dev vethalien01"]})
        a, b = (publisher().publish(x) for x in (BASE, now))
        self.assertEqual(len(differences(a, b, Own())), 1)

    def test_every_form_of_address(self) -> None:
        rng = random.Random(37)  # noqa: S311 - воспроизводимые данные, не секрет
        forms = ["fe80::1", "fd00::", "2a01:4f8::1", "1::", "::ffff:10.1.2.3", "10.1.2.3"]
        for _ in range(300):
            groups = [rng.choice((0, 0, rng.randrange(1, 65536))) for _ in range(7)]
            number = sum(g << 16 * i for i, g in enumerate(groups)) | 0xFD00 << 112
            value = ipaddress.IPv6Address(number)
            forms += [value.compressed, value.exploded, value.compressed.upper()]
        clean = publisher().line
        for form in forms:
            for line in ("{}/64 dev x", "src={},", "[{}]:443", '"{}"', "a: {}", "via {}"):
                self.assertNotIn(form, clean(line.format(form)))
        self.assertNotIn("10.1.2.3", clean("10.1.2.3:443 a:10.1.2.3 10.1.2.3-10.1.2.9"))
        self.assertNotIn("0a:1b", clean("lladdr 0a:1b:2c:3d:4e:5f"))
        for plain in ("nat = 1 2 3", "filter: :INPUT ACCEPT", "127.0.0.1", "::1", "ff02::1"):
            self.assertEqual(clean(plain), plain)

    def test_names_first_seen_later(self) -> None:
        note = 'filter: -A INPUT -m comment --comment "to bob"'
        late = plus(
            {
                "контейнеры": [f"{'e' * 64} payroll-db exited acme/payroll:7"],
                "интерфейсы": [link("wg-acme", 40)],
                "iptables": ["filter: :ACME-CHAIN -", note],
            }
        )
        text = f"payroll-db {'e' * 64} acme/payroll:7 wg-acme ACME-CHAIN {note}"
        cleaned = publisher(BASE, late).line(text)
        for secret in ("payroll", "acme", "ACME", "eeee", "bob"):
            self.assertNotIn(secret, cleaned)

    def test_error_text_keeps_only_known_words(self) -> None:
        """Объекта нет ни в одном снимке: имя известно только из вывода чужой программы."""
        out = publisher(BASE, keep=(LINK,)).line(
            "docker rm: Error response from daemon: container bob-laptop.lan is in use by alice; "
            f"{LINK} 192.168.7.9 fd12::9 {'f' * 12} /home/alice/x sha256:{'1' * 64} порт 443"
        )
        for secret in ("bob", "alice", "192.168", "fd12", "ffff", "1111"):
            self.assertNotIn(secret, out)
        for kept in ("docker rm: Error response from daemon: container", LINK, "порт 443"):
            self.assertIn(kept, out)

    def test_nested_values(self) -> None:
        out = publisher().tree({"why": "адрес 10.1.2.3", "n": 1, "list": [["alice", None]]})
        self.assertNotRegex(json.dumps(out), "10.1.2.3|alice")
        self.assertEqual(out["n"], 1)

    def test_arbitrary_text_anywhere(self) -> None:
        """Чужая строка в любом поле снимка, ключе, журнале или ошибке не публикуется."""
        strings = (
            "Борис-сервер",
            "東京本社",
            "سر",
            "naïve_häst",
            "bob’s",
            "a\u200bcme",
            "🐎",
            "x\ny2",
        )
        for text in strings:
            nft = {"family": "ip", "table": text, "name": text, "comment": text}
            rule = {"family": "inet", "table": text, "expr": [{"log": {"prefix": text}}, {text: 1}]}
            now = plus(
                {
                    "nft: таблицы и цепочки": ["table " + json.dumps(nft)],
                    "nft: правила": ["rule " + json.dumps(rule)],
                    "iptables": [f'filter: -A INPUT -m string --string "{text}" -j DROP'],
                    "интерфейсы": [link(text, 77)],
                    "sysctl": [f"ipv4/conf/{text}/forwarding = 1", f"core/{text} = {text}"],
                    "маршруты IPv4": [f"192.0.2.0/24 dev {text} proto {text}"],
                    "модули": [text],
                    "адреса": [f"{text} 192.0.2.1/24 global"],
                }
            )
            out = publisher(BASE)
            shown = json.dumps(out.publish(now), ensure_ascii=False) + out.line(f"сеть: {text}")
            shown += json.dumps(out.tree({text: [{"bad": text}]}), ensure_ascii=False)
            for part in {text, *text.split("\n")} - {"x"}:
                with self.subTest(part):
                    self.assertNotIn(part, shown)

    def test_alias_cannot_be_forged(self) -> None:
        self.assertNotIn("alice", publisher().line("<alice-12345678>"))

    def test_a_key_is_hidden_whole(self) -> None:
        """Инцидент 2026-12-31: ключ разбирался по байтам, и записанные цифрами остались видны."""
        for text in KEYS:
            for line in (f"core/new_thing = {text}", f"sysctl: появилось: core/x = {text}", text):
                with self.subTest(line):
                    now = plus({"sysctl": [line]}) if line.startswith("core/") else None
                    out = publisher().publish(now)["sysctl"][-1] if now else publisher().line(line)
                    self.assertFalse(PIECES.search(re.sub(r"<[^<>]+>", "", out)), out)

    def test_long_number_in_an_own_name_is_still_a_key(self) -> None:
        """Длинный ряд цифр отвергается и внутри своего имени: иначе пришлось бы решать, где имя, а
        где ключ рядом с ним. Цена - редкий ложный отказ, см. исследование T-037, §5."""
        digits = "1234567890" * 3
        name = "ab" + digits + "c" * 32
        twin = name[:-1] + "d"
        self.assertEqual((len(name), es.closed("c" * 64, {"c" * 64})), (64, True))  # контроль
        for text in (
            name, f"id {name}", f"{name} {digits}", f"{digits} {name}", f"{name}{digits}",
            f"{digits}{name}", f"{name}-{digits}", f"{name}:{digits}", f"{name}/{name}", twin,
            f"{name} {twin}", f"{name}0", name[1:], name.upper(), f"<id-12345678>{digits}",
            f"{name} " + KEYS[0], f"{name} " + KEYS[4], f"{name} " + KEYS[6],
        ):  # fmt: skip
            with self.subTest(text):
                self.assertFalse(es.closed(text, {name}))
                shown = es.Publisher(b"test", lambda: {name}).line(text)
                self.assertNotIn(digits, shown)
                self.assertNotRegex(shown, PIECES)

    def test_change_of_a_hidden_value_is_visible(self) -> None:
        one, two = (publisher().publish(plus({"sysctl": [f"core/new = {x}"]})) for x in KEYS[:2])
        self.assertNotEqual(one["sysctl"][-1], two["sysctl"][-1])

    def test_only_listed_settings_stay_open(self) -> None:
        shown = (
            "ipv4/ip_forward = 1",
            "ipv6/conf/all/forwarding = 0",
            "ipv6/conf/default/accept_dad = -1",
            "ipv4/ip_local_port_range = 32768 60999",
            "netfilter/nf_conntrack_max = 262144",
            "ipv4/fib_multipath_hash_seed = 0",
            "core/anything = <не читается: 13>",
        )
        hidden = (
            "ipv4/fib_multipath_hash_seed = 7",
            "ipv4/ip_forward = 12",
            "ipv4/new/ip_forward = 1",
            "core/unknown = 5",
            "ipv4/tcp_rmem = 4096 131072 33554432",
        )
        out = publisher().publish(plus({"sysctl": [*shown, *hidden]}))["sysctl"][2:]
        self.assertEqual(out[: len(shown)], list(shown))
        for line, one in zip(hidden, out[len(shown) :], strict=True):
            self.assertRegex(one, "^" + re.escape(line.partition(" = ")[0]) + r" = <слово-\w{8}>$")

    def test_unhandled_error_goes_through_the_dictionary(self) -> None:
        code = (
            "import egress_snapshot as es, threading\n"
            "es.Publisher(b'x').guard()\n"
            "def f(): raise RuntimeError('docker: alice 10.1.2.3')\n"
            "t = threading.Thread(target=f); t.start(); t.join()\n"
            "f()\n"
        )
        env = {**os.environ, "PYTHONUTF8": "1", "PYTHONPATH": os.path.dirname(es.__file__)}
        done = subprocess.run(  # noqa: S603 - собственный код теста
            [sys.executable, "-c", code], capture_output=True, env=env, check=False
        )
        text = done.stderr.decode()
        self.assertEqual((done.returncode, text.count("ОШИБКА: RuntimeError: docker")), (1, 2))
        self.assertNotRegex(text, "alice|10.1.2.3|Traceback")


if __name__ == "__main__":
    unittest.main()
