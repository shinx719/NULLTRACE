"""Сверка снимков хоста T-037: чистые функции. Запуск: python3 <файл>."""

import copy
import ipaddress
import json
import os
import random
import subprocess
import sys
import unittest
from unittest import mock

import egress_snapshot as es
from egress_snapshot import Own, Publisher, differences, iptables, nft_objects, reordered, same_rule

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

    def test_settings_keep_their_values(self) -> None:
        lines = ["ipv4/tcp_rmem = 4096 131072 33554432", "ipv6/conf/all/forwarding = 1"]
        now = plus({"sysctl": lines})
        self.assertEqual(publisher().publish(now)["sysctl"][-2:], lines)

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
