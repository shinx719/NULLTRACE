"""Сверка снимков хоста T-037: чистые функции. Запуск: python3 <файл>."""

import copy
import ipaddress
import json
import random
import unittest

from egress_snapshot import Own, Publisher, differences, iptables, nft_objects, reordered

NET, BOX, ALIEN = "a" * 64, "b" * 64, "c" * 64
BRIDGE, VETH, LINK = "br-aaaaaaaaaaaa", "veth1234567", "nx00aabbccdd"
OWN = Own({NET}, {BOX}, {BRIDGE: 20, VETH: 21, LINK: 22}, {"10.239.100.0/28", "203.0.113.4/32"})


def link(name: str, index: int, master: str | None = None) -> str:
    return json.dumps({"name": name, "index": index, "master": master})


def nft_rule(interface: str, address: str | None = None, table: str = "filter") -> str:
    def match(key: str, field: str, right: str) -> dict:
        return {"match": {"left": {key: {"key": field, "field": field}}, "right": right}}

    expr = [match("meta", "iifname", interface)]
    expr += [match("payload", "daddr", address)] if address else []
    body = {"family": "ip", "table": table, "chain": "DOCKER", "expr": expr}
    return "rule " + json.dumps(body)


BASE = {
    "машина": ["boot_id 11111111-2222-3333-4444-555555555555", "демон DAEMON-1"],
    "sysctl": ["ipv6/conf/all/forwarding = 0", "ipv4/ip_forward = 1"],
    "iptables": [
        "filter: таблица",
        "filter: :FORWARD DROP",
        "filter: -A DOCKER -i docker0 -j DROP",
        "filter: -A DOCKER -i eth0 -j ACCEPT",
    ],
    "ip6tables": ["filter: таблица", "filter: :FORWARD ACCEPT"],
    "nft: таблицы и цепочки": ['table {"family": "ip", "name": "filter"}'],
    "nft: правила": [nft_rule("docker0"), nft_rule("eth0")],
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
    "iptables": [
        f"filter: -A DOCKER ! -i {BRIDGE} -o {BRIDGE} -j DROP",
        f"filter: -A DOCKER -d 203.0.113.4/32 ! -i {BRIDGE} -o {BRIDGE} -p tcp -j ACCEPT",
        f"nat: -A POSTROUTING -s 10.239.100.0/28 ! -o {BRIDGE} -j MASQUERADE",
    ],
    "nft: правила": [nft_rule(BRIDGE), nft_rule(BRIDGE, "203.0.113.4")],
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
            ("iptables", "filter: -A DOCKER -i docker0 -o eth0 -j ACCEPT"),
            ("iptables", f"filter: -A DOCKER -i {BRIDGE} -o eth0 -j ACCEPT"),
            ("iptables", f"filter: -A DOCKER -i {BRIDGE} -d 10.0.0.0/8 -j ACCEPT"),
            ("iptables", f'filter: -A FORWARD -m comment --comment "{BRIDGE}" -j ACCEPT'),
            ("iptables", "filter: -A FORWARD -j ACCEPT"),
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
            ("nft: правила", nft_rule("docker0", "172.17.0.8")),
            ("nft: правила", nft_rule(BRIDGE, "172.17.0.9")),
            ("nft: правила", nft_rule(BRIDGE, table="foreign")),
            ("nft: правила", 'set {"family": "ip", "table": "filter", "name": "x"}'),
            ("правила маршрутизации", "1: from all lookup 9"),
            ("модули", "ip6table_raw"),
            ("машина", "boot_id 0"),
        ):
            with self.subTest(line):
                self.assertEqual(len(differences(BASE, plus({section: [line]}), OWN)), 1)

    def test_disappearance_is_never_explained(self) -> None:
        for section, lines in BASE.items():
            for i in range(len(lines)):
                now = copy.deepcopy(BASE)
                del now[section][i]
                with self.subTest(lines[i]):
                    self.assertEqual(len(differences(BASE, now, OWN)), 1)

    def test_repeated_line_counts(self) -> None:
        line = BASE["iptables"][2]
        self.assertTrue(differences(BASE, plus({"iptables": [line]}), OWN))

    def test_order_of_rules_matters(self) -> None:
        for section in ("iptables", "nft: правила"):
            extra, base = GOOD[section], BASE[section]
            for rules in ([*extra, *base], [*base, *extra]):
                now = copy.deepcopy(BASE)
                now[section] = rules
                with self.subTest(section):
                    self.assertEqual(differences(BASE, now, OWN), [])
                    now[section] = rules[::-1]
                    self.assertEqual(len(differences(BASE, now, OWN)), 1)
            now = copy.deepcopy(BASE)
            now[section] = [*base[:-2], base[-1], base[-2]]
            self.assertEqual(len(differences(BASE, now, Own())), 1)

    def test_own_rules_are_frozen_after_build(self) -> None:
        built, now = plus(GOOD), plus(GOOD)
        self.assertEqual(reordered(built, now), [])
        now["iptables"][-1], now["iptables"][-2] = now["iptables"][-2], now["iptables"][-1]
        self.assertEqual(differences(BASE, now, OWN), [])  # всё своё, но переставлено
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
        clean = publisher().clean
        for form in forms:
            for line in ("{}/64 dev x", "src={},", "[{}]:443", '"{}"', "a: {}", "via {}"):
                self.assertNotIn(form, clean(line.format(form)))
        self.assertNotIn("10.1.2.3", clean("10.1.2.3:443 a:10.1.2.3 10.1.2.3-10.1.2.9"))
        self.assertNotIn("0a:1b", clean("lladdr 0a:1b:2c:3d:4e:5f"))
        for plain in ("tcp_mem = 1 2 3", "filter: :INPUT ACCEPT", "127.0.0.1", "::1", "ff02::1"):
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
        cleaned = publisher(BASE, late).clean(text)
        for secret in ("payroll", "acme", "ACME", "eeee", "bob"):
            self.assertNotIn(secret, cleaned)

    def test_error_text_keeps_only_known_words(self) -> None:
        """Объекта нет ни в одном снимке: имя известно только из вывода чужой программы."""
        out = publisher(BASE, keep=(LINK,)).words(
            "docker rm: Error response from daemon: container bob-laptop.lan is in use by alice; "
            f"{LINK} 192.168.7.9 fd12::9 {'f' * 12} /home/alice/x sha256:{'1' * 64} порт 443"
        )
        for secret in ("bob", "alice", "192.168", "fd12", "ffff", "home", "1111"):
            self.assertNotIn(secret, out)
        for kept in ("docker rm: Error response from daemon: container", LINK, "порт 443"):
            self.assertIn(kept, out)

    def test_nested_values(self) -> None:
        out = publisher().tree({"why": "адрес 10.1.2.3", "n": 1, "list": [["alice", None]]})
        self.assertNotRegex(json.dumps(out), "10.1.2.3|alice")
        self.assertEqual(out["n"], 1)


if __name__ == "__main__":
    unittest.main()
