"""Сверка снимков хоста T-037: чистые функции. Запуск: python3 <файл>."""

import copy
import json
import unittest

from egress_snapshot import Own, differences, iptables, nft_objects, publish

NET, BOX, ALIEN = "a" * 64, "b" * 64, "c" * 64
BRIDGE, VETH, LINK = "br-aaaaaaaaaaaa", "veth1234567", "nx00aabbccdd"
OWN = Own({NET}, {BOX}, {BRIDGE: 20, VETH: 21, LINK: 22}, {"10.239.100.0/28", "203.0.113.4/32"})


def link(name: str, index: int, master: str | None = None) -> str:
    return json.dumps({"name": name, "index": index, "master": master})


BASE = {
    "машина": ["boot_id 11111111-2222-3333-4444-555555555555", "демон DAEMON-1"],
    "sysctl": ["ipv6/conf/all/forwarding = 0", "ipv4/ip_forward = 1"],
    "iptables": [
        "filter: таблица",
        "filter: :FORWARD DROP",
        "filter: -A DOCKER -i docker0 -j DROP",
    ],
    "ip6tables": ["filter: таблица", "filter: :FORWARD ACCEPT"],
    "nft: таблицы и цепочки": ['table {"family": "ip", "name": "filter"}'],
    "nft: остальное": [],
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
            ("nft: остальное", "rule {}"),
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
        self.assertEqual(len(nft_objects(text("drop", 1, "filter"))[1]), 1)


class Publish(unittest.TestCase):
    def test_foreign_names_are_hidden_and_stable(self) -> None:
        one = publish(plus(GOOD), b"salt", keep={LINK, BRIDGE})
        text = json.dumps(one, ensure_ascii=False)
        for secret in ("shop", ALIEN, "vethalien01", "172.20.", "11111111-2222", "DAEMON-1"):
            self.assertNotIn(secret, text)
        for kept in ("ipv6/conf/all/forwarding = 0", ":FORWARD DROP", LINK, BRIDGE, "docker0"):
            self.assertIn(kept, text)
        self.assertEqual(one, publish(plus(GOOD), b"salt", keep={LINK, BRIDGE}))
        self.assertNotEqual(one, publish(plus(GOOD), b"other", keep={LINK, BRIDGE}))

    def test_a_change_survives_publication(self) -> None:
        now = plus({"маршруты IPv6": ["fe80::/64 dev vethalien01"]})
        a, b = (publish(x, b"s") for x in (BASE, now))
        self.assertEqual(len(differences(a, b, Own())), 1)


if __name__ == "__main__":
    unittest.main()
