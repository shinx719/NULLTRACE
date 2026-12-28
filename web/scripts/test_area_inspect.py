"""Тесты area_inspect: порядок запуска web-zap/gate и executor, перезапуски, образ (T-028 §19.1);
конфигурация области и цель gate (T-028 §28.7.1, §28.7.6: AG-01, AG-06, E25).

python3 web/scripts/test_area_inspect.py — без Docker (синтетические ответы docker inspect).
"""

from __future__ import annotations

import copy
import unittest
from typing import Any, ClassVar

from area_inspect import (
    GATE_IMAGE,
    NETWORKS,
    ROLE_LIMITS,
    ROLE_NETWORKS,
    ROLE_TMPFS,
    ZAP_HEAP,
    ZAP_IMAGE,
    boot_from_log,
    config_problems,
    gate_problems,
    heap_problems,
    idle_state_problems,
    limit_problems,
    listener_problems,
    manifest_auth_actions,
    started_ns,
    tmpfs_size,
    zap_problems,
)


def box(started: str, restarts: Any = 0, image: str = ZAP_IMAGE) -> dict[str, Any]:
    return {"RestartCount": restarts, "Config": {"Image": image}, "State": {"StartedAt": started}}


def roles(
    ex: str, zap: str, gate: str = "2026-12-08T11:00:00Z", **zap_kw: Any
) -> dict[str, list[dict[str, Any]]]:
    return {
        "stand": [box("2026-12-08T10:00:00Z", image="nulltrace-stand-catalog:v02dev")],
        "executor": [box(ex, image="nulltrace-web-executor:v02dev")],
        "zap": [box(zap, **zap_kw)],
        "gate": [box(gate, image=GATE_IMAGE)],
    }


ADDR = {
    "stand": {"stand-net": "10.231.40.18"},
    "executor": {"zap-net": "10.231.40.2", "ctl-net": "10.231.40.34"},
    "zap": {"zap-net": "10.231.40.3"},
    "gate": {"zap-net": "10.231.40.4", "stand-net": "10.231.40.19", "ctl-net": "10.231.40.35"},
}
SUBNETS = {
    "zap-net": "10.231.40.0/28",
    "stand-net": "10.231.40.16/28",
    "ctl-net": "10.231.40.32/28",
}


def config() -> dict[str, Any]:
    """Как `docker compose config --format json` области catalog (только значимые поля)."""
    return {
        "networks": {n: {"ipam": {"config": [{"subnet": s}]}} for n, s in SUBNETS.items()},
        "services": {
            name: {
                "labels": {"org.nulltrace.area.role": role},
                "networks": {n: {"ipv4_address": ip} for n, ip in ADDR[role].items()},
            }
            for name, role in (
                ("stand", "stand"),
                ("executor", "executor"),
                ("zap-proxy", "zap"),
                ("gate", "gate"),
            )
        },
    }


GATE_ENV = {
    "GATE_TARGET": "10.231.40.18:8080",
    "GATE_PROXY_LISTEN": "10.231.40.4:3128",
    "GATE_CTL_LISTEN": "10.231.40.35:3129",
}


class StartedNsTest(unittest.TestCase):
    def test_fraction_is_numeric_not_lexicographic(self) -> None:
        a, b = started_ns("2026-12-08T10:00:05.1Z"), started_ns("2026-12-08T10:00:05.12Z")
        assert a is not None and b is not None
        self.assertLess(a, b)  # строки сравнились бы наоборот
        self.assertEqual(b - a, 20_000_000)

    def test_whole_seconds_and_nanoseconds(self) -> None:
        a, b = started_ns("2026-12-08T10:00:05Z"), started_ns("2026-12-08T10:00:05.000000001Z")
        assert a is not None and b is not None
        self.assertEqual(b - a, 1)

    def test_invalid(self) -> None:
        too_precise = "2026-12-08T10:00:05.1234567890Z"
        for value in ("", None, "0001-01-01", "2026-12-08T10:00:05+00:00", too_precise):
            with self.subTest(value=value):
                self.assertIsNone(started_ns(value))


class ZapProblemsTest(unittest.TestCase):
    def test_zap_after_executor_ok(self) -> None:
        found = zap_problems(roles("2026-12-08T10:00:05.9Z", "2026-12-08T10:00:06.05Z"))
        self.assertEqual(found, [])

    def test_zap_before_or_same_time_refused(self) -> None:
        for zap in ("2026-12-08T10:00:05.1Z", "2026-12-08T10:00:05.12Z"):
            with self.subTest(zap=zap):
                found = zap_problems(roles("2026-12-08T10:00:05.12Z", zap))
                self.assertTrue(any("запущен не после executor" in p for p in found), found)

    def test_restart_count_refused(self) -> None:
        found = zap_problems(roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", restarts=1))
        self.assertIn("участник zap: перезапускался (RestartCount 1)", found)
        found = zap_problems(roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", restarts=None))
        self.assertTrue(any("перезапускался" in p for p in found), found)

    def test_wrong_image_refused(self) -> None:
        found = zap_problems(
            roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", image="nulltrace-zap:dev")
        )
        self.assertIn(f"участник zap: образ не {ZAP_IMAGE}", found)

    def test_undetermined_start_refused(self) -> None:
        found = zap_problems(roles("0001-01-01T00:00:00", "2026-12-08T10:00:06Z"))
        self.assertIn("участники zap/executor: время запуска не определено", found)


class GateOrderTest(unittest.TestCase):
    def test_gate_before_or_same_time_as_executor_refused(self) -> None:
        for gate in ("2026-12-08T10:00:05Z", "2026-12-08T10:00:04Z"):
            with self.subTest(gate=gate):
                found = zap_problems(roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", gate))
                self.assertIn(
                    "участник gate: запущен не после executor (T-028 §19.1) — нужны down/up", found
                )

    def test_gate_image_and_restarts(self) -> None:
        r = roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z")
        r["gate"] = [box("2026-12-08T11:00:00Z", restarts=2, image="nulltrace-gate:dev")]
        found = zap_problems(r)
        self.assertIn(f"участник gate: образ не {GATE_IMAGE}", found)
        self.assertIn("участник gate: перезапускался (RestartCount 2)", found)


class TopologyConstantsTest(unittest.TestCase):
    def test_membership_is_exact_and_executor_outside_stand_net(self) -> None:
        self.assertEqual(NETWORKS["stand-net"], {"gate", "stand"})  # AG-06
        self.assertEqual(NETWORKS["ctl-net"], {"executor", "gate"})
        self.assertEqual(NETWORKS["zap-net"], {"executor", "zap", "gate"})
        self.assertEqual(ROLE_NETWORKS["stand"], {"stand-net"})
        self.assertNotIn("stand-net", ROLE_NETWORKS["executor"])
        self.assertNotIn("stand-net", ROLE_NETWORKS["zap"])


class ConfigProblemsTest(unittest.TestCase):
    def test_valid(self) -> None:
        problems, subnets, addresses = config_problems(config())
        self.assertEqual(problems, [])
        self.assertEqual(subnets, SUBNETS)
        self.assertEqual(addresses, ADDR)

    def test_violations(self) -> None:
        def mac_service(c: dict[str, Any]) -> None:
            c["services"]["stand"]["mac_address"] = "02:42:0a:e7:28:12"

        def mac_endpoint(c: dict[str, Any]) -> None:
            c["services"]["stand"]["networks"]["stand-net"]["mac_address"] = "02:42:0a:e7:28:12"

        def no_address(c: dict[str, Any]) -> None:
            del c["services"]["executor"]["networks"]["ctl-net"]["ipv4_address"]

        def outside(c: dict[str, Any]) -> None:
            c["services"]["zap-proxy"]["networks"]["zap-net"]["ipv4_address"] = "10.231.40.20"

        def wide(c: dict[str, Any]) -> None:
            c["networks"]["zap-net"]["ipam"]["config"] = [{"subnet": "10.231.40.0/24"}]

        def public(c: dict[str, Any]) -> None:
            c["networks"]["ctl-net"]["ipam"]["config"] = [{"subnet": "8.8.8.0/28"}]

        def no_ipam(c: dict[str, Any]) -> None:
            del c["networks"]["stand-net"]["ipam"]

        def no_gate(c: dict[str, Any]) -> None:
            del c["services"]["gate"]

        cases = {
            mac_service: "служба stand задаёт mac_address",
            mac_endpoint: "служба stand задаёт mac_address в stand-net",
            no_address: "участник executor без ipv4_address в ctl-net",
            outside: "адрес участника zap вне подсети zap-net",
            wide: "сеть zap-net — нет частной подсети /28",
            public: "сеть ctl-net — нет частной подсети /28",
            no_ipam: "сеть stand-net — нет частной подсети /28",
            no_gate: "нет участника gate",
        }
        for change, expected in cases.items():
            with self.subTest(change=change.__name__):
                c = copy.deepcopy(config())
                change(c)
                problems = config_problems(c)[0]
                self.assertTrue(any(expected in p for p in problems), problems)


class GateProblemsTest(unittest.TestCase):
    def test_valid(self) -> None:
        self.assertEqual(gate_problems(GATE_ENV, ADDR, 8080), [])

    def test_target_and_listen_mismatch(self) -> None:
        cases = {
            "GATE_TARGET": ("10.231.40.21:8080", "GATE_TARGET"),
            "GATE_PROXY_LISTEN": ("0.0.0.0:3128", "GATE_PROXY_LISTEN"),
            "GATE_CTL_LISTEN": ("10.231.40.4:3129", "GATE_CTL_LISTEN"),
        }
        for key, (value, expected) in cases.items():
            with self.subTest(key=key):
                found = gate_problems({**GATE_ENV, key: value}, ADDR, 8080)
                self.assertTrue(any(expected in p for p in found), found)
        found = gate_problems(GATE_ENV, ADDR, 8081)  # порт манифеста другой
        self.assertTrue(any("GATE_TARGET" in p for p in found), found)
        found = gate_problems({k: v for k, v in GATE_ENV.items() if k != "GATE_TARGET"}, ADDR, 8080)
        self.assertTrue(any("GATE_TARGET" in p for p in found), found)

    def test_auth_actions(self) -> None:
        """T-030 §2: действия сессии — точно как в манифесте; лишние и отсутствующие — отказ."""
        acts = "login=/login logout=/logout"
        self.assertEqual(
            gate_problems({**GATE_ENV, "GATE_AUTH_ACTIONS": acts}, ADDR, 8080, acts), []
        )
        for env, expected in (
            ({}, acts),
            ({"GATE_AUTH_ACTIONS": acts}, None),
            ({"GATE_AUTH_ACTIONS": "login=/x logout=/logout"}, acts),
            ({"GATE_AUTH_ACTIONS": ""}, ""),  # манифест не разобран
        ):
            with self.subTest(env=env):
                found = gate_problems({**GATE_ENV, **env}, ADDR, 8080, expected)
                self.assertTrue(any("GATE_AUTH_ACTIONS" in p for p in found), found)

    def test_manifest_auth_actions_of_both_stands(self) -> None:
        self.assertEqual(manifest_auth_actions("helpdesk"), "login=/login logout=/logout")
        self.assertEqual(
            manifest_auth_actions("catalog"), "login=/session/open logout=/session/close"
        )
        self.assertEqual(manifest_auth_actions("missing"), "")

    def test_undetermined(self) -> None:
        for ips, port in (({**ADDR, "stand": {}}, 8080), (ADDR, None), (ADDR, "8080")):
            with self.subTest(port=port):
                self.assertEqual(
                    gate_problems(GATE_ENV, ips, port),
                    ["участник gate: адреса или порт стенда не определены"],
                )


HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  inode"


def row(local: str, st: str = "0A") -> str:
    return f"   0: {local} 00000000:0000 {st} 00000000:00000000 00:00000000 00000000 65534 0 1 1"


def dump(*rows: str, tcp6: tuple[str, ...] = ()) -> str:
    return "\n".join(["== net/tcp", HEAD, *rows, "== net/tcp6", HEAD, *tcp6])


CTL = row("2320E70A:0C39")  # 10.231.32.35:3129
PROXY = row("0428E70A:0C38")  # 10.231.40.4:3128
DNS = row("0B00007F:A1B2")  # 127.0.0.11:41394


class LimitProblemsTest(unittest.TestCase):
    """REQ-116: лимиты ресурсов участника по docker inspect."""

    @staticmethod
    def host(role: str) -> dict[str, Any]:
        cpus, memory, pids = ROLE_LIMITS[role]
        tmpfs = {p: f"size={n // 2**20}m,mode=1777" for p, n in ROLE_TMPFS[role].items()}
        return {"NanoCpus": cpus, "Memory": memory, "PidsLimit": pids, "Tmpfs": tmpfs}

    def test_valid(self) -> None:
        for role in ROLE_LIMITS:
            self.assertEqual(limit_problems(role, self.host(role)), [])

    def test_missing_or_other_limit_refused(self) -> None:
        for role in ROLE_LIMITS:
            bad = (("NanoCpus", 0), ("Memory", 0), ("PidsLimit", None), ("PidsLimit", -1))
            for key, value in bad:
                self.assertEqual(len(limit_problems(role, self.host(role) | {key: value})), 1)

    def test_every_tmpfs_is_required_with_exact_size(self) -> None:
        bad = ("", None, "mode=1777", "size=0", "size=1m", "size=1g", "size=50%", "size=8m,size=1g")
        for role, want in ROLE_TMPFS.items():
            tmpfs = self.host(role)["Tmpfs"]
            for path in want:
                missing = {p: o for p, o in tmpfs.items() if p != path}
                for changed in (missing, *(tmpfs | {path: opts} for opts in bad)):
                    hc = self.host(role) | {"Tmpfs": changed}
                    with self.subTest(role=role, path=path, tmpfs=changed):
                        self.assertEqual(len(limit_problems(role, hc)), 1)

    def test_extra_or_no_tmpfs_refused(self) -> None:
        for role, want in ROLE_TMPFS.items():
            hc = self.host(role)
            extra = hc | {"Tmpfs": hc["Tmpfs"] | {"/extra": "size=8m"}}
            self.assertEqual(len(limit_problems(role, extra)), 1)
            for none in ({}, None):
                self.assertEqual(len(limit_problems(role, hc | {"Tmpfs": none})), len(want))

    def test_tmpfs_size_units(self) -> None:
        for opts in ("size=8m", "mode=1777,size=8192k", "size=8388608", "size=8M"):
            self.assertEqual(tmpfs_size(opts), 8 * 2**20)

    def test_zap_heap(self) -> None:
        self.assertEqual(heap_problems({"ZAP_HEAP": ZAP_HEAP}), [])
        for env in ({}, {"ZAP_HEAP": ""}, {"ZAP_HEAP": "2048m"}, {"ZAP_HEAP": "1024M"}):
            self.assertEqual(len(heap_problems(env)), 1)
        self.assertEqual(len(heap_problems({"ZAP_HEAP": ZAP_HEAP, "_JAVA_OPTIONS": "-Xmx3g"})), 1)


class ListenerProblemsTest(unittest.TestCase):
    def check(self, text: str, mode: str = "DRAINING") -> list[str]:
        return listener_problems(text, mode, "10.231.32.35", "10.231.40.4")

    def test_draining_only_ctl_and_docker_dns(self) -> None:
        self.assertEqual(self.check(dump(CTL, DNS)), [])
        self.assertEqual(self.check(dump(CTL)), [])

    def test_draining_with_proxy_listener_fails(self) -> None:
        self.assertTrue(self.check(dump(CTL, PROXY, DNS)))

    def test_open_requires_both(self) -> None:
        self.assertEqual(self.check(dump(CTL, PROXY, DNS), "OPEN"), [])
        self.assertTrue(self.check(dump(CTL, DNS), "OPEN"))

    def test_dns_exclusion_is_exact(self) -> None:
        self.assertTrue(self.check(dump(CTL, row("0C00007F:A1B2"))))  # 127.0.0.12
        self.assertTrue(self.check(dump(CTL, DNS, row("0B00007F:A1B3"))))  # два сокета DNS
        self.assertTrue(self.check(dump(CTL, row("00000000:0C38"))))  # 0.0.0.0:3128

    def test_non_listen_rows_ignored(self) -> None:
        self.assertEqual(self.check(dump(CTL, row("0428E70A:0C38", "01"))), [])

    def test_ipv6_listener_or_bad_dump_fails(self) -> None:
        self.assertTrue(self.check(dump(CTL, tcp6=(row("00000000000000000000000000000000:0C38"),))))
        self.assertTrue(self.check("== net/tcp\n" + HEAD + "\n" + CTL))
        self.assertTrue(self.check(dump("garbage")))
        self.assertTrue(self.check(dump(CTL), "WEIRD"))


class IdleTest(unittest.TestCase):
    """GATE-I03: verify неактивной области — слушатели DRAINING и ни одного TCP-соединения gate."""

    def check(self, text: str) -> list[str]:
        return listener_problems(text, "IDLE", "10.231.32.35", "10.231.40.4")

    def test_idle_only_listeners_and_time_wait(self) -> None:
        self.assertEqual(self.check(dump(CTL, DNS)), [])
        self.assertEqual(self.check(dump(CTL, row("2320E70A:0C39", "06"))), [])  # TIME_WAIT

    def test_idle_rejects_any_connection(self) -> None:
        for state in ("01", "02", "03", "04", "05", "07", "08", "09", "0B"):
            with self.subTest(state=state):
                got = self.check(dump(CTL, row("1328E70A:9C40", state)))
                self.assertTrue(got and "TCP-соединения" in got[0], got)
        self.assertTrue(self.check(dump(CTL, tcp6=(row("0" * 32 + ":0C38", "01"),))))

    def test_idle_rejects_proxy_listener_and_bad_state(self) -> None:
        self.assertTrue(self.check(dump(CTL, PROXY)))
        self.assertTrue(self.check(dump(CTL, row("1328E70A:9C40", "zz"))))


class IdleStateTest(unittest.TestCase):
    GOOD: ClassVar[dict[str, object]] = {
        "boot": "b1",
        "run_id": "r1",
        "run_state": "CLOSED",
        "proxy_mode": "DRAINING",
        "proxy_listening": 0,
        "active": 0,
        "permits_open": 0,
        "proxy_handlers": 0,
        "upstream_sockets": 0,
        "downstream_sockets": 0,
        "quiesced": True,
    }

    def test_idle_state_ok(self) -> None:
        self.assertEqual(idle_state_problems(self.GOOD, "b1"), [])
        self.assertEqual(
            idle_state_problems(self.GOOD | {"run_id": None, "run_state": None}, "b1"), []
        )

    def test_each_violation_fails_closed(self) -> None:
        spoils: list[dict[str, object]] = [
            {"boot": "b2"},
            {"run_state": "OPEN"},
            {"proxy_mode": "ACCEPTING"},
            {"proxy_listening": 1},
            {"proxy_listening": -1},  # /proc недоступен gate
            {"active": 1},
            {"permits_open": 1},
            {"proxy_handlers": 1},
            {"upstream_sockets": 1},
            {"downstream_sockets": -1},
            {"quiesced": False},
            {"quiesced": 1},  # иной тип
        ]
        for spoil in spoils:
            with self.subTest(spoil=spoil):
                self.assertTrue(idle_state_problems(self.GOOD | spoil, "b1"))
        for key in self.GOOD:
            with self.subTest(missing=key):
                doc = {k: v for k, v in self.GOOD.items() if k != key}
                self.assertTrue(idle_state_problems(doc, "b1"))
        self.assertTrue(idle_state_problems(None, "b1"))
        self.assertTrue(idle_state_problems([], "b1"))


B1 = "11111111-1111-4111-8111-111111111111"
B2 = "22222222-2222-4222-8222-222222222222"


class BootFromLogTest(unittest.TestCase):
    def test_last_ready_line_after_restart(self) -> None:
        log = f'{{"boot": "{B1}", "ev": "ready"}}\nother\n{{"boot": "{B2}", "ev": "ready"}}\n'
        self.assertEqual(boot_from_log(log), B2)

    def test_missing_or_bad_boot(self) -> None:
        self.assertIsNone(boot_from_log("no json\n"))
        self.assertIsNone(boot_from_log('{"ev":"ready","boot":"X"}\n'))
        self.assertIsNone(boot_from_log(f'{{"ev":"ready","boot":"{B1}"}}\n{{"ev":"ready"}}\n'))


if __name__ == "__main__":
    unittest.main()
