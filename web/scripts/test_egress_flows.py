"""Разбор сетевого свидетельства T-037: чистые функции, без ядра и сети. Запуск: python3 <файл>."""

import dataclasses
import socket
import struct
import unittest

from egress_flows import ACK, FIN, RST, SYN, EvidenceError, Record, _attr, _parse, analyse

SITE, ME = "203.0.113.4", "10.0.0.2"


def packets(*items: tuple) -> list[Record]:
    """(«>» или «<», порт egress, флаги, номер, подтверждение) по порядку."""
    out = []
    for seq, (way, port, flags, isn, ack) in enumerate(items):
        ends = (ME, port, SITE, 443) if way == ">" else (SITE, 443, ME, port)
        out.append(Record(seq, float(seq), *ends, flags, isn, ack))
    return out


def talk(port: int, mine: int, theirs: int, end: str = "fin") -> list[tuple]:
    top = 1 << 32
    a, b = (mine + 1) % top, (theirs + 1) % top
    out = [(">", port, SYN, mine, 0), ("<", port, SYN | ACK, theirs, a)]
    if end == "fin":
        return [
            *out,
            (">", port, FIN | ACK, (a + 100) % top, b),
            ("<", port, FIN | ACK, (b + 5) % top, (a + 101) % top),
        ]
    return [*out, (">", port, RST | ACK, (a + 100) % top, b)]


FLOW = talk(5000, 7, 90)


class Analyse(unittest.TestCase):
    def check(self, records: list[Record], counted: int | None = None, lost: bool = False):
        return analyse(records, len(records) if counted is None else counted, ME, SITE, 443, lost)

    def good(self, items: list[tuple], flows: int):
        out = self.check(packets(*items))
        self.assertEqual((len(out.flows), out.problems), (flows, []))
        return out.flows

    def bad(self, cases: dict[str, list[tuple]]) -> None:
        for title, items in cases.items():
            with self.subTest(title):
                self.assertTrue(self.check(packets(*items)).problems)

    def test_whole_flow(self) -> None:
        flow = self.good(FLOW, 1)[0]
        self.assertTrue(flow.accepted and flow.closed)

    def test_numbers_wrap(self) -> None:
        self.assertTrue(self.good(talk(5000, (1 << 32) - 1, (1 << 32) - 50), 1)[0].closed)

    def test_reset_and_refusal(self) -> None:
        self.assertTrue(self.good(talk(5000, 7, 90, "rst"), 1)[0].closed)
        refused = self.good([FLOW[0], ("<", 5000, RST | ACK, 0, 8)], 1)[0]
        self.assertTrue(refused.closed and not refused.accepted)

    def test_repeated_packets_are_the_same_flow(self) -> None:
        flow = self.good([FLOW[0], FLOW[0], FLOW[1], FLOW[1], *FLOW[2:], FLOW[2]], 1)[0]
        self.assertEqual(flow.syn, 2)

    def test_same_port_after_close_is_a_new_flow(self) -> None:
        self.good([*FLOW, *talk(5000, 1 << 30, 1 << 31)], 2)

    def test_late_packet_of_the_old_flow_does_not_touch_the_new_one(self) -> None:
        new = talk(5000, 1 << 30, 1 << 31)
        flows = self.good([*FLOW, *new[:2], FLOW[3]], 2)
        self.assertFalse(flows[1].fin_in or flows[1].closed)

    def test_parallel_flows(self) -> None:
        other = talk(5001, 70, 900)
        self.good([x for pair in zip(FLOW, other, strict=True) for x in pair], 2)

    def test_ambiguity_is_refused(self) -> None:
        near = talk(5000, 1000, 3000)
        self.bad(
            {
                "новый поток до закрытия": [*FLOW[:2], (">", 5000, SYN, 1 << 30, 0)],
                "тот же ISN после закрытия": [*FLOW, FLOW[0]],
                "тот же ISN после ответа": [*FLOW[:2], FLOW[0]],
                "пакет подходит двум потокам": [
                    *FLOW,
                    *near[:2],
                    (">", 5000, FIN | ACK, 1200, 3100),
                ],
            }
        )

    def test_handshake_is_checked(self) -> None:
        self.bad(
            {
                "пакет без начала": [FLOW[2]],
                "SYN+ACK с чужим номером": [FLOW[0], ("<", 5000, SYN | ACK, 90, 9)],
                "SYN от узла без ACK": [FLOW[0], ("<", 5000, SYN, 90, 8)],
                "второй SYN+ACK с другим ISN": [*FLOW[:2], ("<", 5000, SYN | ACK, 91, 8)],
                "SYN+ACK от egress": [(">", 5000, SYN | ACK, 7, 1)],
                "FIN до ответа узла": [FLOW[0], FLOW[2]],
                "RST на чужой SYN": [FLOW[0], ("<", 5000, RST | ACK, 0, 99)],
                "RST без ACK до ответа": [FLOW[0], ("<", 5000, RST, 0, 0)],
                "FIN с чужим номером": [*FLOW[:2], ("<", 5000, FIN | ACK, 1 << 30, 9)],
                "FIN с чужим подтверждением": [*FLOW[:2], (">", 5000, FIN | ACK, 9, 1 << 30)],
                "SYN вместе с FIN": [(">", 5000, SYN | FIN, 7, 0)],
            }
        )

    def test_full_identity(self) -> None:
        first = packets(FLOW[0])[0]
        for change in (
            {"dst": "203.0.113.5"},
            {"dport": 80},
            {"src": "10.0.0.3"},
            {"src": SITE, "dst": ME},
        ):
            with self.subTest(change):
                self.assertTrue(self.check([dataclasses.replace(first, **change)]).problems)

    def test_loss_is_noticed(self) -> None:
        whole = packets(*FLOW)
        for title, records in {
            "последняя, на границе закрытия": whole[:-1],
            "середина": whole[:1] + whole[2:],
            "первая": whole[1:],
            "повтор": [*whole[:2], *whole[1:]],
            "порядок": [whole[1], whole[0], *whole[2:]],
            "все": [],
        }.items():
            with self.subTest(title):
                self.assertTrue(self.check(records, counted=4).problems)
        self.assertTrue(self.check(whole, lost=True).problems)
        self.assertTrue(self.check(whole, counted=5).problems)


def message(ip: bytes, seq: bytes = b"\0\0\0\1") -> bytes:
    return b"\0" * 4 + _attr(9, ip) + _attr(12, seq)


def ipv4(total: int = 40, fragment: int = 0, protocol: int = 6, offset: int = 5) -> bytes:
    ends = socket.inet_aton(ME) + socket.inet_aton(SITE)
    head = struct.pack("!BBHHHBBH", 0x45, 0, total, 1, fragment, 64, protocol, 0) + ends
    return head + struct.pack("!HHIIBBHHH", 5000, 443, 7, 9, offset << 4, SYN, 0, 0, 0)


class Parse(unittest.TestCase):
    def test_good(self) -> None:
        r = _parse(message(ipv4(fragment=0x4000)))
        self.assertEqual((r.seq, r.src, r.sport, r.dst, r.dport), (1, ME, 5000, SITE, 443))
        self.assertEqual((r.flags, r.isn, r.ack), (SYN, 7, 9))

    def test_damaged(self) -> None:
        whole = message(ipv4())
        for title, body in {
            "усечён TCP": message(ipv4()[:33]),
            "усечён IP": message(ipv4()[:12]),
            "пусто": message(b""),
            "часть пакета": message(ipv4(fragment=0x2000)),
            "смещение части": message(ipv4(fragment=1)),
            "UDP": message(ipv4(protocol=17)),
            "IPv6": message(b"\x60" + ipv4()[1:]),
            "длина IP": message(ipv4(total=30)),
            "длина TCP": message(ipv4(offset=4)),
            "опции TCP длиннее пакета": message(ipv4(offset=15)),
            "номер записи": message(ipv4(), seq=b"\0"),
            "оборванный атрибут": whole[:-6],
        }.items():
            with self.subTest(title), self.assertRaises(EvidenceError):
                _parse(body)


if __name__ == "__main__":
    unittest.main()
