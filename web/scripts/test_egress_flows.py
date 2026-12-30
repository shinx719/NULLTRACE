"""Разбор сетевого свидетельства T-037: чистая функция, без ядра и сети. Запуск: python3 <файл>."""

import dataclasses
import unittest

from egress_flows import ACK, FIN, RST, SYN, Record, analyse

SITE, ME = "203.0.113.4", "10.0.0.2"


def packets(*items: tuple[str, int, int, int]) -> list[Record]:
    """(«>» или «<», порт egress, флаги, ISN) по порядку."""
    out = []
    for seq, (way, port, flags, isn) in enumerate(items):
        ends = (ME, port, SITE, 443) if way == ">" else (SITE, 443, ME, port)
        out.append(Record(seq, float(seq), *ends, flags, isn))
    return out


FLOW = [
    (">", 5000, SYN, 7),
    ("<", 5000, SYN | ACK, 90),
    (">", 5000, FIN | ACK, 8),
    ("<", 5000, FIN | ACK, 91),
]


class Analyse(unittest.TestCase):
    def check(self, records: list[Record], counted: int | None = None, lost: bool = False):
        return analyse(records, len(records) if counted is None else counted, SITE, 443, lost)

    def test_whole_flow(self) -> None:
        out = self.check(packets(*FLOW))
        self.assertEqual((len(out.flows), out.problems), (1, []))
        self.assertTrue(out.flows[0].accepted and out.flows[0].closed)

    def test_repeated_syn_is_the_same_flow(self) -> None:
        out = self.check(packets(FLOW[0], *FLOW))
        self.assertEqual((len(out.flows), out.flows[0].syn, out.problems), (1, 2, []))

    def test_same_port_after_close_is_a_new_flow(self) -> None:
        out = self.check(packets(*FLOW, (">", 5000, SYN, 500), ("<", 5000, RST, 0)))
        self.assertEqual((len(out.flows), out.problems), (2, []))

    def test_parallel_flows(self) -> None:
        other = [(way, 5001, flags, isn) for way, _, flags, isn in FLOW]
        mixed = [x for pair in zip(FLOW, other, strict=True) for x in pair]
        out = self.check(packets(*mixed))
        self.assertEqual((len(out.flows), out.problems), (2, []))

    def test_ambiguity_is_refused(self) -> None:
        for title, items in {
            "новый ISN до закрытия": [FLOW[0], (">", 5000, SYN, 500)],
            "тот же ISN после закрытия": [*FLOW, FLOW[0]],
            "пакет без начала": [FLOW[2]],
        }.items():
            with self.subTest(title):
                self.assertTrue(self.check(packets(*items)).problems)

    def test_loss_is_noticed(self) -> None:
        whole = packets(*FLOW)
        for title, records in {
            "последняя": whole[:-1],
            "середина": whole[:1] + whole[2:],
            "первая": whole[1:],
            "повтор": [*whole[:2], *whole[1:]],
            "порядок": [whole[1], whole[0], *whole[2:]],
        }.items():
            with self.subTest(title):
                self.assertTrue(self.check(records, counted=4).problems)
        self.assertTrue(self.check(whole, lost=True).problems)
        self.assertTrue(self.check(whole, counted=5).problems)

    def test_other_destination(self) -> None:
        record = dataclasses.replace(packets(FLOW[0])[0], dst="203.0.113.5")
        self.assertTrue(self.check([record]).problems)


if __name__ == "__main__":
    unittest.main()
