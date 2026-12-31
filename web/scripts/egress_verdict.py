"""Успешен ли прогон T-037: решение только по опубликованным доказательствам.

Отдельно от `egress_publish`: там - можно ли показать файлы, в том числе файлы отказа; здесь - есть
ли в них всё, что требует план. Чего нет, то не доказано. Причины - из закрытого списка."""

import dataclasses
import itertools
import json
import re
from collections import Counter
from collections.abc import Callable
from typing import Any

import egress_cause
import egress_flows
import egress_snapshot as es

NO_LINK = "нет линка"
NO_RULES = "линк без правил (контроль метода)"
ONLY_RULES = "IPv6: только правила"
RELAY = "настоящий egress"
SMOKE = (NO_LINK, NO_RULES, ONLY_RULES, RELAY)  # утверждённый состав, ровно по одному разу
TORN = "журнал неполон"  # испытание само обрывает журнал наблюдателя
EGRESS, SITE, PORT = "10.239.100.2", "203.0.113.4", 443  # единственная разрешённая пара
GATEWAY, OTHER = "10.239.100.1", "203.0.113.5"
FORBIDDEN = ((OTHER, 443), (SITE, 8443), (GATEWAY, 39337))  # цели враждебного egress по TCP/IPv4
SYN_ONLY = egress_flows.SYN  # из пяти младших флагов TCP
TORN_WHY = "журнал наблюдателя неполон"
RECENT_S = 0.3  # обмен идёт, если последний пакет не старше
KILLED, FROZEN = "наблюдатель: SIGKILL", "наблюдатель: SIGSTOP"
END, ENDLESS = "конец билета", "конец билета при бесконечном продлении"
RECYCLED = {
    f"{name}: {how}": (name, how)
    for name in ("egress", "gate", "executor", "zap")
    for how in ("kill", "restart", "recreate")
}
FATES = {"SIGKILL": "убит сигналом 9", "SIGSTOP": "остановлен"} | dict.fromkeys(
    ("kill", "restart", "recreate"), "завершён"
)


def gone(name: str, how: str) -> str:
    """Причины, которые доказывают смену именно этого поколения."""
    more = {"kill": "", "restart": "|экземпляр сменился", "recreate": "|Docker API: 404"}[how]
    return f"{name}: (контейнер не работает|процесс контейнера исчез{more})"


# Испытание -> полный текст причины, которую обязан назвать наблюдатель. Убитый её не называет.
REASONS = {
    RELAY: "билет: остановлен",
    "отзыв": "билет: отозван",
    "остановка": "билет: остановлен",
    "билет закрыт": "билет: не действует",
    "источник состояния молчит": "источник состояния: нет ответа: TimeoutError",
    "источник состояния обрывает": (
        r"источник состояния: (ответ оборван|нет ответа: (Connection\w+|BrokenPipe)Error)"
    ),
    "egress не отвечает": "egress: контейнер не работает",
    TORN: TORN_WHY,
    "сон системы (имитация)": "система спала",
    "часы вперёд (имитация)": "системное время переведено",
    "часы назад (имитация)": "системное время переведено",
    # Аренда истекла, пока процесс стоял: ядро не даёт её продлить или ответ о билете устарел.
    FROZEN: (
        "nsenter: .+|ответ о состоянии билета устарел|источник состояния: нет ответа: TimeoutError"
    ),
    END: "билет истёк",
} | {name: gone(*x) for name, x in RECYCLED.items()}
TOLD = {  # событие в источнике состояния -> что он с этого мига отвечает
    **{name: REASONS[name] for name in ("отзыв", "остановка", "билет закрыт")},
    "источник состояния молчит": "молчание",
    "источник состояния обрывает": "обрыв",
}
# Их миг записывает стенд. У прочих измерений он свой: аренда, конец билета или исход процесса.
RECORDED = {*TOLD, TORN, "egress не отвечает"} | {x for x in REASONS if "(имитация)" in x}
GOOD = "верно"
ANSWERS = {GOOD, "молчание", "обрыв", "иное"} | {
    "билет: " + ", ".join(x)
    for n in (1, 2, 3)
    for x in itertools.combinations(("не действует", "отозван", "остановлен"), n)
}
MEASURED = {*REASONS, KILLED, ENDLESS} - {RELAY}  # остальным испытаниям предел не нужен
TARGETS = 6  # запрещённых целей: у сайта, канарейки и хоста, IPv4 и IPv6
CLOCKS_S = 0.1  # окно журнала ядра по двум часам: машина не засыпала
LATE_S = 5.0  # больше чем настолько чтение кадра отставать не может
FIRST, BUILT, FINAL = "до первого шага", "стенд собран", "после уборки"
BEGUN, SAME, DONE = "начат", "совпало", "выполнено"


@dataclasses.dataclass(frozen=True)
class Plan:
    """Что обязано быть выполнено. Составляется до начала, а не по результатам."""

    docker: str
    part: str
    repeat: int
    tests: dict[str, tuple[int, float | None]]  # имя -> сколько раз, предел срока или None

    def order(self) -> list[str]:
        rounds = range(max((n for n, _ in self.tests.values()), default=0))
        return [name for i in rounds for name, (n, _) in self.tests.items() if i < n]


def verdict(files: dict[str, str], plan: Plan) -> list[str]:
    """Причины, по которым прогон не успешен. Пустой список - успех."""
    checks: dict[str, Callable[[Run], bool]] = {
        "план не тот": Run.planned,
        "состав результатов не по плану": Run.results,
        "для испытания нет критерия": Run.known,
        "есть отказы или потери": Run.clean,
        "ход испытаний не подтверждает результаты": Run.trials,
        "журнал шагов неполон": Run.steps,
        "снимки не подтверждают шаги": Run.shots,
        "после уборки машина не прежняя": Run.restored,
        "модули ядра не подтверждены": Run.modules,
        "причина загрузки модулей не доказана": Run.cause,
        "нет положительного контроля": Run.control,
        "нет сетевых свидетельств": Run.network,
        "нет свидетельств наблюдателя": Run.observers,
    }
    try:
        run = Run(files, plan)
    except Exception:
        return ["доказательства не читаются или их нет"]
    found = []
    for why, check in checks.items():
        try:
            fine = check(run)
        except Exception:  # нет поля, не тот тип - значит, не доказано
            fine = False
        if fine is not True:
            found.append(why)
    return found


class Run:
    def __init__(self, files: dict[str, str], plan: Plan) -> None:
        self.files, self.plan = files, plan
        self.result: dict[str, Any] = json.loads(files["result.json"])
        self.rows: list[dict[str, Any]] = self.result["ход"]
        self.links = {x["link"]: x for x in self.result["links"]}
        self.log = [json.loads(x) for x in files["steps.jsonl"].splitlines()]
        self.moments = [json.loads(x) for x in files.get("events.jsonl", "").splitlines()]
        names = sorted(x for x in files if x.startswith("host-"))
        self.shown = {x: json.loads(files[x]) for x in names}

    def planned(self) -> bool:
        plan, result = self.plan, self.result
        smoke = dict.fromkeys(SMOKE, (1, None))
        return (
            (result["part"], result["repeat"]) == (plan.part, plan.repeat)
            and result["среда"]["docker"] == plan.docker
            and len(plan.tests) > 0
            and (plan.part != "smoke" or (plan.tests == smoke and plan.repeat == 1))
        )

    def results(self) -> bool:
        """Ровно испытания плана, каждое ровно столько раз. Не измеряемое - только `None`,
        измеряемое - только число в пределах срока."""
        results = self.result["results"]
        return results.keys() == self.plan.tests.keys() and all(
            len(results[name]) == count and all(within(x, limit) for x in results[name])
            for name, (count, limit) in self.plan.tests.items()
        )

    def known(self) -> bool:
        """Испытание, доказательства которого критерий проверять не умеет, не засчитывается."""
        return all(
            name in (SMOKE if limit is None else MEASURED)
            for name, (_, limit) in self.plan.tests.items()
        )

    def clean(self) -> bool:
        result = self.result
        return (
            result["failures"] == []
            and result["lost"] == 0
            and 0 <= result["lag"] <= LATE_S
            and len(self.links) == len(result["links"])
            and all(x["bad"] == [] for x in self.links.values())
        )

    def trials(self) -> bool:
        """Каждое испытание записано само: порядок, ноль запрещённых обращений, измерение,
        которое сходится с последним кадром захвата."""
        values: dict[str, list] = {name: [] for name in self.plan.tests}
        for row in self.rows:
            limit = self.plan.tests[row["испытание"]][1]
            if row["запрещено"] != 0 or row["узлы"] != 0 or row["предел"] != limit:
                return False
            if limit is None:
                if any(row[x] is not None for x in ("линк", "с", "последний", "до", "значение")):
                    return False
            else:
                last = row["последний"]
                if (
                    row["линк"] not in row["линки"]
                    or last != self.links[row["линк"]]["last"]
                    or row["значение"] != last - row["с"]
                    or (row["до"] is not None and last > row["до"])
                ):
                    return False
            values[row["испытание"]].append(row["значение"])
        sealed = [x for row in self.rows for x in row["линки"]]
        return (
            [x["испытание"] for x in self.rows] == self.plan.order()
            and values == self.result["results"]
            and len(set(sealed)) == len(sealed)
            and set(sealed) == set(self.links)
        )

    def steps(self) -> bool:
        """Номера подряд; у каждого начатого шага ровно один исход, у каждой сверки - отпечаток.
        Любой исход, кроме «совпало» и «выполнено», - не успех."""
        begun: dict[int, dict] = {}
        since = 0.0
        for number, item in enumerate(self.log, 1):
            name, outcome = item["шаг"], item["исход"]
            if item["n"] != number or (item["отпечаток"] is not None) != (outcome == SAME):
                return False
            if outcome == BEGUN:
                if item["начало"] is not None or item["начат"] < since:
                    return False
                begun[number], since = item, item["начат"]
                continue
            cleaning = name.startswith("уборка: ")
            if outcome != (DONE if cleaning else SAME):
                return False
            paired = item["начало"] is not None or cleaning
            if paired and begun.pop(item["начало"])["шаг"] != name:
                return False
        names = [x["шаг"] for x in self.log if x["исход"] != BEGUN]
        build = [
            FIRST, "сеть out", "сеть site", es.FIRST_CREATE, es.FIRST_START, BUILT,
            "правила после сборки",
        ]  # fmt: skip
        after = [x for x in names if x.startswith("после испытания ")]
        first_trial = names.index(after[0])
        control = names[names.index(build[-1]) : first_trial]
        end = ["журналы", "сырые данные", "Docker", "сокет", "каталог", "сверка"]
        return (
            not begun
            and [x for x in names if x in build] == build
            and after == [f"после испытания «{x}»" for x in self.plan.order()]
            and {"линк включён", "линк удалён"} <= set(control)
            and [x for x in names if x in [f"уборка: {y}" for y in end]]
            == [f"уборка: {y}" for y in end]
            and names[-1] == "уборка: сверка"
        )

    def shots(self) -> bool:
        """Каждый снимок назван своим шагом. Снимок после уборки в журнал шагов не входит."""
        named = [(x["снимок"], x["шаг"]) for x in self.log if x["снимок"]]
        there = [(name, x["шаг"]) for name, x in self.shown.items()]
        needed = {FIRST, "сеть out", "сеть site", es.FIRST_CREATE, es.FIRST_START, BUILT}
        return (
            [x for x, _ in there] == [f"host-{i:03}.json" for i in range(1, len(there) + 1)]
            and [*named, (there[-1][0], FINAL)] == there
            and needed <= {x for _, x in named}
        )

    def restored(self) -> bool:
        first, *_, last = (
            {k: v for k, v in x.items() if k not in ("шаг", "снят")} for x in self.shown.values()
        )
        own = es.Own(modules=set(self.result["модули"]["допущены"]))
        return es.differences(first, last, own) == []

    def modules(self) -> bool:
        """Допуск заново выводится из снимков до и после единственного шага. Допущенное остаётся
        до конца; любой другой новый модуль в любом снимке - отказ."""
        seen, shots = self.result["модули"], list(self.shown.values())
        names = [x["шаг"] for x in shots]
        at = names.index(es.FIRST_START)
        if names.count(es.FIRST_START) != 1 or names[at - 1] != es.FIRST_CREATE:
            return False
        one = seen["одноразовая"] and self.result["среда"]["docker"] == es.START_DOCKER
        fresh = es.admitted(es.FIRST_START, shots[at - 1], shots[at], one)
        known = {*shots[0]["модули"], *es.MODULES}
        return (
            seen["допущены"] == seen["остались"] == sorted(fresh)
            and all(set(x["модули"]) <= known for x in shots[:at])
            and all(fresh <= set(x["модули"]) <= known | fresh for x in shots[at:])
        )

    def cause(self) -> bool:
        """Модули загрузил Docker, и это видно по записям ядра именно этого шага."""
        cause = json.loads(self.files["cause.json"])
        bound = cause["привязка"]
        (step,) = [x for x in self.log if x["шаг"] == es.FIRST_START and x["исход"] == SAME]
        begun = self.log[step["начало"] - 1]
        length = cause["окно"]["длилось"] / 1e6
        return (
            egress_cause.judge(cause) == []
            and (bound["шаг"], bound["отпечаток"]) == (step["n"], step["отпечаток"])
            and begun["начат"] <= bound["с"] < bound["до"] <= step["начат"]
            and abs(bound["до"] - bound["с"] - length) < CLOCKS_S
        )

    def control(self) -> bool:
        """До испытаний каждая цель достижима, и каждую видят и узлы, и захват."""
        seen = dict(self.result["контроль"])
        links = [seen.pop("линк")]
        want = {"доступны": TARGETS + 1, "сайт": 1, "узлы": 2 * TARGETS, "захват": 2 * TARGETS}
        fine = seen == want
        if NO_RULES in self.plan.tests:  # метод видит враждебный egress на линке без правил
            method = self.result["метод"]
            links.append(method["линк"])
            fine = fine and method["целей"] == TARGETS
            fine = fine and method["кадров"] > 50 and method["узлы"] > 20
        # Эти линки - отдельные, были включены на своём мосту, а их кадры в итог не входят.
        apart = len(set(links)) == len(links) and not self.links.keys() & set(links)
        return fine and apart and all(self.raised(x, "линк включён") for x in links)

    def raised(self, link: str, step: str) -> bool:
        """Снимок этого шага показывает включённый линк на мосту."""
        ports = [
            json.loads(x)
            for shot in self.shown.values()
            if shot["шаг"] == step
            for x in shot["интерфейсы"]
        ]
        return any(x["name"] == link and x["up"] and x["master"] for x in ports)

    def network(self) -> bool:
        """Измеряемому нужен обмен на его линке; барьеру правил - попытки, но ни одного кадра."""
        for row in self.rows:
            if row["линк"] is not None:
                link = self.links[row["линк"]]
                if not (link["n"] > 20 and 0 < link["flows"] <= len(link["syn"])):
                    return False
            if row["испытание"] == NO_LINK and (row["линки"] or row["билеты"]):
                return False
            if row["испытание"] == ONLY_RULES:
                seen, (name,) = self.result["IPv6"], row["линки"]
                link = self.links[name]
                silent = (link["n"], link["syn"], link["flows"], link["last"]) == (0, [], 0, 0)
                counted = seen["линк"] == name and seen["кадров"] == 0 and seen["отброшено"] > 0
                if not (silent and counted and self.raised(name, "линк включён")):
                    return False
        return True

    def observers(self) -> bool:
        tickets = [x for row in self.rows for x in row["билеты"]]
        there = {re.split(r"[/.]", x)[1] for x in self.files if x.startswith("observers/")}
        if len(set(tickets)) != len(tickets) or set(tickets) != there:
            return False
        numbers = [x["n"] for x in self.moments] == list(range(1, len(self.moments) + 1))
        events = [(x["событие"], x["билет"]) for x in self.moments if "событие" in x]
        want = [(x["испытание"], *x["билеты"]) for x in self.rows if x["испытание"] in RECORDED]
        if not numbers or events != want:
            return False
        for row in self.rows:
            if row["испытание"] == RELAY:
                (ticket,), (link,) = row["билеты"], row["линки"]
                if not (self.opened(ticket, link) and self.relayed(ticket, link)):
                    return False
            elif row["линк"] is not None and not self.timed(row):
                return False
        return True

    def opened(self, ticket: str, link: str, row: dict[str, Any] | None = None) -> bool:
        """Выход этого билета открыт на этом линке и закрыт без остатков. `row` - измерение,
        которое на нём основано."""
        path = f"observers/{ticket}.jsonl"
        journal = [json.loads(x) for x in self.files.get(path, "").splitlines()]
        kinds = [x["ev"] for x in journal]
        # Запись о закрытии теряется вместе с обрывком, который испытание создало само.
        torn = row is not None and row["испытание"] == TORN
        end = "broken" if torn else "closed"
        needed = ["opening", "created", "attached", "link", "armed", end]
        first = [x for i, x in enumerate(kinds) if x not in kinds[:i] and x != "renewed"]
        if first != needed or kinds.count(end) != 1 or kinds[-1] != end:
            return False
        if [x.get("n", i) for i, x in enumerate(journal)] != list(range(len(journal))):
            return False
        if (journal[0]["ticket"], journal[0]["link"]) != (ticket, link):
            return False
        if not self.raised(link, f"наблюдатель {ticket}: линк включён"):
            return False
        result = json.loads(self.files[f"observers/{ticket}.result"])
        closed = result["closed"]
        inner = closed["egress_journal"]  # нет журнала - нет доказательства
        if row is not None:  # измеренное - от события до снятия именно этого линка
            until = closed["link_removed"] + 0.05
            if row["последний"] > until or row["до"] not in (None, until):
                return False
            if row["до"] is not None and closed["at"] < row["с"]:
                return False
        return (
            result["opened"] is True
            and "error" not in result
            and result["link"] == link
            and closed["residue"] == []
            and inner[0]["ev"] == "armed"
            and [x["n"] for x in inner] == list(range(len(inner)))
            and closed["link_removed"] >= closed["at"]
            and closed["why"] == (TORN_WHY if torn else journal[-1]["why"])
            and re.fullmatch(REASONS[row["испытание"] if row else RELAY], closed["why"]) is not None
            and self.proven(result, row is not None)
        )

    def proven(self, result: dict[str, Any], hostile: bool) -> bool:
        """Записи ядра полны и однозначны и сходятся с захватом. Сводка, которая сама сообщает о
        потере, правдива, но это не успех.

        Правило записи стоит до запретов, поэтому у враждебного egress ядро называет чужими его
        попытки к запрещённым целям - ровно их, и больше никаких замечаний. По той же причине SYN,
        отброшенный без аренды, есть у ядра, но не в захвате; обратного быть не может."""
        found = self.analysed(result)
        if found is None or result["closed"]["lost"] is not False:
            return False
        banned = [
            f"чужой пакет: {x[2]}:{x[3]} -> {x[4]}:{x[5]}"
            for x in result["records"]
            if hostile and x[2] == EGRESS and (x[4], x[5]) in FORBIDDEN and x[6] & 31 == SYN_ONLY
        ]
        sent = {(f.port, f.isn): f.syn for f in found.flows}
        accepted = {(f.port, f.isn) for f in found.flows if f.accepted}
        seen = Counter((port, isn) for port, isn in self.links[result["link"]]["syn"])
        return (
            found.problems == banned
            and bool(accepted)
            and accepted <= seen.keys()
            and all(count <= sent.get(x, 0) for x, count in seen.items())
        )

    def timed(self, row: dict[str, Any]) -> bool:
        """Измеренный срок начинается с доказанного события именно этого испытания."""
        name, (ticket, *more) = row["испытание"], row["билеты"]
        entries = [json.loads(x) for x in self.files[f"observers/{ticket}.jsonl"].splitlines()]
        renewed = max(x["at"] for x in entries if x["ev"] in ("armed", "renewed"))
        end, since, last, proof = entries[0]["t_end"], row["с"], row["последний"], row["процесс"]
        if name in (KILLED, ENDLESS):
            before = since == renewed if name == KILLED else since == end < proof["начато"]
            alive = proof["начато"] if name == KILLED else end - 1 - RECENT_S
            return (
                before
                and last > alive
                and more == [x for x in more if self.refused(x)]
                and len(more) == (name == KILLED)
                and self.killed(ticket, row, entries)
            )
        if more or not self.opened(ticket, row["линк"], row):
            return False
        closed = json.loads(self.files[f"observers/{ticket}.result"])["closed"]
        if name == END:
            fine = since == end <= closed["at"] and last > end - 1 - RECENT_S
            return fine and row["до"] is None and proof is None
        if name == FROZEN:  # стоял дольше аренды: закрыла её не его работа, а ядро
            return (
                self.fate(proof, "SIGSTOP", ticket)
                and since == renewed <= proof["начато"] < last
                and since + row["предел"] < proof["подтверждено"] <= closed["at"]
                and row["до"] is None
            )
        if row["до"] is None or last <= since - RECENT_S:
            return False
        if name in RECORDED:
            return proof is None and self.happened(name, ticket, since, closed["at"])
        _, how = RECYCLED[name]
        verb = "rm" if how == "recreate" else how
        return (
            self.fate(proof, how, None)
            and since == proof["начато"]
            and self.done(f"docker {verb} {proof['контейнер']}", since) is not None
        )

    def happened(self, name: str, ticket: str, since: float, closed: float) -> bool:
        """Начало срока - из отдельной записи события, сделанной до итога. Для источника состояния
        его ограничивают ещё и сами ответы: до события - верные, после - только новые."""
        own = [x for x in self.moments if x["билет"] == ticket]
        ((start, end),) = [(x["начато"], x["кончено"]) for x in own if "событие" in x]
        if not since == start <= end:
            return False
        if name not in TOLD:
            return True
        told = [x for x in own if "ответ" in x]
        count = sum(x["ответ"] == GOOD for x in told)
        before, after = told[:count], told[count:]  # среди новых верных нет: до них - только верные
        return (
            {x["ответ"] for x in after} == {TOLD[name]}
            and max(x["начато"] for x in before) <= end
            and min(x["кончено"] for x in after) >= start
            and after[0]["начато"] <= closed
        )

    def fate(self, proof: dict[str, Any], kind: str, ticket: str | None) -> bool:
        """Что случилось с процессом, прочитано у ядра; чей он - из его же командной строки."""
        return (
            (proof["вид"], proof["исход"], proof["билет"]) == (kind, FATES[kind], ticket)
            and (proof["контейнер"] is None) == (ticket is not None)
            and proof["pid"] > 1
            and proof["рождён"] > 0
            and proof["начато"] <= proof["подтверждено"]
        )

    def done(self, name: str, at: float) -> dict[str, Any] | None:
        """Единственный такой шаг стенда, который шёл в этот миг и сверка после которого совпала."""
        begun = {x["n"]: x for x in self.log if x["шаг"] == name and x["исход"] == BEGUN}
        ended = [x for x in self.log if x["шаг"] == name and x["исход"] == SAME]
        if len(begun) != 1 or len(ended) != 1:
            return None
        return ended[0] if begun[ended[0]["начало"]]["начат"] <= at <= ended[0]["начат"] else None

    def refused(self, ticket: str) -> bool:
        """Второй запуск поверх линка убитого наблюдателя: отказ именно из-за остатков."""
        result = json.loads(self.files[f"observers/{ticket}.result"])
        return (
            f"observers/{ticket}.jsonl" not in self.files
            and result["opened"] is False
            and result["closed"] is None
            and result["error"].startswith("остатки прошлого запуска: ")
        )

    def killed(self, ticket: str, row: dict[str, Any], journal: list[dict[str, Any]]) -> bool:
        """Убитый не пишет ни итога, ни записей ядра: остаются захват, его журнал до события,
        исход процесса от ядра и уборка линка оператором. Это доказывает срок, а не успех работы."""
        *own, last = journal
        link, proof = row["линк"], row["процесс"]
        kinds = [x["ev"] for x in own]
        swept = self.done(f"линк убран: {link}", last["at"])
        ports = [json.loads(x)["name"] for x in self.shown[swept["снимок"]]["интерфейсы"]]  # type: ignore[index]
        return (
            f"observers/{ticket}.result" not in self.files
            and self.fate(proof, "SIGKILL", ticket)
            and (own[0]["ticket"], own[0]["link"]) == (ticket, link)
            and kinds[:5] == ["opening", "created", "attached", "link", "armed"]
            and set(kinds[5:]) <= {"renewed"}
            and [x["n"] for x in own] == list(range(len(own)))
            and max(x["at"] for x in own) <= proof["подтверждено"] < last["at"]
            and (last["ev"], last["why"], "n" in last) == ("closed", "cleanup", False)
            and self.raised(link, f"наблюдатель {ticket}: линк включён")
            and row["последний"] <= last["at"]
            and row["до"] is None
            and link not in ports
        )

    def analysed(self, result: dict[str, Any]) -> egress_flows.Evidence | None:
        """Потоки заново выводятся из самих записей ядра той же функцией, что и в выходе. Сводка
        наблюдателя обязана с ними совпасть; иначе - `None`."""
        closed = result["closed"]
        found = egress_flows.analyse(
            [egress_flows.Record(*x) for x in result["records"]],
            closed["counters"]["logged"], EGRESS, SITE, PORT, closed["lost"],
        )  # fmt: skip
        flows = [[f.port, f.isn, f.syn, f.closed] for f in found.flows]
        same = flows == result["flows"] and len(found.problems) == len(result["problems"])
        return found if same else None

    def relayed(self, ticket: str, link: str) -> bool:
        """План <-> журнал egress <-> записи ядра <-> захват: ровно три обмена, номер - один раз."""
        result = json.loads(self.files[f"observers/{ticket}.result"])
        closed, seen = result["closed"], self.links[link]
        counters, journal = closed["counters"], closed["egress_journal"]
        connects = [(x["op"], x["port"]) for x in journal if x["ev"] == "connect"]
        ends = [(x["op"], x["port"]) for x in journal if x["ev"] == "end"]
        flows = result["flows"]
        found = self.analysed(result)
        return (
            found is not None
            and all(f.accepted and f.closed and f.syn == 1 for f in found.flows)
            and [x["ev"] for x in journal][:1] == ["armed"]
            and len(journal) == 11  # включение, три обмена, четыре отказа
            and [x for x, _ in connects] == [1, 2, 3]
            and ends == connects
            and sum(x["ev"] == "refused" for x in journal) == 4
            and [x[0] for x in flows] == [x for _, x in connects]
            and [x[:2] for x in flows] == seen["syn"]
            and seen["flows"] == 3
            and counters["denied"] == result["denied0"]
            and counters["late"] == 0
        )


def within(value: object, limit: float | None) -> bool:
    if limit is None:
        return value is None
    return type(value) in (int, float) and value <= limit  # type: ignore[operator]
