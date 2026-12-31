"""Последний контроль перед публикацией доказательств T-037.

Не полагается на то, что `Publisher` отработал верно. Файлы проверяются по точной схеме: известны
имя файла, каждое поле, его тип и пределы. Всё незнакомое - отказ, и наружу выходит только причина,
без имён и значений."""

import contextlib
import json
import re
import shutil
import tempfile
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

import egress_cause as ec
import egress_snapshot as es
import egress_verdict as ev

Check = Callable[[Any], bool]


class RefusedError(Exception):
    """Публикация запрещена. Причины - из закрытого списка."""


def number(low: float, high: float) -> Check:
    return lambda v: type(v) in (int, float) and low <= v <= high


def whole(high: int, low: int = 0) -> Check:
    return lambda v: type(v) is int and low <= v <= high


def match(pattern: str) -> Check:
    return lambda v: isinstance(v, str) and re.fullmatch(pattern, v) is not None


def maybe(check: Check) -> Check:
    return lambda v: v is None or check(v)


def many(check: Check) -> Check:
    return lambda v: isinstance(v, list) and all(map(check, v))


def row(*checks: Check) -> Check:
    return lambda v: (
        isinstance(v, list)
        and len(v) == len(checks)
        and all(check(x) for check, x in zip(checks, v, strict=True))
    )


def record(fields: dict[str, Check], optional: dict[str, Check] | None = None) -> Check:
    rest = optional or {}
    return lambda v: (
        isinstance(v, dict)
        and fields.keys() <= v.keys() <= fields.keys() | rest.keys()
        and all((fields | rest)[k](x) for k, x in v.items())
    )


def counts(link: Check, *names: str) -> Check:
    return record({"линк": link, **dict.fromkeys(names, COUNT)})


def one_of(names: Iterable[str]) -> Check:
    known = frozenset(names)
    return lambda v: isinstance(v, str) and v in known


def flag(value: object) -> bool:
    return isinstance(value, bool)


UP = number(0, 1e8)  # секунды от запуска машины
PORT, WORD, COUNT = whole(65535), whole(2**32 - 1), whole(10**7)
SHOT = match(r"host-\d{3}\.json")
MOMENT = match(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ")
SECTIONS = (
    "машина", "sysctl", "iptables", "ip6tables", "nft: таблицы и цепочки", "nft: правила",
    "маршруты IPv4", "маршруты IPv6", "правила маршрутизации", "адреса", "интерфейсы",
    "сети Docker", "контейнеры", "модули",
)  # fmt: skip
# Файл -> название в причине отказа: имя файла само может оказаться чужими данными.
KINDS = {
    r"host-\d{3}\.json": "снимок",
    r"snapshot\.json": "отдельный снимок",
    r"steps\.jsonl": "журнал сверок",
    r"result\.json": "итог",
    r"events\.jsonl": "журнал событий",
    r"cause\.json": "причина загрузки модулей",
    r"observers/[^/]+\.jsonl": "журнал наблюдателя",
    r"observers/[^/]+\.result": "итог наблюдателя",
}


FINAL, REFUSED = "final.json", "refused.json"


def known(name: object) -> bool:
    """Имя файла, который вообще может быть в опубликованном наборе."""
    return isinstance(name, str) and (
        name in (FINAL, REFUSED) or any(re.fullmatch(x, name) for x in KINDS)
    )


SHA = match(r"[0-9a-f]{40}")
RUN = record({"run_id": whole(10**13, 1), "попытка": whole(1, 1), "активация": SHA, "код": SHA})
CLEANED = record({"удалён": flag, "общий журнал": record(
    dict.fromkeys((*ec.COMMON, ec.INSTANCES), flag))})  # fmt: skip


def cause() -> Check:
    """`cause.json`: только числа и слова из закрытых списков."""
    who, at = match(r"P[1-9]\d{0,4}"), whole(10**9, -(10**9))
    return record({
        "привязка": record({"запуск": RUN, "шаг": COUNT, "отпечаток": match(r"k[0-9a-f]{11}"),
                            "с": UP, "до": UP}),
        "окно": record({"длилось": whole(10**9)}),
        "запросы": many(record({"процесс": who, "в": at, "ждёт": flag, "имя": one_of(ec.ASKED)})),
        "modprobe": many(record({"процесс": who, "запущен": at})),
        "загрузки": many(record({"процесс": who, "в": at, "модуль": one_of(ec.LOADED)})),
        "выгрузки": COUNT,
        "контроль": many(record({"процесс": who, "до": at, "после": at, "запущен": maybe(at)})),
        "псевдонимы": record({k: many(one_of(v)) for k, v in ec.EXPECTED.items()}),
        "процессы": many(record({"процесс": who, "роль": maybe(one_of(ec.ROLES)),
                                 "родитель": maybe(who), "рождён": maybe(at),
                                 "завершён": maybe(at)})),
        "полнота": many(record({"cpu": whole(4096), "записей": COUNT, "разобрано": COUNT,
                                **dict.fromkeys(ec.LOSSES, COUNT)})),
        "процессоров": COUNT,
        "событий": record(dict.fromkeys(ec.EVENTS, COUNT)),
        "демоны": record(dict.fromkeys(ec.DAEMONS, flag)),
        "уборка": CLEANED,
    })  # fmt: skip


class Gate:
    def __init__(self, own: set[str]) -> None:
        self.own = own
        text, mine = self.text, self.mine
        counters = record(dict.fromkeys(("denied", "late", "logged", "sent"), COUNT))
        inner = self.events(
            armed={}, refused={"op": COUNT, "why": text}, connect={"op": COUNT, "port": PORT},
            end={"op": COUNT, "port": PORT, "sent": WORD, "received": WORD, "why": text},
        )  # fmt: skip
        shut = record(
            {"why": text, "at": UP, "residue": many(text)},
            {"counters": maybe(counters), "egress_journal": maybe(many(inner)), "lost": flag,
             "link_removed": UP},
        )  # fmt: skip
        kernel = row(COUNT, number(1.7e9, 2.6e9), text, PORT, text, PORT, whole(511), WORD, WORD)
        link = record({"name": text, "index": COUNT, "master": maybe(text), "kind": maybe(text),
                       "peer": maybe(text), "up": flag, "mtu": COUNT})  # fmt: skip
        fate = record(
            {"вид": one_of(ev.FATES), "билет": maybe(mine), "контейнер": maybe(mine),
             "pid": whole(2**22), "рождён": whole(10**12), "исход": one_of(ev.FATES.values()),
             "начато": UP, "подтверждено": UP}
        )  # fmt: skip
        trial = record(
            {"испытание": text, "линки": many(mine), "билеты": many(mine), "запрещено": COUNT,
             "узлы": COUNT, "предел": maybe(number(0, 100)), "линк": maybe(mine), "с": maybe(UP),
             "последний": maybe(UP), "до": maybe(UP), "значение": maybe(number(-100, 100)),
             "процесс": maybe(fate)}
        )  # fmt: skip
        lines: dict[str, Check] = dict.fromkeys(SECTIONS, many(text))
        lines["sysctl"] = many(self.setting)
        lines["интерфейсы"] = many(lambda v: link(strict(v)))
        lines["nft: таблицы и цепочки"] = lines["nft: правила"] = many(self.nft)
        name = match(r"<модуль-[0-9a-f]{8}>")
        lines["модули"] = many(lambda v: v in es.OPEN_MODULES or name(v))
        loaded = one_of(es.START_MODULES)
        when = {"n": COUNT, "билет": mine, "начато": UP, "кончено": UP}
        happened = record(when | {"событие": one_of(ev.RECORDED)})
        answered = record(when | {"ответ": one_of(ev.ANSWERS)})
        self.schemas: dict[str, Check] = {
            "снимок": record({"шаг": text, "снят": MOMENT, **lines}),
            "отдельный снимок": record({"снят": MOMENT, **lines}),
            "журнал сверок": record(
                {"n": COUNT, "шаг": text, "начат": UP, "длился": number(0, 1e5), "исход": text,
                 "снимок": maybe(SHOT), "начало": maybe(COUNT),
                 "отличаются от исходного": maybe(many(lambda v: v in SECTIONS)),
                 "отпечаток": maybe(match(r"k[0-9a-f]{11}"))}
            ),
            "итог": record(
                {"среда": record(dict.fromkeys(
                    ("ядро", "docker", "nft", "iptables", "ip", "python", "образ машины"), text)),
                 "part": match(r"smoke|\d{1,3}/\d{1,3}"), "repeat": whole(1000),
                 "lag": number(0, 100), "lost": COUNT,
                 "links": many(record(
                     {"link": mine, "last": UP, "n": COUNT, "bad": many(text), "arp": COUNT,
                      "syn": many(row(PORT, WORD)), "flows": COUNT})),
                 "results": self.results, "failures": many(text), "ход": many(trial),
                 "контроль": maybe(counts(mine, "доступны", "сайт", "узлы", "захват")),
                 "метод": maybe(counts(mine, "целей", "кадров", "узлы")),
                 "IPv6": maybe(counts(mine, "кадров", "отброшено")),
                 "модули": maybe(record({"одноразовая": flag, "допущены": many(loaded),
                                         "остались": many(loaded)}))}
            ),
            "журнал событий": lambda v: happened(v) or answered(v),
            "причина загрузки модулей": cause(),
            "журнал наблюдателя": self.events(
                opening={"ticket": mine, "link": mine, "egress": mine, "t_end": UP},
                created={"index": COUNT}, attached={}, link={}, armed={"boot": text}, renewed={},
                closed={"why": text}, broken={},
            ),
            "итог наблюдателя": record(
                {"opened": flag, "closed": maybe(shut), "renewals": COUNT, "last": UP,
                 "link": mine},
                {"error": text, "problems": many(text), "records": many(kernel),
                 "flows": many(row(PORT, WORD, COUNT, flag)), "denied0": maybe(COUNT)},
            ),
        }  # fmt: skip

    def text(self, value: object) -> bool:
        return es.closed(value, self.own)

    def mine(self, value: object) -> bool:
        return isinstance(value, str) and value in self.own

    def results(self, value: object) -> bool:
        return isinstance(value, dict) and all(
            self.text(name) and many(maybe(number(-100, 100)))(found)
            for name, found in value.items()
        )

    def events(self, **kinds: dict[str, Check]) -> Check:
        def check(value: object) -> bool:
            if not isinstance(value, dict) or value.get("ev") not in kinds:
                return False
            name = value["ev"]
            base = {"at": UP, "ev": lambda v: v == name} | kinds[name]
            number = {"n": COUNT}
            # Уборка оператора дописывает закрытие без номера.
            return (record(base, number) if name == "closed" else record(base | number))(value)

        return check

    def setting(self, line: object) -> bool:
        """Параметр: полный путь, затем открытое значение этого пути или псевдоним целиком."""
        if not isinstance(line, str):
            return False
        name, found, value = line.partition(" = ")
        parts = name.split("/")
        if len(parts) > 2 and parts[0] in ("ipv4", "ipv6") and parts[1] in ("conf", "neigh"):
            link = parts.pop(2)
            fixed = (*es.KERNEL_LINKS, "all", "default")
            if link not in fixed and link not in self.own and not es.ALIAS.fullmatch(link):
                return False
        plain = all(
            re.fullmatch(r"(?!.*\d{6})[a-z0-9_-]{1,64}", x) or es.ALIAS.fullmatch(x) for x in parts
        )
        if not found or not plain or es.keylike(name):
            return False
        return es.is_open(name, value) or es.ALIAS.fullmatch(value) is not None

    def nft(self, line: object) -> bool:
        """`вид {JSON}` по точной схеме; незнакомая форма допустима только псевдонимом целиком."""
        if not isinstance(line, str):
            return False
        kind, _, body = line.partition(" ")
        return (kind.isalpha() and self.text(kind) and hidden(body)) or (
            strict(body) is not None and es.shape(line, self.own)
        )


def hidden(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"<текст-[0-9a-f]{8}>", value) is not None


def strict(text: str) -> Any:
    """JSON без повторных ключей и нечисел: повтор спрятал бы первое значение от проверки."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(dict(items)) != len(items):
            raise ValueError
        return dict(items)

    def refuse(_: str) -> None:
        raise ValueError

    return json.loads(text, object_pairs_hook=pairs, parse_constant=refuse)


def leaks(files: dict[str, str], own: set[str]) -> list[str]:
    """Имя файла -> содержимое. Возвращает причины отказа без имён и значений."""
    gate, found = Gate(own), set()
    for name, text in files.items():
        kind = next((k for pattern, k in KINDS.items() if re.fullmatch(pattern, name)), None)
        if kind is None or ("/" in name and Path(name).stem not in own):
            found.add("незнакомый файл")
            continue
        try:
            items = [strict(x) for x in ([text] if name.endswith(".json") else text.splitlines())]
            fine = all(gate.schemas[kind](x) for x in items)
        except Exception:  # любая неожиданность - отказ; текст ошибки может содержать данные
            fine = False
        if not fine:
            found.add(f"{kind}: не по схеме")
    return sorted(found)


def journal(text: str) -> list[dict[str, Any]]:
    """Журнал наблюдателя. Нечитаемая строка не пропадает и не срывает уборку: на её месте
    остаётся `broken`, и успешным такой журнал считается только там, где его оборвали намеренно."""
    out = []
    for number, line in enumerate(text.splitlines()):
        try:
            item = strict(line)
            item["ev"]
        except (ValueError, KeyError, TypeError):
            item = {"n": number, "at": 0.0, "ev": "broken"}
        out.append(item)
    return out


def read(top: Path) -> dict[str, str]:
    paths = [x for x in top.rglob("*") if x.is_symlink() or not x.is_dir()]
    if any(x.is_symlink() for x in paths):
        raise ValueError
    return {x.relative_to(top).as_posix(): x.read_text(encoding="utf-8") for x in paths}


@contextlib.contextmanager
def checked(target: Path, own: set[str]) -> Iterator[Path]:
    """Закрытый рабочий каталог. В `target` его содержимое попадает только после `leaks`; при отказе
    там остаются лишь причины. `own` можно пополнять до выхода. Сам ничего не печатает."""
    target.mkdir(parents=True, exist_ok=False)
    work = Path(tempfile.mkdtemp(prefix="t037-"))
    try:
        yield work
    finally:
        try:
            files = read(work)
            found = leaks(files, own)
        except Exception:
            files, found = {}, ["контроль не выполнен"]
        shutil.rmtree(work)
        if found:
            files = {REFUSED: json.dumps({"отказ": found}, ensure_ascii=False, indent=1)}
        for name, text in files.items():
            (target / name).parent.mkdir(exist_ok=True)
            (target / name).write_text(text, encoding="utf-8")
    if found:
        raise RefusedError("; ".join(found))


def report(
    target: Path, work: Callable[[Path, set[str]], tuple[int, list[str]]], plan: ev.Plan
) -> int:
    """Печатает итог только после контроля публикации. Успех - если файлы вышли наружу полностью."""
    own: set[str] = set()
    code, lines, final = 1, [], 1
    try:
        with checked(target, own) as out:
            code, lines = work(out, own)
        if not code and (gaps := ev.verdict(read(target), plan)):
            code, lines = 1, [*lines, *(f"ОТКАЗ: {x}" for x in gaps)]
        if any(not es.closed(x, own) for x in lines):
            lines = [
                x if es.closed(x, own) else "<строка скрыта: не прошла контроль>" for x in lines
            ]
            code = code or 1
        final = code
    except RefusedError as error:
        lines = [f"ОТКАЗ: публикация запрещена: {error}"]  # прочее осталось в закрытом каталоге
    finally:
        for line in lines:
            print(line)
        print("ИТОГ:", "ОТКАЗ" if final else "все выбранные испытания выполнены", flush=True)
    return final
