"""Последние шаги второго smoke T-037: происхождение машины, уборка журнала ядра, закрытый набор
файлов и предварительный итог. Успех не объявляется здесь никогда: `final.json` - предварительный,
окончательно решает внешняя проверка `review` после завершения задания.

    egress_final.py origin  --jobs FILE --origin FILE       до установки Docker, без root
    egress_final.py before  --origin FILE --state FILE      root: настройки общего журнала ядра
    egress_final.py after   --origin FILE --state FILE --owned FILE --clean FILE
                                                             root: убран только свой остаток
    egress_final.py final   --out DIR --seal FILE --origin FILE --clean FILE --set FILE
    egress_final.py check   --out DIR --set FILE             отпечатки набора прежние
    egress_final.py review  --out DIR --set FILE --jobs FILE --code SHA --activation SHA
                            --repo DIR                       доверенная копия репозитория
"""

# ruff: noqa: RUF001 - сообщения на русском

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import egress_cause as ec  # noqa: E402
import egress_publish as ep  # noqa: E402
import egress_snapshot as es  # noqa: E402
import egress_verdict as ev  # noqa: E402

FINAL = "final.json"
GROUP, LABEL = (0, "GitHub Actions"), "ubuntu-24.04"
PLAN = ev.Plan(es.START_DOCKER, "smoke", 1, dict.fromkeys(ev.SMOKE, (1, None)))
SOURCES = (
    "web/egress/egress.py", "web/egress/lab/hostile.py", "web/egress/lab/node.py",
    *(f"web/scripts/egress_{x}.py"
      for x in ("cause", "check", "final", "flows", "host", "publish", "snapshot", "verdict")),
)  # fmt: skip
DRAFT = "docs/research/evidence/T-037-egress/smoke-workflow-2.yml"
LIVE = ".github/workflows/t037-smoke-2.yml"
ZEROS, CHECKOUT = "0" * 40, "uses: actions/checkout@"
Tree = Callable[[str, str], bytes]  # (коммит, путь) -> содержимое файла
LATER = (
    "контроль секретов", "загрузка", "завершение задания", "повторный контроль секретов",
    "происхождение после прогона", "подтверждение владельца",
)  # fmt: skip
GAPS = (
    "происхождение не доказано", "уборка журнала ядра не доказана", "набор не тот, что у стенда",
    "привязка не сходится", "доказательства не приняты",
)  # fmt: skip
SCHEMA = ep.record({
    "вид": ep.one_of(("предварительно",)),
    "запуск": ep.RUN,
    "происхождение": ep.record({
        "группа": ep.whole(0), "имя группы": ep.one_of(GROUP[1:]), "метка": ep.one_of((LABEL,)),
        "имя совпало": lambda v: v is True, "заданий": ep.whole(1, 1),
    }),
    "исходники": ep.record(dict.fromkeys(SOURCES, ep.SHA)),
    "уборка": ep.CLEANED,
    "причины": ep.many(ep.one_of(GAPS)),
    "файлы": lambda v: isinstance(v, dict) and all(map(ep.known, v)) and all(
        map(ep.match(r"[0-9a-f]{64}"), v.values())),
    "не проверено": lambda v: v == list(LATER),
})  # fmt: skip


def origin(jobs: Any, env: dict[str, str], code: str) -> dict[str, Any] | None:
    """Запись GitHub об этом задании. Пустое, лишнее или иное значение - `None`, то есть отказ."""
    try:
        (job,) = jobs["jobs"]
        fine = (
            jobs["total_count"] == 1
            and type(job["run_id"]) is int
            and str(job["run_id"]) == env["GITHUB_RUN_ID"]
            and type(job["run_attempt"]) is int
            and str(job["run_attempt"]) == env["GITHUB_RUN_ATTEMPT"] == "1"
            and job["head_sha"] == env["GITHUB_SHA"]
            and type(job["runner_group_id"]) is int
            and (job["runner_group_id"], job["runner_group_name"]) == GROUP
            and job["labels"] == [LABEL]
            and len(job["runner_name"]) > 0
            and job["runner_name"] == env["RUNNER_NAME"]
            and env["GITHUB_REPOSITORY"] == "shinx719/NULLTRACE"
        )
        found = {
            "запуск": {"run_id": job["run_id"], "попытка": 1, "активация": job["head_sha"],
                       "код": code},
            "происхождение": {"группа": 0, "имя группы": GROUP[1], "метка": LABEL,
                              "имя совпало": True, "заданий": 1},
        }  # fmt: skip
        return found if fine and proven(found) else None
    except (KeyError, TypeError, ValueError):
        return None


def proven(found: Any) -> bool:
    """Файл происхождения - ровно той формы, которую пишет `origin`."""
    try:
        return ep.RUN(found["запуск"]) and found["происхождение"] == {
            "группа": 0, "имя группы": GROUP[1], "метка": LABEL, "имя совпало": True, "заданий": 1,
        } and found.keys() == {"запуск", "происхождение"}  # fmt: skip
    except (KeyError, TypeError):
        return False


def baseline(state: Any, start: Any) -> bool:
    """Настройки общего журнала, прочитанные в этом же прогоне, когда чужих экземпляров не было."""
    try:
        seen = state["общий журнал"]
        return (
            proven(start)
            and state.keys() == {"запуск", "общий журнал"}
            and state["запуск"] == start["запуск"]
            and seen.keys() == {*ec.COMMON, ec.INSTANCES}
            and all(type(seen[x]) is str for x in ec.COMMON)
            and seen[ec.INSTANCES] == []
        )
    except (AttributeError, KeyError, TypeError):
        return False


def cleanup(files: ec.Files, start: Any, state: Any, receipt: Any) -> dict[str, Any]:
    """Отдельная уборка после стенда. Сначала доказательства, потом действие: экземпляр удаляется,
    только если это тот самый каталог, который создал стенд этого прогона. Иначе - отказ, и на
    машине не меняется ничего."""
    if not baseline(state, start):
        raise ValueError
    here = f"{ec.TRACING}/{ec.INSTANCES}"
    left = ec.NAME in files.names(here)
    if left:
        if receipt != {"запуск": start["запуск"], "метка": files.mark(f"{here}/{ec.NAME}")}:
            raise ValueError
        ec.sweep(files)
    done = ec.compare(state["общий журнал"], ec.common(files))
    done["удалён"] = done["удалён"] and not left  # убрал не стенд: это уже не успех
    return done


def blob(data: bytes) -> str:
    """Имя файла в Git: сверяется с деревом коммита снаружи."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # noqa: S324


def prints(top: Path) -> dict[str, str]:
    """Имя -> отпечаток. Ссылка или незнакомое имя - ошибка."""
    paths = sorted(x for x in top.rglob("*") if x.is_symlink() or not x.is_dir())
    names = [x.relative_to(top).as_posix() for x in paths]
    if any(x.is_symlink() for x in paths) or not all(map(ep.known, names)):
        raise ValueError
    return {
        n: hashlib.sha256(x.read_bytes()).hexdigest() for n, x in zip(names, paths, strict=True)
    }


def gaps(
    files: dict[str, str], same: bool, start: dict[str, Any] | None, cleaned: dict[str, Any] | None
) -> list[str]:
    """Чего не хватает набору стенда. Считается заново по самим файлам."""

    def bound() -> bool:
        cause = json.loads(files["cause.json"])
        return start is not None and cause["привязка"]["запуск"] == start["запуск"]

    checks: list[Callable[[], bool]] = [
        lambda: proven(start), lambda: cleaned is not None and ec.clean(cleaned), lambda: same,
        bound, lambda: ev.verdict(files, PLAN) == [],
    ]  # fmt: skip
    found = []
    for why, check in zip(GAPS, checks, strict=True):
        try:
            fine = check()
        except Exception:
            fine = False
        if fine is not True:
            found.append(why)
    return found


def final(out: Path, seal: Path, start: Path, cleaned: Path, sealed: Path, top: Path) -> list[str]:
    """Дополняет набор стенда предварительным итогом и закрывает его. Без доказанного
    происхождения, доказанной уборки, с чужим прогоном или файлом набора нет вовсе."""
    given = {x: json.loads(p.read_text(encoding="utf-8")) for x, p in
             (("seal", seal), ("origin", start), ("clean", cleaned))}  # fmt: skip
    before = prints(out)
    if before != given["seal"] or not ec.clean(given["clean"]):
        raise ValueError
    files = ep.read(out)
    # Стенд мог отказать и до `cause.json`, но чужой прогон в нём - не диагностика, а подмена.
    cause = json.loads(files.get("cause.json", "null"))
    if cause is not None and cause["привязка"]["запуск"] != given["origin"]["запуск"]:
        raise ValueError
    item = {
        "вид": "предварительно", **given["origin"],
        "исходники": {x: blob((top / x).read_bytes()) for x in SOURCES},
        "уборка": given["clean"],
        "причины": gaps(files, True, given["origin"], given["clean"]),
        "файлы": before, "не проверено": list(LATER),
    }  # fmt: skip
    if not SCHEMA(item):
        raise ValueError
    (out / FINAL).write_text(json.dumps(item, ensure_ascii=False, indent=1), encoding="utf-8")
    after = prints(out)
    if {k: v for k, v in after.items() if k != FINAL} != before:
        raise ValueError
    sealed.write_text(json.dumps(after), encoding="utf-8")
    return item["причины"]


def unchanged(out: Path, sealed: Path) -> bool:
    return prints(out) == json.loads(sealed.read_text(encoding="utf-8"))


def from_git(repo: Path) -> Tree:
    """Файл точного коммита из доверенной копии репозитория, не из набора."""

    def read(sha: str, path: str) -> bytes:
        if not ep.SHA(sha):
            raise ValueError
        command = ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "blob"]
        done = subprocess.run(  # noqa: S603
            [*command, f"{sha}:{path}"], capture_output=True, check=True, timeout=30
        )
        return done.stdout

    return read


def steps(tree: Tree, code: str, activation: str) -> list[str]:
    """Имена всех шагов задания по порядку. Активированный файл обязан совпасть с проектом из
    принятого кода во всём, кроме `LAB_SHA`."""
    draft, live = tree(code, DRAFT).decode("utf-8"), tree(activation, LIVE).decode("utf-8")
    if draft.count(ZEROS) != 1 or live != draft.replace(ZEROS, code):
        raise ValueError
    blocks = live.split("\n      - ")[1:]
    names = [x.partition("\n")[0].removeprefix("name: ") for x in blocks]
    if not names or not all(x.startswith("name: ") for x in blocks):
        raise ValueError
    after = [f"Post {n}" for n, x in zip(names, blocks, strict=True) if CHECKOUT in x]
    return ["Set up job", *names, *reversed(after), "Complete job"]


def review(
    out: Path, sealed: Path, jobs: Any, code: str, activation: str, tree: Tree
) -> list[str]:  # fmt: skip
    """Внешняя проверка скачанного набора после завершения задания. Пустой список ещё не PASS:
    остаются повторный контроль секретов, П1 владельца и П3."""

    def finished() -> bool:
        (job,) = jobs["jobs"]
        seen, numbers = job["steps"], [x["number"] for x in job["steps"]]
        env = {
            "GITHUB_RUN_ID": str(run["run_id"]), "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": activation, "RUNNER_NAME": job["runner_name"],
            "GITHUB_REPOSITORY": "shinx719/NULLTRACE",
        }  # fmt: skip
        return (
            (job["status"], job["conclusion"]) == ("completed", "success")
            and [x["name"] for x in seen] == steps(tree, code, activation)
            and numbers == sorted(set(numbers))
            and all((x["status"], x["conclusion"]) == ("completed", "success") for x in seen)
            and origin(jobs, env, code) == {"запуск": run, "происхождение": item["происхождение"]}
        )

    try:
        files = ep.read(out)
        item = ep.strict(files.pop(FINAL))
        run = item["запуск"]
        same = unchanged(out, sealed) and SCHEMA(item)
        own = {x: y for x, y in prints(out).items() if x != FINAL} == item["файлы"]
        start = {"запуск": run, "происхождение": item["происхождение"]}
        found = gaps(files, same and own, start, item["уборка"])
        if found != item["причины"]:
            found.append("итог пересчитан иначе")
        if item["исходники"] != {x: blob(tree(code, x)) for x in SOURCES}:
            found.append("исходники не из принятого кода")
    except Exception:
        return ["набор не читается"]
    try:
        fine = finished()
    except Exception:
        fine = False
    return found if fine else [*found, "задание или загрузка не завершены успехом"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("what", choices=("origin", "before", "after", "final", "check", "review"))
    for name in ("jobs", "origin", "state", "owned", "clean", "out", "seal", "set", "repo"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--code", default="")
    parser.add_argument("--activation", default="")
    args = parser.parse_args()
    try:
        code, line = act(args)
    except Exception as error:  # текст ошибки может содержать чужие данные
        code, line = 1, f"не выполнено: {type(error).__name__}"
    print(f"{args.what}: {line}", flush=True)
    return code


def act(args: argparse.Namespace) -> tuple[int, str]:
    def load(path: Path) -> Any:
        return json.loads(path.read_text(encoding="utf-8"))

    def save(path: Path, value: object) -> None:
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "w") as file:
            json.dump(value, file)

    if args.what == "origin":
        code = os.environ.get("LAB_SHA", "")
        if (found := origin(load(args.jobs), dict(os.environ), code)) is None:
            return 1, "происхождение не доказано"
        save(args.origin, found)
        return 0, "машина GitHub подтверждена записью о задании"
    if args.what == "before":
        start = load(args.origin)
        if not proven(start):
            return 1, "происхождение не доказано"
        state = {"запуск": start["запуск"], "общий журнал": ec.common(ec.Files())}
        if not baseline(state, start):
            return 1, "чужой журнал ядра"
        save(args.state, state)
        return 0, "настройки прочитаны"
    if args.what == "after":
        receipt = load(args.owned) if args.owned.exists() else None
        done = cleanup(ec.Files(), load(args.origin), load(args.state), receipt)
        save(args.clean, done)
        return int(not ec.clean(done)), "журнал убран" if ec.clean(done) else "остаток или отличие"
    if args.what == "final":
        why = final(args.out, args.seal, args.origin, args.clean, args.set, HERE.parents[1])
        for name, value in load(args.set).items():
            print(value, name)
        return int(bool(why)), "предварительно, замечаний нет" if not why else "; ".join(why)
    if args.what == "check":
        fine = unchanged(args.out, args.set)
        return int(not fine), "набор прежний" if fine else "набор изменился"
    why = review(args.out, args.set, load(args.jobs), args.code, args.activation,
                 from_git(args.repo))  # fmt: skip
    left = "остались повторный контроль секретов, П1 владельца и П3"
    return int(bool(why)), "; ".join(why) or left


if __name__ == "__main__":
    sys.exit(main())
