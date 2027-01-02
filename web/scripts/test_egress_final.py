"""Происхождение машины, закрытый набор и внешняя проверка T-037 на синтетике.
Запуск: python3 <файл>. В CI его классы запускает `test_egress_check.py`."""

import contextlib
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import egress_cause as ec
import egress_final as final
import egress_publish as ep
import egress_verdict as ev
import test_egress_cause as tc
import test_egress_snapshot as ts

TOP = Path(__file__).resolve().parents[2]
DRAFT = TOP / "docs/research/evidence/T-037-egress/smoke-workflow-5.yml"
# Выполнены 2027-01-02, больше не меняются.
PAST = {n: DRAFT.with_name(f"smoke-workflow-{n}.yml") for n in (2, 3, 4)}
CODE, ACTIVE = tc.RUN["код"], tc.RUN["активация"]
CLEAN = {"удалён": True, "общий журнал": dict.fromkeys((*ec.COMMON, ec.INSTANCES), True)}
ENV = {
    "GITHUB_RUN_ID": "123456", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": ACTIVE,
    "RUNNER_NAME": "GitHub Actions 7", "GITHUB_REPOSITORY": "shinx719/NULLTRACE",
}  # fmt: skip
DRAFT_TEXT = DRAFT.read_text(encoding="utf-8")
LIVE_TEXT = DRAFT_TEXT.replace(final.ZEROS, CODE)
MIDDLE = tuple(re.findall(r"^      - name: (.+)$", DRAFT_TEXT, re.M))
STEPS = ("Set up job", *MIDDLE, "Post Принятый код", "Complete job")
UPLOAD, SCANNER = MIDDLE[-1], "bash .github/scripts/gitleaks-selftest.sh"


def tree(sha: str, path: str) -> bytes:
    """Вместо Git: принятый код - это рабочие файлы, активация - проект с SHA кода."""
    if (sha, path) == (ACTIVE, final.LIVE):
        return LIVE_TEXT.encode()
    if sha != CODE:
        raise FileNotFoundError
    return DRAFT_TEXT.encode() if path == final.DRAFT else (TOP / path).read_bytes()


def listed(*names: str) -> list[dict[str, Any]]:
    return [{"name": x, "number": n, "status": "completed", "conclusion": "success"}
            for n, x in enumerate(names, 1)]  # fmt: skip


def jobs(**changes: object) -> dict[str, Any]:
    job = {
        "run_id": 123456, "run_attempt": 1, "head_sha": ACTIVE, "runner_group_id": 0,
        "runner_group_name": "GitHub Actions", "labels": ["ubuntu-24.04"],
        "runner_name": "GitHub Actions 7", "status": "completed", "conclusion": "success",
        "steps": listed(*STEPS),
    }  # fmt: skip
    return {"total_count": 1, "jobs": [job | changes]}


class Origin(unittest.TestCase):
    def test_hosted_machine(self) -> None:
        found = final.origin(jobs(status="in_progress", conclusion=None), ENV, CODE)
        self.assertTrue(final.proven(found))
        self.assertEqual(found["запуск"], tc.RUN)  # type: ignore[index]
        self.assertNotIn("Actions 7", str(found))

    def test_anything_else_is_refused(self) -> None:
        changes: dict[str, tuple] = {
            "runner_group_id": (1, None, "0", False), "head_sha": ("", None, CODE),
            "runner_group_name": ("Default", "", None), "run_id": (123457, "123456", None),
            "labels": ([], ["self-hosted"], ["ubuntu-24.04", "self-hosted"], ["ubuntu-latest"]),
            "runner_name": ("", None, "GitHub Actions 8"), "run_attempt": (2, True, None),
        }  # fmt: skip
        for name, values in changes.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    self.assertIsNone(final.origin(jobs(**{name: value}), ENV, CODE))
            less = jobs()
            del less["jobs"][0][name]
            self.assertIsNone(final.origin(less, ENV, CODE), name)
        two = jobs()
        two["jobs"] *= 2
        for bad in (two, jobs() | {"total_count": 2}, {}, [], None, {"total_count": 1, "jobs": []}):
            self.assertIsNone(final.origin(bad, ENV, CODE))
        self.assertIsNone(
            final.origin(jobs(run_attempt=2), ENV | {"GITHUB_RUN_ATTEMPT": "2"}, CODE)
        )
        for name in ENV:
            self.assertIsNone(final.origin(jobs(), ENV | {name: "x"}, CODE), name)
            self.assertIsNone(
                final.origin(jobs(), {k: v for k, v in ENV.items() if k != name}, CODE), name
            )
        self.assertIsNone(final.origin(jobs(runner_name=""), ENV | {"RUNNER_NAME": ""}, CODE))
        for code in ("", "0", "g" * 40, "A1" * 20):
            self.assertIsNone(final.origin(jobs(), ENV, code), code)

    def test_file_of_another_shape(self) -> None:
        good = final.origin(jobs(), ENV, CODE)
        for bad in (None, {}, good | {"x": 1}, good | {"запуск": {}}, good | {"происхождение": {}}):  # type: ignore[operator]
            self.assertFalse(final.proven(bad))


class Sealed(unittest.TestCase):
    """Набор закрывается один раз; потом ни один файл не появляется, не меняется, не пропадает."""

    def setUp(self) -> None:
        there = tempfile.TemporaryDirectory()
        self.addCleanup(there.cleanup)
        self.top = Path(there.name)
        self.out = self.top / "out"
        for name, text in ts.dump(ts.evidence()).items():
            (self.out / name).parent.mkdir(parents=True, exist_ok=True)
            (self.out / name).write_text(text, encoding="utf-8")
        self.put("origin", final.origin(jobs(), ENV, CODE))
        self.put("clean", CLEAN)
        self.put("seal", final.prints(self.out))

    def put(self, name: str, value: object) -> None:
        (self.top / name).write_text(json.dumps(value), encoding="utf-8")

    def close(self) -> list[str]:
        paths = [self.top / x for x in ("seal", "origin", "clean", "set")]
        return final.final(self.out, *paths, TOP)

    def review(self, job: dict[str, Any] | None = None, git: Any = tree, **other: str) -> list[str]:
        sha = {"code": CODE, "activation": ACTIVE} | other
        return final.review(self.out, self.top / "set", job or jobs(), **sha, tree=git)

    def refuse(self) -> None:
        """Набор не закрыт: публиковать нечего, предварительного итога нет."""
        with self.assertRaises((ValueError, OSError, KeyError, TypeError)):
            self.close()
        self.assertFalse((self.top / "set").exists())

    def test_whole_way(self) -> None:
        self.assertEqual(self.close(), [])
        item = json.loads((self.out / final.FINAL).read_text(encoding="utf-8"))
        self.assertEqual((item["вид"], item["не проверено"]), ("предварительно", [*final.LATER]))
        for word in ("PASS", "успех", "выполнен"):
            self.assertNotIn(word, json.dumps(item, ensure_ascii=False))
        self.assertTrue(final.unchanged(self.out, self.top / "set"))
        self.assertEqual(self.review(), [])

    def test_inputs_are_required(self) -> None:
        for name in ("seal", "origin", "clean"):
            with self.subTest(name):
                self.setUp()
                (self.top / name).unlink()
                self.refuse()
        for name, bad in (
            ("origin", {}), ("origin", None), ("clean", {}), ("clean", None),
            ("clean", CLEAN | {"удалён": "тайна"}), ("seal", {}),
        ):  # fmt: skip
            with self.subTest(name=name, bad=bad):
                self.setUp()
                self.put(name, bad)
                self.refuse()

    def test_set_differs_from_the_checked_one(self) -> None:
        def extra() -> None:
            (self.out / "events.jsonl").write_text("{}", encoding="utf-8")

        def alien() -> None:
            (self.out / "raw.log").write_text("x", encoding="utf-8")

        def changed() -> None:
            (self.out / "cause.json").write_text("{}", encoding="utf-8")

        def early() -> None:
            (self.out / final.FINAL).write_text("{}", encoding="utf-8")

        for spoil in (extra, alien, changed, early, (self.out / "steps.jsonl").unlink):
            self.setUp()
            spoil() if spoil.__name__ != "unlink" else (self.out / "steps.jsonl").unlink()
            with self.subTest(spoil.__name__):
                self.refuse()

    def test_final_written_by_the_stand(self) -> None:
        (self.out / final.FINAL).write_text("{}", encoding="utf-8")
        self.put("seal", final.prints(self.out))
        self.refuse()

    def test_no_set_without_proven_cleanup(self) -> None:
        """Остаток, другие общие настройки, чужой прогон: набора нет, и сканировать нечего."""
        cases = [("clean", CLEAN | {"удалён": False})]
        for name in CLEAN["общий журнал"]:  # type: ignore[attr-defined]
            dirty = copy.deepcopy(CLEAN)
            dirty["общий журнал"][name] = False  # type: ignore[index]
            cases.append(("clean", dirty))
        cases += [
            ("origin", final.origin(jobs(run_id=7), ENV | {"GITHUB_RUN_ID": "7"}, CODE)),
            ("origin", final.origin(jobs(), ENV, "c3" * 20)),
            ("origin", final.origin(jobs(head_sha="c3" * 20), ENV | {"GITHUB_SHA": "c3" * 20},
                                    CODE)),
        ]  # fmt: skip
        for name, bad in cases:
            self.setUp()
            self.put(name, bad)
            with self.subTest(name=name, bad=bad):
                self.refuse()
                self.assertFalse((self.out / final.FINAL).exists())

    def test_review_does_not_trust_the_set_about_cleanup(self) -> None:
        self.close()
        path = self.out / final.FINAL
        item = json.loads(path.read_text(encoding="utf-8"))
        item["уборка"]["удалён"] = False
        path.write_text(json.dumps(item), encoding="utf-8")
        self.put("set", final.prints(self.out))
        self.assertIn("уборка журнала ядра не доказана", self.review())

    def test_foreign_origin_does_not_get_into_the_set(self) -> None:
        start = final.origin(jobs(), ENV, CODE)
        for bad in (
            start | {"тайна": "x"}, start | {"происхождение": {"группа": "ghp_" + "a1B2" * 9}},  # type: ignore[operator]
        ):  # fmt: skip
            self.setUp()
            self.put("origin", bad)
            self.refuse()
            self.assertFalse((self.out / final.FINAL).exists())

    def test_cause_of_another_run_is_seen_from_outside(self) -> None:
        """Набор закрыт заново вместе с чужим `cause.json`: пересчёт привязку не принимает."""
        self.close()
        path = self.out / "cause.json"
        cause = json.loads(path.read_text(encoding="utf-8"))
        cause["привязка"]["запуск"]["run_id"] = 7
        path.write_text(json.dumps(cause), encoding="utf-8")
        path = self.out / final.FINAL
        item = json.loads(path.read_text(encoding="utf-8"))
        item["файлы"]["cause.json"] = final.prints(self.out)["cause.json"]
        path.write_text(json.dumps(item), encoding="utf-8")
        self.put("set", final.prints(self.out))
        self.assertEqual(self.review(), ["привязка не сходится", "итог пересчитан иначе"])

    def test_ambiguous_cause_is_refused(self) -> None:
        """Повтор ключа и нечисло в `cause.json`: обычный разбор взял бы последнее значение."""
        good = (self.out / "cause.json").read_text(encoding="utf-8")
        name = json.dumps("выгрузки")
        self.close()
        self.assertEqual(self.review(), [])
        bad = (
            good.replace("{", f"{{{name}: 7, ", 1),
            good.replace('"run_id":', '"run_id": 7, "run_id":', 1),
            good.replace(f"{name}: 0", f"{name}: NaN"),
            good.replace(f"{name}: 0", f"{name}: Infinity"),
        )
        for text in bad:
            self.setUp()
            (self.out / "cause.json").write_text(text, encoding="utf-8")
            self.assertNotEqual(text, good)
            json.loads(text)  # обычный разбор такое принимает
            self.put("seal", final.prints(self.out))
            self.refuse()

            self.setUp()  # и набор, закрытый заново в обход стенда, снаружи не принят
            self.close()
            (self.out / "cause.json").write_text(text, encoding="utf-8")
            item = json.loads((self.out / final.FINAL).read_text(encoding="utf-8"))
            item["файлы"]["cause.json"] = final.prints(self.out)["cause.json"]
            self.assertEqual(item["причины"], [])
            (self.out / final.FINAL).write_text(json.dumps(item), encoding="utf-8")
            self.put("set", final.prints(self.out))
            self.assertEqual(self.review(), [
                "привязка не сходится", "доказательства не приняты", "итог пересчитан иначе",
            ])  # fmt: skip

    def test_scanner_does_not_start_without_a_set(self) -> None:
        """Настоящий текст шага: даже сканер, который всегда доволен, до работы не доходит."""
        (there := self.top / ".github/scripts").mkdir(parents=True)
        (there / "gitleaks-selftest.sh").write_text("touch started\n", encoding="utf-8")
        self.put("clean", CLEAN | {"удалён": False})
        self.refuse()
        step = next(x for x in blocks() if SCANNER in x)
        for ready in (False, True):
            if ready:
                self.put("set.json", {})
            done = bash(step, self.top, RUNNER_TEMP=".")
            self.assertEqual((done == 0, (self.top / "started").exists()), (False, ready))

    def test_refused_run_is_published_but_never_accepted(self) -> None:
        for name in ("cause.json", "result.json"):
            self.setUp()
            (self.out / name).unlink()
            self.put("seal", final.prints(self.out))
            self.assertIn("доказательства не приняты", self.close())
            self.assertTrue(self.review())
        self.setUp()
        for path in [x for x in self.out.rglob("*") if x.is_file()]:
            path.unlink()
        (self.out / ep.REFUSED).write_text('{"отказ": ["снимок: не по схеме"]}', encoding="utf-8")
        self.put("seal", final.prints(self.out))
        self.assertIn("доказательства не приняты", self.close())
        self.assertTrue(self.review())

    def test_change_after_the_seal(self) -> None:
        names = ("cause.json", final.FINAL, "result.json", "host-001.json")
        for name in names:
            for text in (None, "{}", "+"):
                self.setUp()
                self.close()
                path = self.out / name
                if text is None:
                    path.unlink()
                else:
                    old = path.read_text(encoding="utf-8")
                    path.write_text(old + "\n" if text == "+" else text, encoding="utf-8")
                with self.subTest(name=name, text=text):
                    self.assertFalse(final.unchanged(self.out, self.top / "set"))
                    self.assertTrue(self.review())
        self.setUp()
        self.close()
        (self.out / "events.jsonl").write_text("", encoding="utf-8")
        self.assertFalse(final.unchanged(self.out, self.top / "set"))

    def test_foreign_value_in_final(self) -> None:
        """Искусственный ключ, путь и адрес не проходят ни в одно поле предварительного итога."""
        self.close()
        item = json.loads((self.out / final.FINAL).read_text(encoding="utf-8"))
        self.assertTrue(final.SCHEMA(item))
        for path in ts.places(item):
            for bad in ("ghp_" + "a1B2" * 9, "/home/alice/x", "10.1.2.3", "dockerd-shim", 1e300):
                with self.subTest(path=path, bad=bad):
                    self.assertFalse(final.SCHEMA(ts.put(item, path, bad)))
        for key in item:
            self.assertFalse(final.SCHEMA({k: v for k, v in item.items() if k != key}))
        self.assertFalse(final.SCHEMA(item | {"успех": True}))

    def test_outside_review(self) -> None:
        self.close()
        skipped = listed(*(x for x in STEPS if x != UPLOAD))
        for name, job in {
            "упало": jobs(conclusion="failure"), "отменено": jobs(conclusion="cancelled"),
            "ещё идёт": jobs(status="in_progress"), "загрузки нет": jobs(steps=skipped),
            "чужая группа": jobs(runner_group_id=3), "другой прогон": jobs(run_id=5),
            "повтор": jobs(run_attempt=2), "пусто": {"jobs": []},
        }.items():  # fmt: skip
            with self.subTest(name):
                self.assertTrue(self.review(job))
        for spot in range(len(STEPS)):
            for outcome in ("skipped", "failure", "cancelled", None):
                job = jobs()
                job["jobs"][0]["steps"][spot]["conclusion"] = outcome
                self.assertTrue(self.review(job), (spot, outcome))
        self.assertTrue(self.review(code="c3" * 20))
        self.assertTrue(self.review(activation="c3" * 20))

    def test_every_step_is_required(self) -> None:
        """Набор шагов - ровно из принятого проекта: ни пропажи, ни повтора, ни лишнего."""
        self.close()
        self.assertEqual(self.review(), [])
        why = ["задание или загрузка не завершены успехом"]
        cases = {
            "только загрузка": [UPLOAD],
            "без уборки и сканера": ["Smoke", UPLOAD],
            "пусто": [],
        }
        for spot, name in enumerate(STEPS):
            rest = [*STEPS[:spot], *STEPS[spot + 1 :]]
            cases |= {f"нет: {name}": rest, f"дважды: {name}": [*STEPS[: spot + 1], *STEPS[spot:]],
                      f"раньше всех: {name}": [name, *rest] if spot else [*rest, name],
                      f"иначе назван: {name}": [*STEPS[:spot], "x", *STEPS[spot + 1 :]],
                      f"лишний перед: {name}": [*STEPS[:spot], "x", *STEPS[spot:]]}  # fmt: skip
        for name, names in cases.items():
            with self.subTest(name):
                self.assertEqual(self.review(jobs(steps=listed(*names))), why)
        for change in ({"status": "in_progress"}, {"number": 1}, {"number": 99}, {"number": None}):
            rows = listed(*STEPS)
            rows[4] |= change
            self.assertEqual(self.review(jobs(steps=rows)), why, change)

    def test_sources_are_compared_with_git(self) -> None:
        """Чужой отпечаток исходника виден, даже если набор закрыт заново вместе с ним."""
        for name in final.SOURCES:
            self.setUp()
            self.close()
            path = self.out / final.FINAL
            item = json.loads(path.read_text(encoding="utf-8"))
            item["исходники"][name] = "d4" * 20
            path.write_text(json.dumps(item), encoding="utf-8")
            self.put("set", final.prints(self.out))
            with self.subTest(name):
                self.assertEqual(self.review(), ["исходники не из принятого кода"])

        def other(sha: str, path: str) -> bytes:
            return tree(sha, path) + (b"\n" if path == final.SOURCES[0] else b"")

        def missing(sha: str, path: str) -> bytes:
            if path == final.SOURCES[0]:
                raise FileNotFoundError
            return tree(sha, path)

        self.setUp()
        self.close()
        self.assertEqual(self.review(git=other), ["исходники не из принятого кода"])
        self.assertEqual(self.review(git=missing), ["набор не читается"])

    def test_activated_workflow_is_the_accepted_one(self) -> None:
        self.close()
        for old, new in (
            ("timeout-minutes: 15", "timeout-minutes: 60"), (CODE, "c3" * 20),
            ("contents: read", "contents: write"), (CODE, final.ZEROS), ("sudo ", "sudo  "),
            ("[lab/T-037-smoke-5]", "[lab/T-037-smoke-4]"), ("[lab/T-037-smoke-5]", '["lab/**"]'),
            ("workflows/t037-smoke-5.yml/runs", "workflows/t037-smoke-4.yml/runs"),
            (" && github.run_attempt == 1", ""), ("github.event.created && ", ""),
            ("name: t037-smoke-5-docker", "name: t037-smoke-4-docker"),
            ("    steps:\n", "    steps:\n      - name: Лишний\n        run: 'true'\n"),
            ("--smoke --repeat 1", "--smoke --repeat 2"), ("\n", "\r\n"),
        ):  # fmt: skip
            changed = LIVE_TEXT.replace(old, new, 1)
            self.assertNotEqual(changed, LIVE_TEXT)

            def git(sha: str, path: str, changed: str = changed) -> bytes:
                return changed.encode() if path == final.LIVE else tree(sha, path)

            with self.subTest(new):
                self.assertTrue(self.review(git=git))

    def test_past_workflow_is_not_accepted(self) -> None:
        """Ни файл прошлого запуска, ни его имя, ни его проект новый запуск не подтверждают."""
        self.close()
        self.assertEqual(self.review(), [])
        why = ["задание или загрузка не завершены успехом"]
        past = old = ""

        def same_name(sha: str, path: str) -> bytes:
            live = past.replace(final.ZEROS, CODE).encode()
            return live if path == final.LIVE else tree(sha, path)

        def old_name(sha: str, path: str) -> bytes:
            if path == final.LIVE:
                raise FileNotFoundError
            return LIVE_TEXT.encode() if path == old else tree(sha, path)

        def old_draft(sha: str, path: str) -> bytes:
            return past.encode() if path == final.DRAFT else tree(sha, path)

        def no_draft(sha: str, path: str) -> bytes:
            if path == final.DRAFT:
                raise FileNotFoundError
            return tree(sha, path)

        for number, file in PAST.items():
            past = file.read_text(encoding="utf-8")
            old = f".github/workflows/t037-smoke-{number}.yml"
            for git in (same_name, old_name, old_draft, no_draft):
                with self.subTest(git.__name__, number=number):
                    self.assertEqual(self.review(git=git), why)

    def test_final_cannot_claim_more_than_the_files_prove(self) -> None:
        """Отказ, переписанный в «замечаний нет» вместе с отпечатками, виден пересчёту."""
        (self.out / "cause.json").unlink()
        self.put("seal", final.prints(self.out))
        self.assertTrue(self.close())
        path = self.out / final.FINAL
        item = json.loads(path.read_text(encoding="utf-8")) | {"причины": []}
        path.write_text(json.dumps(item), encoding="utf-8")
        self.put("set", final.prints(self.out))
        self.assertIn("итог пересчитан иначе", self.review())

    def test_command_line_says_no_details(self) -> None:
        secret = "ghp_" + "a1B2" * 9
        (self.top / "jobs").write_text(secret, encoding="utf-8")
        argv = ["x", "origin", "--jobs", str(self.top / "jobs"), "--origin", str(self.top / "o")]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(final.main(), 1)
        self.assertEqual(out.getvalue(), "origin: не выполнено: JSONDecodeError\n")
        self.assertFalse((self.top / "o").exists())


class Cleanup(unittest.TestCase):
    """Отдельная уборка трогает только каталог, который создал стенд этого прогона."""

    def setUp(self) -> None:
        self.kernel = tc.Kernel()
        self.start = final.origin(jobs(), ENV, CODE)
        self.state = {"запуск": tc.RUN, "общий журнал": ec.common(self.kernel)}
        self.receipt = {"запуск": tc.RUN, "метка": [12, 71]}

    def leave(self) -> None:
        self.kernel.make("")  # стенд убит: экземпляр остался
        self.kernel.own = {"tracing_on": "1"}

    def untouched(self, *given: Any) -> None:
        with (
            mock.patch.object(self.kernel, "write") as wrote,
            mock.patch.object(self.kernel, "remove") as removed,
            self.assertRaises(ValueError),
        ):
            final.cleanup(self.kernel, *given)
        self.assertFalse(wrote.called or removed.called)

    def test_nothing_left(self) -> None:
        for receipt in (self.receipt, None):
            done = final.cleanup(self.kernel, self.start, self.state, receipt)
            self.assertTrue(ec.clean(done))

    def test_own_remainder(self) -> None:
        """Остаток убран, но прогон уже не успешен."""
        self.leave()
        done = final.cleanup(self.kernel, self.start, self.state, self.receipt)
        self.assertEqual((self.kernel.made, ec.clean(done)), (False, False))
        self.assertEqual(done, CLEAN | {"удалён": False})

    def test_own_remainder_beside_a_foreign_one(self) -> None:
        self.leave()
        self.kernel.others.append("alien")
        done = final.cleanup(self.kernel, self.start, self.state, self.receipt)
        self.assertEqual((self.kernel.made, self.kernel.others), (False, ["alien"]))
        self.assertFalse(ec.clean(done))

    def test_same_name_without_ownership(self) -> None:
        self.leave()
        other = tc.RUN | {"run_id": 7}
        for receipt in (
            None, {}, [], self.receipt | {"метка": [12, 72]}, self.receipt | {"метка": [13, 71]},
            self.receipt | {"запуск": other}, self.receipt | {"ещё": 1}, {"запуск": tc.RUN},
        ):  # fmt: skip
            with self.subTest(receipt=receipt):
                self.untouched(self.start, self.state, receipt)
        self.kernel.make("")  # каталог под тем же именем создан заново
        self.untouched(self.start, self.state, self.receipt)

    def test_baseline_is_checked_first(self) -> None:
        """Даже свой по расписке остаток не трогается без исходных настроек этого прогона."""
        self.leave()
        common = self.state["общий журнал"]
        for state in (
            None, {}, [], common, self.state | {"запуск": tc.RUN | {"run_id": 7}},
            self.state | {"ещё": 1}, self.state | {"общий журнал": {}},
            self.state | {"общий журнал": common | {ec.INSTANCES: [ec.NAME]}},
            self.state | {"общий журнал": common | {ec.INSTANCES: ["alien"]}},
            self.state | {"общий журнал": common | {"set_event": None}},
            self.state | {"общий журнал": common | {"ещё": ""}},
        ):  # fmt: skip
            with self.subTest(state=state):
                self.untouched(self.start, state, self.receipt)
        for start in (None, {}, {"запуск": tc.RUN}):
            self.untouched(start, self.state, self.receipt)

    def test_commands(self) -> None:
        """Нет файла с исходными настройками - команда не обращается к ядру вовсе."""
        self.leave()
        with tempfile.TemporaryDirectory() as there:
            top = Path(there)
            names = {x: top / x for x in ("origin", "state", "owned", "clean")}

            def run(what: str) -> int:
                argv = ["x", what, *(str(y) for k, v in names.items() for y in (f"--{k}", v))]
                with (
                    mock.patch.object(sys, "argv", argv),
                    mock.patch.object(ec, "Files", lambda: self.kernel),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    return final.main()

            def put(name: str, value: object) -> None:
                names[name].write_text(json.dumps(value), encoding="utf-8")

            self.assertEqual(run("after"), 1)
            put("origin", self.start)
            put("owned", self.receipt)
            self.assertEqual((run("after"), self.kernel.made), (1, True))
            self.assertEqual((run("before"), names["state"].exists()), (1, False))  # уже занято
            self.kernel.made = False
            for start in ({}, {"запуск": tc.RUN}):
                put("origin", start)
                with mock.patch.object(ec, "common") as read:  # без доказательства ядро не читают
                    self.assertEqual((run("before"), read.called), (1, False))
                self.assertFalse(names["state"].exists())
            put("origin", self.start)
            self.assertEqual(run("before"), 0)
            self.assertEqual(json.loads(names["state"].read_text(encoding="utf-8")), self.state)
            self.kernel.made = True
            self.assertEqual((run("after"), self.kernel.made), (1, False))
            self.assertFalse(json.loads(names["clean"].read_text(encoding="utf-8"))["удалён"])
            names["clean"].unlink()
            self.assertEqual(run("after"), 0)


class FromGit(unittest.TestCase):
    def test_exact_commit(self) -> None:
        """Содержимое берётся из коммита, а не из рабочего файла или ветки."""
        with tempfile.TemporaryDirectory() as there:

            def git(*args: str) -> str:
                who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
                command = ["git", "-C", there, *who, "-c", "core.autocrlf=false", *args]
                done = subprocess.run(command, capture_output=True, check=True, text=True)  # noqa: S603
                return done.stdout.strip()

            git("init", "-q")
            (Path(there) / "f").write_bytes(b"one\n")
            git("add", "f")
            git("commit", "-q", "-m", "x")
            sha = git("rev-parse", "HEAD")
            (Path(there) / "f").write_bytes(b"two\n")
            read = final.from_git(Path(there))
            self.assertEqual(read(sha, "f"), b"one\n")
            self.assertEqual(final.blob(read(sha, "f")), git("rev-parse", f"{sha}:f"))
            for bad in ("HEAD", sha[:12], "", "--batch"):
                with self.assertRaises(ValueError):
                    read(bad, "f")
            for where in ((sha, "g"), ("c3" * 20, "f")):
                with self.assertRaises(subprocess.CalledProcessError):
                    read(*where)


class Published(unittest.TestCase):
    def test_foreign_value_in_cause(self) -> None:
        """Искусственный ключ, путь, адрес и имя процесса - в каждое поле события."""
        files = {"cause.json": ts.evidence()["cause.json"]}
        self.assertEqual(ep.leaks(ts.dump(files), set()), [])
        for path in ts.places(files):
            if len(path) == 1:
                continue
            for bad in ("ghp_" + "a1B2" * 9, "/home/alice/x", "10.1.2.3", "dockerd-shim", 10**12):
                if path[-1] == "run_id" and bad == 10**12:
                    continue  # законный номер прогона
                with self.subTest(path=path, bad=bad):
                    found = ep.leaks(ts.dump(ts.put(files, path, bad)), set())
                    self.assertEqual(found, ["причина загрузки модулей: не по схеме"])

    def test_cause_is_bound_to_its_step(self) -> None:
        files = ts.evidence()
        bound = files["cause.json"]["привязка"]  # type: ignore[index]
        why = "причина загрузки модулей не доказана"
        for name, bad in (
            ("шаг", bound["шаг"] - 1), ("отпечаток", "k" + "0" * 11), ("с", bound["с"] - 1),
            ("до", bound["до"] + 1), ("до", bound["с"]),
        ):  # fmt: skip
            with self.subTest(name=name):
                changed = ts.put(files, ("cause.json", "привязка", name), bad)
                self.assertIn(why, ev.verdict(ts.dump(changed), ts.SMOKE_PLAN))
        self.assertIn(why, ev.verdict(
            ts.dump(ts.put(files, ("cause.json", "выгрузки"), 1)), ts.SMOKE_PLAN))  # fmt: skip
        # Машина спала внутри окна: сами записи сходятся, а двое часов - нет.
        slept = copy.deepcopy(files["cause.json"])
        slept["окно"]["длилось"] += 10**6  # type: ignore[index]
        last = slept["контроль"][1]  # type: ignore[index]
        row = next(x for x in slept["процессы"] if x["процесс"] == last["процесс"])  # type: ignore[index]
        for item, names in ((last, ("до", "после")), (row, ("рождён", "завершён"))):
            for name in names:
                item[name] += 10**6
        self.assertEqual(ec.judge(slept), [])  # type: ignore[arg-type]
        self.assertIn(why, ev.verdict(ts.dump(files | {"cause.json": slept}), ts.SMOKE_PLAN))
        less = {k: v for k, v in files.items() if k != "cause.json"}
        self.assertEqual(ev.verdict(ts.dump(less), ts.SMOKE_PLAN), [why])


ATOM = re.compile(r"(!?)(always|cancelled|success)\(\)|steps\.(\w+)\.outcome (==|!=) '(\w+)'")


def goes(step: str, done: dict[str, str], failed: bool, cancelled: bool) -> bool:
    """Условие шага по правилам GitHub. Нет функции состояния - подразумевается `success()`."""
    if "continue-on-error" in step:
        raise ValueError
    found = re.search(r"\n        if: (.+)", step)
    text = found[1].strip('"') if found else "success()"
    now = {"always": True, "cancelled": cancelled, "success": not (failed or cancelled)}
    fine = True if re.search(r"\b(always|cancelled|success)\(\)", text) else now["success"]
    for part in text.split(" && "):
        atom = ATOM.fullmatch(part)
        if atom is None:
            raise ValueError
        if atom[2]:
            fine &= now[atom[2]] != bool(atom[1])
        else:
            fine &= (done.get(atom[3], "") == atom[5]) == (atom[4] == "==")
    return fine


def broken(steps: list[str]) -> set[str]:
    """Нарушения по всем возможным ходам задания."""
    ids = [
        (re.search(r"\n        id: (\w+)", x) or [None, f"_{n}"])[1] for n, x in enumerate(steps)
    ]
    root = [bool(re.search(r"\bsudo\b", x)) for x in steps]
    before = next(i for i, x in enumerate(steps) if "egress_final.py before" in x)
    cleaner = next(i for i, x in enumerate(steps) if "egress_final.py after" in x)
    scan = next(i for i, x in enumerate(steps) if SCANNER in x)
    found: set[str] = set()

    def go(spot: int, done: dict[str, str], failed: bool, cancelled: bool) -> None:
        if spot == len(steps):
            return
        for stop in {cancelled, True}:  # отменить могли и перед этим шагом
            if not goes(steps[spot], done, failed, stop):
                go(spot + 1, done | {ids[spot]: "skipped"}, failed, stop)
                continue
            needed = ids[: min(spot, before + 1)]
            if root[spot] and any(done[x] != "success" for x in needed):
                found.add("root без проверок")
            if root[spot] and stop and spot != cleaner:
                found.add("root после отмены")
            if "upload-artifact" in steps[spot] and (stop or done[ids[scan]] != "success"):
                found.add("загрузка без сканера")
            public = "upload-artifact" in steps[spot] or "egress_final.py final" in steps[spot]
            if public and done[ids[cleaner]] != "success":
                found.add("без доказанной уборки")
            go(spot + 1, done | {ids[spot]: "success"}, failed, stop)
            go(spot + 1, done | {ids[spot]: "failure"}, True, stop)
            go(spot + 1, done | {ids[spot]: "cancelled"}, failed, True)

    go(0, {}, False, False)
    return found


def blocks() -> list[str]:
    """Команды шагов проекта в том виде, в каком их выполнит задание."""
    found = re.findall(r"\n        run: \|\n((?:          .*\n|\n)+)", DRAFT_TEXT)
    return [re.sub(r"^ {10}", "", x, flags=re.M) for x in found]


def bash(text: str, where: Path, **env: str) -> int:
    program = shutil.which("bash")
    if program is None:
        raise FileNotFoundError
    done = subprocess.run(  # noqa: S603
        [program, "-e", "-c", text],
        cwd=where,
        env=os.environ | env,
        capture_output=True,
        timeout=60,
    )
    return done.returncode


class Inputs(unittest.TestCase):
    """Шаг сверки входов из проекта, выполненный на вымышленном репозитории без прав root."""

    PATHS = (
        ".gitleaks.toml", ".github/scripts/gitleaks-selftest.sh", "web/core/src/a.py",
        "web/egress/lab/b.py", "web/scripts/c.py", "web/scripts/имя.py", "docs/d.md", ".gitignore",
    )  # fmt: skip

    def setUp(self) -> None:
        there = tempfile.TemporaryDirectory()
        self.addCleanup(there.cleanup)
        self.top, self.temp = Path(there.name) / "repo", Path(there.name) / "temp"
        self.temp.mkdir()
        for path in self.PATHS:
            (self.top / path).parent.mkdir(parents=True, exist_ok=True)
            text = "*.pyc\n__pycache__/\n" if path == ".gitignore" else f"{path}\n"
            (self.top / path).write_bytes(text.encode())
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "x")
        self.sha = self.git("rev-parse", "HEAD")
        (self.step,) = [x for x in blocks() if "ls-tree" in x]

    def git(self, *args: str) -> str:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        command = ["git", "-C", str(self.top), *who, "-c", "core.autocrlf=false", *args]
        done = subprocess.run(command, capture_output=True, check=True, text=True)  # noqa: S603
        return done.stdout.strip()

    def passes(self, sha: str | None = None) -> bool:
        return bash(self.step, self.top, RUNNER_TEMP="../temp", LAB_SHA=sha or self.sha) == 0

    def test_exact_files(self) -> None:
        self.assertTrue(self.passes())
        (self.top / "docs/d.md").write_bytes(b"other\n")  # не вход: на испытание не влияет
        self.assertTrue(self.passes())

    def test_changed_file_with_the_same_head(self) -> None:
        for path in self.PATHS[:6]:
            old = (self.top / path).read_bytes()
            for text in (old + b"#", old.replace(b"\n", b"\r\n"), b""):
                (self.top / path).write_bytes(text)
                with self.subTest(path=path, text=text):
                    self.assertFalse(self.passes())
            (self.top / path).write_bytes(old)
        self.assertTrue(self.passes())

    def test_index_cannot_hide_a_change(self) -> None:
        path = "web/scripts/c.py"
        for flag in ("--assume-unchanged", "--skip-worktree"):
            self.git("update-index", flag, path)
            (self.top / path).write_bytes(b"other\n")
            self.assertEqual(self.git("status", "--porcelain"), "")  # сам Git подмены не видит
            self.assertFalse(self.passes())
            (self.top / path).write_bytes(f"{path}\n".encode())
            self.git("update-index", flag.replace("--", "--no-"), path)
        (self.top / path).write_bytes(b"other\n")
        self.git("add", path)  # подмена и в индексе, HEAD прежний
        self.assertFalse(self.passes())

    def test_missing_file(self) -> None:
        for path in self.PATHS[:6]:
            old = (self.top / path).read_bytes()
            (self.top / path).unlink()
            with self.subTest(path):
                self.assertFalse(self.passes())
            (self.top / path).write_bytes(old)

    def test_extra_file(self) -> None:
        """Лишний модуль рядом со стендом подменил бы стандартный, даже если Git его не замечает."""
        for path in ("web/scripts/json.py", "web/scripts/__pycache__/c.pyc", "web/egress/lab/x"):
            (self.top / path).parent.mkdir(exist_ok=True)
            (self.top / path).write_bytes(b"x")
            with self.subTest(path):
                self.assertFalse(self.passes())
            (self.top / path).unlink()
        self.assertTrue(self.passes())

    @unittest.skipIf(os.name == "nt", "режимы и ссылки - только в Linux")
    def test_link_and_mode(self) -> None:
        path = self.top / "web/scripts/c.py"
        path.chmod(0o755)
        self.assertFalse(self.passes())
        path.chmod(0o644)
        self.assertTrue(self.passes())
        path.rename(self.top / "docs/c.py")
        path.symlink_to("../../docs/c.py")
        self.assertFalse(self.passes())
        path.unlink()
        (self.top / "docs/c.py").rename(path)
        (self.top / "web/scripts/more").symlink_to("../../docs")
        self.assertFalse(self.passes())

    def test_other_commit(self) -> None:
        self.git("commit", "-q", "--allow-empty", "-m", "y")
        self.assertFalse(self.passes())  # HEAD не тот, хотя файлы те же
        self.assertTrue(self.passes(self.git("rev-parse", "HEAD")))
        self.assertFalse(self.passes("0" * 40))

    def test_real_inputs_are_listed(self) -> None:
        """Каждый исходник из `final.json` входит в сверяемый набор."""
        (line,) = re.findall(r'inputs="(.+)"', self.step)
        for path in final.SOURCES:
            self.assertTrue(any(path.startswith(f"{x}/") for x in line.split()), path)
        for path in line.split():
            self.assertTrue((TOP / path).exists(), path)


class Draft(unittest.TestCase):
    """Проект workflow неактивен, а порядок его шагов не даёт опубликовать непроверенное."""

    def setUp(self) -> None:
        self.text = DRAFT.read_text(encoding="utf-8")
        self.steps = re.split(r"\n      - ", self.text)[1:]

    def at(self, what: str) -> int:
        (found,) = [i for i, x in enumerate(self.steps) if what in x]
        return found

    def test_inactive(self) -> None:
        live = [x.name for x in (TOP / ".github/workflows").iterdir()]
        self.assertFalse([x for x in live if "t037" in x or "smoke" in x])
        self.assertIn(f'LAB_SHA: "{"0" * 40}"', self.text)

    def test_only_the_names_differ_from_the_past_run(self) -> None:
        """Каждый проект - это предыдущий, в котором заменены семь имён."""
        words = {2: "второго", 3: "третьего", 4: "четвёртого", 5: "пятого"}
        for n, file in ((3, PAST[3]), (4, PAST[4]), (5, DRAFT)):
            text = PAST[n - 1].read_bytes().decode("utf-8")
            for old, new, times in (
                (f"{words[n - 1]} smoke", f"{words[n]} smoke", 1),
                (f"name: T-037 smoke {n - 1}", f"name: T-037 smoke {n}", 1),
                (f"lab/T-037-smoke-{n - 1}", f"lab/T-037-smoke-{n}", 2),
                (f"t037-smoke-{n - 1}", f"t037-smoke-{n}", 3),
            ):
                self.assertEqual(text.count(old), times, old)
                text = text.replace(old, new)
            self.assertEqual(text, file.read_bytes().decode("utf-8"))
        self.assertEqual(final.DRAFT, DRAFT.relative_to(TOP).as_posix())
        self.assertEqual(final.LIVE, ".github/workflows/t037-smoke-5.yml")

    def test_runs_once(self) -> None:
        """Запуск только от создания своей ветки и с первой попытки; второй прогон - отказ."""
        trigger = self.text.split("\non:\n")[1].split("\npermissions:")[0]
        self.assertEqual(trigger, "  push:\n    branches: [lab/T-037-smoke-5]")
        (rule,) = re.findall(r"^    if: (.+)$", self.text, re.M)
        self.assertEqual(
            rule,
            "github.event.created && github.run_attempt == 1"
            " && github.repository == 'shinx719/NULLTRACE'",
        )
        (step,) = [x for x in blocks() if "total_count" in x]
        address = "repos/o/r/actions/workflows/t037-smoke-5.yml/runs"
        for count, known, fine in (("1", address, True), ("2", address, False),
                                   ("0", address, False),
                                   ("1", address.replace("-5", "-4"), False),
                                   ("1", address.replace("-5", "-3"), False)):  # fmt: skip
            with self.subTest(count=count, known=known), tempfile.TemporaryDirectory() as there:
                fake = (
                    f'gh() {{ case "$2" in {known}) echo {count};; */attempts/1/jobs) echo "{{}}";;'
                    " *) return 1;; esac; }\n"
                )
                done = bash(fake + step, Path(there), RUNNER_TEMP=".", GITHUB_REPOSITORY="o/r",
                            GITHUB_RUN_ID="5", GITHUB_SHA=ACTIVE, LAB_SHA=CODE)  # fmt: skip
                self.assertEqual(done == 0, fine)
                self.assertEqual((Path(there) / "jobs.json").exists(), fine)

    def test_order(self) -> None:
        first_root = min(i for i, x in enumerate(self.steps) if re.search(r"\bsudo\b", x))
        order = [
            self.at("actions/checkout@"), self.at("ls-tree"), self.at("egress_final.py origin"),
            first_root,
            self.at("egress_final.py before"), self.at("egress_check.py"),
            self.at("egress_final.py after"), self.at("egress_final.py final"),
            self.at(SCANNER), self.at("upload-artifact"),
        ]  # fmt: skip
        self.assertEqual(order, sorted(set(order)))
        self.assertEqual(order[-2:], [len(self.steps) - 2, len(self.steps) - 1])
        scan = self.steps[-2]
        self.assertLess(scan.index("selftest"), scan.index('gitleaks" dir'))
        self.assertLess(scan.index('gitleaks" dir'), scan.index("egress_final.py check"))

    def test_no_root_after_a_refusal(self) -> None:
        """Полный перебор: каждый шаг может пройти, упасть, быть отменён; отмена - и между ними."""
        self.assertEqual(broken(self.steps), set())
        spots = {x: self.at(x) for x in ("final.py after", "final.py final", "upload-artifact")}
        rule = re.compile(r"\n        if: .+")
        for name, spot in spots.items():
            for wrong in (
                "always()",
                "!cancelled()",
                "always() && steps.typo.outcome != 'success'",
            ):
                steps = [*self.steps]
                steps[spot] = rule.sub(f'\n        if: "{wrong}"', steps[spot])
                with self.subTest(name=name, wrong=wrong):
                    self.assertTrue(broken(steps))
        steps = [*self.steps]
        steps[spots["final.py final"]] = rule.sub(
            "\n        if: always() && steps.common.outcome == 'success'"
            " && steps.cleaned.outcome == 'success'",
            steps[spots["final.py final"]],
        )
        self.assertEqual(broken(steps), {"root после отмены"})
        # Загрузку держат два условия: своё и сканера. Нарушение видно, когда сняты оба.
        for loose in ([spots["final.py final"]], [self.at(SCANNER), spots["upload-artifact"]]):
            steps = [
                re.sub(r"steps\.cleaned\.outcome == 'success'", "!cancelled()", x)
                if n in loose
                else x
                for n, x in enumerate(self.steps)
            ]
            with self.subTest(loose=loose):
                self.assertEqual(broken(steps), {"без доказанной уборки"})
        first = min(i for i, x in enumerate(self.steps) if "sudo" in x)
        for spot in range(first):  # проверку до прав root нельзя сделать необязательной
            steps = [*self.steps]
            steps[spot] += "\n        continue-on-error: true"
            with self.assertRaises(ValueError):
                broken(steps)

    def test_no_project_file_runs_before_the_check(self) -> None:
        for step in self.steps[: self.at("ls-tree")]:
            self.assertNotRegex(step, r"python|web/|\.github/scripts")
        for command in re.findall(r"python3 .*", self.text):
            self.assertTrue(command.startswith("python3 -I -B"), command)

    def test_step_names(self) -> None:
        self.assertEqual(tuple(final.steps(tree, CODE, ACTIVE)), STEPS)
        self.assertIn("upload-artifact", self.steps[-1])

    def test_rights_and_limits(self) -> None:
        self.assertNotIn("continue-on-error", self.text)
        self.assertNotIn("id-token", self.text)
        rights = self.text.split("\npermissions:\n")[1].split("\nenv:")[0]
        self.assertEqual(re.findall(r"^  (\S+ \w+)", rights, re.M),
                         ["contents: read", "actions: read"])  # fmt: skip
        self.assertIn("timeout-minutes: 15", self.text)
        self.assertIn("--kill-after=120 480", self.text)
        ci = (TOP / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        (pinned,) = set(re.findall(r"GITLEAKS_SHA256: \"?([0-9a-f]{64})", ci))
        self.assertIn(pinned, self.text)


if __name__ == "__main__":
    unittest.main()
