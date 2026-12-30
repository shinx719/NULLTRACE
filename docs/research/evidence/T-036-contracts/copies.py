"""Миграция 0007, сбои и откат на копиях баз, созданных выпусками (T-036).

    copies.py КОПИЯ_БД РАБОЧИЙ_КАТАЛОГ ОТ_РЕВИЗИИ

Исходный файл только читается. Печатаются числа, ревизии и исходы; данные баз не выводятся.
"""

import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

from nulltrace.config import sqlite_url_for
from nulltrace.db.migrate import current_revision, downgrade, upgrade
from nulltrace.db.restore import _verify_migrated, restore

SRC, WORK, FROM = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
NEW = {"site_permit", "site_revision", "site_route", "site_control"}
STEPS = ("created", "copied", "dropped", "renamed", "indexed", *sorted(NEW))
RUN = "import sys; from nulltrace.db.migrate import upgrade; upgrade(sys.argv[1])"


def rows(path, only=None):
    """Содержимое таблиц: имя → (столбцы, строки). `only` — столбцы до миграции."""
    conn = sqlite3.connect(path)
    names = [n for (n,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    result = {}
    for t in names:
        if t == "alembic_version" or (only and t not in only):
            continue
        cols = only[t][0] if only else [c[1] for c in conn.execute(f'PRAGMA table_info("{t}")')]
        listed = ", ".join(f'"{c}"' for c in cols)
        result[t] = (cols, sorted(map(repr, conn.execute(f'SELECT {listed} FROM "{t}"'))))
    conn.close()
    return result


def schema(path):
    conn = sqlite3.connect(path)
    out = sorted(map(repr, conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master")))
    conn.close()
    return out


def fresh(name):
    path = WORK / name
    for old in WORK.glob(name + "*"):
        old.unlink()
    shutil.copyfile(SRC, path)
    return path


def say(what, ok, more=""):
    print(f"{'PASS' if ok else 'FAIL'} {what}{': ' + more if more else ''}")
    if not ok:
        sys.exit(1)


sha = hashlib.sha256(SRC.read_bytes()).hexdigest()
before, before_schema = rows(SRC), schema(SRC)
total = sum(len(r) for _, r in before.values())

copy = fresh("migrated.db")
url = sqlite_url_for(copy)
say("исходная ревизия", current_revision(url) == FROM, FROM)
upgrade(url)
_verify_migrated(copy, "0007", "копия")
say("миграция", rows(copy, before) == before, f"таблиц {len(before)}, строк {total}, все прежние")
migrated = schema(copy)
upgrade(url)
say("повторный запуск ничего не меняет", (rows(copy, before), schema(copy)) == (before, migrated))

for step in STEPS:
    path = fresh("fault.db")
    env = {**os.environ, "NULLTRACE_MIGRATION_FAULT": f"0007:{step}:exit"}
    rc = subprocess.run(
        [sys.executable, "-c", RUN, sqlite_url_for(path)], env=env, capture_output=True
    ).returncode
    state = (current_revision(sqlite_url_for(path)), rows(path), schema(path))
    same = rc == 70 and state == (FROM, before, before_schema)
    upgrade(sqlite_url_for(path))
    _verify_migrated(path, "0007", "копия")
    say(f"гибель процесса после «{step}»", same and rows(path, before) == before,
        "прежнее состояние, повтор успешен")

working = WORK / "restored.db"
shutil.copyfile(copy, working)
backup = fresh("backup.db")
result = restore(backup, working)
say("восстановление предмиграционной копии", rows(working, before) == before
    and result.rollback is not None and rows(result.rollback, before) == before,
    "данные прежние, файл отката создан")
say("копия и исходный файл не изменены",
    {hashlib.sha256(p.read_bytes()).hexdigest() for p in (backup, SRC)} == {sha})

down = fresh("down.db")
upgrade(sqlite_url_for(down))
downgrade(sqlite_url_for(down), "0006")
say("понижение до 0006 без внешних сайтов", rows(down, before) == before)
