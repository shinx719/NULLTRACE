#!/usr/bin/env bash
# Восстановление SQLite NULLTRACE из резервной копии (T-020 §15). Запуск из корня репозитория:
#   bash scripts/db-restore.sh ПУТЬ_К_КОПИИ.db
# Переменные: PROJECT (по умолчанию nulltrace), COMPOSE_FILES (по умолчанию compose.yaml).
#
# ТЕКУЩИЕ ДАННЫЕ ЗАМЕНЯЮТСЯ данными копии. Перед восстановлением сделайте копию текущего состояния
# (scripts/db-backup.sh). Порядок: backend и frontend останавливаются → копия помещается в volume → в одноразовом
# контейнере migrate проверяются integrity_check и наличие ревизии схемы, содержимое переносится SQLite Online
# Backup API в /data/nulltrace.db (файлы -wal/-shm прежней БД удаляются), временный файл удаляется → `up`:
# сервис migrate применяет недостающие миграции (копия более старой схемы обновляется до head), затем
# запускаются backend и frontend. Копия новее, чем схема образа, не восстанавливается (migrate завершится
# с ошибкой — тогда восстановите копию текущего состояния).
set -euo pipefail
PROJECT="${PROJECT:-nulltrace}"
read -r -a CF <<<"${COMPOSE_FILES:-compose.yaml}"
FILES=(); for f in "${CF[@]}"; do FILES+=(-f "$f"); done
dc() { docker compose --progress quiet -p "${PROJECT}" "${FILES[@]}" "$@"; }
SRC="${1:?укажите файл резервной копии}"
[ -f "${SRC}" ] || { echo "нет файла ${SRC}" >&2; exit 1; }
TMP="nulltrace-restore-$$.db"

dc stop backend frontend >/dev/null
dc cp "${SRC}" "backend:/data/${TMP}" >/dev/null
dc run --rm --no-deps -T --entrypoint python migrate - "${TMP}" <<'PY'
import os, sqlite3, sys
tmp = f"/data/{sys.argv[1]}"
try:
    src = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
    if src.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        sys.exit("integrity_check копии не пройден — восстановление отменено")
    rev = src.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    for suffix in ("-wal", "-shm"):
        if os.path.exists("/data/nulltrace.db" + suffix):
            os.remove("/data/nulltrace.db" + suffix)
    dst = sqlite3.connect("/data/nulltrace.db")
    src.backup(dst)
    dst.close()
    src.close()
    print(f"данные восстановлены, ревизия схемы копии {rev}")
finally:
    if os.path.exists(tmp):
        os.remove(tmp)
PY
dc up --detach --wait --wait-timeout 120 >/dev/null
echo "стек запущен; миграции применены сервисом migrate"
