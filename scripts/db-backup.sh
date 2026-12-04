#!/usr/bin/env bash
# Резервная копия SQLite NULLTRACE (T-020 §15). Запуск из корня репозитория:
#   bash scripts/db-backup.sh [КАТАЛОГ]            # по умолчанию ./backups
# Переменные: PROJECT (имя Compose project, по умолчанию nulltrace), COMPOSE_FILES (по умолчанию compose.yaml).
#
# Порядок: backend и frontend останавливаются (новые записи невозможны) → в одноразовом контейнере migrate
# (без сети, корневая ФС только для чтения, без capabilities) выполняется SQLite Online Backup API в файл внутри
# volume, PRAGMA integrity_check и foreign_key_check копии → копия переносится в КАТАЛОГ (docker compose cp)
# и удаляется из volume → backend и frontend запускаются снова. Восстановление — scripts/db-restore.sh. Копия содержит все данные NULLTRACE (цели, аудиты, результаты) —
# хранить как рабочие данные, не публиковать и не коммитить.
set -euo pipefail
PROJECT="${PROJECT:-nulltrace}"
read -r -a CF <<<"${COMPOSE_FILES:-compose.yaml}"
FILES=(); for f in "${CF[@]}"; do FILES+=(-f "$f"); done
dc() { docker compose --progress quiet -p "${PROJECT}" "${FILES[@]}" "$@"; }
DEST="${1:-backups}"
NAME="nulltrace-$(date -u +%Y%m%dT%H%M%SZ).db"
mkdir -p "${DEST}"

dc stop backend frontend >/dev/null
restart() { dc up --detach --wait --wait-timeout 120 backend frontend >/dev/null; }
trap restart EXIT
dc run --rm --no-deps -T --entrypoint python migrate - "${NAME}" <<'PY'
import os, sqlite3, sys
src = sqlite3.connect("file:/data/nulltrace.db?mode=ro", uri=True)
dst = sqlite3.connect(f"/data/{sys.argv[1]}")
src.backup(dst)
src.close()
ok = dst.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
fk = dst.execute("PRAGMA foreign_key_check").fetchall()
rev = dst.execute("SELECT version_num FROM alembic_version").fetchone()[0]
dst.close()
if not ok or fk:
    os.remove(f"/data/{sys.argv[1]}")
    sys.exit(f"копия не прошла проверку (integrity_check ok: {ok}, нарушений внешних ключей: {len(fk)})")
print(f"копия создана, integrity_check ok, внешние ключи целы, ревизия схемы {rev}")
PY
dc cp "backend:/data/${NAME}" "${DEST}/${NAME}" >/dev/null
dc run --rm --no-deps -T --entrypoint python migrate - "${NAME}" <<'PY'
import os, sys
os.remove(f"/data/{sys.argv[1]}")
PY
echo "резервная копия: ${DEST}/${NAME}"
