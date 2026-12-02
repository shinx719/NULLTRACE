#!/usr/bin/env bash
# Проверка T-012 на запущенном стеке Compose:
#   1) миграции применены одноразовым сервисом migrate (exit 0, БД на head);
#   2) backend работает не от root, корневая ФС только для чтения, запись возможна только в /data;
#   3) данные в SQLite сохраняются после `docker compose down` (без --volumes) и повторного `up`.
# Запуск из корня репозитория при уже поднятом стеке (`docker compose up --build --detach --wait`).
# Скрипт оставляет стек запущенным; остановку выполняет вызывающая сторона.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

migrate_exit="$(docker compose ps --all --format '{{.ExitCode}}' migrate)"
[ "${migrate_exit}" = "0" ] || fail "сервис migrate завершился с кодом '${migrate_exit}'"
ok "migrate завершился с кодом 0"

check_out="$(docker compose run --rm --no-deps migrate nulltrace-migrate --check)"
[[ "${check_out}" == *"current=0001 head=0001"* ]] || fail "БД не на head: ${check_out}"
ok "БД на последней ревизии (${check_out})"

uid="$(docker compose exec -T backend id -u)"
[ "${uid}" = "10001" ] || fail "backend работает от uid=${uid}"
ok "backend работает от uid=10001 (не root)"

if docker compose exec -T backend sh -c 'touch /nulltrace-write-test' 2>/dev/null; then
  fail "корневая ФС backend доступна для записи"
fi
ok "корневая ФС backend только для чтения"

docker compose exec -T backend sh -c 'touch /data/.write-test && rm /data/.write-test' \
  || fail "/data недоступен для записи"
ok "/data доступен для записи"

marker="persistence-$(date +%s)-$RANDOM"
docker compose exec -T backend python - "${marker}" <<'PY'
import sys
from nulltrace.db import Target, engine_from_settings, make_session_factory, session_scope

engine = engine_from_settings()
with session_scope(make_session_factory(engine)) as s:
    s.add(Target(name=sys.argv[1], lab_profile_id="persistence-check"))
engine.dispose()
PY
ok "записана цель ${marker}"

docker compose down --remove-orphans >/dev/null 2>&1
docker compose up --detach --wait --wait-timeout 120 >/dev/null 2>&1 || fail "повторный up не удался"
ok "стек перезапущен (down без --volumes, затем up)"

found="$(docker compose exec -T backend python - "${marker}" <<'PY'
import sys
from nulltrace.db import Target, engine_from_settings, make_session_factory, session_scope

engine = engine_from_settings()
with session_scope(make_session_factory(engine)) as s:
    print(s.query(Target).filter_by(name=sys.argv[1]).count())
engine.dispose()
PY
)"
[ "${found}" = "1" ] || fail "после перезапуска цель не найдена (count=${found})"
ok "данные сохранились после перезапуска контейнеров"

echo "Проверка хранения и hardening: ПРОЙДЕНА"
