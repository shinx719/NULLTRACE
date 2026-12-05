#!/usr/bin/env bash
# Проверка T-012 в ОТДЕЛЬНОМ тестовом проекте Compose (ревью PR #4).
#
# Что проверяется:
#   1) миграции применены одноразовым сервисом migrate (exit 0, ревизия БД = head; номер ревизии не зашит);
#   2) hardening по `docker inspect` для migrate, backend и frontend: ReadonlyRootfs, непривилегированный
#      пользователь, Privileged=false, CapDrop=ALL, no-new-privileges, нет Docker socket среди mounts,
#      порты только на 127.0.0.1; в backend и migrate единственный mount — тестовый volume в /data;
#   3) корневая ФС backend недоступна для записи, /data доступен;
#   4) данные сохраняются после `down` (без --volumes) и повторного `up`;
#   5) после завершения тестовые ресурсы (контейнеры, volume, сеть) действительно удалены;
#   6) резервное копирование и восстановление (T-020, ревью PR #13 J1): корректная копия, старая схема,
#      неизвестная и более новая ревизия, повреждённая копия, нарушение FK, ошибка миграции, виртуальная
#      таблица, триггер, ослабленное CHECK, прерывание перед заменой, конкурентное восстановление, откат,
#      неопределённое состояние (сбой возврата, SIGKILL после замены, повторная попытка при маркере: код 3,
#      стек не запускается) — с проверкой
#      сохранности данных.
#
# Изоляция: уникальное имя проекта `nulltrace-test-<время>-<pid>-<случайное>` → собственные volume и сеть.
# Порты переопределены в compose.test.yaml. Скрипт удаляет только ресурсы, созданные им самим:
# если ресурсы проекта уже существуют (по меткам Compose или по точным именам volume, сетей и контейнеров)
# либо список ресурсов не удалось получить, скрипт завершается без каких-либо удалений.
# Рабочий проект `nulltrace` и другие проекты не затрагиваются.
#
# Запуск из корня репозитория: bash .github/scripts/compose-persistence-check.sh
set -euo pipefail

PROJECT="${NULLTRACE_TEST_PROJECT:-nulltrace-test-$(date +%Y%m%d%H%M%S)-$$-${RANDOM}}"
if [[ ! "${PROJECT}" =~ ^nulltrace-test-[a-z0-9-]+$ ]]; then
  echo "FAIL: имя тестового проекта должно соответствовать ^nulltrace-test-[a-z0-9-]+\$: '${PROJECT}'" >&2
  exit 1
fi

dc() { docker compose -p "${PROJECT}" -f compose.yaml -f compose.test.yaml "$@"; }

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

# Ресурсы, которые создаст Compose для этого проекта (точные имена).
EXPECTED_VOLUMES=("${PROJECT}_data")
EXPECTED_NETWORKS=("${PROJECT}_app" "${PROJECT}_default")
EXPECTED_CONTAINER_PREFIX="${PROJECT}-"

# Печатает найденные ресурсы проекта: по метке Compose И по точным ожидаемым именам
# (volume и сеть могли быть созданы вручную без меток). Возвращает ненулевой код,
# если хотя бы одна команда получения списка завершилась с ошибкой — тогда отсутствие
# ресурсов считается НЕ подтверждённым.
project_resources() {
  local label="com.docker.compose.project=${PROJECT}"
  local out name
  out="$(docker ps --all --quiet --filter "label=${label}")" || return 1
  [ -z "${out}" ] || printf 'container(label): %s\n' ${out}
  out="$(docker volume ls --quiet --filter "label=${label}")" || return 1
  [ -z "${out}" ] || printf 'volume(label): %s\n' ${out}
  out="$(docker network ls --quiet --filter "label=${label}")" || return 1
  [ -z "${out}" ] || printf 'network(label): %s\n' ${out}

  local all_volumes all_networks all_containers
  all_volumes="$(docker volume ls --format '{{.Name}}')" || return 1
  all_networks="$(docker network ls --format '{{.Name}}')" || return 1
  all_containers="$(docker ps --all --format '{{.Names}}')" || return 1
  for name in "${EXPECTED_VOLUMES[@]}"; do
    if grep -Fxq -- "${name}" <<<"${all_volumes}"; then printf 'volume(name): %s\n' "${name}"; fi
  done
  for name in "${EXPECTED_NETWORKS[@]}"; do
    if grep -Fxq -- "${name}" <<<"${all_networks}"; then printf 'network(name): %s\n' "${name}"; fi
  done
  while IFS= read -r name; do
    if [[ -n "${name}" && "${name}" == "${EXPECTED_CONTAINER_PREFIX}"* ]]; then
      printf 'container(name): %s\n' "${name}"
    fi
  done <<<"${all_containers}"
}

# Защита от удаления чужого: ни по меткам, ни по точным именам ресурсов проекта быть не должно.
# Любая ошибка при проверке — отказ без каких-либо удалений (OWNED ещё 0).
existing="$(project_resources)" || fail "не удалось получить список ресурсов Docker — отказ без удалений"
[ -z "${existing}" ] || fail "ресурсы проекта ${PROJECT} уже существуют — скрипт их не трогает: ${existing//$'\n'/; }"

OWNED=0
cleanup() {
  local rc=$?
  [ "${OWNED}" -eq 1 ] || exit "${rc}"
  if [ "${rc}" -ne 0 ]; then dc logs --no-color >&2 || true; fi
  dc down --volumes --remove-orphans >/dev/null 2>&1 || true
  local left
  if ! left="$(project_resources)"; then
    echo "FAIL: не удалось проверить очистку проекта ${PROJECT} (ошибка получения списка ресурсов)" >&2
    exit 1
  fi
  if [ -n "${left}" ]; then
    echo "FAIL: очистка не удалась, остались ресурсы проекта ${PROJECT}:" >&2
    printf '%s\n' "${left}" >&2
    exit 1
  fi
  echo "OK:   тестовые ресурсы проекта ${PROJECT} удалены (контейнеры, volume, сеть)"
  exit "${rc}"
}
trap cleanup EXIT

OWNED=1
dc up --build --detach --wait --wait-timeout 180 >/dev/null 2>&1 || fail "up тестового проекта не удался"
ok "тестовый проект ${PROJECT} запущен (порты 127.0.0.1:18000/18080, volume ${PROJECT}_data)"

# --- 1. миграции ------------------------------------------------------------------------------------
migrate_exit="$(dc ps --all --format '{{.ExitCode}}' migrate)"
[ "${migrate_exit}" = "0" ] || fail "сервис migrate завершился с кодом '${migrate_exit}'"
check_rc=0
check_out="$(dc run --rm --no-deps migrate nulltrace-migrate --check 2>/dev/null)" || check_rc=$?
[ "${check_rc}" -eq 0 ] || fail "nulltrace-migrate --check: код ${check_rc} (${check_out})"
if [[ "${check_out}" =~ current=([^[:space:]]+)\ head=([^[:space:]]+) ]]; then
  current="${BASH_REMATCH[1]}"
  head="${BASH_REMATCH[2]}"
else
  fail "неожиданный вывод nulltrace-migrate --check: ${check_out}"
fi
[ "${head}" != "None" ] && [ "${current}" = "${head}" ] || fail "ревизия БД ${current} ≠ head ${head}"
ok "migrate exit 0, ревизия БД = head (${current})"

# --- 2. hardening через docker inspect --------------------------------------------------------------
inspect_service() {
  local service="$1" expect_data_mount="$2"
  local cid fmt out
  cid="$(dc ps --all --quiet "${service}")"
  [ -n "${cid}" ] || fail "контейнер ${service} не найден"
  fmt='{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.Privileged}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}|{{range .Mounts}}{{.Type}}:{{.Source}}:{{.Destination}};{{end}}|{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}},{{end}}{{end}}'
  out="$(docker inspect --format "${fmt}" "${cid}")"
  IFS='|' read -r user ro priv capdrop secopt mounts hostips <<<"${out}"

  [ -n "${user}" ] && [ "${user}" != "0" ] && [ "${user}" != "root" ] \
    || fail "${service}: пользователь '${user}' (ожидается непривилегированный)"
  [ "${ro}" = "true" ] || fail "${service}: ReadonlyRootfs=${ro}"
  [ "${priv}" = "false" ] || fail "${service}: Privileged=${priv}"
  [ "${capdrop}" = "[ALL]" ] || fail "${service}: CapDrop=${capdrop}"
  [[ "${secopt}" == *"no-new-privileges:true"* ]] || fail "${service}: SecurityOpt=${secopt}"
  [[ "${mounts}" != *docker.sock* ]] || fail "${service}: смонтирован Docker socket"
  if [ "${expect_data_mount}" = "yes" ]; then
    [[ "${mounts}" == "volume:"*"/${PROJECT}_data/_data:/data;" ]] \
      || fail "${service}: mounts='${mounts}' (ожидается только volume ${PROJECT}_data → /data)"
  else
    [ -z "${mounts}" ] || fail "${service}: неожиданные mounts '${mounts}'"
  fi
  local ip
  for ip in ${hostips//,/ }; do
    [ "${ip}" = "127.0.0.1" ] || fail "${service}: порт опубликован на '${ip}'"
  done
  ok "${service}: user=${user}, ReadonlyRootfs, Privileged=false, CapDrop=[ALL], no-new-privileges, без docker.sock, порты: ${hostips:-нет}"
}
inspect_service migrate yes
inspect_service backend yes
inspect_service frontend no

# --- 3. запись в ФС ---------------------------------------------------------------------------------
if dc exec -T backend sh -c 'touch /nulltrace-write-test' </dev/null 2>/dev/null; then
  fail "корневая ФС backend доступна для записи"
fi
dc exec -T backend sh -c 'touch /data/.write-test && rm /data/.write-test' </dev/null \
  || fail "/data недоступен для записи"
ok "корневая ФС backend только для чтения, /data доступен для записи"

# --- 4. сохранность данных после перезапуска --------------------------------------------------------
marker="persistence-$(date +%s)-${RANDOM}"
dc exec -T backend python - "${marker}" <<'PY'
import sys
from nulltrace.db import Target, engine_from_settings, make_session_factory, session_scope

engine = engine_from_settings()
with session_scope(make_session_factory(engine)) as s:
    s.add(Target(name=sys.argv[1], lab_profile_id="persistence-check"))
engine.dispose()
PY
ok "записана цель ${marker}"

dc down --remove-orphans >/dev/null 2>&1
docker volume inspect "${PROJECT}_data" >/dev/null 2>&1 || fail "volume ${PROJECT}_data пропал после down"
dc up --detach --wait --wait-timeout 120 >/dev/null 2>&1 || fail "повторный up не удался"
ok "тестовый стек перезапущен (down без --volumes, затем up)"

found="$(dc exec -T backend python - "${marker}" <<'PY'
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

# --- 6. резервная копия и восстановление SQLite (T-020 §15, ревью PR #13 J1) ---------------------------
# Все копии — вымышленные (`restore_fixtures.py`), рабочий проект `nulltrace` не затрагивается. Сохранность
# исходных данных проверяется по содержимому БД (SHA-256 всех строк всех таблиц) и через API, а не по коду.
export PROJECT COMPOSE_FILES="compose.yaml compose.test.yaml"
WORK="$(mktemp -d)"
API="http://127.0.0.1:18000"
pyrun() { dc --progress quiet run --rm --no-deps -T --entrypoint python migrate "$@"; }
count_target() {
  dc exec -T backend python - "$1" <<'PY'
import sys
from nulltrace.db import Target, engine_from_settings, make_session_factory, session_scope

engine = engine_from_settings()
with session_scope(make_session_factory(engine)) as s:
    print(s.query(Target).filter_by(name=sys.argv[1]).count())
engine.dispose()
PY
}
add_target() {
  dc exec -T backend python - "$1" <<'PY'
import sys
from nulltrace.db import Target, engine_from_settings, make_session_factory, session_scope

engine = engine_from_settings()
with session_scope(make_session_factory(engine)) as s:
    s.add(Target(name=sys.argv[1], lab_profile_id="persistence-check"))
engine.dispose()
PY
}
# Отпечаток содержимого БД (только чтение): рабочей в volume (db_digest) или файла на хосте (host_digest).
read -r -d '' DIGEST_PY <<'PY' || true
import hashlib, sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
h = hashlib.sha256()
for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
    h.update(t.encode())
    for row in sorted(map(repr, c.execute(f'SELECT * FROM "{t}"'))):
        h.update(row.encode())
print(h.hexdigest())
PY
db_digest() { pyrun -c "${DIGEST_PY}" /data/nulltrace.db; }
host_digest() { python3 -I -c "${DIGEST_PY}" "$1"; }
pending_marker() { pyrun -c 'import os; p="/data/.restore-commit-pending"; print(open(p).read().strip() if os.path.exists(p) else "")'; }
backend_running() { [ -n "$(dc ps --status running -q backend)" ]; }
volume_files() { dc exec -T backend sh -c 'ls -A /data | grep -c -e backup -e restore -e rollback -e fixture || true'; }
# Прежние аудиты открываются через API (backend снова запущен).
audits_open() {
  local ids id code
  ids="$(curl -fsS "${API}/v1/audits?limit=100" | python3 -I -c 'import json,sys; print(" ".join(a["id"] for a in json.load(sys.stdin)["items"]))')"
  [ -n "${ids}" ] || return 1
  for id in ${ids}; do
    code="$(curl -s -o /dev/null -w '%{http_code}' "${API}/v1/audits/${id}")"
    [ "${code}" = "200" ] || return 1
  done
  echo "${ids}"
}
fixture() {  # вид → файл на хосте
  local name=".fixture-$1-$$.db"
  pyrun - "$1" "/data/${name}" "RESTORE-$1" <.github/scripts/restore_fixtures.py
  dc --progress quiet cp "backend:/data/${name}" "${WORK}/$1.db" >/dev/null
  pyrun -c "import os; os.remove('/data/${name}')"
  echo "${WORK}/$1.db"
}

# Два аудита в рабочей БД (через API, как из Dashboard) — их открытие проверяется после отказов.
mk() {
  curl -fsS -X POST -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' -d "$2" "${API}$1"
}
tid="$(mk /v1/targets "{\"name\":\"restore-check-${RANDOM}\",\"lab_profile_id\":\"training-lab-v1\"}"   | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || fail "цель для проверки не создана"
for m in BLACK_BOX GRAY_BOX; do
  mk /v1/audits "{\"target_id\":\"${tid}\",\"mode\":\"${m}\"}" >/dev/null || fail "аудит ${m} не создан"
done

# 6.1 Корректная копия текущей схемы: данные копии восстановлены, более поздняя запись исчезла,
#     копия для отката выгружена и содержит прежнее состояние.
bash scripts/db-backup.sh "${WORK}/backups" >/dev/null || fail "резервное копирование не удалось"
backup="$(ls "${WORK}"/backups/nulltrace-*.db)"
[ -s "${backup}" ] || fail "файл резервной копии не создан"
after="after-backup-$(date +%s)-${RANDOM}"
add_target "${after}"
[ "$(count_target "${after}")" = "1" ] || fail "запись после резервной копии не создана"
out="$(bash scripts/db-restore.sh "${backup}" "${WORK}/rollback" 2>&1)" || fail "восстановление не удалось: ${out}"
[[ "${out}" == *"OK: данные восстановлены"* ]] || fail "нет сообщения об успехе: ${out}"
[ "$(count_target "${marker}")" = "1" ] || fail "после восстановления нет записи из копии"
[ "$(count_target "${after}")" = "0" ] || fail "после восстановления осталась запись, сделанная после копии"
rollback="$(ls "${WORK}"/rollback/nulltrace-rollback-*.db)"
python3 -I - "${rollback}" "${after}" <<'PY' || fail "копия для отката не содержит прежнего состояния"
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert c.execute("SELECT count(*) FROM target WHERE name = ?", (sys.argv[2],)).fetchone()[0] == 1
PY
[ "$(volume_files)" = "0" ] || fail "временные файлы восстановления остались в volume"
curl -fsS "${API}/health" >/dev/null || fail "backend не отвечает после восстановления"
ok "6.1 копия текущей схемы восстановлена; более поздняя запись отсутствует; копия для отката выгружена (SHA-256) и содержит прежнее состояние"

# 6.2 Отказы: рабочая БД не меняется (отпечаток), успеха нет, прежние аудиты открываются через API.
for kind in unknown newer corrupt fk migfail vtab trigger check ixapproved ixroute ixrunning; do
  src="$(fixture "${kind}")"
  before="$(db_digest)"
  ids_before="$(audits_open)" || fail "${kind}: аудиты не открываются до проверки"
  rc=0
  out="$(bash scripts/db-restore.sh "${src}" "${WORK}/rollback-${kind}" 2>&1)" || rc=$?
  [ "${rc}" -ne 0 ] || fail "${kind}: восстановление не отклонено"
  [[ "${out}" == *"ОТКАЗ:"* && "${out}" != *"OK: данные восстановлены"* ]] || fail "${kind}: неверный вывод: ${out}"
  [ "$(db_digest)" = "${before}" ] || fail "${kind}: рабочая БД изменилась"
  [ "$(audits_open)" = "${ids_before}" ] || fail "${kind}: после отказа прежние аудиты не открываются"
  [ ! -e "${WORK}/rollback-${kind}" ] || fail "${kind}: копия для отката создана при отказе до замены"
  [ "$(volume_files)" = "0" ] || fail "${kind}: временные файлы остались в volume"
  reason="${out##*ОТКАЗ: }"
  reason="${reason%%$'\n'*}"
  ok "6.2 ${kind}: отклонено (${reason}); рабочая БД и аудиты не изменились"
done

# 6.3 Прерывание непосредственно перед заменой (аварийное завершение процесса без обработчиков).
src="$(fixture current)"
before="$(db_digest)"
ids_before="$(audits_open)"
rc=0
out="$(NULLTRACE_RESTORE_FAULT=before-commit bash scripts/db-restore.sh "${src}" "${WORK}/rollback-kill" 2>&1)" || rc=$?
[ "${rc}" -ne 0 ] && [[ "${out}" != *"OK: данные восстановлены"* ]] || fail "прерывание: ожидался отказ (${rc}): ${out}"
[ "$(db_digest)" = "${before}" ] || fail "прерывание: рабочая БД изменилась"
[ "$(audits_open)" = "${ids_before}" ] || fail "прерывание: прежние аудиты не открываются"
# После аварийного завершения в volume остаются временная БД (её удалит следующее восстановление, см. 6.5)
# и проверенная копия для отката (сохраняется намеренно — это прежнее состояние; здесь удаляется тестом).
left="$(dc exec -T backend sh -c 'ls -A /data')"
grep -q '^\.restore-stage-' <<<"${left}" || fail "прерывание: ожидалась оставшаяся временная БД"
rb_left="$(grep '^nulltrace-rollback-' <<<"${left}")" || fail "прерывание: копия для отката не найдена в volume"
pyrun -c "import os; os.remove('/data/${rb_left}')"
ok "6.3 прерывание перед заменой: рабочая БД и аудиты не изменились, backend снова работает"

# 6.4 Конкурентное восстановление при работающем backend отклоняется блокировкой контроллера.
dc --progress quiet cp "${src}" "backend:/data/.restore-upload-concurrent.db" >/dev/null
rc=0
out="$(pyrun -m nulltrace.db.restore restore /data/.restore-upload-concurrent.db --remove-source 2>&1)" || rc=$?
[ "${rc}" -ne 0 ] && [[ "${out}" == *"работающий backend"* ]] || fail "восстановление при работающем backend не отклонено: ${out}"
[ "$(db_digest)" = "${before}" ] || fail "конкурентное восстановление изменило рабочую БД"
ok "6.4 восстановление при работающем backend отклонено (блокировка управляющего процесса)"

# 6.5 Копия более старой поддерживаемой схемы: миграции применяются к временной БД, результат — head.
src="$(fixture old)"
out="$(bash scripts/db-restore.sh "${src}" "${WORK}/rollback-old" 2>&1)" || fail "старая схема: ${out}"
[[ "${out}" == *"(миграции применены)"* ]] || fail "старая схема: миграции не применялись: ${out}"
[ "$(count_target "Цель восстановления RESTORE-old")" = "1" ] || fail "старая схема: данных копии нет"
check_out="$(dc run --rm --no-deps migrate nulltrace-migrate --check 2>/dev/null)" || fail "старая схема: ревизия не head (${check_out})"
[ "$(audits_open | wc -w)" = "2" ] || fail "старая схема: аудиты копии не открываются через API"
# Временная БД, оставшаяся после прерывания (6.3), удалена следующим восстановлением под блокировкой.
[ "$(volume_files)" = "0" ] || fail "временные файлы остались в volume"
ok "6.5 копия схемы 0002 восстановлена с миграцией до head; аудиты копии открываются; остатков прерывания нет"

# 6.6 Откат к состоянию до 6.5 — тем же скриптом из выгруженной копии.
rb_old="$(ls "${WORK}"/rollback-old/nulltrace-rollback-*.db)"
bash scripts/db-restore.sh "${rb_old}" "${WORK}/rollback-undo" >/dev/null 2>&1 || fail "откат не выполнен"
[ "$(count_target "${marker}")" = "1" ] && [ "$(count_target "Цель восстановления RESTORE-old")" = "0" ] \
  || fail "откат не вернул прежнее состояние"
ok "6.6 откат из копии прежнего состояния вернул данные"

# 6.7 Сбой возврата после замены (уровень обёртки, J1b): код 3, стек НЕ запускается, копия для отката
#     выгружена (SHA-256) и остаётся в volume, маркер остаётся; восстановление из неё возвращает данные и стек.
undetermined_case() {  # $1 — вид отказа, $2 — номер сценария
  local fault="$1" n="$2" src before rc out rb
  src="$(fixture current)"
  before="$(db_digest)"
  rc=0
  out="$(NULLTRACE_RESTORE_FAULT="${fault}" bash scripts/db-restore.sh "${src}" "${WORK}/rollback-${fault}" 2>&1)" || rc=$?
  [ "${rc}" -eq 3 ] || fail "${n} ${fault}: ожидался код 3, получен ${rc}: ${out}"
  [[ "${out}" == *"СОСТОЯНИЕ РАБОЧЕЙ БД НЕ ОПРЕДЕЛЕНО"* && "${out}" == *"НЕ запущены"* ]] || fail "${n} ${fault}: нет инструкции: ${out}"
  [[ "${out}" != *"OK: данные восстановлены"* && "${out}" != *"ВНИМАНИЕ: стек не запустился"* ]] || fail "${n} ${fault}: неверный вывод: ${out}"
  ! backend_running || fail "${n} ${fault}: backend запущен автоматически при неопределённом состоянии"
  rb="$(ls "${WORK}/rollback-${fault}"/nulltrace-rollback-*.db)" || fail "${n} ${fault}: копия для отката не выгружена"
  [ "$(host_digest "${rb}")" = "${before}" ] || fail "${n} ${fault}: копия для отката не содержит прежнего состояния"
  [[ "$(pending_marker)" == "ROLLBACK=$(basename "${rb}") SHA256="* ]] || fail "${n} ${fault}: маркер не указывает на копию"
  pyrun -c "import os,sys; sys.exit(0 if os.path.exists('/data/$(basename "${rb}")') else 1)" || fail "${n} ${fault}: копии нет в volume"
  # Действие оператора по инструкции: восстановление из выгруженной копии.
  out="$(bash scripts/db-restore.sh "${rb}" "${WORK}/rollback-${fault}-recover" 2>&1)" || fail "${n} ${fault}: возврат оператором не выполнен: ${out}"
  [ "$(db_digest)" = "${before}" ] || fail "${n} ${fault}: прежние данные не возвращены"
  [ -z "$(pending_marker)" ] || fail "${n} ${fault}: маркер не снят после успешного восстановления"
  backend_running && curl -fsS "${API}/health" >/dev/null || fail "${n} ${fault}: стек не запущен после возврата"
  [ "$(audits_open | wc -w)" = "2" ] || fail "${n} ${fault}: прежние аудиты не открываются"
  pyrun -c "import os; os.remove('/data/$(basename "${rb}")')"
  [ "$(volume_files)" = "0" ] || fail "${n} ${fault}: временные файлы остались в volume"
}
undetermined_case rollback-fail 6.7
ok "6.7 сбой возврата после замены: код 3, стек не запущен, копия для отката выгружена (SHA-256) и в volume; возврат по инструкции вернул данные"
# 6.8 SIGKILL после завершённой транзакции замены: прежнее состояние не гарантируется — обёртка распознаёт
#     маркер, стек не запускает, копия для отката доступна.
undetermined_case post-commit-kill 6.8
ok "6.8 аварийное завершение после замены: маркер распознан, стек не запущен, копия для отката доступна; возврат по инструкции вернул данные"
# 6.9 Повторное восстановление при существующем маркере (сквозной сценарий): сбой возврата → повторная попытка
#     с отказом постпроверки и успешным собственным возвратом → маркер (ссылка на исходную копию) сохраняется,
#     стек остановлен → успешное восстановление из исходной копии → маркер снят, стек запущен.
src="$(fixture current)"
before="$(db_digest)"
rc=0
out="$(NULLTRACE_RESTORE_FAULT=rollback-fail bash scripts/db-restore.sh "${src}" "${WORK}/r9a" 2>&1)" || rc=$?
[ "${rc}" -eq 3 ] && ! backend_running || fail "6.9: первая попытка: ожидался код 3 и остановленный стек (${rc}): ${out}"
original="$(pending_marker)"
rb="$(ls "${WORK}"/r9a/nulltrace-rollback-*.db)" || fail "6.9: исходная копия для отката не выгружена"
[[ "${original}" == "ROLLBACK=$(basename "${rb}") SHA256="* ]] || fail "6.9: маркер не указывает на исходную копию"
src="$(fixture old)"
rc=0
out="$(NULLTRACE_RESTORE_FAULT=post-commit-verify bash scripts/db-restore.sh "${src}" "${WORK}/r9b" 2>&1)" || rc=$?
[ "${rc}" -eq 3 ] || fail "6.9: повторная попытка: ожидался код 3, получен ${rc}: ${out}"
[[ "${out}" == *"возвращена к состоянию до этой попытки"* && "${out}" == *"СОСТОЯНИЕ РАБОЧЕЙ БД НЕ ОПРЕДЕЛЕНО"* ]] \
  || fail "6.9: повторная попытка: неверный вывод: ${out}"
[ "$(pending_marker)" = "${original}" ] || fail "6.9: маркер изменён или снят повторной попыткой"
! backend_running || fail "6.9: стек запущен после неудачной повторной попытки"
[ "$(host_digest "${WORK}/r9b/$(basename "${rb}")")" = "${before}" ] \
  || fail "6.9: повторная попытка выгрузила не исходную копию для отката"
out="$(bash scripts/db-restore.sh "${rb}" "${WORK}/r9c" 2>&1)" || fail "6.9: восстановление из исходной копии не выполнено: ${out}"
[ -z "$(pending_marker)" ] || fail "6.9: маркер не снят после успешного восстановления"
backend_running && curl -fsS "${API}/health" >/dev/null || fail "6.9: стек не запущен после успешного восстановления"
[ "$(db_digest)" = "${before}" ] || fail "6.9: прежние данные не возвращены"
[ "$(audits_open | wc -w)" = "2" ] || fail "6.9: прежние аудиты не открываются"
pyrun -c 'import glob, os; [os.remove(p) for p in glob.glob("/data/nulltrace-rollback-*.db")]'
[ "$(volume_files)" = "0" ] || fail "6.9: временные файлы остались в volume"
ok "6.9 повторная попытка при маркере: отказ постпроверки с успешным собственным возвратом — код 3, маркер и ссылка на исходную копию сохранены, стек остановлен; восстановление из исходной копии сняло маркер и запустило стек"
rm -rf "${WORK}"

echo "Проверка хранения и hardening (проект ${PROJECT}): ПРОЙДЕНА"
