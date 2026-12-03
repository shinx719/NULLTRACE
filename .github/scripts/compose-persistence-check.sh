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
#   5) после завершения тестовые ресурсы (контейнеры, volume, сеть) действительно удалены.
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

# --- 6. резервная копия и восстановление SQLite (T-020 §15) ------------------------------------------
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
BACKUP_DIR="$(mktemp -d)"
export PROJECT COMPOSE_FILES="compose.yaml compose.test.yaml"
bash scripts/db-backup.sh "${BACKUP_DIR}" >/dev/null || fail "резервное копирование не удалось"
backup="$(ls "${BACKUP_DIR}"/nulltrace-*.db)"
[ -s "${backup}" ] || fail "файл резервной копии не создан"
after="after-backup-$(date +%s)-${RANDOM}"
add_target "${after}"
[ "$(count_target "${after}")" = "1" ] || fail "запись после резервной копии не создана"
bash scripts/db-restore.sh "${backup}" >/dev/null || fail "восстановление не удалось"
[ "$(count_target "${marker}")" = "1" ] || fail "после восстановления нет записи из копии"
[ "$(count_target "${after}")" = "0" ] || fail "после восстановления осталась запись, сделанная после копии"
leftover="$(dc exec -T backend sh -c 'ls /data | grep -c -e backup -e restore || true')"
[ "${leftover}" = "0" ] || fail "временные файлы копирования остались в volume"
curl -fsS http://127.0.0.1:18000/health >/dev/null || fail "backend не отвечает после восстановления"
rm -rf "${BACKUP_DIR}"
ok "резервная копия (Online Backup API, integrity_check) и восстановление: данные копии на месте, более поздняя запись отсутствует, временных файлов в volume нет, backend healthy"

echo "Проверка хранения и hardening (проект ${PROJECT}): ПРОЙДЕНА"
