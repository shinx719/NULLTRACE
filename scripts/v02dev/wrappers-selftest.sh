#!/usr/bin/env bash
# Интеграционные тесты обёрток разработки v0.2.0 (T-024, ревью #1 L1). Хост Docker, корень worktree v0.2.0:
#   bash scripts/v02dev/wrappers-selftest.sh          # отрицательные тесты (ресурсы Docker не создаются)
#   bash scripts/v02dev/wrappers-selftest.sh --e2e    # + положительный сквозной: сборка и запуск стека
#                                                      #   nulltrace-v02dev, резервная копия и восстановление
# Используются только временные синтетические ресурсы: копия файлов Compose и обёрток во временном каталоге
# (подмена каталогов секретов ссылками, bind mount, volume с driver_opts, container_name), временные
# символические ссылки. Отрицательные случаи не должны создавать или менять контейнеры, сети, volume и
# образы — это проверяется сравнением состава ресурсов Docker до и после. Рабочий проект nulltrace, его
# данные, секреты и образы не используются.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd -P)"
cd "${ROOT}"
T="$(mktemp -d)"
LINK_MADE=""
cleanup() {
  [ -n "${LINK_MADE}" ] && [ -L "${LINK_MADE}" ] && rm -f "${LINK_MADE}"
  rm -rf "${T}"
}
trap cleanup EXIT
FAILS=0
DC=(bash scripts/v02dev/dc.sh)

state() {
  docker ps -aq --no-trunc | sort
  docker network ls -q --no-trunc | sort
  docker volume ls -q | sort
  docker images -q --no-trunc | sort
}
expect() {  # ожидаемый код, описание, команда...
  local want="$1" what="$2" got=0; shift 2
  "$@" >"${T}/log" 2>&1 || got=$?
  if [ "${got}" -eq "${want}" ]; then
    echo "OK:   ${what} (код ${got}) $(grep -m1 -E '^(FAIL|ОТКАЗ)' "${T}/log" | cut -c1-90 || true)"
  else
    echo "FAIL: ${what}: ожидался код ${want}, получен ${got}"; sed 's/^/      /' "${T}/log" | head -n 8
    FAILS=$((FAILS + 1))
  fi
}

BEFORE="$(state)"

echo "## 1. dc.sh: аргументы и окружение не меняют проверенную конфигурацию"
expect 1 "глобальный -p перед командой" "${DC[@]}" -p nulltrace ps
expect 1 "-p после команды" "${DC[@]}" ps -p nulltrace
expect 1 "--project-name=" "${DC[@]}" --project-name=nulltrace ps
expect 1 "--project-directory" "${DC[@]}" up --project-directory /tmp
expect 1 "--env-file" "${DC[@]}" config --env-file /dev/null
expect 1 "дополнительный -f" "${DC[@]}" up -f compose.yaml
expect 1 "--profile" "${DC[@]}" up --profile extra
expect 1 "run с bind mount" "${DC[@]}" run -v /:/host backend
expect 1 "create" "${DC[@]}" create
expect 1 "cp" "${DC[@]}" cp backend:/data/x /tmp/x
expect 1 "exec" "${DC[@]}" exec backend sh
expect 1 "up --scale" "${DC[@]}" up --scale backend=2
expect 1 "build --build-arg" "${DC[@]}" build --build-arg X=1
expect 1 "неизвестный сервис" "${DC[@]}" up nosuchservice
expect 1 "COMPOSE_PROJECT_NAME=nulltrace" env COMPOSE_PROJECT_NAME=nulltrace "${DC[@]}" ps
expect 0 "ps (только чтение)" "${DC[@]}" ps
out="$(env COMPOSE_FILE=compose.yaml COMPOSE_PROFILES=extra "${DC[@]}" config --images)"
if [ -n "${out}" ] && ! grep -qv ':v02dev$' <<<"${out}"; then
  echo "OK:   COMPOSE_FILE/COMPOSE_PROFILES из окружения не влияют: все образы :v02dev"
else
  echo "FAIL: окружение изменило конфигурацию: ${out}"; FAILS=$((FAILS + 1))
fi
expect 1 "compose.yaml без файлов v02dev отклоняется проверкой" \
  sh -c "docker compose -f compose.yaml config --format json | python3 -I scripts/v02dev/compose_guard.py config --root '${ROOT}'"
if ls -a | grep -q '^\.compose-v02dev-checked\.'; then
  echo "FAIL: временные файлы проверенной конфигурации не удалены"; FAILS=$((FAILS + 1))
else
  echo "OK:   временные файлы проверенной конфигурации удалены"
fi

echo "## 2. Копия во временном каталоге: подмена путей и параметров обнаруживается"
mk_copy() {  # имя → корень копии с синтетическими секретами
  local r="${T}/copy-$1"
  mkdir -p "${r}/scripts/v02dev" "${r}/lab/.secrets-v02dev" "${T}/outside"
  cp compose.yaml compose.v02dev.yaml compose.lab.yaml compose.lab.v02dev.yaml "${r}/"
  cp scripts/v02dev/dc.sh scripts/v02dev/lib.sh scripts/v02dev/compose_guard.py "${r}/scripts/v02dev/"
  echo synthetic > "${r}/lab/.secrets-v02dev/lab_credentials.json"
  echo synthetic > "${r}/lab/.secrets-v02dev/zap_api_key"
  echo synthetic > "${T}/outside/lab_credentials.json"
  echo "${r}"
}
append() {  # корень копии, текст YAML для compose.v02dev.yaml (дополнительный документ слиянием)
  python3 -I - "$1/compose.v02dev.yaml" "$2" <<'PY'
import sys
path, extra = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8").read()
for key, block in (("  backend:\n", extra.split("@@")[0]), ("", extra.split("@@")[1] if "@@" in extra else "")):
    if key and block:
        text = text.replace(key, key + block, 1)
    elif block:
        text += block
open(path, "w", encoding="utf-8").write(text)
PY
}
r="$(mk_copy good)"
expect 0 "контроль: корректная копия с лабораторией" env V02DEV_LAB=1 bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy dirlink)"; rm -rf "${r}/lab/.secrets-v02dev"; ln -s "${T}/outside" "${r}/lab/.secrets-v02dev"
expect 1 "каталог секретов — ссылка наружу" env V02DEV_LAB=1 bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy filelink)"; rm -f "${r}/lab/.secrets-v02dev/lab_credentials.json"
ln -s "${T}/outside/lab_credentials.json" "${r}/lab/.secrets-v02dev/lab_credentials.json"
expect 1 "файл секрета — ссылка наружу" env V02DEV_LAB=1 bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy bind)"; append "${r}" $'    volumes:\n      - /etc:/host-etc:ro\n'
expect 1 "bind mount каталога хоста" bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy sock)"; append "${r}" $'    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n'
expect 1 "bind mount Docker socket" bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy voldrv)"; append "${r}" $'@@\nvolumes:\n  data:\n    driver_opts: {type: none, o: bind, device: /srv}\n'
expect 1 "volume с driver_opts (bind каталога хоста)" bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy cname)"; append "${r}" $'    container_name: nulltrace-backend-1\n'
expect 1 "container_name контейнера v0.1.0" bash "${r}/scripts/v02dev/dc.sh" config -q
r="$(mk_copy netmode)"; append "${r}" $'    network_mode: host\n'
expect 1 "network_mode host" bash "${r}/scripts/v02dev/dc.sh" config -q

echo "## 3. db-backup.sh / db-restore.sh: каталоги копий и отката — только backups-v02dev"
expect 1 "db-backup: backups (v0.1.0)" bash scripts/v02dev/db-backup.sh backups
expect 1 "db-backup: ./backups/" bash scripts/v02dev/db-backup.sh ./backups/
expect 1 "db-backup: обход через .." bash scripts/v02dev/db-backup.sh backups-v02dev/../backups
expect 1 "db-backup: каталог вне worktree" bash scripts/v02dev/db-backup.sh "${T}/outside"
ln -s "${ROOT}/backups" "${T}/to-stable"
expect 1 "db-backup: ссылка на backups" bash scripts/v02dev/db-backup.sh "${T}/to-stable"
expect 1 "db-restore: каталог отката backups" bash scripts/v02dev/db-restore.sh "${T}/none.db" backups
expect 1 "db-restore: каталог отката — ссылка" bash scripts/v02dev/db-restore.sh "${T}/none.db" "${T}/to-stable"
expect 1 "db-backup: COMPOSE_PROJECT_NAME=nulltrace" env COMPOSE_PROJECT_NAME=nulltrace bash scripts/v02dev/db-backup.sh
if [ ! -e backups-v02dev ] && [ ! -L backups-v02dev ]; then
  mkdir -p "${T}/elsewhere"; ln -s "${T}/elsewhere" backups-v02dev; LINK_MADE="${ROOT}/backups-v02dev"
  expect 1 "db-backup: сам backups-v02dev — ссылка" bash scripts/v02dev/db-backup.sh
  rm -f backups-v02dev; LINK_MADE=""
else
  echo "OK:   (backups-v02dev уже существует — случай «каталог-ссылка» покрыт модульным тестом)"
fi

AFTER="$(state)"
if [ "${BEFORE}" = "${AFTER}" ]; then
  echo "OK:   отрицательные случаи не создали и не изменили контейнеры, сети, volume и образы"
else
  echo "FAIL: состав ресурсов Docker изменился"; diff <(echo "${BEFORE}") <(echo "${AFTER}") | head; FAILS=$((FAILS + 1))
fi

if [ "${1:-}" = "--e2e" ]; then
  echo "## 4. Сквозной положительный сценарий (проект nulltrace-v02dev)"
  e2e_down() { "${DC[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true; }
  trap 'e2e_down; cleanup' EXIT
  expect 0 "dc.sh up --build --detach --wait" "${DC[@]}" up --build --detach --wait --wait-timeout 240
  expect 0 "backend отвечает на 127.0.0.1:28000, frontend на 127.0.0.1:28080" sh -c "curl -fsS -o /dev/null http://127.0.0.1:28000/health && curl -fsS -o /dev/null http://127.0.0.1:28080/api/health"
  mkdir -p backups-v02dev
  before_files="$(ls backups-v02dev)"
  expect 0 "db-backup.sh → backups-v02dev" bash scripts/v02dev/db-backup.sh
  copy="$(comm -13 <(echo "${before_files}") <(ls backups-v02dev) | grep -m1 '^nulltrace-.*\.db$' || true)"
  if [ -n "${copy}" ]; then
    expect 0 "db-restore.sh CHECK_ONLY" env CHECK_ONLY=1 bash scripts/v02dev/db-restore.sh "backups-v02dev/${copy}"
    expect 0 "db-restore.sh (откат в backups-v02dev)" bash scripts/v02dev/db-restore.sh "backups-v02dev/${copy}"
  else
    echo "FAIL: копия не появилась в backups-v02dev"; FAILS=$((FAILS + 1))
  fi
  for f in $(comm -13 <(echo "${before_files}") <(ls backups-v02dev)); do rm -f "backups-v02dev/${f}"; done
  e2e_down
  echo "OK:   стек nulltrace-v02dev остановлен, созданные копии удалены"
fi

if [ "${FAILS}" -ne 0 ]; then echo "WRAPPERS-SELFTEST: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "WRAPPERS-SELFTEST: ПРОЙДЕН"
