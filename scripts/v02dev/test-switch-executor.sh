#!/usr/bin/env bash
# Регрессии switch-executor.sh (T-027 §8, V2-13): fail-closed при ошибках чтения состояния Docker и журналов
# backend, состояние none, штатное переключение. Только стек и области v02dev; v0.1.0 не затрагивается.
# Ошибки чтения внедряет обёртка docker в PATH: вызов, аргументы которого содержат SWX_FAIL_PAT, завершается кодом 1
# (начиная с вызова номер SWX_FAIL_SKIP+1); остальные вызовы передаются настоящему docker.
#   bash scripts/v02dev/test-switch-executor.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
SW=scripts/v02dev/switch-executor.sh
BE=nulltrace-v02dev-backend-1
FAILS=0
SHIM="$(mktemp -d)"
REAL_DOCKER="$(command -v docker)" || { echo "FAIL: docker не найден"; exit 2; }
cat >"${SHIM}/docker" <<'EOF'
#!/usr/bin/env bash
if [ -n "${SWX_FAIL_PAT:-}" ] && [[ "$*" == *"${SWX_FAIL_PAT}"* ]]; then
  n="$(cat "${SWX_COUNT}" 2>/dev/null || echo 0)"; echo "$((n + 1))" >"${SWX_COUNT}"
  if [ "${n}" -ge "${SWX_FAIL_SKIP:-0}" ]; then echo "docker (обёртка теста): внедрённая ошибка" >&2; exit 1; fi
fi
exec "${SWX_REAL_DOCKER}" "$@"
EOF
chmod +x "${SHIM}/docker"

down_all() {
  V02DEV_WEB=catalog bash scripts/v02dev/dc.sh down --remove-orphans >/dev/null 2>&1
  bash web/scripts/area-check.sh down catalog >/dev/null 2>&1
}
trap 'down_all; rm -rf "${SHIM}"' EXIT

ok() { echo "OK:   $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
# switch: ожидаемый код, фрагмент вывода, шаблон отказа (пусто — без внедрения), пропуск, аргументы...
switch() {
  local want="$1" frag="$2" pat="$3" skip="$4" out rc
  shift 4
  rm -f "${SHIM}/count"
  out="$(PATH="${SHIM}:${PATH}" SWX_REAL_DOCKER="${REAL_DOCKER}" SWX_COUNT="${SHIM}/count" SWX_FAIL_PAT="${pat}" \
    SWX_FAIL_SKIP="${skip}" bash "${SW}" "$@" 2>&1)"
  rc=$?
  if [ "${rc}" = "${want}" ] && [[ "${out}" == *"${frag}"* ]]; then ok "$* — код ${rc}: ${frag}"
  else fail "$* — ожидалось «${want}: ${frag}», получено код ${rc}: $(tail -n 2 <<<"${out}" | tr '\n' ' ')"; fi
}
mode() { docker inspect "${BE}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
  | sed -n 's/^NULLTRACE_EXECUTOR=//p'; }
be_state() { docker inspect "${BE}" --format '{{.State.Status}}' 2>&1; }

echo "## 0. Исходное состояние: стек и области v02dev удалены"
down_all
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=nulltrace-v02dev)" ] \
  && [ -z "$(docker ps -aq --filter label=org.nulltrace.area)" ] && ok "контейнеров v02dev нет" || fail "остались контейнеры v02dev"

echo "## 1. Ошибка чтения при определении режима — отказ без изменений"
switch 1 "текущий режим неизвестен" "ps -aq --filter name=^${BE}\$" 0 web catalog
[ -z "$(docker ps -aq --filter label=org.nulltrace.area)" ] && ok "области не подняты" || fail "область поднята после отказа"

echo "## 2. Состояние none: остатки прежнего исполнителя и ошибки их чтения"
bash web/scripts/area-check.sh up catalog >/dev/null 2>&1 || fail "area-check.sh up catalog"
switch 1 "остались участники областей" "" 0 lab
switch 1 "участники областей не прочитаны" "label=org.nulltrace.area" 0 lab
switch 1 "контейнеры проекта nulltrace-v02dev не прочитаны" "label=com.docker.compose.project=nulltrace-v02dev" 0 lab
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=nulltrace-v02dev)" ] \
  && ok "стек не запущен после отказов" || fail "стек запущен после отказа"
bash web/scripts/area-check.sh down catalog >/dev/null 2>&1 || fail "area-check.sh down catalog"

echo "## 3. Штатное переключение none → web:catalog"
switch 0 "OK:   режим web:catalog; recovery без блокировок" "" 0 web catalog

echo "## 4. Журнал shutdown не прочитан — отказ после остановки backend"
switch 1 "журнал shutdown backend не прочитан" "logs ${BE}" 0 lab
[ "$(be_state)" = exited ] && [ "$(mode)" = web ] && ok "backend остановлен, режим не изменён, стек не удалён" \
  || fail "состояние после отказа: $(be_state) $(mode)"
V02DEV_WEB=catalog bash scripts/v02dev/dc.sh up --detach --wait >/dev/null 2>&1 && ok "backend снова запущен (web:catalog)" \
  || fail "повторный запуск backend"

echo "## 5. Журнал recovery нового backend не прочитан — отказ"
switch 1 "журнал recovery backend не прочитан" "logs ${BE}" 1 lab
[ "$(mode)" = lab ] && ok "новый backend в режиме lab, отсутствие блокировок не принято без журнала" \
  || fail "режим после отказа: $(mode)"

echo "## 6. Контейнеры прежнего исполнителя lab не прочитаны — отказ"
switch 1 "контейнеры lab-runner не прочитаны" "label=com.docker.compose.service=lab-runner" 0 web catalog

echo "## 7. Штатное переключение none → web:catalog → lab → web:catalog"
switch 0 "OK:   режим web:catalog; recovery без блокировок" "" 0 web catalog
switch 0 "OK:   режим lab; recovery без блокировок" "" 0 lab
switch 0 "OK:   режим web:catalog; recovery без блокировок" "" 0 web catalog
switch 1 "переключение не требуется" "" 0 web catalog

if [ "${FAILS}" -ne 0 ]; then echo "SWITCH-EXECUTOR-TEST: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "SWITCH-EXECUTOR-TEST: ПРОЙДЕН"
