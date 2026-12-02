#!/usr/bin/env bash
# Проверка журналов backend и frontend (nginx) на утечку пользовательских данных (ревью PR #5, B2).
#
# Запускается из корня репозитория при поднятом стеке Compose (рабочий проект по умолчанию,
# порты 127.0.0.1:8000 и 127.0.0.1:8080). Отправляет запросы с фиктивным маркером в пути, query,
# заголовках, методе, именах полей и в ошибочных запросах (404, 413, 403, 422), затем проверяет
# `docker compose logs` обоих контейнеров:
#   - маркер не встречается ни в одном журнале;
#   - журналы действительно пишутся (есть строки доступа backend и nginx), т. е. проверка не пустая.
# Маркер случайный для каждого запуска; секретов он не содержит.
set -euo pipefail

FRONT="${FRONT_URL:-http://127.0.0.1:8080}"
BACK="${BACKEND_URL:-http://127.0.0.1:8000}"
MARKER="LOGMARKER$(date +%s)${RANDOM}x"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

hit() {  # hit <описание> <curl args...> — код ответа не важен, важен факт запроса
  local desc="$1"; shift
  local code rc=0
  code="$(curl -sS -o /dev/null -w '%{http_code}' "$@")" || rc=$?
  [ "${rc}" -eq 0 ] || fail "curl (${desc}): код ${rc}"
  echo "      ${desc} → ${code}"
}

hit "nginx: путь и query" "${FRONT}/${MARKER}/page?q=${MARKER}"
hit "nginx: Referer и User-Agent" -H "Referer: http://${MARKER}.example/" -A "agent-${MARKER}" "${FRONT}/"
hit "nginx: нестандартный метод" -X "${MARKER}" "${FRONT}/"
hit "api: некорректный UUID в пути" "${FRONT}/api/v1/audits/${MARKER}?token=${MARKER}"
hit "api: неизвестный маршрут" "${FRONT}/api/${MARKER}/x?y=${MARKER}"
hit "api: неизвестное поле JSON" -X POST -H "Origin: http://127.0.0.1:8080" -H "Content-Type: application/json" \
  --data "{\"name\":\"n\",\"lab_profile_id\":\"training-lab-v1\",\"${MARKER}\":\"${MARKER}\"}" "${FRONT}/api/v1/targets"
big="$(head -c 70000 /dev/zero | tr '\0' 'a')"
hit "nginx: тело > 64 КиБ (413)" -X POST -H "Content-Type: application/json" --data "${big}" \
  "${FRONT}/api/v1/targets?${MARKER}=1"
hit "backend: тело > 64 КиБ chunked (413)" -X POST -H "Transfer-Encoding: chunked" --data-binary "${big}" \
  "${BACK}/v1/audits/00000000-0000-4000-8000-000000000000/start?${MARKER}=1"
hit "backend: чужой Host (403)" -H "Host: ${MARKER}.example" "${BACK}/v1/targets?${MARKER}=1"
hit "backend: сторонний Origin (403)" -X POST -H "Origin: http://${MARKER}.example" \
  -H "Content-Type: application/json" --data '{}' "${BACK}/v1/targets"

# Дать контейнерам записать журналы.
sleep 1
logs="$(docker compose logs --no-color backend frontend 2>&1)" || fail "docker compose logs завершился с ошибкой"

leaks="$(grep -c -- "${MARKER}" <<<"${logs}" || true)"
[ "${leaks}" = "0" ] || { grep -- "${MARKER}" <<<"${logs}" | sed "s/${MARKER}/<MARKER>/g" >&2; fail "маркер найден в журналах (${leaks} строк)"; }
ok "маркер не найден в журналах backend и frontend"

grep -q "nulltrace.access" <<<"${logs}" || fail "журнал доступа backend не выводится"
grep -q " nginx GET " <<<"${logs}" || fail "журнал доступа nginx не выводится"
ok "журналы доступа backend и nginx действительно пишутся"

echo "Проверка журналов: ПРОЙДЕНА"
