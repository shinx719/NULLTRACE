#!/usr/bin/env bash
# Проверка журналов backend и frontend (nginx) на утечку пользовательских данных (ревью PR #5, B2).
#
# Запускается из корня репозитория при поднятом стеке Compose (рабочий проект по умолчанию,
# порты 127.0.0.1:8000 и 127.0.0.1:8080). Отправляет запросы с фиктивным маркером в пути, query,
# заголовках, методе, именах полей и в ошибочных запросах (404, 413, 403, 422), затем проверяет
# `docker compose logs` обоих контейнеров:
#   - маркер не встречается ни в одном журнале;
#   - журналы действительно пишутся (есть строки доступа backend и nginx), т. е. проверка не пустая.
# T-020 (отложенные замечания ревью PR #5):
#   - положительный контроль: контрольный маркер, записанный в stdout/stderr процесса каждого
#     контейнера, обязан обнаруживаться той же функцией поиска — проверка способна найти утечку;
#   - аварийные ситуации nginx: backend недоступен (502), некорректные «сырые» HTTP-запросы,
#     слишком большой заголовок; ошибка остаётся различимой по коду ответа в журнале доступа.
# Маркеры случайные для каждого запуска; секретов они не содержат. Значения найденных строк не
# выводятся: маркер заменяется на <MARKER>.
set -euo pipefail

FRONT="${FRONT_URL:-http://127.0.0.1:8080}"
BACK="${BACKEND_URL:-http://127.0.0.1:8000}"
MARKER="LOGMARKER$(date +%s)${RANDOM}x"
CONTROL="LOGCONTROL$(date +%s)${RANDOM}x"
FRONT_HOSTPORT="${FRONT#http://}"
FRONT_HOST="${FRONT_HOSTPORT%%:*}"
FRONT_PORT="${FRONT_HOSTPORT##*:}"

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
hit "nginx: слишком большой заголовок" -H "X-Big: ${MARKER}$(head -c 20000 /dev/zero | tr '\0' 'b')" "${FRONT}/"

raw() {  # raw <описание> <запрос> — некорректный HTTP-запрос напрямую в сокет nginx
  local desc="$1" request="$2"
  exec 3<>"/dev/tcp/${FRONT_HOST}/${FRONT_PORT}" || fail "raw (${desc}): нет соединения"
  printf '%b' "${request}" >&3
  timeout 5 head -c 200 <&3 >/dev/null || true
  exec 3<&- 3>&-
  echo "      ${desc} → отправлен"
}
raw "nginx: некорректная строка запроса" "GET /${MARKER} HTTP/9.9${MARKER}\r\nHost: x\r\n\r\n"
raw "nginx: заголовок без двоеточия" "GET /?${MARKER} HTTP/1.1\r\nHost: x\r\n${MARKER}\r\n\r\n"
raw "nginx: управляющие символы в пути" "GET /a\x01${MARKER} HTTP/1.1\r\nHost: x\r\n\r\n"

# Backend недоступен: nginx отвечает 502 (отказ соединения) или 504 (тайм-аут соединения с адресом
# остановленного контейнера); error_log (crit) не должен содержать строку запроса.
docker compose stop backend >/dev/null 2>&1 || fail "не удалось остановить backend"
code="$(curl -sS -o /dev/null -w '%{http_code}' "${FRONT}/api/v1/targets?token=${MARKER}" || true)"
case "${code}" in 502|504) ;; *) fail "при остановленном backend ожидался 502/504, получен ${code}" ;; esac
UPSTREAM_CODE="${code}"
echo "      nginx: backend недоступен → ${code}"
hit "nginx: отчёт при недоступном backend" \
  "${FRONT}/api/v1/audits/00000000-0000-4000-8000-000000000000/report?format=pdf&${MARKER}=1"
docker compose up --detach --wait --wait-timeout 120 backend >/dev/null 2>&1 \
  || fail "backend не вернулся в работоспособное состояние"
ok "backend снова работоспособен"

# Положительный контроль (T-020): контрольный маркер в stdout и stderr процесса 1 каждого
# контейнера попадает в `docker compose logs` и обязан быть найден той же функцией поиска.
for svc in backend frontend; do
  for fd in 1 2; do
    docker compose exec -T "${svc}" sh -c "echo 'control ${CONTROL} ${svc} fd${fd}' > /proc/1/fd/${fd}" \
      || fail "не удалось записать контрольный маркер в ${svc} (fd ${fd})"
  done
done

# Дать контейнерам записать журналы.
sleep 1
logs="$(docker compose logs --no-color backend frontend 2>&1)" || fail "docker compose logs завершился с ошибкой"

count_marker() {  # count_marker <маркер> — число строк журналов с маркером
  grep -c -- "$1" <<<"${logs}" || true
}

for svc in backend frontend; do
  for fd in 1 2; do
    grep -q -- "control ${CONTROL} ${svc} fd${fd}" <<<"${logs}" \
      || fail "положительный контроль: маркер ${svc} fd${fd} не обнаружен — проверка неработоспособна"
  done
done
[ "$(count_marker "${CONTROL}")" -ge 4 ] || fail "положительный контроль: найдено меньше 4 контрольных строк"
ok "положительный контроль: контрольный маркер обнаружен в журналах backend и frontend (stdout, stderr)"

leaks="$(count_marker "${MARKER}")"
[ "${leaks}" = "0" ] || { grep -- "${MARKER}" <<<"${logs}" | sed "s/${MARKER}/<MARKER>/g" >&2; fail "маркер найден в журналах (${leaks} строк)"; }
ok "маркер не найден в журналах backend и frontend (включая аварийные ситуации nginx)"

grep -q " nginx GET ${UPSTREAM_CODE} " <<<"${logs}" || fail "ошибка недоступности backend не видна в журнале доступа nginx"
ok "недоступность backend различима в журнале доступа (код ${UPSTREAM_CODE}) без строки запроса"

grep -q "nulltrace.access" <<<"${logs}" || fail "журнал доступа backend не выводится"
grep -q " nginx GET " <<<"${logs}" || fail "журнал доступа nginx не выводится"
ok "журналы доступа backend и nginx действительно пишутся"

echo "Проверка журналов: ПРОЙДЕНА"
