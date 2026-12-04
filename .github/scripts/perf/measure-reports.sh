#!/usr/bin/env bash
# T-020 §13/§14 (ревью PR #13): воспроизводимый замер длительности и ресурсов backend. Запуск из корня
# репозитория от root (чтение cgroup v2 контейнера: memory.peak, pids.peak, cpu.stat, memory.events).
#
#   bash .github/scripts/perf/measure-reports.sh synthetic <каталог seed_reports.py>
#       Отдельный Compose project `nulltrace-perf-*` (compose.yaml + compose.test.yaml, порты 18000/18080,
#       собственный volume) с синтетической БД — уровень рендерера отчётов (объёмы вне возможностей профиля).
#   bash .github/scripts/perf/measure-reports.sh profile [число прогонов, по умолчанию 3]
#       Запущенный лабораторный стенд (compose.yaml + compose.lab.yaml, проект nulltrace): реальные аудиты
#       BLACK_BOX и GRAY_BOX учебного профиля (длительность), затем отчёты по максимальному практически
#       достижимому объёму профиля (GRAY_BOX и сравнение BLACK→GRAY), в том числе два одновременно.
#
# Пиковые значения cgroup сбрасываются только перезапуском контейнера (запись в memory.peak на ядре
# WSL2 6.18 сбрасывает значение лишь для своего дескриптора), поэтому backend перезапускается перед
# каждым замером. Пик памяти — memory.peak контейнера (включает tmpfs и кэш страниц). Все данные вымышленные.
set -euo pipefail
shopt -s inherit_errexit
MODE="${1:?режим: synthetic <каталог> | profile [N]}"
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "OK:   $*"; }
mib() { awk -v b="$1" 'BEGIN{printf "%.0f", b/1048576}'; }

case "${MODE}" in
  synthetic)
    SEED="${2:?каталог с nulltrace.db и ids.json (seed_reports.py)}"
    [ -f "${SEED}/nulltrace.db" ] && [ -f "${SEED}/ids.json" ] || fail "нет ${SEED}/nulltrace.db или ids.json"
    PROJECT="nulltrace-perf-$(date +%Y%m%d%H%M%S)-$$"
    FILES=(-f compose.yaml -f compose.test.yaml)
    B=http://127.0.0.1:18000
    FE=http://127.0.0.1:18080
    ;;
  profile)
    RUNS="${2:-3}"
    PROJECT=nulltrace
    FILES=(-f compose.yaml -f compose.lab.yaml)
    B=http://127.0.0.1:8000
    FE=http://127.0.0.1:8080
    ;;
  *) fail "неизвестный режим ${MODE}" ;;
esac
dc() { docker compose --progress quiet -p "${PROJECT}" "${FILES[@]}" "$@"; }
ORIGIN=http://127.0.0.1:8080
W="$(mktemp -d)"

cg() {
  local cid d
  cid="$(docker inspect -f '{{.Id}}' "$(dc ps -q "$1")")"
  for d in "/sys/fs/cgroup/system.slice/docker-${cid}.scope" "/sys/fs/cgroup/docker/${cid}"; do
    [ -d "${d}" ] && { echo "${d}"; return; }
  done
  fail "cgroup контейнера $1 не найдена"
}
peak() { mib "$(cat "$(cg "${1:-backend}")/memory.peak")"; }
pidpeak() { cat "$(cg "${1:-backend}")/pids.peak"; }
cpu_us() { awk '/^usage_usec/{print $2}' "$(cg backend)/cpu.stat"; }
ooms() { awk '/^oom_kill /{print $2}' "$(cg "${1:-backend}")/memory.events"; }
healthy() {
  local i
  for i in $(seq 1 240); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q backend)")" = healthy ] && return 0
    sleep 0.5
  done
  fail "backend не стал healthy"
}
reset_peak() { docker restart "$(dc ps -q backend)" >/dev/null; healthy; }
post() {
  local args=(-fsS -X POST -H "Origin: ${ORIGIN}" -H 'Content-Type: application/json')
  if [ -n "${2:-}" ]; then args+=(-d "$2"); fi
  curl "${args[@]}" "${B}$1"
}
jget() { python3 -I -c "import json,sys; print(json.load(sys.stdin)$1)"; }
latency() {  # отзывчивость API во время нагрузки: максимум из 5 запросов GET /v1/audits
  local i worst=0 t
  for i in 1 2 3 4 5; do
    t="$(curl -s -o /dev/null -w '%{time_total}' "${B}/v1/audits?limit=50")"
    worst="$(awk -v a="${worst}" -v b="${t}" 'BEGIN{print (b>a)?b:a}')"
    sleep 0.3
  done
  echo "${worst}"
}

# report <kind> <id> <format> → "<http> <время> <КиБ>"
report() {
  curl -s -o "${W}/out" -w '%{http_code} %{time_total} %{size_download}' "${B}/v1/$1/$2/report?format=$3" \
    | awk '{printf "%s %.2f %d", $1, $2, $3/1024}'
}
row() {  # row <подпись> <kind> <id> <format>
  reset_peak
  report "$2" "$3" json >/dev/null  # прогрев (малый JSON того же объекта)
  local r; read -r -a r <<<"$(report "$2" "$3" "$4")"
  printf '| %s | %s | %s | %s | %s | %s | %s |\n' "$1" "$4" "${r[0]}" "${r[1]}" "${r[2]}" "$(peak)" "$(pidpeak)"
}
# pair <подпись> <kind1> <id1> <fmt1> <kind2> <id2> <fmt2> [base]: два одновременных запроса,
# третий во время них (ожидается 429 REPORT_BUSY), отзывчивость GET, освобождение слотов.
pair() {
  local label="$1" base="${8:-${B}}"
  reset_peak
  local c0 t0; c0="$(cpu_us)"; t0="$(date +%s.%N)"
  curl -s -o /dev/null -w '%{http_code} %{time_total}' "${base}/v1/$2/$3/report?format=$4" >"${W}/a" &
  local pa=$!
  curl -s -o /dev/null -w '%{http_code} %{time_total}' "${base}/v1/$5/$6/report?format=$7" >"${W}/b" &
  local pb=$!
  sleep 0.3
  local third; third="$(curl -s -o "${W}/c" -w '%{http_code}' "${B}/v1/$2/$3/report?format=json")"
  local lat; lat="$(latency)"
  wait "${pa}" "${pb}"
  local wall; wall="$(awk -v a="${t0}" -v b="$(date +%s.%N)" 'BEGIN{printf "%.2f", b-a}')"
  local cpu; cpu="$(awk -v a="${c0}" -v b="$(cpu_us)" 'BEGIN{printf "%.2f", (b-a)/1e6}')"
  local after; after="$(curl -s -o /dev/null -w '%{http_code}' "${B}/v1/$2/$3/report?format=json")"
  local ra rb
  ra="$(awk '{printf "%s %.2f", $1, $2}' "${W}/a")"
  rb="$(awk '{printf "%s %.2f", $1, $2}' "${W}/b")"
  lat="$(awk -v x="${lat}" 'BEGIN{printf "%.2f", x}')"
  printf '| %s | %s / %s | %s | %s | %s | %s | %s | %s | %s |\n' "${label}" "${ra}" "${rb}" \
    "${wall}" "$(peak)" "$(pidpeak)" "${cpu}" "${third}" "${lat}" "${after}"
  if [ "${third}" = "429" ]; then grep -q REPORT_BUSY "${W}/c" || fail "${label}: 429 без REPORT_BUSY"; fi
}
pair_header() {
  echo "| Пара | HTTP и время, с (1 / 2) | Общее время, с | Пик памяти backend, МиБ | Пик PID | CPU, с | 3-й запрос | Худший GET /v1/audits, с | Слот после |"
  echo "|---|---|---|---|---|---|---|---|---|"
}
row_header() {
  echo "| Объект | Формат | HTTP | Время, с | Размер, КиБ | Пик памяти backend, МиБ | Пик PID |"
  echo "|---|---|---|---|---|---|---|"
}
finish_checks() {
  local cid; cid="$(dc ps -q backend)"
  echo "backend: OOMKilled=$(docker inspect -f '{{.State.OOMKilled}}' "${cid}") oom_kill=$(ooms) лимит=$(mib "$(docker inspect -f '{{.HostConfig.Memory}}' "${cid}")") МиБ"
  [ "$(docker inspect -f '{{.State.OOMKilled}}' "${cid}")" = false ] && [ "$(ooms)" = "0" ] || fail "OOM backend"
}

if [ "${MODE}" = synthetic ]; then
  [ -z "$(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT}")" ] || fail "проект ${PROJECT} уже существует"
  cleanup() { dc down --volumes --remove-orphans >/dev/null 2>&1 || true; rm -rf "${W}"; }
  trap cleanup EXIT
  dc up --build --detach --wait --wait-timeout 180 >/dev/null 2>&1 || fail "up ${PROJECT}"
  dc stop backend frontend >/dev/null
  docker run --rm --network none -v "${PROJECT}_data:/data" -v "$(cd "${SEED}" && pwd):/src:ro" --user 10001 \
    --entrypoint sh nulltrace-backend:dev -c 'rm -f /data/nulltrace.db*; cp /src/nulltrace.db /data/nulltrace.db'
  dc up --detach --wait --wait-timeout 120 >/dev/null 2>&1 || fail "up после загрузки БД"
  id() { python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "${SEED}/ids.json" "$1"; }
  echo "Режим synthetic (уровень рендерера), проект ${PROJECT}; лимиты backend: $(docker inspect -f 'mem={{.HostConfig.Memory}} cpus={{.HostConfig.NanoCpus}} pids={{.HostConfig.PidsLimit}}' "$(dc ps -q backend)")"
  row_header
  for f in html json pdf; do row "аудит 330 находок" audits "$(id pdf_a)" "${f}"; done
  row "аудит 1 500 вариантов" audits "$(id variants)" pdf
  for f in html json pdf; do row "сравнение 200 общих" comparisons "$(id cmp_pdf)" "${f}"; done
  for f in html json pdf; do row "аудит 4 400 находок" audits "$(id html_a)" "${f}"; done
  for f in html json pdf; do row "сравнение 4 400 + 4 400" comparisons "$(id cmp_html)" "${f}"; done
  echo
  pair_header
  pair "PDF ‖ PDF (у предела бюджета)" audits "$(id pdf_a)" pdf comparisons "$(id cmp_pdf)" pdf
  pair "HTML ‖ JSON (сравнение 8 800)" comparisons "$(id cmp_html)" html comparisons "$(id cmp_html)" json
  pair "HTML ‖ HTML (аудит 4 400, сравнение 8 800)" audits "$(id html_a)" html comparisons "$(id cmp_html)" html
  pair "JSON ‖ JSON (аудит 4 400, сравнение 8 800)" audits "$(id html_a)" json comparisons "$(id cmp_html)" json
  # Через nginx: память backend и frontend (буферизация ответа во временные файлы tmpfs).
  reset_peak
  for i in 1 2; do
    curl -s -o /dev/null -w "через nginx HTML 8 800 #${i}: %{http_code} %{size_download}\n" -H 'Sec-Fetch-Site: same-origin' \
      "${FE}/api/v1/comparisons/$(id cmp_html)/report?format=html" &
  done
  wait
  echo "через nginx: пик backend $(peak) МиБ; пик frontend $(peak frontend) МиБ, PID $(pidpeak frontend), oom_kill frontend $(ooms frontend)"
  # Отмена клиентом освобождает слоты.
  curl -s -o /dev/null --max-time 1 "${B}/v1/audits/$(id pdf_a)/report?format=pdf" || true
  curl -s -o /dev/null --max-time 1 "${B}/v1/comparisons/$(id cmp_pdf)/report?format=pdf" || true
  sleep 20
  echo "после отмены клиентом: $(curl -s -o /dev/null -w '%{http_code}' "${B}/v1/audits/$(id pdf_a)/report?format=json") (ожидается 200)"
  finish_checks
  exit 0
fi

# --- profile: реальные аудиты учебного профиля ---------------------------------------------------------
[ -n "$(dc ps -q zap 2>/dev/null)" ] || fail "лабораторный стенд не запущен (compose.lab.yaml)"
tid="$(post /v1/targets "{\"name\":\"Замер профиля $(date +%s)-${RANDOM}\",\"lab_profile_id\":\"training-lab-v1\"}" | jget '["id"]')"
run_audit() {  # run_audit <mode> → "<id> <длительность по API, с> <время до результата, с>"
  local aid t0 st
  aid="$(post /v1/audits "{\"target_id\":\"${tid}\",\"mode\":\"$1\"}" | jget '["id"]')"
  t0="$(date +%s.%N)"
  post "/v1/audits/${aid}/start" >/dev/null
  for _ in $(seq 1 1200); do
    st="$(curl -fsS "${B}/v1/audits/${aid}" | jget '["status"]')"
    case "${st}" in COMPLETED) break ;; FAILED|CANCELLED) fail "аудит $1: ${st}" ;; esac
    sleep 0.2
  done
  [ "${st}" = COMPLETED ] || fail "аудит $1 не завершился"
  local wall; wall="$(awk -v a="${t0}" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}')"
  local api; api="$(curl -fsS "${B}/v1/audits/${aid}" | python3 -I -c 'import json,sys; from datetime import datetime as D; d=json.load(sys.stdin); f=lambda k: D.fromisoformat(d[k].replace("Z","+00:00")); print("%.1f" % (f("finished_at")-f("started_at")).total_seconds())')"
  echo "${aid} ${api} ${wall}"
}
echo "Режим profile (учебный профиль training-lab-v1, реальный ZAP), прогонов: ${RUNS}"
echo "| Прогон | BLACK_BOX: по API, с | BLACK_BOX: до результата, с | GRAY_BOX: по API, с | GRAY_BOX: до результата, с |"
echo "|---|---|---|---|---|"
for n in $(seq 1 "${RUNS}"); do
  read -r black bapi bwall <<<"$(run_audit BLACK_BOX)"
  read -r gray gapi gwall <<<"$(run_audit GRAY_BOX)"
  echo "| ${n} | ${bapi} | ${bwall} | ${gapi} | ${gwall} |"
done
cmp="$(post /v1/comparisons "{\"baseline_audit_id\":\"${black}\",\"candidate_audit_id\":\"${gray}\"}" | jget '["id"]')"
echo
row_header
for f in html json pdf; do row "аудит GRAY_BOX (реальный)" audits "${gray}" "${f}"; done
for f in html json pdf; do row "сравнение BLACK→GRAY (реальное)" comparisons "${cmp}" "${f}"; done
echo
pair_header
pair "HTML ‖ JSON (аудит GRAY, сравнение)" audits "${gray}" html comparisons "${cmp}" json
pair "JSON ‖ HTML (аудит GRAY, сравнение)" audits "${gray}" json comparisons "${cmp}" html
pair "PDF ‖ PDF (аудит GRAY, сравнение)" audits "${gray}" pdf comparisons "${cmp}" pdf
finish_checks
rm -rf "${W}"
