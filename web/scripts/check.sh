#!/usr/bin/env bash
# Единая точка запуска проверок v0.2.0 по уровням (docs/QA.md §«Уровни проверок»). Новых проверок не содержит — только
# порядок, длительности и итог существующих.
#   bash web/scripts/check.sh fast                  # lint, mypy, unit затронутых проектов (Git Bash или Linux, нужен uv)
#   bash web/scripts/check.sh smoke КОМПОНЕНТ       # целевая интеграционная проверка компонента
#   bash web/scripts/check.sh regression КОМПОНЕНТ  # она же и зависимые проверки с негативными сценариями
#   bash web/scripts/check.sh full                  # все интеграционные проверки (многочасовой; обычно — CI)
#   bash web/scripts/check.sh run ИМЯ...            # проверки по именам (так вызывает CI)
#   bash web/scripts/check.sh list
# Компоненты: area (area-check, стенды), gate, executor (исполнитель, web-zap), seal, session (GRAY_BOX), ui.
#
# Интеграционные проверки — Linux с Docker, последовательно: у них общие сети и блокировка области. Первый провал
# останавливает прогон (KEEP_GOING=1 — продолжить); повторов нет. Итог — таблица и TSV (CHECK_RESULTS, по умолчанию
# web/.check-results/<время>.tsv: проверка, код, секунды), журналы — рядом. Коды: 0 — всё пройдено, 1 — провал,
# 2 — неверный вызов.
set -uo pipefail
cd "$(dirname "$0")/../.."

# WSL добавляет в PATH десятки каталогов Windows; docker CLI просматривает PATH при каждом вызове через 9p (0,25 с вместо
# 0,1 с, вызовов — тысячи). Проверкам программы Windows не нужны.
if [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  PATH="$(tr ':' '\n' <<<"${PATH}" | grep -v '^/mnt/' | paste -sd:)"; export PATH
fi

ALL=(selftest selftest-interrupt interrupt zap-quiesce selftest-arm web-mode gate-integration gate-e2e seal zap-negative gray ui)
command_of() {
  case "$1" in
    selftest|selftest-interrupt|selftest-arm) echo "web/scripts/area-check.sh $1" ;;
    interrupt) echo "web/scripts/test-area-check-interrupt.sh" ;;
    zap-quiesce) echo "web/scripts/test-zap-quiesce.sh" ;;
    web-mode) echo "web/scripts/web-mode-check.sh" ;;
    gate-integration) echo "web/scripts/gate-integration-check.sh" ;;
    gate-e2e) echo "web/scripts/gate-e2e-check.sh" ;;
    seal) echo "web/scripts/area-seal-check.sh" ;;
    zap-negative) echo "web/scripts/web-zap-negative-check.sh" ;;
    gray) echo "web/scripts/gray-check.sh" ;;
    ui) echo "web/scripts/web-ui-check.sh" ;;
    *) return 1 ;;
  esac
}
usage() { sed -n '4,11p' "$0" >&2; exit 2; }

RESULTS=""
start_results() {
  RESULTS="${CHECK_RESULTS:-web/.check-results/$(date +%Y%m%d-%H%M%S).tsv}"
  mkdir -p "$(dirname "${RESULTS}")" && printf 'check\trc\tseconds\n' >"${RESULTS}" || exit 2
}
finish() {  # таблица и итог; ненулевой код любой строки — провал
  echo; column -t -s $'\t' "${RESULTS}" 2>/dev/null || cat "${RESULTS}"; echo "результаты: ${RESULTS}"
  if awk -F'\t' 'NR > 1 && $2 != 0 { bad = 1 } END { exit !bad }' "${RESULTS}"; then echo "CHECK: ПРОВАЛ"; exit 1; fi
  echo "CHECK: ПРОЙДЕН"
}

run_checks() {  # имена — последовательно, с длительностью; вывод — на экран и в журнал
  local n rc t0 log failed=0
  for n in "$@"; do command_of "${n}" >/dev/null || { echo "неизвестная проверка: ${n}" >&2; exit 2; }; done
  start_results
  for n in "$@"; do
    if [ "${failed}" = 1 ] && [ "${KEEP_GOING:-0}" != 1 ]; then
      printf '%s\tskipped\t0\n' "${n}" >>"${RESULTS}"; continue
    fi
    log="${RESULTS%.tsv}.${n}.log"; t0="${SECONDS}"
    echo "=== ${n}: $(command_of "${n}")"
    # shellcheck disable=SC2046 # команда — фиксированная строка выше
    bash $(command_of "${n}") 2>&1 | tee "${log}"; rc="${PIPESTATUS[0]}"
    printf '%s\t%s\t%s\n' "${n}" "${rc}" "$((SECONDS - t0))" >>"${RESULTS}"
    echo "=== ${n}: код ${rc}, $((SECONDS - t0)) с"
    [ "${rc}" = 0 ] || failed=1
  done
  finish
}

# --- fast ------------------------------------------------------------------------------------------------------------
changed_projects() {  # проекты с изменениями относительно main (и рабочего дерева); web/core меняет всех зависимых
  local files base; base="$(git merge-base HEAD "${CHECK_BASE:-origin/main}")" || return 1
  files="$( (git diff --name-only "${base}"; git ls-files --others --exclude-standard) | sort -u)"
  if grep -q '^web/core/' <<<"${files}"; then echo web/core web/gate web/executor backend; return; fi
  local p; for p in web/gate web/executor backend; do grep -q "^${p}/" <<<"${files}" && echo "${p}"; done
}
fast_project() (  # проект — ruff, формат, mypy, pytest; веб-ядро в окружении зависимых обновляется
  cd "$1" || exit 1
  if [ "$1" = web/core ]; then uv sync --locked -q; else uv sync --locked -q --reinstall-package nulltrace-webcore; fi \
    && uv run --no-sync ruff check -q . && uv run --no-sync ruff format --check -q . && uv run --no-sync mypy \
    && fast_pytest "$1"
)
fast_pytest() {  # длинные наборы — тремя независимыми процессами по файлам
  local parts=1 i rc=0 pids=() files=()
  case "$1" in backend|web/executor) parts=3 ;; esac
  mapfile -t files < <(ls tests/test_*.py)
  if [ "$1" = web/gate ] && [ "$(uname -s)" != Linux ]; then
    echo "ПРОПУЩЕНО: tests/test_service.py, test_gate_s.py, test_auth.py — только Linux (/proc, MSG_DONTWAIT); выполняет CI"
    mapfile -t files < <(printf '%s\n' "${files[@]}" | grep -vE '/test_(service|gate_s|auth)\.py$')
  fi
  for ((i = 0; i < parts; i++)); do
    # shellcheck disable=SC2046 # имена файлов тестов без пробелов
    uv run --no-sync pytest -q -p no:cacheprovider \
      $(printf '%s\n' "${files[@]}" | awk -v n="${parts}" -v i="${i}" 'NR % n == i') & pids+=($!)
  done
  for i in "${pids[@]}"; do wait "${i}" || rc=1; done
  return "${rc}"
}
fast_scripts() {
  local m
  uv run --locked --project backend ruff check -q --config web/ruff.toml web scripts/v02dev \
    && uv run --locked --project backend ruff format -q --config web/ruff.toml --check web scripts/v02dev || return 1
  for m in web/scripts/*.sh; do bash -n "${m}" || return 1; done
  py() { uv run --no-sync --project backend python "$@"; }
  py web/tools/test_stand_manifest.py && py web/probe/test_probe.py \
    && py web/scripts/test_area_inspect.py && py web/scripts/test_area_seal.py \
    && py web/stands/negative/test_app.py && py web/scripts/test_marker_scan.py \
    && py web/scripts/test_gray_boundary.py && bash web/scripts/test-stand-hold.sh
}
fast() {  # проекты независимы — параллельно
  local p names=() pids=() i rc t0="${SECONDS}" list
  list="$(changed_projects)" || { echo "база сравнения не найдена (CHECK_BASE)" >&2; exit 2; }
  start_results
  for p in ${CHECK_PROJECTS:-${list}}; do
    ( t="${SECONDS}"; fast_project "${p}"; r=$?; echo "$((SECONDS - t))" >"${RESULTS}.${p//\//-}.s"; exit "${r}" ) \
      >"${RESULTS%.tsv}.${p//\//-}.log" 2>&1 & pids+=($!); names+=("${p//\//-}")
  done
  ( t="${SECONDS}"; fast_scripts; r=$?; echo "$((SECONDS - t))" >"${RESULTS}.scripts.s"; exit "${r}" ) \
    >"${RESULTS%.tsv}.scripts.log" 2>&1 & pids+=($!); names+=(scripts)
  for i in "${!pids[@]}"; do
    rc=0; wait "${pids[$i]}" || rc=$?
    printf '%s\t%s\t%s\n' "${names[$i]}" "${rc}" "$(cat "${RESULTS}.${names[$i]}.s")" >>"${RESULTS}"
    rm -f "${RESULTS}.${names[$i]}.s"
    [ "${rc}" = 0 ] || { echo "--- ${names[$i]}"; tail -n 25 "${RESULTS%.tsv}.${names[$i]}.log"; }
  done
  echo "всего $((SECONDS - t0)) с"; finish
}

level_of() {  # уровень, компонент → проверки
  case "$1 $2" in
    "smoke area") echo zap-quiesce ;;
    "smoke gate") echo gate-integration ;;
    "smoke executor") echo web-mode ;;
    "smoke session"|"regression session") echo gray ;;
    "smoke ui"|"regression ui") echo ui ;;
    "smoke seal") echo seal ;;
    "regression area") echo zap-quiesce selftest selftest-arm interrupt ;;
    "regression gate") echo gate-integration gate-e2e zap-negative ;;
    "regression executor") echo web-mode selftest-arm gate-e2e zap-negative ;;
    "regression seal") echo seal web-mode gate-e2e selftest-arm ;;
    *) return 1 ;;
  esac
}

case "${1:-}" in
  fast) fast ;;
  smoke|regression)
    names="$(level_of "$1" "${2:-}")" || usage
    # shellcheck disable=SC2086 # список имён
    run_checks ${names} ;;
  full) run_checks "${ALL[@]}" ;;
  run) shift; [ "$#" -gt 0 ] || usage; run_checks "$@" ;;
  list) printf '%s\n' "${ALL[@]}" ;;
  *) usage ;;
esac
