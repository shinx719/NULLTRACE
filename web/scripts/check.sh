#!/usr/bin/env bash
# Единая точка запуска проверок v0.2.0 по уровням (docs/QA.md §«Уровни проверок»). Новых проверок не содержит — только
# порядок, длительности и итог существующих.
#   bash web/scripts/check.sh fast                  # lint, mypy, unit затронутых проектов (Git Bash или Linux; uv, npm)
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
# 2 — неверный вызов, нет базы сравнения или ошибка git.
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
PROJECTS=(web/core web/gate web/executor backend lab/runner lab/training-app frontend)
changed_files() {  # имена: база ↔ индекс, индекс ↔ рабочее дерево, новые файлы; по строке; коды: 3 — нет базы, 4 — git
  local base; base="$(git merge-base HEAD "${CHECK_BASE:-origin/main}")" || return 3
  # --no-renames: перенос — удаление и добавление, видны обе стороны; перевод строки в имени — \001, границы сохранены
  { git diff --cached --name-only --no-renames -z "${base}" && git diff --name-only --no-renames -z \
    && git ls-files --others --exclude-standard -z; } | tr '\n\0' '\001\n' || return 4
}
index_note() {  # проверяется рабочее дерево: иное содержимое индекса отмечается; код 4 — git
  local staged rest
  staged="$(git diff --cached --name-only HEAD)" || return 4
  rest="$(git diff --name-only && git ls-files --others --exclude-standard)" || return 4
  [ -z "${staged}" ] || [ -z "${rest}" ] \
    || echo "НЕ ПРОВЕРЕНО содержимое индекса: оно отличается от рабочего дерева, а проверяется рабочее дерево"
}
projects_of() {  # имена файлов → проекты; общий или неизвестный путь — все проекты. Связи — по входам тестов проектов:
  # backend читает docs/ENVIRONMENT.md (digest всех Dockerfile*), backend и web/executor — код lab/runner; web/core —
  # зависимость трёх проектов
  local f sel="" p
  while IFS= read -r f; do
    [ -n "${f}" ] || continue
    case "${f}" in
      web/core/*) sel+=" web/core web/gate web/executor backend " ;;
      web/gate/*) sel+=" web/gate " ;;
      web/executor/*) sel+=" web/executor " ;;
      backend/*|docs/ENVIRONMENT.md) sel+=" backend " ;;
      lab/runner/*) sel+=" lab/runner backend web/executor " ;;
      lab/training-app/*) sel+=" lab/training-app " ;;
      frontend/*) sel+=" frontend " ;;
      docs/*.md) ;;
      *) echo "общий или неизвестный путь: ${f} — все проекты" >&2; echo "${PROJECTS[*]}"; return ;;
    esac
    case "${f##*/}" in Dockerfile*) sel+=" backend " ;; esac
  done
  for p in "${PROJECTS[@]}"; do [[ "${sel}" != *" ${p} "* ]] || echo "${p}"; done
}
select_projects() {  # → LIST, NOTE; коды 3 и 4 — git (выше), 5 — неверный CHECK_PROJECTS
  local p files names=()
  NOTE="$(index_note)" || return
  if [ -n "${CHECK_PROJECTS+x}" ]; then
    read -r -d '' -a names <<<"${CHECK_PROJECTS}" || true  # по пробелам и строкам, без раскрытия шаблонов
    [ "${#names[@]}" -gt 0 ] || { echo "CHECK_PROJECTS: список пуст" >&2; return 5; }
    for p in "${names[@]}"; do
      [[ " ${PROJECTS[*]} " == *" ${p} "* ]] || { echo "неизвестный проект: ${p} (есть: ${PROJECTS[*]})" >&2; return 5; }
      [[ " ${LIST} " != *" ${p} "* ]] || { echo "CHECK_PROJECTS: проект повторён: ${p}" >&2; return 5; }
      LIST+=" ${p}"
    done
    return 0
  fi
  files="$(changed_files)" || return
  LIST="$(projects_of <<<"${files}")"
  if [ -z "${files}" ]; then echo "нет изменений относительно ${CHECK_BASE:-origin/main}: проверяются только scripts"
  elif [ -z "${LIST}" ]; then echo "проекты не затронуты (только docs/*.md): проверяются только scripts"; fi
}
fast_project() (  # проект — шаги его задания CI; npm audit — только CI (нужна сеть)
  cd "$1" || exit 1
  if [ "$1" = frontend ]; then
    npm ci --no-audit --no-fund --prefer-offline && npm run lint && npm run format:check && npm run typecheck \
      && npm test && npm run build
    exit
  fi
  case "$1" in  # веб-ядро в окружении зависимых обновляется
    web/gate|web/executor|backend) uv sync --locked -q --reinstall-package nulltrace-webcore ;;
    *) uv sync --locked -q ;;
  esac && uv run --no-sync ruff check -q . && uv run --no-sync ruff format --check -q . && uv run --no-sync mypy \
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
    && py web/scripts/test_gray_boundary.py && bash web/scripts/test-stand-hold.sh \
    && bash web/scripts/test-check-fast.sh
}
fast() {  # проекты независимы — параллельно
  local p names=() pids=() i rc=0 t0="${SECONDS}" LIST="" NOTE=""
  select_projects || rc=$?
  case "${rc}" in
    0) ;;
    3) echo "база сравнения не найдена: ${CHECK_BASE:-origin/main} (CHECK_BASE)" >&2; exit 2 ;;
    5) exit 2 ;;
    *) echo "ошибка git: перечень изменений не получен" >&2; exit 2 ;;
  esac
  start_results
  for p in ${LIST}; do
    ( t="${SECONDS}"; fast_project "${p}"; r=$?; echo "$((SECONDS - t))" >"${RESULTS}.${p//\//-}.s"; exit "${r}" ) \
      >"${RESULTS%.tsv}.${p//\//-}.log" 2>&1 & pids+=($!); names+=("${p//\//-}")
  done
  ( t="${SECONDS}"; fast_scripts; r=$?; echo "$((SECONDS - t))" >"${RESULTS}.scripts.s"; exit "${r}" ) \
    >"${RESULTS%.tsv}.scripts.log" 2>&1 & pids+=($!); names+=(scripts)
  for i in "${!pids[@]}"; do
    rc=0; wait "${pids[$i]}" || rc=$?
    printf '%s\t%s\t%s\n' "${names[$i]}" "${rc}" "$(cat "${RESULTS}.${names[$i]}.s")" >>"${RESULTS}"
    rm -f "${RESULTS}.${names[$i]}.s"
    # пропуски тестов видны и при успехе: их выполняет CI
    grep -E '^ПРОПУЩЕНО|^[0-9]+ passed.* skipped' "${RESULTS%.tsv}.${names[$i]}.log" | sed "s|^|${names[$i]}: |"
    [ "${rc}" = 0 ] || { echo "--- ${names[$i]}"; tail -n 25 "${RESULTS%.tsv}.${names[$i]}.log"; }
  done
  [ -z "${NOTE}" ] || echo "${NOTE}"
  [ -z "${CHECK_PROJECTS:-}" ] || echo "НЕ ПОЛНЫЙ FAST: проекты заданы вручную (CHECK_PROJECTS=${CHECK_PROJECTS})"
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
