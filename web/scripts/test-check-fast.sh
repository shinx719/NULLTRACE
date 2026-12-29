#!/usr/bin/env bash
# Проверка выбора проектов и кодов `check.sh fast` (docs/QA.md §«Уровни проверок»): настоящий скрипт во временном
# репозитории Git; подменены только uv и npm (журнал вызовов). Код 0 — пройдено.
#   bash web/scripts/test-check-fast.sh [check.sh]   # иной check.sh — сравнение версий
set -uo pipefail
cd "$(dirname "$0")/../.."
SRC="$(realpath "${1:-web/scripts/check.sh}")"
W="$(mktemp -d)"; trap 'rm -rf "${W}"' EXIT
R="${W}/repo"; BAD=0; PIDS=()
unset CHECK_BASE CHECK_PROJECTS CHECK_RESULTS GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export GIT_CONFIG_GLOBAL="${W}/gitconfig" GIT_CONFIG_NOSYSTEM=1
printf '[user]\nname = test\nemail = test@example.invalid\n[core]\nautocrlf = false\n[init]\ndefaultBranch = main\n' \
  >"${GIT_CONFIG_GLOBAL}"

# --- подмены и репозиторий -------------------------------------------------------------------------------------------
mkdir -p "${W}/bin" "${R}/web/scripts"
for t in uv npm; do
  cat >"${W}/bin/${t}" <<'STUB'
#!/usr/bin/env bash
line="${PWD##*/repo} ${0##*/} $*"; echo "${line}" >>"${STUB_LOG}"
[ -z "${STUB_FAIL:-}" ] || ! grep -qE -- "${STUB_FAIL}" <<<"${line}"
STUB
done
chmod +x "${W}/bin/uv" "${W}/bin/npm"
PROJECTS=(web/core web/gate web/executor backend lab/runner lab/training-app frontend)
ALL="backend frontend lab-runner lab-training-app web-core web-executor web-gate"
for d in "${PROJECTS[@]}" docs/schemas web/stands/catalog .github/workflows; do mkdir -p "${R}/${d}"; seq 1 20 >"${R}/${d}/f.txt"; done
for p in "${PROJECTS[@]}"; do mkdir -p "${R}/${p}/tests"; echo "${p}" >"${R}/${p}/tests/test_a.py"; done
echo linux >"${R}/web/gate/tests/test_service.py"; echo "FROM x" >"${R}/lab/training-app/Dockerfile"
for f in README.md docs/QA.md docs/ENVIRONMENT.md; do echo "${f}" >"${R}/${f}"; done
for f in test-stand-hold.sh test-check-fast.sh; do echo 'exit 0' >"${R}/web/scripts/${f}"; done
cp "${SRC}" "${R}/web/scripts/check.sh"
( cd "${R}" && git init -q && git add -A && git commit -qm base && git update-ref refs/remotes/origin/main HEAD ) || exit 2

# --- случаи ----------------------------------------------------------------------------------------------------------
put() { local p; for p; do echo change >>"${p}"; done; }
move() { mkdir -p "$(dirname "$2")"; git mv "$1" "$2"; }
broken_git() {  # имя команды git, которая отказывает
  printf '#!/usr/bin/env bash\n[ "$1" != "%s" ] || exit 129\nexec "%s" "$@"\n' "$1" "$(command -v git)" >"${CASE}/bin/git"
  chmod +x "${CASE}/bin/git"
}
run_case() (  # описание, код, проекты, образец вывода, переменные (через пробел), действие...
  name="$1" rc="$2" want="$3" text="$4" vars="$5"; shift 5
  CASE="$(mktemp -d "${W}/case.XXXXXX")"; mkdir "${CASE}/bin"; cp -r "${R}" "${CASE}/repo"; cd "${CASE}/repo" || exit 1
  "$@"
  # shellcheck disable=SC2086 # список присваиваний
  env PATH="${CASE}/bin:${W}/bin:${PATH}" STUB_LOG="${CASE}/log" CHECK_RESULTS="${CASE}/r.tsv" ${vars} \
    bash web/scripts/check.sh fast >"${CASE}/out" 2>&1; got_rc=$?
  got="$(awk -F'\t' 'NR > 1 && $1 != "scripts" { print $1 }' "${CASE}/r.tsv" 2>/dev/null | sort | paste -sd' ' -)"
  if [ "${got_rc}" != "${rc}" ] || [ "${got}" != "${want}" ] || ! grep -qE -- "${text}" "${CASE}/out"; then
    echo "FAIL: ${name}: код ${got_rc} (ожидался ${rc}), проекты «${got}» (ожидались «${want}»), образец «${text}»"; exit 1
  fi
  if [[ "${vars}" == NOT=* ]] && tr ' ' _ <"${CASE}/out" | grep -qF -- "${vars#NOT=}"; then echo "FAIL: ${name}: лишняя отметка"; exit 1; fi
  if [ "${rc}" != 2 ] && ! grep -q "^scripts	" "${CASE}/r.tsv"; then echo "FAIL: ${name}: scripts не выполнены"; exit 1; fi
  echo "OK:   ${name} (код ${got_rc}: ${got:-—})"
)
case_() { run_case "$@" & PIDS+=("$!"); [ "$(jobs -rp | wc -l)" -lt 6 ] || wait -n; }

case_ "пустой diff" 0 "" "нет изменений" "" true
case_ "только backend" 0 "backend" "" "" put backend/f.txt
case_ "только web/gate" 0 "web-gate" "" "" put web/gate/f.txt
case_ "только web/executor" 0 "web-executor" "" "" put web/executor/f.txt
case_ "web/core — все зависимые" 0 "backend web-core web-executor web-gate" "" "" put web/core/f.txt
case_ "только frontend" 0 "frontend" "" "" put frontend/f.txt
case_ "lab/runner — и сверки backend, web/executor" 0 "backend lab-runner web-executor" "" "" put lab/runner/f.txt
case_ "только lab/training-app" 0 "lab-training-app" "" "" put lab/training-app/f.txt
case_ "Dockerfile проекта — и backend (digest образов)" 0 "backend lab-training-app" "" "" put lab/training-app/Dockerfile
case_ "только docs/*.md" 0 "" "проекты не затронуты" "" put docs/QA.md
case_ "docs/ENVIRONMENT.md — backend" 0 "backend" "" "" put docs/ENVIRONMENT.md
case_ "docs не *.md (схемы) — все проекты" 0 "${ALL}" "docs/schemas/f.txt" "" put docs/schemas/f.txt
case_ "docs и код" 0 "web-gate" "" "" put docs/QA.md web/gate/f.txt
case_ "web/scripts — все проекты" 0 "${ALL}" "web/scripts/new.sh" "" put web/scripts/new.sh
case_ "workflow — все проекты" 0 "${ALL}" "" "" put .github/workflows/f.txt
case_ "неизвестный путь — все проекты" 0 "${ALL}" "" "" put unknown.bin
case_ "похожее имя каталога — неизвестный путь" 0 "${ALL}" "" "" move web/gate/f.txt web/gate2/f.txt
case_ "код и общий путь — все проекты" 0 "${ALL}" "" "" put backend/f.txt web/stands/catalog/f.txt
case_ "новый файл вне индекса" 0 "web-gate" "" "" put web/gate/new.txt
case_ "имя с пробелами и кириллицей" 0 "web-executor" "" "" put "web/executor/новый файл.txt"
case_ "удаление" 0 "web-executor" "" "" git rm -q web/executor/f.txt
case_ "удаление без индекса" 0 "web-gate" "" "" rm web/gate/f.txt
case_ "перенос web/core → backend: обе стороны" 0 "backend web-core web-executor web-gate" "" "" move web/core/f.txt backend/m.txt
case_ "перенос web/gate → docs: обе стороны" 0 "web-gate" "" "" move web/gate/f.txt docs/m.md
committed() { put web/gate/f.txt; git commit -qam c; put frontend/f.txt; git add -A; }
case_ "commit ветки и индекс" 0 "frontend web-gate" "" "" committed
staged() { put "$1"; git add -- "$1"; }
staged_undone() { staged web/core/f.txt; git show HEAD:web/core/f.txt >web/core/f.txt; }
staged_mixed() { staged web/gate/f.txt; seq 5 >web/gate/f.txt; put frontend/f.txt; }
staged_new_gone() { staged web/executor/new.txt; rm web/executor/new.txt; }
staged_move_back() { move web/core/f.txt web/gate/m.txt; mv web/gate/m.txt web/core/f.txt; }
INDEX="НЕ ПРОВЕРЕНО содержимое индекса"
case_ "индекс изменён, рабочее дерево возвращено к базе" 0 "backend web-core web-executor web-gate" "${INDEX}" "" staged_undone
case_ "разные изменения в индексе и рабочем дереве" 0 "frontend web-gate" "${INDEX}" "" staged_mixed
case_ "новый файл в индексе удалён в рабочем дереве" 0 "web-executor" "${INDEX}" "" staged_new_gone
case_ "перенос в индексе отменён в рабочем дереве" 0 "backend web-core web-executor web-gate" "${INDEX}" "" staged_move_back
only_index() { staged web/gate/f.txt; }
case_ "индекс совпадает с рабочим деревом — без отметки" 0 "web-gate" "" "NOT=${INDEX// /_}" only_index
newline() { mkdir -p $'docs/x\nweb/core'; put $'web/gate/a\nb.txt' $'docs/x\nweb/core/y.md'; }
[ "$(uname -s)" != Linux ] || case_ "перевод строки в имени: границы имён сохранены" 0 "web-gate" "" "" newline

case_ "неверная база" 2 "" "база сравнения не найдена: no-such" "CHECK_BASE=no-such" put backend/f.txt
case_ "отказ git diff" 2 "" "ошибка git" "" broken_git diff
case_ "отказ git ls-files" 2 "" "ошибка git" "" broken_git ls-files

case_ "CHECK_PROJECTS — ограниченный запуск" 0 "frontend" "НЕ ПОЛНЫЙ FAST" "CHECK_PROJECTS=frontend" put backend/f.txt
case_ "CHECK_PROJECTS: неизвестное имя" 2 "" "неизвестный проект: web/none" "CHECK_PROJECTS=web/none" true
projects() { export CHECK_PROJECTS="$1"; }
case_ "CHECK_PROJECTS: два проекта" 0 "backend frontend" "НЕ ПОЛНЫЙ FAST" "" projects "frontend backend"
case_ "CHECK_PROJECTS: повтор" 2 "" "проект повторён: frontend" "" projects "frontend backend frontend"
case_ "CHECK_PROJECTS: пустое значение" 2 "" "список пуст" "" projects ""
case_ "CHECK_PROJECTS: пробелы" 2 "" "список пуст" "" projects "  	 "
case_ "CHECK_PROJECTS: шаблон не раскрывается" 2 "" "неизвестный проект: \*" "" projects "*"

case_ "отказ mypy в новом охвате" 1 "backend lab-runner web-executor" "CHECK: ПРОВАЛ" "STUB_FAIL=lab/runner.*mypy" put lab/runner/f.txt
case_ "отказ сборки frontend" 1 "frontend" "CHECK: ПРОВАЛ" "STUB_FAIL=frontend.npm.run.build" put frontend/f.txt
case_ "отказ проверки scripts" 1 "" "CHECK: ПРОВАЛ" "STUB_FAIL=uv.*web/ruff.toml" put docs/QA.md
[ "$(uname -s)" = Linux ] || case_ "Linux-only тесты: пропуск виден в выводе" 0 "web-gate" "^web-gate: ПРОПУЩЕНО.*только Linux" "" put web/gate/f.txt

full_steps() (  # состав шагов нового охвата — как в .github/workflows/ci.yml
  CASE="$(mktemp -d "${W}/case.XXXXXX")"; cp -r "${R}" "${CASE}/repo"; cd "${CASE}/repo" || exit 1
  env PATH="${W}/bin:${PATH}" STUB_LOG="${CASE}/log" CHECK_RESULTS="${CASE}/r.tsv" CHECK_PROJECTS="frontend lab/training-app" \
    bash web/scripts/check.sh fast >/dev/null 2>&1
  for s in "/frontend npm ci" "/frontend npm run lint" "/frontend npm run format:check" "/frontend npm run typecheck" \
    "/frontend npm test" "/frontend npm run build" "/lab/training-app uv sync --locked" "/lab/training-app uv run --no-sync ruff check" \
    "/lab/training-app uv run --no-sync ruff format --check" "/lab/training-app uv run --no-sync mypy" \
    "/lab/training-app uv run --no-sync pytest"; do
    grep -qF -- "${s}" "${CASE}/log" || { echo "FAIL: шаг не выполнен: ${s}"; exit 1; }
  done
  echo "OK:   состав шагов frontend и lab/training-app"
)
full_steps || BAD=1
for p in "${PIDS[@]}"; do wait "${p}" || BAD=1; done
if [ "${BAD}" -ne 0 ]; then echo "TEST-CHECK-FAST: ПРОВАЛ"; exit 1; fi
echo "TEST-CHECK-FAST: ПРОЙДЕН (случаев: ${#PIDS[@]}, и состав шагов)"
